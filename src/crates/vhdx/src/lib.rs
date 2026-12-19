//! VHDX (Hyper-V Virtual Hard Disk v2) format parsing.
//!
//! Provides VHDX header, region table, metadata, and BAT parsing,
//! block lookup for dynamic VHDX images, and output builders for
//! creating new VHDX images.
//!
//! VHDX uses CRC-32C checksums, GUID-identified metadata, 64-bit BAT
//! entries with interleaved sector bitmap entries, and 1MB-aligned
//! structures. All on-disk fields are little-endian.
//!
//! # Parent locators are staged, and owned
//!
//! [`VhdxParentLocator`] owns its decoded keys and values in fixed
//! arrays, so [`VhdxMetadata`] is several kilobytes when an image
//! carries a parent locator. The sibling VHD crate made the opposite
//! choice: `VhdParentInfo` borrows the undecoded parent name and
//! decodes into a buffer the caller supplies. Two sibling parsers, two
//! answers, so the reason is worth stating rather than leaving a later
//! reader to decide the pair is simply inconsistent.
//!
//! The difference is where the bytes come from. A VHD's locator fields
//! live in a header the caller has already read, so a borrow is free
//! and the caller keeps control of the decode cost. A VHDX's locator
//! item lives at an arbitrary offset in the metadata region and has to
//! be assembled from sector reads into a staging buffer that dies with
//! the call — there is nothing left to borrow from afterwards, and
//! `no_std` with no allocator rules out the obvious alternative of
//! boxing it. Owning the decoded strings is what lets `parse_metadata`
//! return a value that outlives its own scratch buffer.
//!
//! The cost is bounded and paid on the stack: `MAX_PARENT_LOCATOR_*`
//! cap the item at eight entries with a 96-byte key and a 780-byte
//! value each, roughly 7.3 KB inside a 4 MiB guest stack
//! (`STACK_SIZE`, `src/vmm/src/main.rs`). In exchange the parser itself
//! takes a byte slice and does no I/O, so a fuzz target can drive it
//! directly; the staging reads live in `parse_metadata`.

#![no_std]
#![allow(clippy::too_many_arguments)]

use shared::{
    le_u16, le_u32, le_u64, utf16_to_utf8, utf8_to_utf16, write_le_u16, write_le_u32, write_le_u64,
    AllocationSummary, CallTable, MapExtent, MapExtentCoalescer, MapExtentState, MAX_SECTOR_SIZE,
};

// ============================================================================
// CRC-32C (Castagnoli) implementation
// ============================================================================

/// CRC-32C lookup table (Castagnoli polynomial 0x1EDC6F41,
/// bit-reversed: 0x82F63B78). Computed at compile time.
const CRC32C_TABLE: [u32; 256] = {
    let poly: u32 = 0x82F6_3B78;
    let mut table = [0u32; 256];
    let mut i = 0usize;
    while i < 256 {
        let mut crc = i as u32;
        let mut j = 0;
        while j < 8 {
            if crc & 1 != 0 {
                crc = (crc >> 1) ^ poly;
            } else {
                crc >>= 1;
            }
            j += 1;
        }
        table[i] = crc;
        i += 1;
    }
    table
};

/// Compute CRC-32C over `data`, treating bytes at
/// `checksum_offset..checksum_offset+4` as zero (the checksum field).
pub fn compute_crc32c(data: &[u8], checksum_offset: usize) -> u32 {
    let mut crc: u32 = 0xFFFF_FFFF;
    for (i, &byte) in data.iter().enumerate() {
        let b = if i >= checksum_offset && i < checksum_offset + 4 {
            0u8
        } else {
            byte
        };
        crc = CRC32C_TABLE[((crc ^ b as u32) & 0xFF) as usize] ^ (crc >> 8);
    }
    crc ^ 0xFFFF_FFFF
}

// ============================================================================
// VHDX constants
// ============================================================================

/// File identifier signature: "vhdxfile" as LE u64.
pub const FILE_IDENTIFIER_SIGNATURE: u64 = 0x656C_6966_7864_6876;

/// Header 1 offset (64KB into file).
pub const HEADER1_OFFSET: u64 = 0x10000;
/// Header 2 offset (128KB into file).
pub const HEADER2_OFFSET: u64 = 0x20000;
/// Region table 1 offset (192KB into file).
pub const REGION_TABLE1_OFFSET: u64 = 0x30000;
/// Region table 2 offset (256KB into file).
pub const REGION_TABLE2_OFFSET: u64 = 0x40000;

/// Header signature: "head" as LE u32.
pub const HEADER_SIGNATURE: u32 = 0x6461_6568;
/// Region table signature: "regi" as LE u32.
pub const REGION_TABLE_SIGNATURE: u32 = 0x6967_6572;
/// Metadata table signature: "metadata" as LE u64.
pub const METADATA_TABLE_SIGNATURE: u64 = 0x6174_6164_6174_656D;

/// Header size in bytes (4KB of data within a 64KB region).
pub const HEADER_SIZE: usize = 4096;
/// Header checksum offset within the 4KB header.
pub const HEADER_CHECKSUM_OFFSET: usize = 4;
/// Header sequence number offset.
pub const HEADER_SEQUENCE_NUMBER_OFFSET: usize = 8;
/// Header file_write_guid offset (16 bytes).
pub const HEADER_FILE_WRITE_GUID_OFFSET: usize = 16;
/// Header data_write_guid offset (16 bytes).
pub const HEADER_DATA_WRITE_GUID_OFFSET: usize = 32;
/// Header log_guid offset (16 bytes).
pub const HEADER_LOG_GUID_OFFSET: usize = 48;
/// Header log_version offset (u16).
pub const HEADER_LOG_VERSION_OFFSET: usize = 64;
/// Header version offset (u16).
pub const HEADER_VERSION_OFFSET: usize = 66;
/// Header log_length offset (u32).
pub const HEADER_LOG_LENGTH_OFFSET: usize = 68;
/// Header log_offset offset (u64).
pub const HEADER_LOG_OFFSET_OFFSET: usize = 72;

/// Region table header size (signature + checksum + entry_count + reserved).
pub const REGION_TABLE_HEADER_SIZE: usize = 16;
/// Region table entry size (GUID + offset + length + required).
pub const REGION_TABLE_ENTRY_SIZE: usize = 32;
/// Region table checksum offset.
pub const REGION_TABLE_CHECKSUM_OFFSET: usize = 4;
/// Region table entry count offset.
pub const REGION_TABLE_ENTRY_COUNT_OFFSET: usize = 8;
/// Maximum region table entries.
pub const MAX_REGION_TABLE_ENTRIES: u32 = 2047;

/// Metadata table header size (signature, reserved, entry count,
/// reserved), ahead of the first table entry.
pub const METADATA_TABLE_HEADER_SIZE: usize = 32;
/// Metadata table entry size.
pub const METADATA_TABLE_ENTRY_SIZE: usize = 32;
/// Metadata table entry count offset, an LE u16 within the header.
pub const METADATA_TABLE_ENTRY_COUNT_OFFSET: usize = 10;
/// Maximum metadata table entries.
pub const MAX_METADATA_TABLE_ENTRIES: u16 = 2047;

// BAT region GUID: 2DC27766-F623-4200-9D64-115E9BFD4A08
pub const BAT_REGION_GUID: [u8; 16] = [
    0x66, 0x77, 0xC2, 0x2D, 0x23, 0xF6, 0x00, 0x42, 0x9D, 0x64, 0x11, 0x5E, 0x9B, 0xFD, 0x4A, 0x08,
];

// Metadata region GUID: 8B7CA206-4790-4B9A-B8FE-575F050F886E
pub const METADATA_REGION_GUID: [u8; 16] = [
    0x06, 0xA2, 0x7C, 0x8B, 0x90, 0x47, 0x9A, 0x4B, 0xB8, 0xFE, 0x57, 0x5F, 0x05, 0x0F, 0x88, 0x6E,
];

// File Parameters GUID: CAA16737-FA36-4D43-B3B6-33F0AA44E76B
const FILE_PARAMETERS_GUID: [u8; 16] = [
    0x37, 0x67, 0xA1, 0xCA, 0x36, 0xFA, 0x43, 0x4D, 0xB3, 0xB6, 0x33, 0xF0, 0xAA, 0x44, 0xE7, 0x6B,
];

// Virtual Disk Size GUID: 2FA54224-CD1B-4876-B211-5DBED83BF4B8
const VIRTUAL_DISK_SIZE_GUID: [u8; 16] = [
    0x24, 0x42, 0xA5, 0x2F, 0x1B, 0xCD, 0x76, 0x48, 0xB2, 0x11, 0x5D, 0xBE, 0xD8, 0x3B, 0xF4, 0xB8,
];

// Logical Sector Size GUID: 8141BF1D-A96F-4709-BA47-F233A8FAAB5F
const LOGICAL_SECTOR_SIZE_GUID: [u8; 16] = [
    0x1D, 0xBF, 0x41, 0x81, 0x6F, 0xA9, 0x09, 0x47, 0xBA, 0x47, 0xF2, 0x33, 0xA8, 0xFA, 0xAB, 0x5F,
];

// Physical Sector Size GUID: CDA348C7-445D-4471-9CC9-E9885251C556
const PHYSICAL_SECTOR_SIZE_GUID: [u8; 16] = [
    0xC7, 0x48, 0xA3, 0xCD, 0x5D, 0x44, 0x71, 0x44, 0x9C, 0xC9, 0xE9, 0x88, 0x52, 0x51, 0xC5, 0x56,
];

// Page 83 Data GUID: BECA12AB-B2E6-4523-93EF-C309E000C746
const PAGE_83_DATA_GUID: [u8; 16] = [
    0xAB, 0x12, 0xCA, 0xBE, 0xE6, 0xB2, 0x23, 0x45, 0x93, 0xEF, 0xC3, 0x09, 0xE0, 0x00, 0xC7, 0x46,
];

/// Metadata table entry flags bit 1, `IsVirtualDisk` (SPEC(VHDX)
/// 2.6.1.2; qemu's `VHDX_META_FLAGS_IS_VIRTUAL_DISK`): the item
/// describes the virtual disk rather than the file.
pub const METADATA_ENTRY_IS_VIRTUAL_DISK: u32 = 1 << 1;

/// Metadata table entry flags bit 2, `IsRequired` (SPEC(VHDX) 2.6.1.2;
/// qemu's `VHDX_META_FLAGS_IS_REQUIRED`): a reader that does not
/// recognise the item must refuse the image.
pub const METADATA_ENTRY_IS_REQUIRED: u32 = 1 << 2;

/// Parent Locator metadata item GUID: A8D35F2D-B30B-454D-ABF7-D3D84834AB0C.
///
/// This is the *metadata item* identifier, the `ItemID` of the table
/// entry that registers the item. It is not the locator *type* GUID
/// that the item's own header carries -- that one is
/// [`VHDX_PARENT_LOCATOR_TYPE_GUID`], and the two are easy to confuse
/// because both appear in a differencing image and both are stored
/// bytes_le. Public so that a caller laying out a metadata region can
/// find the entry [`build_parent_locator`] wrote.
pub const PARENT_LOCATOR_GUID: [u8; 16] = [
    0x2D, 0x5F, 0xD3, 0xA8, 0x0B, 0xB3, 0x4D, 0x45, 0xAB, 0xF7, 0xD3, 0xD8, 0x48, 0x34, 0xAB, 0x0C,
];

// BAT entry states (bits 0-2).
/// Block not present (unallocated, reads as zero).
pub const PAYLOAD_BLOCK_NOT_PRESENT: u64 = 0;
/// Block undefined (transitional state).
pub const PAYLOAD_BLOCK_UNDEFINED: u64 = 1;
/// Block reads as all zeros.
pub const PAYLOAD_BLOCK_ZERO: u64 = 2;
/// Block unmapped.
pub const PAYLOAD_BLOCK_UNMAPPED: u64 = 3;
/// Block fully present (allocated, data at file offset).
pub const PAYLOAD_BLOCK_FULLY_PRESENT: u64 = 6;
/// Block partially present (differencing disk only).
pub const PAYLOAD_BLOCK_PARTIALLY_PRESENT: u64 = 7;

// Sector bitmap BAT entry states. The sector bitmap entries are
// interleaved into the same BAT as the payload entries, but they
// carry their own, much smaller, set of legal states.
/// Sector bitmap block not present.
///
/// Legal only while no payload block the entry covers is
/// `PAYLOAD_BLOCK_PARTIALLY_PRESENT`, because such a block has no
/// other way to say which of its sectors this file holds.
pub const SB_BLOCK_NOT_PRESENT: u64 = 0;
/// Sector bitmap block present, with the bitmap at the entry's file
/// offset.
pub const SB_BLOCK_PRESENT: u64 = 6;

/// Size of a sector bitmap block, which the format fixes at 1 MiB.
///
/// 2^20 bytes is 2^23 bits, and a chunk covers `chunk_ratio *
/// block_size / logical_sector_size` sectors, which the definition of
/// `chunk_ratio` makes exactly 2^23. One bitmap block therefore
/// describes one whole chunk with nothing left over.
pub const SB_BLOCK_SIZE: u32 = 1024 * 1024;

/// Mask for extracting the file offset from a BAT entry (bits 20-63).
/// The offset is in units of 1 MB.
pub const BAT_ENTRY_OFFSET_MASK: u64 = 0xFFFF_FFFF_FFF0_0000;
/// Mask for extracting the state from a BAT entry (bits 0-2).
pub const BAT_ENTRY_STATE_MASK: u64 = 0x07;

/// VHDX version we support (1).
pub const VHDX_VERSION: u16 = 1;

/// Alignment for VHDX regions and payload (1 MB).
pub const MB_ALIGN: u64 = 1024 * 1024;

// ============================================================================
// Cached sector read helper (little-endian u64)
// ============================================================================

shared::cached_read!(read_u64_le_cached, u64, le, 8);
// Sector bitmaps are read a byte at a time: the ownership coalescer
// touches one bitmap byte per eight sectors, not one per sector.
shared::cached_read!(read_u8_cached, u8, be, 1);

// ============================================================================
// VHDX header parsing
// ============================================================================

/// Parsed VHDX header fields.
pub struct VhdxHeader {
    pub signature: u32,
    pub checksum: u32,
    pub sequence_number: u64,
    pub data_write_guid: [u8; 16],
    pub log_guid: [u8; 16],
    pub log_length: u32,
    pub log_offset: u64,
}

impl VhdxHeader {
    /// Parse a VHDX header from a 4096-byte buffer.
    ///
    /// Validates the signature and CRC-32C checksum.
    /// Returns `None` if invalid.
    pub fn parse(buf: &[u8]) -> Option<Self> {
        if buf.len() < HEADER_SIZE {
            return None;
        }

        let signature = le_u32(buf, 0);
        if signature != HEADER_SIGNATURE {
            return None;
        }

        let checksum = le_u32(buf, HEADER_CHECKSUM_OFFSET);
        let computed = compute_crc32c(&buf[..HEADER_SIZE], HEADER_CHECKSUM_OFFSET);
        if checksum != computed {
            return None;
        }

        let sequence_number = le_u64(buf, HEADER_SEQUENCE_NUMBER_OFFSET);

        let mut data_write_guid = [0u8; 16];
        data_write_guid.copy_from_slice(
            &buf[HEADER_DATA_WRITE_GUID_OFFSET..HEADER_DATA_WRITE_GUID_OFFSET + 16],
        );

        let mut log_guid = [0u8; 16];
        log_guid.copy_from_slice(&buf[HEADER_LOG_GUID_OFFSET..HEADER_LOG_GUID_OFFSET + 16]);

        let log_length = le_u32(buf, HEADER_LOG_LENGTH_OFFSET);
        let log_offset = le_u64(buf, HEADER_LOG_OFFSET_OFFSET);

        Some(VhdxHeader {
            signature,
            checksum,
            sequence_number,
            data_write_guid,
            log_guid,
            log_length,
            log_offset,
        })
    }
}

// ============================================================================
// VHDX region table parsing
// ============================================================================

/// A region entry from the VHDX region table.
pub struct VhdxRegionEntry {
    pub guid: [u8; 16],
    pub file_offset: u64,
    pub length: u32,
    pub required: u32,
}

/// Parse a VHDX region table from a 64KB buffer.
///
/// Validates the signature and CRC-32C checksum. Returns the entries.
/// Returns `None` if the table is invalid.
pub fn parse_region_table(buf: &[u8]) -> Option<([VhdxRegionEntry; 2], u32)> {
    if buf.len() < REGION_TABLE_HEADER_SIZE {
        return None;
    }

    let sig = le_u32(buf, 0);
    if sig != REGION_TABLE_SIGNATURE {
        return None;
    }

    let checksum = le_u32(buf, REGION_TABLE_CHECKSUM_OFFSET);
    // CRC-32C is computed over the full 64KB region table
    let crc_len = if buf.len() >= 65536 { 65536 } else { buf.len() };
    let computed = compute_crc32c(&buf[..crc_len], REGION_TABLE_CHECKSUM_OFFSET);
    if checksum != computed {
        return None;
    }

    let entry_count = le_u32(buf, REGION_TABLE_ENTRY_COUNT_OFFSET);
    if entry_count > MAX_REGION_TABLE_ENTRIES {
        return None;
    }

    // We need exactly 2 entries: BAT and Metadata
    let mut bat_entry = VhdxRegionEntry {
        guid: [0; 16],
        file_offset: 0,
        length: 0,
        required: 0,
    };
    let mut metadata_entry = VhdxRegionEntry {
        guid: [0; 16],
        file_offset: 0,
        length: 0,
        required: 0,
    };
    let mut found_bat = false;
    let mut found_metadata = false;

    for i in 0..entry_count.min(8) {
        let off = REGION_TABLE_HEADER_SIZE + (i as usize * REGION_TABLE_ENTRY_SIZE);
        if off + REGION_TABLE_ENTRY_SIZE > buf.len() {
            break;
        }

        let mut guid = [0u8; 16];
        guid.copy_from_slice(&buf[off..off + 16]);

        let file_offset = le_u64(buf, off + 16);
        let length = le_u32(buf, off + 24);
        let required = le_u32(buf, off + 28);

        if guid == BAT_REGION_GUID {
            bat_entry = VhdxRegionEntry {
                guid,
                file_offset,
                length,
                required,
            };
            found_bat = true;
        } else if guid == METADATA_REGION_GUID {
            metadata_entry = VhdxRegionEntry {
                guid,
                file_offset,
                length,
                required,
            };
            found_metadata = true;
        }
    }

    if !found_bat || !found_metadata {
        return None;
    }

    Some(([bat_entry, metadata_entry], entry_count))
}

// ============================================================================
// VHDX parent locator metadata item
// ============================================================================
//
// The layout parsed here is pinned, offset by offset, in
// `docs/plans/PLAN-differencing-phase-01-pin.md` under "VHDX — the
// parent locator metadata item", against `xxd` of real Hyper-V
// images. That section is the authority; nothing here rediscovers it.
//
// Item layout (SPEC(VHDX) 2.6.2.6.1 and 2.6.2.6.2), all offsets
// relative to the start of the metadata item:
//
//   +0   LocatorType     16 bytes, GUID in mixed-endian bytes_le form
//   +16  Reserved         2 bytes, LE u16, MUST be 0
//   +18  KeyValueCount    2 bytes, LE u16
//   +20  entries          12 bytes each:
//          +0  KeyOffset    LE u32, relative to the item start
//          +4  ValueOffset  LE u32, relative to the item start
//          +8  KeyLength    LE u16, bytes
//          +10 ValueLength  LE u16, bytes
//
// Keys and values are UTF-16 **little** endian, so every call to
// `utf16_to_utf8` below passes `big_endian = false`. (The VHD parent
// name is UTF-16 big endian; that asymmetry is real and is why the
// endianness is named at each call site.)

/// Parent locator type GUID: B04AEFB7-D19E-4A81-B789-25B8E9445913.
///
/// SPEC(VHDX) 2.6.2.6.3 defines exactly one parent locator type and
/// this is it. Stored, like every VHDX GUID, in mixed-endian
/// "bytes_le" form: first three groups little-endian, last two big.
pub const VHDX_PARENT_LOCATOR_TYPE_GUID: [u8; 16] = [
    0xB7, 0xEF, 0x4A, 0xB0, 0x9E, 0xD1, 0x81, 0x4A, 0xB7, 0x89, 0x25, 0xB8, 0xE9, 0x44, 0x59, 0x13,
];

/// Bytes of parent locator header: type GUID, reserved, key/value count.
pub const PARENT_LOCATOR_HEADER_SIZE: usize = 20;

/// Bytes of one parent locator key/value entry.
pub const PARENT_LOCATOR_ENTRY_SIZE: usize = 12;

/// Key/value entries retained from one parent locator item.
///
/// **A parser resource bound, not a spec limit.** SPEC(VHDX) 2.6.2.6.1
/// stores `KeyValueCount` as a u16 and sets no upper bound at all.
/// Hyper-V writes five entries (`parent_linkage`,
/// `absolute_win32_path`, `relative_path`, `volume_path`,
/// `parent_linkage2`) and instar writes two, so this clears real images
/// with room to spare. An item claiming more is parsed up to the limit
/// and the locator is marked `EntryCountExceedsCapacity` rather than
/// dropped, so a caller knows entries went unread and can say so.
pub const MAX_PARENT_LOCATOR_ENTRIES: usize = 8;

/// Longest key that is decoded, **in UTF-16 source bytes**: 64 bytes,
/// which is 32 code units. The `_BYTES` suffix is load-bearing — an
/// emitter sizing a scratch buffer from this constant gets the cap it
/// expects only because the name says bytes.
///
/// **A parser resource bound, not a spec limit.** SPEC(VHDX) 2.6.2.6.2
/// stores `KeyLength` as a u16 and constrains it no further. The
/// longest key any known producer writes is `absolute_win32_path`, 19
/// characters. A longer key is marked `KeyTooLong` with its raw offset
/// and length intact.
pub const MAX_PARENT_LOCATOR_KEY_UTF16_BYTES: usize = 64;

/// Longest value that is decoded, **in UTF-16 source bytes**: 520
/// bytes, which is 260 code units — Windows `MAX_PATH`. The `_BYTES`
/// suffix is load-bearing: [`build_parent_locator`] enforces the
/// emitter's path cap by handing the encoder a scratch buffer of
/// exactly this many bytes, so a reader who took the old name at face
/// value and sized it in code units would quietly double the cap.
///
/// **A parser resource bound, not a spec limit.** SPEC(VHDX) 2.6.2.6.2
/// stores `ValueLength` as a u16 and fixes no path length, and a
/// Windows extended-length path — one prefixed `\\?\` — may legitimately
/// run to tens of thousands of characters. Such a value is marked
/// `ValueTooLong` here, so a caller reading that defect must treat it as
/// possibly *our* bound rather than evidence of a hostile image. The
/// entry keeps its raw `value_offset` and `value_length`, which is
/// what a caller would need to re-read it into a bigger buffer.
/// The longest measured Hyper-V value is an 88-character `volume_path`.
pub const MAX_PARENT_LOCATOR_VALUE_UTF16_BYTES: usize = 520;

/// Buffer for a decoded key.
///
/// One UTF-16 code unit (2 source bytes) encodes to at most 3 UTF-8
/// bytes, and a surrogate pair (4 source bytes) to exactly 4, so UTF-8
/// output is never more than 3/2 of the UTF-16 input. A key within
/// `MAX_PARENT_LOCATOR_KEY_UTF16_BYTES` therefore always fits here, and
/// `utf16_to_utf8` can only refuse it for being ill-formed.
pub const MAX_PARENT_LOCATOR_KEY_UTF8: usize = MAX_PARENT_LOCATOR_KEY_UTF16_BYTES * 3 / 2;

/// Buffer for a decoded value. See `MAX_PARENT_LOCATOR_KEY_UTF8` for
/// why 3/2 of the UTF-16 cap is always enough.
pub const MAX_PARENT_LOCATOR_VALUE_UTF8: usize = MAX_PARENT_LOCATOR_VALUE_UTF16_BYTES * 3 / 2;

/// Largest parent locator item `parse_metadata` will stage into memory.
///
/// **A parser resource bound, not a spec limit.** The measured Hyper-V
/// item is 674 bytes in total, and [`build_parent_locator`]'s own
/// tests pin typical output far below that — 196 bytes for a
/// relative path (`"parent.vhdx"`) and 232 for an absolute one
/// (`"/srv/images/parent.vhdx"`). The number this bound has to
/// clear, though, is the emitter's *worst* case, which is larger
/// than Hyper-V's item: 148 bytes of header, entries and the
/// `parent_linkage` pair, plus 38 for the `absolute_win32_path` key,
/// plus a value at the 260-code-unit cap — 148 + 38 + 520 = **706
/// bytes**. That is what clears 4096 with room, and it is the figure
/// a reader needs. A larger item is not parsed at all —
/// rather than truncated, because a truncated item would report
/// in-item offsets as out of bounds and invent defects the image does
/// not have. The refusal is recorded as
/// `VhdxParentLocatorState::NotStaged`, carrying the item's declared
/// offset and length, so that "we declined to stage it" stays
/// distinguishable from "there is no locator item".
pub const MAX_PARENT_LOCATOR_ITEM: usize = 4096;

/// Lowest offset, relative to the metadata region start, at which a
/// metadata item may begin.
///
/// **A spec limit, not a parser resource bound**, which is why it has
/// no "measured Hyper-V value clears it" note: SPEC(VHDX) 2.6.1.2
/// requires the offset be at least 64 KB and that items not overlap,
/// as recorded in `docs/plans/PLAN-differencing-phase-01-pin.md`,
/// "The metadata table entry" — the first 64 KB of the region is
/// reserved for the table. Hyper-V's measured parent locator sits at
/// `0x10028`, immediately above the floor, and so does the one
/// instar's own [`build_parent_locator`] writes.
pub const METADATA_ITEMS_MIN_OFFSET: u32 = 0x10000;

/// Offset, relative to the metadata region start, at which
/// [`build_metadata`]'s own items currently end.
///
/// **Documentation and a test convenience, not the emitter's input.**
/// [`build_parent_locator`] takes the offset as a parameter, and
/// callers in this tree pass [`build_metadata`]'s return value, so a
/// sixth built-in item moves the locator instead of colliding with it.
/// This constant records what that return value is today.
///
/// Not a magic number copied from Hyper-V: it is where instar's own
/// [`build_metadata`] leaves off. That function puts item data at
/// [`METADATA_ITEMS_MIN_OFFSET`] and its five items consume
/// 8 + 8 + 16 + 4 + 4 = 40 bytes ([`METADATA_ITEMS_LEN`]), so the next
/// free byte is `0x10028`.
/// Hyper-V's measured `fat-differential.vhdx` puts its parent locator
/// at the same offset for the same reason
/// (`docs/plans/PLAN-differencing-phase-01-pin.md`, "VHDX -- the parent
/// locator metadata item"), which is a coincidence worth knowing about
/// rather than a constraint: SPEC(VHDX) 2.6.1.2 requires only that an
/// item start at or above 64 KB and that items not overlap.
pub const PARENT_LOCATOR_ITEM_OFFSET: u32 = 0x10028;

/// The keys instar cares about, per
/// `PLAN-differencing-phase-01-pin.md`, "VHDX — which keys instar
/// should write".
///
/// `parent_linkage` is required by SPEC(VHDX) 2.6.2.6.3 and is the
/// parent's `DataWriteGuid` rendered as a braced GUID string. At least
/// one of the three path keys must be present.
pub const KEY_PARENT_LINKAGE: &[u8] = b"parent_linkage";
/// Path relative to the differencing child.
pub const KEY_RELATIVE_PATH: &[u8] = b"relative_path";
/// Path via a Windows volume GUID. instar never writes this one.
pub const KEY_VOLUME_PATH: &[u8] = b"volume_path";
/// Absolute Windows path. Note that Hyper-V's own value lacks the
/// `\\?\` prefix SPEC(VHDX) requires, so a parser must not reject a
/// value for missing it (pin, "Which keys Hyper-V writes").
pub const KEY_ABSOLUTE_WIN32_PATH: &[u8] = b"absolute_win32_path";

/// Why a parent locator item that the metadata table *does* list was
/// not staged into memory and parsed.
///
/// Each of these is a property of the surrounding image or of a parser
/// resource bound, not of the locator's contents, which is why they are
/// separate from `VhdxParentLocatorDefect`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum VhdxParentLocatorNotStaged {
    /// The declared length is below `PARENT_LOCATOR_HEADER_SIZE`, so
    /// the item cannot even hold its own header.
    ItemTooShort,
    /// The declared length exceeds `MAX_PARENT_LOCATOR_ITEM`, a parser
    /// resource bound rather than a spec limit.
    ItemExceedsParserBound,
    /// The item's file offset is outside the input, or the offset
    /// arithmetic overflowed.
    ItemOutsideInput,
    /// The input device refused a sector read, or the sector size is
    /// unusable.
    ReadFailed,
    /// The item does not lie inside the metadata region the region
    /// table declares: it starts below `METADATA_ITEMS_MIN_OFFSET`, or
    /// it ends past the region's declared length.
    ///
    /// Distinct from `ItemOutsideInput`, which is about the file. An
    /// item can be comfortably inside a large image and still be
    /// nowhere near the metadata region — that is the shape of a
    /// crafted table entry, and reading it would parse unrelated image
    /// bytes as a parent locator.
    ItemOutsideMetadataRegion,
    /// The image does not claim a parent (`HasParent` is clear in the
    /// file parameters item), so the listed item was not read.
    ///
    /// Not `Absent`: the metadata table really does list a parent
    /// locator item, and an image carrying one while denying it has a
    /// parent is anomalous in a way a consumer may want to report.
    /// Recording it here rather than collapsing it keeps the distinction
    /// between a missing item and one that was not read intact, so the
    /// anomaly can be reported rather than mistaken for absence, while
    /// costing the sector reads only to images that will actually use
    /// them.
    ImageClaimsNoParent,
}

/// What `parse_metadata` found where a parent locator item would be.
///
/// Three states rather than an `Option`, because "the metadata table
/// lists no parent locator item" and "it lists one that we declined to
/// stage" mean different things to a consumer: the first says the
/// image is structurally broken if it also claims a parent, the second
/// says instar hit its own limit and should say so differently. The
/// declined case keeps the item's declared offset and length, which are
/// the facts that explain the decision: as with a malformed entry, the
/// item is reported rather than dropped, because a dropped item is
/// indistinguishable from an absent one.
//
// The parsed variant is several KB and the others are a handful of
// bytes, which is what `large_enum_variant` objects to. Its remedy —
// boxing — is not available: this crate is `no_std` with no allocator,
// and the large variant is the ordinary case for a differencing image.
#[allow(clippy::large_enum_variant)]
pub enum VhdxParentLocatorState {
    /// The metadata table listed no parent locator item.
    Absent,
    /// The table listed one, and it was not staged. `item_offset` is
    /// relative to the metadata region start, as the table stores it,
    /// and `item_length` is the table's declared length.
    NotStaged {
        /// The metadata table entry's Offset field.
        item_offset: u32,
        /// The metadata table entry's Length field.
        item_length: u32,
        /// Why staging was declined.
        reason: VhdxParentLocatorNotStaged,
    },
    /// The table listed one and it was parsed. Malformed contents are
    /// marked inside the locator, not reported here.
    Parsed(VhdxParentLocator),
}

impl VhdxParentLocatorState {
    /// True only for `Absent`: the metadata table listed no item.
    ///
    /// Deliberately not true for `NotStaged`, which is the distinction
    /// this type exists to make.
    pub fn is_absent(&self) -> bool {
        matches!(self, VhdxParentLocatorState::Absent)
    }

    /// The parsed locator, if there is one.
    pub fn parsed(&self) -> Option<&VhdxParentLocator> {
        match self {
            VhdxParentLocatorState::Parsed(locator) => Some(locator),
            _ => None,
        }
    }
}

/// The first structural problem found in a parent locator item or one
/// of its entries.
///
/// A defect marks the offending entry; it never removes it. The read
/// policy has to be able to say *why* it is refusing an image, and a
/// dropped entry is indistinguishable from an absent one.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum VhdxParentLocatorDefect {
    /// `key_value_count` claims more entries than the item's bytes can
    /// hold. Locator-level.
    EntryCountExceedsItem,
    /// `key_value_count` claims more entries than the parser retains.
    /// Locator-level.
    EntryCountExceedsCapacity,
    /// `key_offset + key_length` overflows, or lands outside the item.
    KeyOutOfBounds,
    /// `value_offset + value_length` overflows, or lands outside the item.
    ValueOutOfBounds,
    /// The key is longer than `MAX_PARENT_LOCATOR_KEY_UTF16_BYTES`.
    KeyTooLong,
    /// The value is longer than `MAX_PARENT_LOCATOR_VALUE_UTF16_BYTES`, which
    /// is a parser resource bound rather than a spec limit — a legitimate
    /// Windows extended-length path can exceed it. The raw
    /// `value_offset` and `value_length` are preserved for a caller that
    /// wants to re-read it.
    ValueTooLong,
    /// The key is not well-formed UTF-16LE (odd length, or an unpaired
    /// surrogate). `utf16_to_utf8` refuses rather than substituting
    /// `U+FFFD`, so this is a refusal and not a mangled string.
    KeyUndecodable,
    /// The value is not well-formed UTF-16LE.
    ValueUndecodable,
    /// An earlier entry in the same item already used this key.
    /// SPEC(VHDX) 2.6.2.6.2: "All keys must be unique."
    DuplicateKey,
}

/// Why [`VhdxParentLocator::usable`] would not resolve a parent from a
/// locator.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum VhdxParentLocatorRefusal {
    /// `LocatorType` is not the one SPEC(VHDX) 2.6.2.6 defines.
    ForeignLocatorType,
    /// A locator-level defect that is a statement about the image.
    Malformed(VhdxParentLocatorDefect),
}

/// One key/value entry of a parent locator item.
///
/// The four raw fields are preserved exactly as they were read, for
/// every entry, whether or not the entry is well formed — that is what
/// lets a caller report the entry it refused. `defect` records the
/// first structural problem found, in this order: key bounds, key
/// length, key decoding, value bounds, value length, value decoding,
/// duplicate key. The key is resolved before the value is looked at, so
/// that a malformed value still comes back attached to a named key.
#[derive(Copy, Clone)]
pub struct VhdxParentLocatorEntry {
    /// Raw `KeyOffset`, relative to the start of the item.
    pub key_offset: u32,
    /// Raw `ValueOffset`, relative to the start of the item.
    pub value_offset: u32,
    /// Raw `KeyLength`, in bytes of UTF-16.
    pub key_length: u16,
    /// Raw `ValueLength`, in bytes of UTF-16.
    pub value_length: u16,
    /// The first structural problem found with this entry, if any.
    pub defect: Option<VhdxParentLocatorDefect>,
    key: [u8; MAX_PARENT_LOCATOR_KEY_UTF8],
    key_len: usize,
    value: [u8; MAX_PARENT_LOCATOR_VALUE_UTF8],
    value_len: usize,
}

impl VhdxParentLocatorEntry {
    fn new(key_offset: u32, value_offset: u32, key_length: u16, value_length: u16) -> Self {
        VhdxParentLocatorEntry {
            key_offset,
            value_offset,
            key_length,
            value_length,
            defect: None,
            key: [0u8; MAX_PARENT_LOCATOR_KEY_UTF8],
            key_len: 0,
            value: [0u8; MAX_PARENT_LOCATOR_VALUE_UTF8],
            value_len: 0,
        }
    }

    /// The decoded key as UTF-8. Empty when the key could not be
    /// decoded, in which case `defect` says why.
    pub fn key(&self) -> &[u8] {
        &self.key[..self.key_len]
    }

    /// The decoded value as UTF-8. Empty when the value could not be
    /// decoded, or when decoding stopped at an earlier defect.
    pub fn value(&self) -> &[u8] {
        &self.value[..self.value_len]
    }
}

/// A parsed parent locator metadata item.
pub struct VhdxParentLocator {
    /// The `LocatorType` GUID, bytes_le, exactly as stored. Compare it
    /// with `is_vhdx_locator_type()`; a foreign type is reported rather
    /// than refused, because what to do about it is policy.
    pub locator_type: [u8; 16],
    /// The reserved u16 at item offset +16. SPEC(VHDX) says it MUST be
    /// zero; it is preserved rather than checked.
    pub reserved: u16,
    /// `KeyValueCount` as stored, which may exceed the number of
    /// entries actually retained — compare with `entries().len()`.
    pub key_value_count: u16,
    /// The first item-level structural problem found, if any.
    pub defect: Option<VhdxParentLocatorDefect>,
    entries: [VhdxParentLocatorEntry; MAX_PARENT_LOCATOR_ENTRIES],
    entry_count: usize,
}

impl VhdxParentLocator {
    /// The entries retained, in the order the item lists them.
    pub fn entries(&self) -> &[VhdxParentLocatorEntry] {
        &self.entries[..self.entry_count]
    }

    /// True when `locator_type` is the one type SPEC(VHDX) defines.
    pub fn is_vhdx_locator_type(&self) -> bool {
        self.locator_type == VHDX_PARENT_LOCATOR_TYPE_GUID
    }

    /// The first entry whose decoded key matches `key` exactly.
    ///
    /// SPEC(VHDX) 2.6.2.6.2: "The key string is case sensitive", so
    /// this comparison is too. Entries carrying a defect are returned
    /// like any other; the caller inspects `defect`.
    pub fn find(&self, key: &[u8]) -> Option<&VhdxParentLocatorEntry> {
        self.entries().iter().find(|entry| entry.key() == key)
    }

    /// The value of a key, only when the entry carrying it is free of
    /// defects.
    pub fn value_of(&self, key: &[u8]) -> Option<&[u8]> {
        let entry = self.find(key)?;
        if entry.defect.is_some() {
            return None;
        }
        Some(entry.value())
    }

    /// The `parent_linkage` value: the parent's `DataWriteGuid` as a
    /// braced GUID string, e.g. `{f88d4d92-6fcc-408d-9bef-9b7c89f15c89}`.
    ///
    /// Returned exactly as the image spells it. Use `linkage_matches`
    /// to compare it, never `==`: SPEC(VHDX) fixes no case, qemu and
    /// libuuid render GUIDs lowercase and Hyper-V uppercases them.
    pub fn parent_linkage(&self) -> Option<&[u8]> {
        self.value_of(KEY_PARENT_LINKAGE)
    }

    /// The `relative_path` value, the path relative to the child.
    pub fn relative_path(&self) -> Option<&[u8]> {
        self.value_of(KEY_RELATIVE_PATH)
    }

    /// The `volume_path` value, a path via a Windows volume GUID.
    pub fn volume_path(&self) -> Option<&[u8]> {
        self.value_of(KEY_VOLUME_PATH)
    }

    /// The `absolute_win32_path` value.
    pub fn absolute_win32_path(&self) -> Option<&[u8]> {
        self.value_of(KEY_ABSOLUTE_WIN32_PATH)
    }

    /// Which path key a consumer should report or open first, answering
    /// for VHDX the same question `VhdState::preferred_locator` answers
    /// for VHD -- though the two shapes differ enough that this is a much
    /// smaller decision. VHDX carries at most one locator *item*, and
    /// that item is a flat key/value bag rather than VHD's eight
    /// platform-typed slots, so there is no ambiguity to resolve between
    /// competing entries -- only a choice of which of up to three path
    /// keys is most useful when several are present.
    ///
    /// Preference order, highest first:
    ///
    /// 1. `relative_path` -- resolved against the child's own directory,
    ///    so it is the one path here that survives moving both files
    ///    together to a different machine or mount point. It is also
    ///    the closest analog to what qcow2's `backing_file` header field
    ///    usually holds, which is the shape every other format's
    ///    `backing_file` reporting in this tree already reads as.
    /// 2. `absolute_win32_path` -- a real filesystem path, just one
    ///    anchored to a specific drive letter, so it is still useful to
    ///    show even though it will not resolve if the parent moved.
    /// 3. `volume_path` -- a path via a Windows volume GUID
    ///    (`\\?\Volume{...}\...`). Correct only on the exact machine
    ///    that minted the GUID, so it is the least broadly useful of the
    ///    three and is offered only when nothing else is present.
    ///
    /// `parent_linkage` (the parent's `DataWriteGuid`) is deliberately
    /// never returned here: it identifies the parent for verification,
    /// it is not a path to it.
    ///
    /// Returns `None` when no path key is present -- an item that
    /// carries only `parent_linkage`, say, or one whose path entries all
    /// failed to decode (`value_of` already excludes entries marked
    /// `defect`).
    pub fn preferred_path(&self) -> Option<&[u8]> {
        // Derived from `preferred_path_with_convention` rather than
        // repeating the chain: the two have different callers now
        // (`crates/create`'s round-trip tests use this one, `info` the
        // other), so a preference order written twice is one that can
        // change in one place only.
        self.preferred_path_with_convention().map(|(path, _)| path)
    }

    /// `preferred_path`, together with whether the value came from the
    /// `relative_path` key.
    ///
    /// The flag matters because the three keys do not share a path
    /// convention. `relative_path` is defined to hold a *Windows*
    /// relative path -- `\` separators and a leading `.\` -- so its
    /// bytes are not openable by a POSIX resolver and are not what the
    /// user typed. `absolute_win32_path` and `volume_path` are reported
    /// verbatim: instar writes a POSIX absolute path under the former
    /// unchanged (there is no honest Win32 rendering of
    /// `/srv/images/parent.vhdx`), and rewriting a genuine Windows
    /// absolute path's separators would turn `C:\x\p.vhdx` into
    /// something that is neither a Win32 path nor a POSIX one.
    ///
    /// Callers that report a path to a user want
    /// [`posix_relative_path`] applied to the value when this returns
    /// `true`. See the `info` operation's VHDX arm.
    #[must_use]
    pub fn preferred_path_with_convention(&self) -> Option<(&[u8], bool)> {
        if let Some(relative) = self.relative_path() {
            return Some((relative, true));
        }
        self.absolute_win32_path()
            .or_else(|| self.volume_path())
            .map(|path| (path, false))
    }

    /// Whether this item's `parent_linkage` names `expected`, compared
    /// ASCII case-insensitively.
    ///
    /// Both operands are expected in the braced form SPEC(VHDX)
    /// mandates; the braces are compared like any other character.
    /// Case insensitivity is required because the case of a GUID string
    /// is not fixed by the spec and differs between producers.
    pub fn linkage_matches(&self, expected: &[u8]) -> bool {
        match self.parent_linkage() {
            Some(linkage) => linkage.eq_ignore_ascii_case(expected),
            None => false,
        }
    }

    /// This locator, if it vouches for the parent path it carries, or
    /// why it does not.
    ///
    /// The struct reports what the item holds and decides nothing; this
    /// is the one place the decision is made, so every consumer that
    /// resolves a parent from a locator applies the same rule, and the
    /// rule is tested under this crate's suite rather than living in an
    /// operation binary where no test can reach it.
    ///
    /// Two things disqualify a locator:
    ///
    /// * A `LocatorType` other than the one SPEC(VHDX) 2.6.2.6 defines.
    ///   Such an item is not a VHDX parent locator at all; libvhdi
    ///   refuses the whole image for it ("unsupported type indicator")
    ///   (issue #662).
    /// * A locator-level defect that is a statement about the image.
    ///   `EntryCountExceedsItem` says the item's own header does not
    ///   describe the entries that follow it, so no entry's path is one
    ///   the item vouches for.
    ///
    /// `EntryCountExceedsCapacity` does **not** disqualify it.
    /// [`MAX_PARENT_LOCATOR_ENTRIES`] is a bound of this parser, not of
    /// the spec, and a spec-legal locator with more entries than that
    /// still holds the entries that were read; the preferred path is
    /// resolved from those.
    ///
    /// The match is exhaustive on purpose. The entry-level kinds are
    /// never recorded at locator level today; should one ever be, it
    /// describes the image and refusing is the safe default -- and a
    /// new kind has to be placed on one side or the other to compile.
    pub fn usable(&self) -> Result<&Self, VhdxParentLocatorRefusal> {
        if !self.is_vhdx_locator_type() {
            return Err(VhdxParentLocatorRefusal::ForeignLocatorType);
        }
        match self.defect {
            None | Some(VhdxParentLocatorDefect::EntryCountExceedsCapacity) => Ok(self),
            Some(
                defect @ (VhdxParentLocatorDefect::EntryCountExceedsItem
                | VhdxParentLocatorDefect::KeyOutOfBounds
                | VhdxParentLocatorDefect::ValueOutOfBounds
                | VhdxParentLocatorDefect::KeyTooLong
                | VhdxParentLocatorDefect::ValueTooLong
                | VhdxParentLocatorDefect::KeyUndecodable
                | VhdxParentLocatorDefect::ValueUndecodable
                | VhdxParentLocatorDefect::DuplicateKey),
            ) => Err(VhdxParentLocatorRefusal::Malformed(defect)),
        }
    }

    fn note_defect(&mut self, defect: VhdxParentLocatorDefect) {
        if self.defect.is_none() {
            self.defect = Some(defect);
        }
    }
}

/// Decode one entry's key and value out of `item`, returning the first
/// structural problem found, or `None` when the entry is well formed.
///
/// Every offset here comes from the image, so every one of them is
/// summed with `checked_add` and compared against `item.len()` before
/// it is used to index. A `u32` offset plus a `u16` length cannot
/// actually wrap a 64-bit `usize`, so in practice it is the comparison
/// that rejects a hostile entry — the `checked_add` is there so that
/// the safety of the indexing does not rest on that reasoning.
fn decode_entry_strings(
    item: &[u8],
    entry: &mut VhdxParentLocatorEntry,
) -> Option<VhdxParentLocatorDefect> {
    // The key is resolved first, so that an entry whose *value* is
    // malformed still comes back knowing which key it belongs to —
    // that is the difference between "this image's relative_path is
    // out of bounds" and "something in this image is out of bounds".

    // Key bounds.
    let key_end = match (entry.key_offset as usize).checked_add(entry.key_length as usize) {
        Some(end) if end <= item.len() => end,
        _ => return Some(VhdxParentLocatorDefect::KeyOutOfBounds),
    };

    if entry.key_length as usize > MAX_PARENT_LOCATOR_KEY_UTF16_BYTES {
        return Some(VhdxParentLocatorDefect::KeyTooLong);
    }

    // Safe: key_end <= item.len() was checked above, and key_offset
    // <= key_end because key_end is their sum.
    let key_src = &item[entry.key_offset as usize..key_end];
    match utf16_to_utf8(key_src, false, &mut entry.key) {
        Some(written) => entry.key_len = written,
        None => return Some(VhdxParentLocatorDefect::KeyUndecodable),
    }

    // Value bounds, checked the same way.
    let value_end = match (entry.value_offset as usize).checked_add(entry.value_length as usize) {
        Some(end) if end <= item.len() => end,
        _ => return Some(VhdxParentLocatorDefect::ValueOutOfBounds),
    };

    if entry.value_length as usize > MAX_PARENT_LOCATOR_VALUE_UTF16_BYTES {
        return Some(VhdxParentLocatorDefect::ValueTooLong);
    }

    let value_src = &item[entry.value_offset as usize..value_end];
    match utf16_to_utf8(value_src, false, &mut entry.value) {
        Some(written) => entry.value_len = written,
        None => return Some(VhdxParentLocatorDefect::ValueUndecodable),
    }

    None
}

/// Render a `relative_path` parent-locator value in POSIX convention.
///
/// The inverse of the normalisation `crates/create` applies when it
/// emits the key: a leading `.\` is dropped and every `\` becomes `/`.
/// `.\parent.vhdx` reads back as `parent.vhdx`, and `..\sub\p.vhdx` as
/// `../sub/p.vhdx`, which is both what the user typed and something a
/// POSIX resolver can open.
///
/// Apply this **only** to a value that came from the `relative_path`
/// key -- [`VhdxParentLocator::preferred_path_with_convention`] says
/// which. The other two path keys hold absolute paths whose separators
/// must not be rewritten.
///
/// The rendering never grows: it drops two leading bytes and
/// substitutes the rest one for one. `out` must still be at least
/// `value.len()` bytes; `None` is returned when it is shorter, or when
/// `value` is empty or renders empty (a bare `.\`, which names a
/// directory rather than a file and is refused on the write side too).
///
/// Runs of separators are **not** collapsed here. The emitter collapses
/// them before writing, so instar's own images never contain one; a
/// third-party image that does is passed through as the producer wrote
/// it rather than being silently reinterpreted on read.
#[must_use]
pub fn posix_relative_path<'a>(value: &[u8], out: &'a mut [u8]) -> Option<&'a [u8]> {
    let body = match value.strip_prefix(br".\") {
        Some(rest) => rest,
        None => value,
    };
    if body.is_empty() {
        return None;
    }
    let dst = out.get_mut(..body.len())?;
    for (slot, byte) in dst.iter_mut().zip(body.iter()) {
        *slot = if *byte == b'\\' { b'/' } else { *byte };
    }
    Some(dst)
}

/// Parse a parent locator metadata item from its bytes.
///
/// `item` is the item's own bytes, starting at the `LocatorType` GUID,
/// because every offset inside the item is relative to that point.
///
/// Takes a byte slice and performs no I/O, so a fuzz target can be
/// pointed straight at it. This is a deliberate departure from the local
/// precedent — `qcow2::read_backing_file`
/// (`src/crates/qcow2/src/lib.rs:683`) does its own call-table I/O — and
/// not a claim that qcow2 agrees; the staging read lives in
/// `parse_metadata` instead.
///
/// Returns `None` only when `item` is too short to hold the parent
/// locator header, in which case there is nothing to preserve.
/// Everything else is parsed and, where malformed, marked.
pub fn parse_parent_locator(item: &[u8]) -> Option<VhdxParentLocator> {
    if item.len() < PARENT_LOCATOR_HEADER_SIZE {
        return None;
    }

    let mut locator_type = [0u8; 16];
    locator_type.copy_from_slice(&item[..16]);

    let mut locator = VhdxParentLocator {
        locator_type,
        reserved: le_u16(item, 16),
        key_value_count: le_u16(item, 18),
        defect: None,
        entries: [VhdxParentLocatorEntry::new(0, 0, 0, 0); MAX_PARENT_LOCATOR_ENTRIES],
        entry_count: 0,
    };

    // How many entries the item's own bytes can hold. The subtraction
    // cannot underflow: the length check above already established
    // item.len() >= PARENT_LOCATOR_HEADER_SIZE.
    let entries_that_fit = (item.len() - PARENT_LOCATOR_HEADER_SIZE) / PARENT_LOCATOR_ENTRY_SIZE;

    let mut usable = locator.key_value_count as usize;
    if usable > entries_that_fit {
        locator.note_defect(VhdxParentLocatorDefect::EntryCountExceedsItem);
        usable = entries_that_fit;
    }
    if usable > MAX_PARENT_LOCATOR_ENTRIES {
        locator.note_defect(VhdxParentLocatorDefect::EntryCountExceedsCapacity);
        usable = MAX_PARENT_LOCATOR_ENTRIES;
    }

    for i in 0..usable {
        // usable <= entries_that_fit bounds this, but the arithmetic is
        // still done with checked operations rather than trusting that
        // reasoning to survive a later edit.
        let entry_start = match i
            .checked_mul(PARENT_LOCATOR_ENTRY_SIZE)
            .and_then(|off| off.checked_add(PARENT_LOCATOR_HEADER_SIZE))
        {
            Some(start) => start,
            None => break,
        };
        match entry_start.checked_add(PARENT_LOCATOR_ENTRY_SIZE) {
            Some(end) if end <= item.len() => {}
            _ => break,
        }

        let mut entry = VhdxParentLocatorEntry::new(
            le_u32(item, entry_start),
            le_u32(item, entry_start + 4),
            le_u16(item, entry_start + 8),
            le_u16(item, entry_start + 10),
        );
        entry.defect = decode_entry_strings(item, &mut entry);

        // SPEC(VHDX) 2.6.2.6.2 requires keys to be unique. A repeat is
        // marked on the later entry; the earlier one keeps its meaning.
        if entry.defect.is_none() && entry.key_len > 0 {
            for previous in locator.entries() {
                if previous.key_len > 0 && previous.key() == entry.key() {
                    entry.defect = Some(VhdxParentLocatorDefect::DuplicateKey);
                    break;
                }
            }
        }

        locator.entries[locator.entry_count] = entry;
        locator.entry_count += 1;
    }

    Some(locator)
}

// ============================================================================
// VHDX metadata parsing
// ============================================================================

/// Parsed VHDX metadata fields.
pub struct VhdxMetadata {
    pub block_size: u32,
    pub virtual_disk_size: u64,
    pub logical_sector_size: u32,
    pub physical_sector_size: u32,
    pub has_parent: bool,
    /// The File Parameters `LeaveBlocksAllocated` flag: set on a fixed
    /// image, whose blocks a writer must not return to
    /// `PAYLOAD_BLOCK_NOT_PRESENT`. See
    /// [`FILE_PARAMETERS_LEAVE_BLOCKS_ALLOCATED`].
    pub leave_blocks_allocated: bool,
    /// What was found where a parent locator item would be.
    ///
    /// `Absent` means the metadata table listed no parent locator item
    /// — which, on an image whose `has_parent` is set, is a broken
    /// image. `NotStaged` means the table listed one that this parser
    /// declined to read, and carries the item's declared offset, its
    /// declared length and the reason. `Parsed` means it was read; any
    /// problem with its *contents* is marked inside the locator rather
    /// than reported here.
    ///
    /// This reports what the item holds and decides nothing; `info`
    /// reads the preferred path from it to report the backing file, and
    /// what to do about a defect is the consumer's call. `has_parent`
    /// above still comes from the file parameters flags and is
    /// unaffected by anything here.
    pub parent_locator: VhdxParentLocatorState,
}

/// File Parameters flags bit 0, `LeaveBlocksAllocated` (SPEC(VHDX)
/// 2.6.2.1; qemu's `VHDX_PARAMS_LEAVE_BLOCKS_ALLOCED`,
/// `block/vhdx.h:275` in qemu 7.0.0).
///
/// It marks a fixed VHDX. The spec says that with it set "the
/// implementation SHOULD NOT change the state of any blocks to a
/// BLOCK_NOT_PRESENT state", so a writer that would add or free blocks
/// must refuse the image rather than turn it into a part-fixed,
/// part-dynamic hybrid. It does not change how an image is read.
pub const FILE_PARAMETERS_LEAVE_BLOCKS_ALLOCATED: u32 = 1 << 0;

/// File Parameters flags bit 1: the image is a differencing image
/// (SPEC(VHDX) 2.6.2.1).
const FILE_PARAMETERS_HAS_PARENT: u32 = 1 << 1;

/// Block size rule from SPEC(VHDX) 2.6.2.1: a power of two between
/// 1 MiB and 256 MiB inclusive.
fn is_valid_metadata_block_size(block_size: u32) -> bool {
    block_size.is_power_of_two() && (1024 * 1024..=256 * 1024 * 1024).contains(&block_size)
}

/// Where a metadata table says each item this crate reads lives, as
/// offsets relative to the start of the metadata region.
struct MetadataItemLocations {
    file_parameters: u32,
    virtual_disk_size: u32,
    logical_sector_size: u32,
    physical_sector_size: u32,
    /// Offset and declared length. The other items are fixed-size, so
    /// their table entry Length is not needed; the parent locator's is.
    parent_locator: Option<(u32, u32)>,
}

/// The metadata items `locate_metadata_items` looks for, each with the
/// number of bytes `parse_metadata_region` reads from it (SPEC(VHDX)
/// 2.6.2.1, 2.6.2.2, 2.6.2.4, 2.6.2.5). The parent locator's size is
/// variable, so its declared Length is all there is: 0 here.
///
/// Indexed by the `SLOT_*` constants below (not the `ITEM_*` ones, which
/// are byte offsets in the emitter's layout).
const RECOGNISED_METADATA_ITEMS: [([u8; 16], u32); 5] = [
    (FILE_PARAMETERS_GUID, 8),
    (VIRTUAL_DISK_SIZE_GUID, 8),
    (LOGICAL_SECTOR_SIZE_GUID, 4),
    (PHYSICAL_SECTOR_SIZE_GUID, 4),
    (PARENT_LOCATOR_GUID, 0),
];
const SLOT_FILE_PARAMETERS: usize = 0;
const SLOT_VIRTUAL_DISK_SIZE: usize = 1;
const SLOT_LOGICAL_SECTOR_SIZE: usize = 2;
const SLOT_PHYSICAL_SECTOR_SIZE: usize = 3;
const SLOT_PARENT_LOCATOR: usize = 4;

/// Scan a metadata table for the items this crate reads, by GUID.
///
/// `table` starts at the table header. Entries that would run past the
/// end of `table` are not scanned, and at most 32 are. Returns `None`
/// if the signature is wrong, the entry count exceeds the spec limit,
/// any item this crate reads is listed twice, two of them overlap, or
/// any of the four required items is not listed.
fn locate_metadata_items(table: &[u8]) -> Option<MetadataItemLocations> {
    if table.len() < METADATA_TABLE_HEADER_SIZE || le_u64(table, 0) != METADATA_TABLE_SIGNATURE {
        return None;
    }
    let entry_count = le_u16(table, METADATA_TABLE_ENTRY_COUNT_OFFSET);
    if entry_count > MAX_METADATA_TABLE_ENTRIES {
        return None;
    }

    // (offset, declared Length) of each item this crate reads, indexed
    // as `RECOGNISED_METADATA_ITEMS` lists them. One slot per GUID, and
    // a GUID listed twice is refused below, so every slot that is set
    // is the entry the reader will use -- there is no "first N
    // recorded" array that a table can fill with entries it then never
    // reads (an earlier fixed six-slot array let a seventh recognised
    // entry go unchecked).
    let mut found: [Option<(u32, u32)>; RECOGNISED_METADATA_ITEMS.len()] =
        [None; RECOGNISED_METADATA_ITEMS.len()];

    for i in 0..entry_count.min(32) as usize {
        let entry_start = METADATA_TABLE_HEADER_SIZE + i * METADATA_TABLE_ENTRY_SIZE;
        if entry_start + METADATA_TABLE_ENTRY_SIZE > table.len() {
            break;
        }

        let guid = &table[entry_start..entry_start + 16];
        let Some(slot) = RECOGNISED_METADATA_ITEMS
            .iter()
            .position(|(g, _)| guid == &g[..])
        else {
            continue;
        };
        // A recognised GUID listed twice leaves the image with two
        // answers to the same question, and which one a reader uses
        // depends on the reader. SPEC(VHDX) 2.6.1.2 requires the
        // ItemId/IsUser pair to be unique, and qemu refuses the image
        // whatever IsUser says (`vhdx_parse_metadata` returns -EINVAL
        // on a repeat; measured with qemu-img 10.0.13 on a table whose
        // Page 83 entry was relabelled File Parameters at the same
        // offset), so this follows both.
        if found[slot].is_some() {
            return None;
        }
        // Offset at entry +16, Length at entry +20 (SPEC(VHDX) 2.6.1.2).
        found[slot] = Some((
            le_u32(table, entry_start + 16),
            le_u32(table, entry_start + 20),
        ));
    }

    // SPEC(VHDX) 2.6.1.2: a metadata item "MUST NOT overlap with any
    // other region in the file", which includes the other metadata
    // items. Nothing checked, so a table declaring a parent locator on
    // top of the File Parameters, Virtual Disk Size and sector-size
    // items read back as fully sound: no defect, no refusal. Which
    // item's bytes a reader then uses depends on the reader, so an
    // image like this has no single meaning -- and `parse_parent_locator`
    // cannot catch it even in principle, being handed only its own
    // item's slice, with every offset it decodes relative to that
    // slice's start (issue #576).
    //
    // instar's own emitter never produces one: `build_metadata` writes
    // the five fixed items back to back and `build_parent_locator`
    // appends the locator immediately above them. This is entirely
    // about reading what another producer wrote.
    //
    // Neither oracle refuses such an image -- libvhdi reads a clean
    // overlap of two items as sound, and qemu-img cannot open a
    // differencing VHDX at all -- so this is the specification being
    // followed rather than a reference implementation. Items this
    // crate does not read are not checked.
    //
    // The extent checked is the bytes the item can be read from: its
    // declared Length, but never less than what `parse_metadata_region`
    // reads for a fixed-size item. A table that claims more bytes than
    // the item needs is claiming those bytes; one that claims fewer --
    // `Length = 0`, say -- must not make the bytes the reader actually
    // uses invisible to this check. qemu-img reads a File Parameters
    // entry declaring `Length = 0` as normal, so the short Length is not
    // refused on its own, only widened here.
    let extent = |slot: usize| -> Option<(u64, u64)> {
        let (offset, declared) = found[slot]?;
        let read_size = RECOGNISED_METADATA_ITEMS[slot].1;
        Some((u64::from(offset), u64::from(declared.max(read_size))))
    };
    for i in 1..found.len() {
        for j in 0..i {
            let (Some((a_off, a_len)), Some((b_off, b_len))) = (extent(i), extent(j)) else {
                continue;
            };
            // `ranges_overlap` takes the second length as a u32, and
            // both extents came from u32 fields, so this cannot fail.
            if ranges_overlap(a_off, a_len, b_off, u32::try_from(b_len).ok()?) {
                return None;
            }
        }
    }

    Some(MetadataItemLocations {
        file_parameters: found[SLOT_FILE_PARAMETERS]?.0,
        virtual_disk_size: found[SLOT_VIRTUAL_DISK_SIZE]?.0,
        logical_sector_size: found[SLOT_LOGICAL_SECTOR_SIZE]?.0,
        physical_sector_size: found[SLOT_PHYSICAL_SECTOR_SIZE]?.0,
        parent_locator: found[SLOT_PARENT_LOCATOR],
    })
}

/// The fixed-size metadata items of a VHDX, read from a metadata
/// region already in memory, with where each one lives.
///
/// For a caller that rewrites an image in place: the `*_offset` fields
/// are where the metadata table says each item is, relative to the
/// start of the metadata region, so an item can be updated where it
/// actually is. SPEC(VHDX) 2.6.1.2 fixes no order or position for
/// items, so a writer that assumes one rewrites whatever another
/// producer put there.
pub struct VhdxMetadataItems {
    pub block_size: u32,
    pub has_parent: bool,
    /// The File Parameters `LeaveBlocksAllocated` flag, as
    /// [`VhdxMetadata::leave_blocks_allocated`] reports it.
    pub leave_blocks_allocated: bool,
    pub virtual_disk_size: u64,
    pub virtual_disk_size_offset: u32,
    pub logical_sector_size: u32,
    pub physical_sector_size: u32,
}

/// Parse the fixed-size metadata items from a staged metadata region.
///
/// `region` starts at the metadata region's first byte; it may be
/// shorter than the region's declared length, and an item that does
/// not fit inside it is refused rather than read. Items are located by
/// GUID through the metadata table, and one placed below
/// [`METADATA_ITEMS_MIN_OFFSET`] -- inside the table itself -- is
/// refused, so that a caller writing to an item cannot be steered into
/// rewriting the table.
///
/// Refuses (returns `None`) a block size outside the SPEC(VHDX)
/// 2.6.2.1 rule, and a logical or physical sector size other than the
/// 512 or 4096 that 2.6.2.4 and 2.6.2.5 allow. Unlike
/// [`parse_metadata`], it does not stage the parent locator: a caller
/// needing it has the region in hand and can pass the item to
/// [`parse_parent_locator`].
pub fn parse_metadata_region(region: &[u8]) -> Option<VhdxMetadataItems> {
    let items = locate_metadata_items(region)?;

    let item = |offset: u32, len: usize| -> Option<usize> {
        let start = offset as usize;
        (offset >= METADATA_ITEMS_MIN_OFFSET && start.checked_add(len)? <= region.len())
            .then_some(start)
    };

    let fp = item(items.file_parameters, 8)?;
    let block_size = le_u32(region, fp);
    let fp_flags = le_u32(region, fp + 4);
    let has_parent = fp_flags & FILE_PARAMETERS_HAS_PARENT != 0;
    let leave_blocks_allocated = fp_flags & FILE_PARAMETERS_LEAVE_BLOCKS_ALLOCATED != 0;
    if !is_valid_metadata_block_size(block_size) {
        return None;
    }

    let virtual_disk_size = le_u64(region, item(items.virtual_disk_size, 8)?);
    let logical_sector_size = le_u32(region, item(items.logical_sector_size, 4)?);
    let physical_sector_size = le_u32(region, item(items.physical_sector_size, 4)?);
    if !matches!(logical_sector_size, 512 | 4096) || !matches!(physical_sector_size, 512 | 4096) {
        return None;
    }

    Some(VhdxMetadataItems {
        block_size,
        has_parent,
        leave_blocks_allocated,
        virtual_disk_size,
        virtual_disk_size_offset: items.virtual_disk_size,
        logical_sector_size,
        physical_sector_size,
    })
}

/// Parse VHDX metadata from the metadata region.
///
/// Reads the metadata table and locates items by GUID. Requires
/// sector-based I/O via `call_table`.
///
/// `metadata_length` is the metadata region's declared Length, from
/// the region table entry the caller matched on `METADATA_REGION_GUID`
/// (entry offset `+24`). It is what bounds a parent locator item: the
/// table's own `Offset` field is image-supplied and otherwise
/// unconstrained, so without the region's extent an item can claim to
/// live anywhere in the file. A caller with no region length to hand
/// should pass 0, which refuses every locator item rather than
/// reading an unbounded one.
///
/// # Safety
///
/// `call_table` must be valid.
pub unsafe fn parse_metadata(
    call_table: &CallTable,
    device_idx: u32,
    metadata_offset: u64,
    metadata_length: u32,
    sector_size: usize,
    input_capacity: u64,
    bytes_read: &mut u64,
) -> Option<VhdxMetadata> {
    // Read metadata table header sector
    let table_sector = metadata_offset / sector_size as u64;
    let table_off_in_sector = (metadata_offset % sector_size as u64) as usize;

    if table_sector >= input_capacity {
        return None;
    }

    let mut buffer = [0u8; MAX_SECTOR_SIZE];
    if !(call_table.read_input_sector)(device_idx, table_sector, buffer.as_mut_ptr(), sector_size) {
        return None;
    }
    *bytes_read += sector_size as u64;

    // The table is read from this one sector only: an entry that
    // crosses into the next is not scanned. A table normally fits
    // (32 + 32 * entries < 4096 for fewer than 127 entries).
    let items = locate_metadata_items(&buffer[table_off_in_sector..sector_size])?;
    let file_params_offset = items.file_parameters;
    let virtual_size_offset = items.virtual_disk_size;
    let logical_ss_offset = items.logical_sector_size;
    let physical_ss_offset = items.physical_sector_size;
    let (found_parent_loc, parent_loc_offset, parent_loc_length) = match items.parent_locator {
        Some((offset, length)) => (true, offset, length),
        None => (false, 0, 0),
    };

    // Read File Parameters item (8 bytes: u32 block_size + u32 flags)
    let fp_abs_offset = metadata_offset + file_params_offset as u64;
    let fp_sector = fp_abs_offset / sector_size as u64;
    let fp_off_in_sector = (fp_abs_offset % sector_size as u64) as usize;

    if fp_sector >= input_capacity || fp_off_in_sector + 8 > sector_size {
        return None;
    }
    if !(call_table.read_input_sector)(device_idx, fp_sector, buffer.as_mut_ptr(), sector_size) {
        return None;
    }
    *bytes_read += sector_size as u64;

    let block_size = le_u32(&buffer, fp_off_in_sector);
    let fp_flags = le_u32(&buffer, fp_off_in_sector + 4);
    let has_parent = fp_flags & FILE_PARAMETERS_HAS_PARENT != 0;
    let leave_blocks_allocated = fp_flags & FILE_PARAMETERS_LEAVE_BLOCKS_ALLOCATED != 0;
    if !is_valid_metadata_block_size(block_size) {
        return None;
    }

    // Read Virtual Disk Size (8 bytes LE u64)
    let vs_abs_offset = metadata_offset + virtual_size_offset as u64;
    let vs_sector = vs_abs_offset / sector_size as u64;
    let vs_off_in_sector = (vs_abs_offset % sector_size as u64) as usize;

    if vs_sector >= input_capacity || vs_off_in_sector + 8 > sector_size {
        return None;
    }
    if !(call_table.read_input_sector)(device_idx, vs_sector, buffer.as_mut_ptr(), sector_size) {
        return None;
    }
    *bytes_read += sector_size as u64;

    let virtual_disk_size = le_u64(&buffer, vs_off_in_sector);

    // Read Logical Sector Size (4 bytes LE u32)
    let ls_abs_offset = metadata_offset + logical_ss_offset as u64;
    let ls_sector = ls_abs_offset / sector_size as u64;
    let ls_off_in_sector = (ls_abs_offset % sector_size as u64) as usize;

    if ls_sector >= input_capacity || ls_off_in_sector + 4 > sector_size {
        return None;
    }
    if !(call_table.read_input_sector)(device_idx, ls_sector, buffer.as_mut_ptr(), sector_size) {
        return None;
    }
    *bytes_read += sector_size as u64;

    let logical_sector_size = le_u32(&buffer, ls_off_in_sector);

    // Read Physical Sector Size (4 bytes LE u32)
    let ps_abs_offset = metadata_offset + physical_ss_offset as u64;
    let ps_sector = ps_abs_offset / sector_size as u64;
    let ps_off_in_sector = (ps_abs_offset % sector_size as u64) as usize;

    if ps_sector >= input_capacity || ps_off_in_sector + 4 > sector_size {
        return None;
    }
    if !(call_table.read_input_sector)(device_idx, ps_sector, buffer.as_mut_ptr(), sector_size) {
        return None;
    }
    *bytes_read += sector_size as u64;

    let physical_sector_size = le_u32(&buffer, ps_off_in_sector);

    // Parent locator item, if the metadata table listed one *and* the
    // image claims a parent. Staged through the same sector reads as
    // every other item above and then handed to `parse_parent_locator`
    // as a plain byte slice, so that the parser itself does no I/O. An
    // item the parser declines to stage comes back as `NotStaged`,
    // never as `Absent`, so that a consumer can tell a resource
    // refusal from a missing item; a locator that is present but
    // malformed comes back marked, not dropped.
    //
    // The `has_parent` gate matters twice. It keeps the extra sector
    // reads — and so `bytes_read` — off every image that will never
    // use them, which is every image that is not differencing. And it
    // means an image that lists a locator item while denying it has a
    // parent is reported as `ImageClaimsNoParent` rather than read: that
    // combination is anomalous, and the anomaly is worth more to a
    // consumer than the item's contents would be.
    //
    // `buffer` is reused as the sector staging buffer here, which is
    // safe because every other item has already been read out of it.
    let parent_locator = match (found_parent_loc, has_parent) {
        (false, _) => VhdxParentLocatorState::Absent,
        (true, false) => VhdxParentLocatorState::NotStaged {
            item_offset: parent_loc_offset,
            item_length: parent_loc_length,
            reason: VhdxParentLocatorNotStaged::ImageClaimsNoParent,
        },
        (true, true) => stage_parent_locator(
            call_table,
            device_idx,
            metadata_offset,
            parent_loc_offset,
            parent_loc_length,
            metadata_length,
            sector_size,
            input_capacity,
            bytes_read,
            &mut buffer,
        ),
    };

    Some(VhdxMetadata {
        block_size,
        virtual_disk_size,
        logical_sector_size,
        physical_sector_size,
        has_parent,
        leave_blocks_allocated,
        parent_locator,
    })
}

/// Stage a parent locator metadata item into memory and parse it.
///
/// The item is read through the same `read_input_sector` call table
/// entry every other metadata item uses, one sector at a time, and the
/// assembled bytes are then handed to `parse_parent_locator`. Keeping
/// the I/O here rather than in the parser is what lets the parser be a
/// pure `&[u8] -> Option<_>` function that a fuzz target can drive.
///
/// Never returns `Absent`: the caller only calls this when the metadata
/// table listed an item, so a refusal here comes back as `NotStaged`
/// with the item's declared offset and length and the reason.
///
/// # Safety
///
/// `call_table` must be valid.
unsafe fn stage_parent_locator(
    call_table: &CallTable,
    device_idx: u32,
    metadata_offset: u64,
    item_offset: u32,
    item_length: u32,
    metadata_length: u32,
    sector_size: usize,
    input_capacity: u64,
    bytes_read: &mut u64,
    buffer: &mut [u8; MAX_SECTOR_SIZE],
) -> VhdxParentLocatorState {
    // Every early return goes through here, so no path can lose the
    // fact that an item was listed.
    let declined = |reason| VhdxParentLocatorState::NotStaged {
        item_offset,
        item_length,
        reason,
    };

    if sector_size == 0 || sector_size > MAX_SECTOR_SIZE {
        return declined(VhdxParentLocatorNotStaged::ReadFailed);
    }

    let item_len = match plan_parent_locator_staging(item_offset, item_length, metadata_length) {
        Ok(len) => len,
        Err(reason) => return declined(reason),
    };

    // The item's absolute file offset. Both operands come from the
    // image, so the sum is checked.
    let item_start = match metadata_offset.checked_add(u64::from(item_offset)) {
        Some(start) => start,
        None => return declined(VhdxParentLocatorNotStaged::ItemOutsideInput),
    };

    let mut item = [0u8; MAX_PARENT_LOCATOR_ITEM];
    let mut copied = 0usize;
    while copied < item_len {
        let position = match item_start.checked_add(copied as u64) {
            Some(position) => position,
            None => return declined(VhdxParentLocatorNotStaged::ItemOutsideInput),
        };
        let sector = position / sector_size as u64;
        let offset_in_sector = (position % sector_size as u64) as usize;

        if sector >= input_capacity {
            return declined(VhdxParentLocatorNotStaged::ItemOutsideInput);
        }
        if !(call_table.read_input_sector)(device_idx, sector, buffer.as_mut_ptr(), sector_size) {
            return declined(VhdxParentLocatorNotStaged::ReadFailed);
        }
        *bytes_read += sector_size as u64;

        // offset_in_sector < sector_size by construction, so the
        // subtraction cannot underflow, and `min` bounds the copy by
        // what is left of the item as well as by the sector.
        let available = sector_size - offset_in_sector;
        let remaining = item_len - copied;
        let take = if available < remaining {
            available
        } else {
            remaining
        };

        // Both ranges are within their buffers: offset_in_sector + take
        // <= sector_size <= MAX_SECTOR_SIZE, and copied + take <=
        // item_len <= MAX_PARENT_LOCATOR_ITEM.
        item[copied..copied + take]
            .copy_from_slice(&buffer[offset_in_sector..offset_in_sector + take]);
        copied += take;
    }

    match parse_parent_locator(&item[..item_len]) {
        Some(locator) => VhdxParentLocatorState::Parsed(locator),
        // Unreachable: `plan_parent_locator_staging` already refused
        // anything shorter than the header, which is the only case
        // `parse_parent_locator` rejects. Reported rather than
        // collapsed to `Absent` all the same.
        None => declined(VhdxParentLocatorNotStaged::ItemTooShort),
    }
}

/// Decide whether the item a metadata table entry describes can be
/// staged, given the metadata region it claims to live in.
///
/// Pure, so that the decision the staging path makes can be tested
/// without a call table. Returns the length to stage, or the reason it
/// was refused.
///
/// `item_offset` and `metadata_length` are both relative to the
/// metadata region start, exactly as the region table and the metadata
/// table store them. Bounding the item against the region — rather
/// than only against the file, which the sector loop already does — is
/// what stops a crafted `Offset` of, say, `0x8000_0000` from making
/// the parser read two gigabytes into the image and parse whatever it
/// finds there as a parent locator.
///
/// The checks are ordered so the reported reason is the most
/// structural one that applies. An item too short to hold its own
/// header is malformed wherever it sits; an item outside the region is
/// not ours to read at any length; only an item that is genuinely
/// inside the region gets to be refused for exceeding a bound that is
/// instar's rather than the format's.
fn plan_parent_locator_staging(
    item_offset: u32,
    item_length: u32,
    metadata_length: u32,
) -> Result<usize, VhdxParentLocatorNotStaged> {
    let item_len = item_length as usize;
    if item_len < PARENT_LOCATOR_HEADER_SIZE {
        return Err(VhdxParentLocatorNotStaged::ItemTooShort);
    }
    // SPEC(VHDX) 2.6.1.2: the first 64 KB of the metadata region is
    // the table, so no item may begin below it.
    if item_offset < METADATA_ITEMS_MIN_OFFSET {
        return Err(VhdxParentLocatorNotStaged::ItemOutsideMetadataRegion);
    }
    // Both operands are image-supplied u32s, so the sum is checked
    // rather than reasoned about. u64 would not wrap here, but the
    // safety of the bound should not rest on that argument.
    match item_offset.checked_add(item_length) {
        Some(end) if end <= metadata_length => {}
        _ => return Err(VhdxParentLocatorNotStaged::ItemOutsideMetadataRegion),
    }
    if item_len > MAX_PARENT_LOCATOR_ITEM {
        return Err(VhdxParentLocatorNotStaged::ItemExceedsParserBound);
    }
    Ok(item_len)
}

// ============================================================================
// Allocation scanner (pure helper)
// ============================================================================

/// Count VHDX payload-block entries that are FULLY_PRESENT or
/// PARTIALLY_PRESENT in a BAT byte slice, skipping the interleaved
/// sector-bitmap entries.
///
/// Each entry is a little-endian u64 with the state in the low
/// 3 bits. The BAT layout is repeating groups of `chunk_ratio`
/// payload-block entries followed by one sector-bitmap entry. The
/// helper stops counting once it has visited `total_payload_blocks`
/// payload entries (later entries are unused tail; some images may
/// allocate extra BAT space and zero-fill the unused region).
///
/// `bat_bytes` may have a trailing partial entry — incomplete u64
/// entries at the tail are ignored.
///
/// `chunk_ratio == 0` is invalid; the helper returns 0 in that case
/// rather than dividing by zero.
///
/// Note: `PARTIALLY_PRESENT` is counted as one full block here. That
/// is a slight overcount for adversarial input (the exact answer
/// would sum the sector-bitmap bits), but matches qemu-img-compatible
/// upper-bound semantics that `required` is allowed to honor. instar's
/// writer only emits `FULLY_PRESENT` or `NOT_PRESENT`, so this only
/// affects externally-produced images.
pub fn count_allocated_in_bat(
    bat_bytes: &[u8],
    chunk_ratio: u32,
    total_payload_blocks: u32,
) -> u64 {
    let (count, _) =
        count_allocated_in_bat_chunk(bat_bytes, chunk_ratio, total_payload_blocks, 0, 0);
    count
}

/// Classify one VHDX payload BAT entry into a single `MapExtent`.
///
/// Mirrors `block_lookup`'s payload-state decision tree, augmented
/// with `PAYLOAD_BLOCK_PARTIALLY_PRESENT` treated as `Data` for v1
/// (matches `scan_allocation`'s allocated-overcount posture; the
/// per-sector-bitmap walk that qemu-img map performs for this state
/// is listed as future work in docs/map.md).
///
/// State decoding (low 3 bits of `entry`):
/// - `NOT_PRESENT (0)`, `UNDEFINED (1)`, `UNMAPPED (3)`: `Hole`.
/// - `ZERO (2)`: `ZeroAllocated`.
/// - `FULLY_PRESENT (6)`: `Data { file_offset: entry &
///   BAT_ENTRY_OFFSET_MASK }`.
/// - `PARTIALLY_PRESENT (7)`: `Data { file_offset: entry &
///   BAT_ENTRY_OFFSET_MASK }` (v1 simplification).
/// - Anything else (reserved): `Hole` (defensive — only states
///   0..=3, 6, 7 are spec-defined).
///
/// `block_size_bytes` is the extent's length; `virtual_offset` is
/// the virtual address of the block's first byte. The caller is
/// responsible for clamping `length` against virtual_size if the
/// block straddles end-of-image.
pub fn classify_vhdx_bat_entry(
    entry: u64,
    virtual_offset: u64,
    block_size_bytes: u64,
) -> MapExtent {
    let state = entry & BAT_ENTRY_STATE_MASK;
    let ext_state = match state {
        PAYLOAD_BLOCK_NOT_PRESENT | PAYLOAD_BLOCK_UNDEFINED | PAYLOAD_BLOCK_UNMAPPED => {
            MapExtentState::Hole
        }
        PAYLOAD_BLOCK_ZERO => MapExtentState::ZeroAllocated,
        PAYLOAD_BLOCK_FULLY_PRESENT | PAYLOAD_BLOCK_PARTIALLY_PRESENT => MapExtentState::Data {
            file_offset: entry & BAT_ENTRY_OFFSET_MASK,
        },
        _ => MapExtentState::Hole,
    };
    MapExtent {
        start: virtual_offset,
        length: block_size_bytes,
        state: ext_state,
    }
}

/// Hand every payload-block BAT entry in `bat_bytes` to `visit`, in
/// BAT order, skipping the interleaved sector-bitmap entries and
/// stopping once `total_payload_blocks` payload entries have been
/// visited.
///
/// `start_entry_index` is the global BAT entry index (counting both
/// payload and sector-bitmap slots) of the first u64 in `bat_bytes`;
/// `payload_seen_in` is the number of payload entries already visited
/// before this chunk. Returns the payload count after this chunk, so
/// the caller can thread it into the next one.
///
/// `visit` receives the raw little-endian-decoded entry and returns
/// `false` to abandon the walk, which is how a caller refuses an image
/// part-way through a chunk rather than finishing the chunk first. The
/// payload count returned after such a stop *includes* the entry that
/// abandoned it, because the entry was visited; a caller that stops
/// early and then keeps counting would be one block ahead. Every
/// caller that returns `false` today discards the count along with the
/// image, so nothing depends on it, but a future one that resumed from
/// the returned index would have to subtract that entry.
///
/// `chunk_ratio == 0` is invalid; the walk visits nothing in that case
/// rather than dividing by zero.
///
/// Both [`count_allocated_in_bat_chunk`] and
/// [`VhdxState::scan_allocation`] go through here rather than each
/// rotating the group arithmetic for themselves. That arithmetic --
/// one sector-bitmap slot after every `chunk_ratio` payload slots,
/// carried across cached-sector boundaries by the two running indices
/// -- is the part of a BAT walk that is easy to get subtly wrong, and
/// a second copy of it in the scanner would be free to drift from the
/// counter it is supposed to agree with. The scanner needs a seam
/// here because it has to see each present block's file offset to
/// refuse one that overlaps a declared region, which a function
/// returning only a count cannot show it.
pub(crate) fn for_each_payload_bat_entry(
    bat_bytes: &[u8],
    chunk_ratio: u32,
    total_payload_blocks: u32,
    start_entry_index: u64,
    payload_seen_in: u64,
    mut visit: impl FnMut(u64) -> bool,
) -> u64 {
    if chunk_ratio == 0 {
        return payload_seen_in;
    }
    let group = chunk_ratio as u64 + 1;
    let total_payload = total_payload_blocks as u64;
    let mut payload_seen = payload_seen_in;
    for (offset, chunk) in bat_bytes.as_chunks::<8>().0.iter().enumerate() {
        let i = start_entry_index + offset as u64;
        let slot_in_group = i % group;
        if slot_in_group >= chunk_ratio as u64 {
            // Sector-bitmap entry — skip.
            continue;
        }
        // Payload-block entry.
        if payload_seen >= total_payload {
            // Cap reached; the rest of the BAT is unused tail. Once
            // capped we will never visit again.
            break;
        }
        payload_seen += 1;
        let entry = u64::from_le_bytes([
            chunk[0], chunk[1], chunk[2], chunk[3], chunk[4], chunk[5], chunk[6], chunk[7],
        ]);
        if !visit(entry) {
            break;
        }
    }
    payload_seen
}

/// Incremental variant of `count_allocated_in_bat` for chunked BAT
/// walks across multiple cached sector reads.
///
/// `start_entry_index` is the global BAT entry index (counting both
/// payload and sector-bitmap slots) of the first u64 in `bat_bytes`.
/// `payload_seen` is the number of payload entries already visited
/// before this chunk. Returns `(count_in_this_chunk,
/// payload_seen_after_this_chunk)`.
pub(crate) fn count_allocated_in_bat_chunk(
    bat_bytes: &[u8],
    chunk_ratio: u32,
    total_payload_blocks: u32,
    start_entry_index: u64,
    payload_seen_in: u64,
) -> (u64, u64) {
    let mut count: u64 = 0;
    let payload_seen = for_each_payload_bat_entry(
        bat_bytes,
        chunk_ratio,
        total_payload_blocks,
        start_entry_index,
        payload_seen_in,
        |entry| {
            let state = entry & BAT_ENTRY_STATE_MASK;
            if state == PAYLOAD_BLOCK_FULLY_PRESENT || state == PAYLOAD_BLOCK_PARTIALLY_PRESENT {
                count += 1;
            }
            true
        },
    );
    (count, payload_seen)
}

// ============================================================================
// Block lookup result
// ============================================================================

/// Result of looking up a virtual offset in the VHDX BAT.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VhdxBlockLookup {
    /// Block is not present in this file. An image with no parent
    /// has nowhere else to look and reads it as zero; a differencing
    /// child means the block's data lives in its parent, which is the
    /// opposite answer. A caller that can compose a chain must not
    /// conflate this with `Zero`.
    NotPresent,
    /// Block is explicitly zeroed. Unlike `NotPresent` this is an
    /// answer about the data rather than about this file, so a parent
    /// image must not be consulted for it.
    Zero,
    /// Block is allocated at the given host byte offset, and every
    /// sector of it belongs to this file.
    Present { host_byte_offset: u64 },
    /// Block is allocated but shared with the parent image: the
    /// chunk's sector bitmap decides, per logical sector, which of
    /// the two holds the data. Only a differencing child may say
    /// this.
    PartiallyPresent {
        /// Host byte offset the looked-up virtual offset lives at,
        /// exactly as `Present` reports it.
        host_byte_offset: u64,
        /// Bytes of this payload block that begin at
        /// `host_byte_offset`. A read may not run past them: the next
        /// block's payload need not follow this one in the file, and
        /// the sectors beyond the block are described by bitmap bits
        /// this lookup did not resolve.
        block_bytes_remaining: u64,
    },
}

// ============================================================================
// Sector bitmaps (differencing images)
// ============================================================================

/// Where a chunk's sector bitmap lives, and which bit of it describes
/// a particular virtual offset.
///
/// This is the VHDX answer to the same question
/// `vhd::DifferencingBlockLookup` answers, but the two differ in what
/// a bitmap covers. A VHD bitmap sits immediately in front of its one
/// block and its bits are numbered from that block's start. A VHDX
/// bitmap is a block of its own, shared by every payload block in the
/// chunk, so bit numbering restarts at the *chunk's* start and not the
/// block's.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SectorBitmapLookup {
    /// Host byte offset of the chunk's 1 MiB sector bitmap block.
    pub bitmap_host_offset: u64,
    /// Index, in logical sectors counted from the first byte the chunk
    /// covers, of the looked-up virtual offset. This is the bit index
    /// within the bitmap block that describes it.
    pub sector_in_group: u32,
}

/// A run of consecutive logical sectors within one chunk that share an
/// owner.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SectorOwnershipRun {
    /// `true` when this file holds the run's data, `false` when the run
    /// must be read from the parent image.
    pub child_owned: bool,
    /// Length of the run in logical sectors, counted from the first
    /// sector asked about. Never zero.
    pub sectors: u32,
}

/// Test one sector's ownership bit in a differencing VHDX's sector
/// bitmap.
///
/// The bitmap is least-significant-bit first: sector `i` of the chunk
/// is bit `i % 8` of bitmap byte `i / 8`. That is the opposite of VHD,
/// which numbers from the most significant bit, and the difference is
/// invisible to any bitmap byte that reads the same both ways -- which
/// is why it is asserted by test against an asymmetric byte rather
/// than inferred from an image.
///
/// `sector_in_group` counts `logical_sector_size` sectors, which is
/// either 512 or 4096 and is a property of the image rather than of
/// the device it is being read from. VHD's equivalent always counts
/// 512-byte sectors; VHDX's does not.
pub fn sector_bit_is_child_owned(bitmap_byte: u8, sector_in_group: u32) -> bool {
    let bit = sector_in_group % 8;
    // A SET bit means this file -- the differencing child -- holds the
    // sector's data; a CLEAR bit means the sector must be read from the
    // parent image. Same polarity as VHD.
    (bitmap_byte >> bit) & 1 == 1
}

/// BAT index of the sector bitmap entry that describes payload block
/// `block_index`.
///
/// The BAT is repeating groups of `chunk_ratio` payload entries
/// followed by the single sector bitmap entry that covers all of them,
/// so a group occupies `chunk_ratio + 1` entries and its bitmap entry
/// is the last of them. Returns `None` for a zero `chunk_ratio` and on
/// overflow.
pub fn sb_bat_index(block_index: u64, chunk_ratio: u32) -> Option<u64> {
    let chunk_ratio = u64::from(chunk_ratio);
    let group = block_index.checked_div(chunk_ratio)?;
    group
        .checked_mul(chunk_ratio.checked_add(1)?)?
        .checked_add(chunk_ratio)
}

/// Number of BAT entries a VHDX with `total_payload_blocks` payload
/// blocks has, for either kind of image.
///
/// This is the one place the count is written down. Every reader that
/// bounds a BAT walk and every writer that sizes a BAT region calls
/// it, so the two cannot disagree about where the table ends.
///
/// With `has_parent` set this is [`differencing_bat_entry_count`],
/// which pads to whole chunk groups. With no parent it is the count
/// SPEC(VHDX) 2.5 gives:
///
/// > Total BAT Entries = Payload Blocks Count +
/// > Fl((Payload Blocks Count - 1) / Chunk Ratio)
///
/// which is also what qemu computes in `vhdx_calc_bat_entries`
/// (`block/vhdx.c:868-882`, qemu 7.0.0): `data_blocks_cnt +
/// ((data_blocks_cnt - 1) >> chunk_ratio_bits)`. Each whole group of
/// `chunk_ratio` payload blocks that has another payload block after
/// it contributes the sector bitmap entry between them; the group the
/// last payload block falls in contributes none, because nothing
/// follows its bitmap entry and an image with no parent never reads it.
///
/// The rule this replaced was `n + ceil(n / chunk_ratio)`. Since
/// `ceil(n / c) == floor((n - 1) / c) + 1` for every `n >= 1`, that
/// rule was one entry over at **every** geometry, not only at some.
/// The excess only showed when it pushed the BAT across a 1 MiB region
/// boundary, as 131041 payload blocks at a chunk ratio of 4096 do:
/// 131072 entries fill exactly 1 MiB, and the 131073rd needed a second
/// MiB that qemu's images do not have (issue #626).
///
/// Zero payload blocks have zero entries. A zero `chunk_ratio` with no
/// parent counts the payload blocks alone: every reader refuses that
/// geometry before it counts, so the arm only keeps the function
/// total. A zero `chunk_ratio` with a parent is `None`, as
/// [`differencing_bat_entry_count`] says. Returns `None` on overflow.
pub fn bat_entry_count(
    total_payload_blocks: u64,
    chunk_ratio: u32,
    has_parent: bool,
) -> Option<u64> {
    if has_parent {
        return differencing_bat_entry_count(total_payload_blocks, chunk_ratio);
    }
    if total_payload_blocks == 0 {
        return Some(0);
    }
    if chunk_ratio == 0 {
        return Some(total_payload_blocks);
    }
    let sb_entries = total_payload_blocks
        .checked_sub(1)?
        .checked_div(u64::from(chunk_ratio))?;
    total_payload_blocks.checked_add(sb_entries)
}

/// BAT entry count a differencing VHDX's BAT is padded out to.
///
/// A differencing image reserves whole groups of `chunk_ratio + 1`
/// entries, because a group's sector bitmap entry sits at the end of
/// the group whether or not every payload entry ahead of it is backed
/// by virtual disk. An image with no parent stops at the last entry it
/// actually needs, which is the shorter count [`bat_entry_count`]
/// returns with `has_parent` clear.
///
/// This is the rule [`bat_entry_count`] applies when its `has_parent`
/// argument is set, and the only place it is written down; a reader
/// resolving a sector bitmap bounds itself by it.
///
/// Returns `None` for a degenerate chunk ratio and on overflow.
pub fn differencing_bat_entry_count(total_payload_blocks: u64, chunk_ratio: u32) -> Option<u64> {
    let chunk_ratio = u64::from(chunk_ratio);
    if chunk_ratio == 0 {
        return None;
    }
    total_payload_blocks
        .div_ceil(chunk_ratio)
        .checked_mul(chunk_ratio.checked_add(1)?)
}

/// Index of the logical sector holding `virtual_offset`, counted from
/// the first byte of the chunk that offset falls in.
///
/// Bitmap bits are numbered across the whole chunk, so the index a
/// caller needs is relative to the chunk's first payload block and not
/// to the block the offset itself lands in.
///
/// Returns `None` for a degenerate geometry and on overflow.
pub fn sector_in_chunk_group(
    virtual_offset: u64,
    block_size: u32,
    chunk_ratio: u32,
    logical_sector_size: u32,
) -> Option<u32> {
    let block_size = u64::from(block_size);
    let chunk_ratio = u64::from(chunk_ratio);
    let group = virtual_offset
        .checked_div(block_size)?
        .checked_div(chunk_ratio)?;
    let group_first_byte = group.checked_mul(chunk_ratio)?.checked_mul(block_size)?;
    let offset_in_group = virtual_offset.checked_sub(group_first_byte)?;
    u32::try_from(offset_in_group.checked_div(u64::from(logical_sector_size))?).ok()
}

/// Coalesce the maximal run of equally-owned sectors starting at
/// `first_sector`, fetching sector-bitmap bytes through `fetch_byte`.
///
/// `fetch_byte` is handed a byte index within the chunk's sector
/// bitmap block and returns that byte, or `None` if it could not be
/// read. It is called once per bitmap byte the run touches rather than
/// once per sector, so a run of 128 sectors costs 16 fetches.
///
/// The run is clamped to `sector_count` and to `sectors_per_group`, so
/// a caller serving a chunk of its own may ask for more sectors than
/// the bitmap describes. Returns `None` when the request names no
/// sector the bitmap can describe, and when a fetch fails.
fn coalesce_ownership_run<F: FnMut(u32) -> Option<u8>>(
    first_sector: u32,
    sector_count: u32,
    sectors_per_group: u32,
    bitmap_bytes: u32,
    mut fetch_byte: F,
) -> Option<SectorOwnershipRun> {
    if sector_count == 0 || bitmap_bytes == 0 || first_sector >= sectors_per_group {
        return None;
    }
    // Never describe more sectors than the chunk covers, however many
    // were asked for.
    let wanted = sector_count.min(sectors_per_group.checked_sub(first_sector)?);

    let mut byte_index = first_sector / 8;
    if byte_index >= bitmap_bytes {
        // A bitmap too short for the chunk it describes. Refuse rather
        // than read whatever follows it as if it were ownership bits.
        return None;
    }
    let mut bitmap_byte = fetch_byte(byte_index)?;
    let child_owned = sector_bit_is_child_owned(bitmap_byte, first_sector);

    let mut sectors: u32 = 1;
    while sectors < wanted {
        let sector = first_sector.checked_add(sectors)?;
        let sector_byte_index = sector / 8;
        if sector_byte_index != byte_index {
            if sector_byte_index >= bitmap_bytes {
                break;
            }
            bitmap_byte = fetch_byte(sector_byte_index)?;
            byte_index = sector_byte_index;
        }
        if sector_bit_is_child_owned(bitmap_byte, sector) != child_owned {
            break;
        }
        sectors = sectors.checked_add(1)?;
    }

    Some(SectorOwnershipRun {
        child_owned,
        sectors,
    })
}

/// Whether half-open byte range `[offset, offset + len)` intersects
/// `[region_offset, region_offset + region_len)`.
///
/// Standard half-open interval overlap: the ranges intersect iff
/// `offset < region_end && region_offset < end`. Either sum can
/// overflow for a crafted offset or length -- both come from an
/// untrusted BAT entry or region table -- and an end this cannot
/// compute is not one this function can prove clear of the region,
/// so overflow counts as overlap rather than being waved through.
///
/// An empty range intersects nothing, and is answered before either
/// sum is formed. Without that, a region entry declaring zero length
/// would still refuse any block whose range strictly contains its
/// offset -- `offset < region_offset < end` with `region_end ==
/// region_offset` -- while one declared at or below the block's start
/// was waved through. A region naming no bytes can hide nothing, so
/// the inconsistency bought no safety; `init` does not reject a
/// zero-length entry, so it is reachable from a hostile image.
///
/// Public because the `check` operation needs the same arithmetic.
/// `check` does not build a [`VhdxState`] -- it has its own region
/// table, metadata and BAT validation, reading the full 64 KiB of both
/// region tables where the reader reads one sector of the first -- but
/// a payload block whose bytes are the image's own structure is as
/// malformed when `check` walks the BAT as when `block_lookup` does.
/// The two kept separate copies of this test until `check` had none at
/// all: it reported "No errors were found" and exit 0 on an image
/// whose first payload block was repointed into the metadata region,
/// which `convert` refused to read. Sharing the predicate rather than
/// the sweep is deliberate: the overflow and empty-range rules above
/// are where two copies would drift, and the sweep over an operation's
/// own region array is three lines that cannot.
pub fn ranges_overlap(offset: u64, len: u64, region_offset: u64, region_len: u32) -> bool {
    if len == 0 || region_len == 0 {
        return false;
    }
    let end = match offset.checked_add(len) {
        Some(e) => e,
        None => return true,
    };
    let region_end = match region_offset.checked_add(u64::from(region_len)) {
        Some(e) => e,
        None => return true,
    };
    offset < region_end && region_offset < end
}

// ============================================================================
// VHDX state for BAT I/O
// ============================================================================

/// Runtime state for reading VHDX blocks from a device.
pub struct VhdxState {
    pub device_idx: u32,
    pub block_size: u32,
    pub virtual_disk_size: u64,
    pub logical_sector_size: u32,
    pub bat_offset: u64,
    pub total_bat_entries: u32,
    pub chunk_ratio: u32,
    /// BAT entry count the sector bitmap lookup bounds itself by.
    ///
    /// A differencing VHDX pads its BAT out to whole groups of
    /// `chunk_ratio + 1` entries, so the bitmap entry of a group that
    /// the virtual disk only partly fills still sits at the end of
    /// that group. `total_bat_entries` is [`bat_entry_count`]'s
    /// no-parent count, one entry per payload block plus the bitmap
    /// entry of every group but the last, which is how an image with no
    /// parent is sized and is shorter: bounding the lookup by it puts
    /// the last group's bitmap entry out of reach, and puts every
    /// bitmap entry out of reach in a disk of one group or less.
    ///
    /// Capped by what the declared BAT region can hold, so a lookup
    /// still cannot read past the region. `total_bat_entries` keeps
    /// the shorter count because it also sizes the whole-BAT walks in
    /// `scan_allocation` and `map_extents`, which must not run off
    /// the end of a region a writer sized by that same rule.
    pub sb_bat_entry_bound: u32,
    /// `(file_offset, length)` of every entry this image's region
    /// table declares, recognised or not, up to the same eight-entry
    /// cap `init` itself scans (`entry_count.min(8)`).
    ///
    /// SPEC(VHDX) allows a region table up to 2047 entries, so that cap
    /// leaves later entries out of the overlap test. It is not a place
    /// to hide a region this reader relies on: the same scan is what
    /// sets `found_bat` and `found_metadata`, and `init` returns `None`
    /// when either is missing, so an image declaring the BAT or the
    /// metadata region past the eighth entry does not open. What a
    /// longer table can keep out of the test is an *unrecognised*
    /// region, whose bytes nothing here reads as structure.
    ///
    /// A payload or sector bitmap block must not overlap any of
    /// these: an entry naming a block inside the BAT or metadata
    /// region is just as malformed as one naming the file identifier,
    /// and an unrecognised region is just as real a structure as
    /// those two (issue #625). SPEC(VHDX) does not require a region
    /// to precede the blocks it coexists with, so this has to be an
    /// overlap test against each declared range rather than a single
    /// low-water mark: a region a writer legally placed after every
    /// block would otherwise raise the mark past them and refuse a
    /// well-formed image. See [`VhdxState::block_overlaps_a_declared_region`].
    pub regions: [(u64, u32); 8],
    /// How many of [`Self::regions`] are populated, from the front.
    pub region_count: u32,
    /// `HasParent` from the file parameters metadata item: the image
    /// is a differencing (parent-referencing) VHDX whose real content
    /// lives partly in a parent file.
    ///
    /// `init` deliberately does **not** refuse such an image. Read
    /// entry points test this flag and refuse with a diagnosis of
    /// their own, which keeps VHDX symmetric with VHD -- whose
    /// `VhdState::init` likewise accepts `DISK_TYPE_DIFFERENCING` and
    /// exposes `disk_type` -- and leaves both formats initialising
    /// successfully, which the operations that compose a child over its
    /// parent chain depend on.
    ///
    /// **A consumer that composes sector data must test this.** An
    /// image with it set reads as zeros wherever the parent holds the
    /// data.
    pub has_parent: bool,
    /// Set by a whole-BAT walk ([`Self::map_extents`],
    /// [`Self::scan_allocation`]) that refused this image because a
    /// present payload block names a file offset no read would
    /// accept: either exactly zero, which is the file identifier and
    /// the headers, or a range overlapping a region the image itself
    /// declares. Those are the two conditions
    /// [`Self::block_lookup`] refuses a single read on, and the walks
    /// apply both.
    ///
    /// Both walks already answer every failure with `None`, and an
    /// I/O failure and a malformed block table are not the same news
    /// for the user: one is a bad device or a truncated file, the
    /// other is an image whose own metadata contradicts itself. The
    /// flag is how a caller tells them apart without either walk
    /// growing a second return channel, so `map` and `measure` can
    /// each report a malformed block table instead of the "I/O
    /// failure" or "unsupported format" their generic `None` paths
    /// render -- both of which send a user hunting a problem that is
    /// not there.
    ///
    /// Only the two whole-BAT walks set it. `block_lookup` and
    /// `sector_bitmap_lookup` refuse the same condition, but their
    /// callers compose a chain read and report a read failure with
    /// its own diagnosis, so nothing downstream of them would read
    /// this.
    pub block_table_malformed: bool,
    // Sector cache for BAT reads
    pub bat_cached_sector: u64,
    pub bat_cache_buf: *mut u8,
    // Sector cache for data reads
    pub data_cached_sector: u64,
    pub data_cache_buf: *mut u8,
}

impl VhdxState {
    /// Initialize VHDX state by reading headers, region table, and
    /// metadata.
    ///
    /// Returns `None` if the image is invalid or I/O fails.
    ///
    /// A differencing (parent-referencing) image initialises
    /// successfully and reports itself through
    /// [`VhdxState::has_parent`]; refusing it is the caller's policy
    /// decision, not this crate's. See that field.
    ///
    /// # Safety
    ///
    /// `bat_cache_buf` and `data_cache_buf` must each point to at
    /// least `MAX_SECTOR_SIZE` writable bytes. `call_table` must be
    /// valid.
    pub unsafe fn init(
        call_table: &CallTable,
        device_idx: u32,
        sector_size: usize,
        input_capacity: u64,
        bat_cache_buf: *mut u8,
        data_cache_buf: *mut u8,
        bytes_read: &mut u64,
    ) -> Option<Self> {
        let actual_size = input_capacity.checked_mul(sector_size as u64)?;

        // Need at least space for region table 1
        if actual_size < REGION_TABLE1_OFFSET + 65536 {
            return None;
        }

        // --- Read and select active header ---
        let header = Self::read_active_header(
            call_table,
            device_idx,
            sector_size,
            input_capacity,
            bytes_read,
        )?;

        // Check for dirty log (non-zero log_guid)
        let _is_dirty = header.log_guid != [0u8; 16];
        // We continue for read-only operations even if dirty.

        // --- Read region table 1 ---
        let region_table_sector = REGION_TABLE1_OFFSET / sector_size as u64;
        // We need to read the full 64KB region table for CRC validation.
        // Read it in a 4KB buffer (just header + entries) — the CRC
        // covers the full 64KB but we only have MAX_SECTOR_SIZE buffer.
        // For 512-byte sectors, read the first sector to get header +
        // a few entries, then validate.
        //
        // Actually, the CRC covers the full 64KB. We need to read
        // all of it. Since we can't buffer 64KB, we'll do a simpler
        // approach: read the region table header and entries, and
        // skip full CRC validation (we validate entry contents
        // instead). Full CRC validation is done in check operation.

        if region_table_sector >= input_capacity {
            return None;
        }
        let mut rt_buffer = [0u8; MAX_SECTOR_SIZE];
        if !(call_table.read_input_sector)(
            device_idx,
            region_table_sector,
            rt_buffer.as_mut_ptr(),
            sector_size,
        ) {
            return None;
        }
        *bytes_read += sector_size as u64;

        let rt_off = (REGION_TABLE1_OFFSET % sector_size as u64) as usize;
        let sig = le_u32(&rt_buffer, rt_off);
        if sig != REGION_TABLE_SIGNATURE {
            return None;
        }

        let entry_count = le_u32(&rt_buffer, rt_off + REGION_TABLE_ENTRY_COUNT_OFFSET);
        if entry_count > MAX_REGION_TABLE_ENTRIES {
            return None;
        }

        // Find BAT and Metadata regions
        let mut bat_offset: u64 = 0;
        let mut bat_length: u32 = 0;
        let mut metadata_offset: u64 = 0;
        // The metadata region's declared Length, which bounds where a
        // metadata item may live. Read here rather than assumed,
        // because the region table is where the image states it.
        let mut metadata_length: u32 = 0;
        let mut found_bat = false;
        let mut found_metadata = false;
        // Every entry the table carries, recognised or not, for the
        // overlap test `block_lookup` and `sector_bitmap_lookup` run
        // against a candidate block's byte range. `entry_count.min(8)`
        // below already caps how many entries this scan ever looks
        // at, so the array is sized to match exactly rather than
        // picked to be "big enough".
        let mut regions: [(u64, u32); 8] = [(0, 0); 8];
        let mut region_count: u32 = 0;

        for i in 0..entry_count.min(8) {
            let eoff = rt_off + REGION_TABLE_HEADER_SIZE + (i as usize * REGION_TABLE_ENTRY_SIZE);
            if eoff + REGION_TABLE_ENTRY_SIZE > sector_size {
                break;
            }

            let mut guid = [0u8; 16];
            guid.copy_from_slice(&rt_buffer[eoff..eoff + 16]);

            let entry_offset = le_u64(&rt_buffer, eoff + 16);
            let entry_length = le_u32(&rt_buffer, eoff + 24);
            regions[region_count as usize] = (entry_offset, entry_length);
            region_count += 1;

            if guid == BAT_REGION_GUID {
                bat_offset = entry_offset;
                bat_length = entry_length;
                found_bat = true;
            } else if guid == METADATA_REGION_GUID {
                metadata_offset = entry_offset;
                metadata_length = entry_length;
                found_metadata = true;
            }
        }

        if !found_bat || !found_metadata {
            return None;
        }

        // Validate offsets
        if bat_offset >= actual_size || metadata_offset >= actual_size {
            return None;
        }

        // --- Parse metadata ---
        let metadata = parse_metadata(
            call_table,
            device_idx,
            metadata_offset,
            metadata_length,
            sector_size,
            input_capacity,
            bytes_read,
        )?;

        // A differencing image is *not* refused here: `has_parent` is
        // carried out on the returned state instead, and the read entry
        // points refuse it by name, where the refusal can say which
        // format it is naming. A bare `None` here was indistinguishable
        // from a corrupt header, which is what issue #548 complained
        // about, and it left VHDX structurally different from VHD for
        // the composition work that followed.

        // Validate sector sizes
        if metadata.logical_sector_size != 512 && metadata.logical_sector_size != 4096 {
            return None;
        }

        // Calculate chunk_ratio = (2^23 * logical_sector_size) / block_size
        let chunk_ratio =
            ((1u64 << 23) * metadata.logical_sector_size as u64) / metadata.block_size as u64;
        if chunk_ratio == 0 {
            return None;
        }

        // Total BAT entries: payload blocks plus the sector bitmap
        // entries interleaved between them. This is the no-parent count
        // even for a differencing image; see `sb_bat_entry_bound` below
        // for why the padded count is only a bound.
        let total_blocks = metadata
            .virtual_disk_size
            .div_ceil(metadata.block_size as u64);
        let chunk_ratio_u32 = u32::try_from(chunk_ratio).ok()?;
        let total_bat_entries = bat_entry_count(total_blocks, chunk_ratio_u32, false)?;

        // Validate BAT counts fit in u32 (a malicious image
        // could claim extreme virtual_disk_size that would
        // overflow u32 on truncation).
        let total_bat_entries_u32 = u32::try_from(total_bat_entries).ok()?;

        // Validate BAT region can hold all entries
        let needed_bat_bytes = total_bat_entries.checked_mul(8)?;
        if needed_bat_bytes > bat_length as u64 {
            return None;
        }

        // Only a differencing image pads its BAT, so only one needs
        // the longer bound. The cap keeps a crafted geometry from
        // reaching past the BAT region, and the region size check
        // above deliberately stays on the shorter count: tightening
        // it would refuse differencing images that load today,
        // including the ones instar wrote before it sized a
        // differencing BAT by the padded rule.
        let sb_bat_entry_bound = if metadata.has_parent {
            let padded = differencing_bat_entry_count(total_blocks, chunk_ratio_u32)?;
            let region_entries = u64::from(bat_length) / 8;
            u32::try_from(padded.min(region_entries)).ok()?
        } else {
            total_bat_entries_u32
        };

        Some(VhdxState {
            device_idx,
            block_size: metadata.block_size,
            virtual_disk_size: metadata.virtual_disk_size,
            logical_sector_size: metadata.logical_sector_size,
            bat_offset,
            total_bat_entries: total_bat_entries_u32,
            chunk_ratio: chunk_ratio_u32,
            sb_bat_entry_bound,
            regions,
            region_count,
            has_parent: metadata.has_parent,
            block_table_malformed: false,
            bat_cached_sector: u64::MAX,
            bat_cache_buf,
            data_cached_sector: u64::MAX,
            data_cache_buf,
        })
    }

    /// Read both VHDX headers and return the active one.
    ///
    /// The active header is the one with the higher sequence number.
    /// Header 1 wins a tie: the sequence number is what distinguishes
    /// the two headers, so a tie is not a case the format describes,
    /// and preferring header 1 is this implementation's choice rather
    /// than a rule read off the spec. It is pinned by a test because
    /// callers now depend on it. When only one header parses, that one
    /// is active; when neither does, there is no header at all.
    ///
    /// [`VhdxState::init`] uses this, so a caller that needs the active
    /// header's own fields — a differencing child needs its parent's
    /// `DataWriteGuid` — gets the same header `init` used rather than a
    /// second selection rule that can drift from it.
    ///
    /// # Safety
    ///
    /// `call_table` must be valid and `device_idx` must be attached.
    pub unsafe fn read_active_header(
        call_table: &CallTable,
        device_idx: u32,
        sector_size: usize,
        input_capacity: u64,
        bytes_read: &mut u64,
    ) -> Option<VhdxHeader> {
        let header1 = Self::read_header(
            call_table,
            device_idx,
            HEADER1_OFFSET,
            sector_size,
            input_capacity,
            bytes_read,
        );
        let header2 = Self::read_header(
            call_table,
            device_idx,
            HEADER2_OFFSET,
            sector_size,
            input_capacity,
            bytes_read,
        );

        match (header1, header2) {
            (Some(h1), Some(h2)) => {
                if h1.sequence_number >= h2.sequence_number {
                    Some(h1)
                } else {
                    Some(h2)
                }
            }
            (Some(h1), None) => Some(h1),
            (None, Some(h2)) => Some(h2),
            (None, None) => None,
        }
    }

    /// Read and parse a VHDX header from a given offset.
    unsafe fn read_header(
        call_table: &CallTable,
        device_idx: u32,
        header_offset: u64,
        sector_size: usize,
        input_capacity: u64,
        bytes_read: &mut u64,
    ) -> Option<VhdxHeader> {
        // We need 4096 bytes for the header. Read enough sectors.
        let start_sector = header_offset / sector_size as u64;
        let sectors_needed = HEADER_SIZE.div_ceil(sector_size);

        // We need a 4KB buffer for CRC validation. Use a stack buffer.
        let mut header_buf = [0u8; HEADER_SIZE];
        let mut sector_buf = [0u8; MAX_SECTOR_SIZE];

        let mut bytes_copied = 0usize;
        for s in 0..sectors_needed {
            let sector_idx = start_sector + s as u64;
            if sector_idx >= input_capacity {
                return None;
            }
            if !(call_table.read_input_sector)(
                device_idx,
                sector_idx,
                sector_buf.as_mut_ptr(),
                sector_size,
            ) {
                return None;
            }
            *bytes_read += sector_size as u64;

            let copy_start = if s == 0 {
                (header_offset % sector_size as u64) as usize
            } else {
                0
            };
            let copy_end = sector_size.min(copy_start + (HEADER_SIZE - bytes_copied));
            let copy_len = copy_end - copy_start;
            header_buf[bytes_copied..bytes_copied + copy_len]
                .copy_from_slice(&sector_buf[copy_start..copy_end]);
            bytes_copied += copy_len;
            if bytes_copied >= HEADER_SIZE {
                break;
            }
        }

        VhdxHeader::parse(&header_buf)
    }

    /// Whether a block's byte range `[offset, offset + len)` overlaps
    /// any region [`Self::regions`] declares.
    ///
    /// One helper for all five call sites -- `block_lookup`'s two
    /// payload arms, `sector_bitmap_lookup`, and the two whole-BAT
    /// walks `map_extents` and `scan_allocation` -- so they cannot
    /// drift onto different definitions of "overlap" from each
    /// other.
    ///
    /// The two walks matter as much as the three lookups: without
    /// them `instar map` reported a block at an offset inside the
    /// metadata region as data at that offset, and `instar measure`
    /// counted its bytes, while `instar convert` refused to read the
    /// same block. Three answers to one question about one image
    /// (issue #634).
    fn block_overlaps_a_declared_region(&self, offset: u64, len: u64) -> bool {
        self.regions[..self.region_count as usize]
            .iter()
            .any(|&(region_offset, region_length)| {
                ranges_overlap(offset, len, region_offset, region_length)
            })
    }

    /// Look up the host location for a given virtual byte offset.
    ///
    /// Reads the BAT entry for the containing block, accounting for
    /// interleaved sector bitmap entries.
    ///
    /// # Safety
    ///
    /// `call_table` must be valid. Cache buffers must still be valid.
    pub unsafe fn block_lookup(
        &mut self,
        call_table: &CallTable,
        virtual_offset: u64,
        sector_size: usize,
        input_capacity: u64,
        bytes_read: &mut u64,
    ) -> Option<VhdxBlockLookup> {
        let block_index = virtual_offset / self.block_size as u64;

        let total_payload_blocks = self.virtual_disk_size.div_ceil(self.block_size as u64);
        if block_index >= total_payload_blocks {
            return Some(VhdxBlockLookup::NotPresent);
        }

        // BAT index accounts for interleaved SB entries:
        // every chunk_ratio payload entries, one SB entry follows
        let sb_entries_before = block_index / self.chunk_ratio as u64;
        let bat_index = block_index + sb_entries_before;

        // Read BAT entry (8 bytes LE)
        let bat_byte_offset = self.bat_offset + bat_index * 8;

        let bat_entry = read_u64_le_cached(
            call_table,
            self.device_idx,
            bat_byte_offset,
            sector_size,
            input_capacity,
            &mut self.bat_cached_sector,
            self.bat_cache_buf,
            bytes_read,
        )?;

        let state = bat_entry & BAT_ENTRY_STATE_MASK;
        let file_offset = bat_entry & BAT_ENTRY_OFFSET_MASK;

        match state {
            PAYLOAD_BLOCK_NOT_PRESENT | PAYLOAD_BLOCK_UNDEFINED | PAYLOAD_BLOCK_UNMAPPED => {
                Some(VhdxBlockLookup::NotPresent)
            }
            PAYLOAD_BLOCK_ZERO => Some(VhdxBlockLookup::Zero),
            PAYLOAD_BLOCK_FULLY_PRESENT => {
                // A BAT entry's offset is always a whole megabyte (the
                // mask clears the low 20 bits), so the only value a
                // zeroed or truncated entry that still reads as
                // present can name is exactly zero -- the file
                // identifier, which is fixed structure rather than a
                // region table entry, so the overlap test below would
                // not catch it on its own (issue #547).
                if file_offset == 0 {
                    return None;
                }
                if self.block_overlaps_a_declared_region(file_offset, u64::from(self.block_size)) {
                    return None;
                }
                let intra_block_offset = virtual_offset % self.block_size as u64;
                Some(VhdxBlockLookup::Present {
                    host_byte_offset: file_offset.checked_add(intra_block_offset)?,
                })
            }
            PAYLOAD_BLOCK_PARTIALLY_PRESENT => {
                // Only a differencing child may use this state, and
                // the chunk's sector bitmap -- not the BAT -- says
                // which of the block's sectors are its own. Report
                // where the block sits and how much of it follows,
                // and leave the composing to a caller that has a
                // parent to compose against.
                //
                // An image claiming no parent has no parent to compose
                // against and no bitmap it is entitled to consult, so
                // this state is as undefined for it as state 4 is:
                // refuse the block rather than serving whichever of
                // its sectors a crafted bitmap happens to claim. The
                // refusal has to live here because nothing upstream
                // stops such an image -- the differencing refusal in
                // `init_chain_states` fires on `has_parent`, which is
                // exactly what this image denies having.
                if !self.has_parent {
                    return None;
                }
                // Same reasoning as the fully present arm above: a
                // zeroed or truncated entry names offset zero, which
                // is not a region table entry and so would not be
                // caught by the overlap test alone (issue #547).
                if file_offset == 0 {
                    return None;
                }
                if self.block_overlaps_a_declared_region(file_offset, u64::from(self.block_size)) {
                    return None;
                }
                let intra_block_offset = virtual_offset % self.block_size as u64;
                Some(VhdxBlockLookup::PartiallyPresent {
                    host_byte_offset: file_offset.checked_add(intra_block_offset)?,
                    block_bytes_remaining: u64::from(self.block_size)
                        .checked_sub(intra_block_offset)?,
                })
            }
            // Every remaining state is undefined for a payload entry.
            _ => None,
        }
    }

    /// Number of logical sectors one chunk -- and so one sector bitmap
    /// block -- covers.
    ///
    /// The definition of `chunk_ratio` makes this exactly 2^23 for any
    /// valid image, but it is computed rather than assumed so that a
    /// crafted geometry produces a small answer instead of a bitmap
    /// read that runs off the end of the block.
    ///
    /// Returns `None` for a degenerate geometry and on overflow.
    pub fn sectors_per_chunk_group(&self) -> Option<u32> {
        let sectors = u64::from(self.chunk_ratio)
            .checked_mul(u64::from(self.block_size))?
            .checked_div(u64::from(self.logical_sector_size))?;
        // A group of no sectors is as degenerate as a zero sector size,
        // and saying so here rather than returning Some(0) matters: a
        // zero is a number every bounds check downstream accepts, so it
        // reads as a legitimate answer about a tiny group rather than
        // as "this geometry makes no sense". The coalescer would refuse
        // such a group anyway, by a route far enough from here that the
        // reason would not be obvious to anyone reading this.
        if sectors == 0 {
            return None;
        }
        u32::try_from(sectors).ok()
    }

    /// Resolve the sector bitmap that describes a given virtual byte
    /// offset.
    ///
    /// Only a differencing image needs this: in a plain dynamic VHDX
    /// every sector of a present block belongs to that file, no block
    /// is ever `PAYLOAD_BLOCK_PARTIALLY_PRESENT`, and so no sector
    /// bitmap block is written at all.
    ///
    /// Returns `None` when the chunk's sector bitmap entry is missing
    /// or unreadable. `SB_BLOCK_NOT_PRESENT` is included in that: the
    /// format permits it only while no payload block in the chunk is
    /// partially present, and a caller only reaches here because one
    /// is. Treating it as "all parent" or "all child" would be a guess
    /// about data, so a malformed image fails the read instead.
    ///
    /// # Safety
    ///
    /// `call_table` must be valid. Cache buffers must still be valid.
    pub unsafe fn sector_bitmap_lookup(
        &mut self,
        call_table: &CallTable,
        virtual_offset: u64,
        sector_size: usize,
        input_capacity: u64,
        bytes_read: &mut u64,
    ) -> Option<SectorBitmapLookup> {
        let block_index = virtual_offset.checked_div(u64::from(self.block_size))?;
        let sb_index = sb_bat_index(block_index, self.chunk_ratio)?;
        // The differencing count, not `total_bat_entries`: a group's
        // bitmap entry sits at the end of the group even when the
        // virtual disk stops part way through it.
        if sb_index >= u64::from(self.sb_bat_entry_bound) {
            return None;
        }

        let bat_byte_offset = self.bat_offset.checked_add(sb_index.checked_mul(8)?)?;
        let bat_entry = read_u64_le_cached(
            call_table,
            self.device_idx,
            bat_byte_offset,
            sector_size,
            input_capacity,
            &mut self.bat_cached_sector,
            self.bat_cache_buf,
            bytes_read,
        )?;

        let state = bat_entry & BAT_ENTRY_STATE_MASK;
        let file_offset = bat_entry & BAT_ENTRY_OFFSET_MASK;
        // SB_BLOCK_PRESENT is the only state in which a sector
        // bitmap entry can be read. SB_BLOCK_NOT_PRESENT is the case a
        // real image reaches -- it promised a partially present
        // payload block and then withheld the bitmap saying which of
        // its sectors it holds -- and every remaining value is
        // undefined for this kind of entry. Neither leaves a safe
        // guess to make, so both fail the read, and one comparison
        // covers them: splitting it in two reads as though the first
        // branch were a separate guard when nothing can reach the
        // second through it.
        if state != SB_BLOCK_PRESENT {
            return None;
        }
        // And a present entry still has to name a plausible place. A
        // zeroed or truncated entry whose state bits happen to read
        // as present names offset zero -- the file identifier, not a
        // region table entry, so the overlap test below would not
        // catch it on its own (issue #547).
        if file_offset == 0 {
            return None;
        }
        // And it must not land inside the BAT or metadata region
        // itself, or any other region the image declares, which a
        // fixed 1 MiB floor could not tell from real bitmap data
        // (issue #625). A sector bitmap block is `SB_BLOCK_SIZE`
        // bytes, not `self.block_size`.
        if self.block_overlaps_a_declared_region(file_offset, u64::from(SB_BLOCK_SIZE)) {
            return None;
        }

        let sector_in_group = sector_in_chunk_group(
            virtual_offset,
            self.block_size,
            self.chunk_ratio,
            self.logical_sector_size,
        )?;

        Some(SectorBitmapLookup {
            bitmap_host_offset: file_offset,
            sector_in_group,
        })
    }

    /// Report which of a chunk's logical sectors this file owns.
    ///
    /// `bitmap_host_offset` is the offset
    /// [`Self::sector_bitmap_lookup`] reported. `first_sector` and
    /// `sector_count` name a range of sector indices *within the
    /// chunk*, numbered the way `sector_in_group` is. The answer
    /// covers `first_sector` and as many following sectors as share
    /// its owner, stopping at `sector_count`, at the end of the
    /// chunk's coverage, or where ownership changes -- so a caller
    /// placing a whole chunk of its own loops, asking about the first
    /// sector it has not yet served.
    ///
    /// Bitmap bytes are read through the per-device data sector cache,
    /// which costs no memory this state does not already hold and
    /// leaves the BAT cache alone: the BAT and the bitmap blocks sit in
    /// different regions of the file and serving one chunk touches
    /// both.
    ///
    /// Returns `None` for a degenerate geometry, for a `first_sector`
    /// at or past the end of the chunk's coverage, for a zero
    /// `sector_count`, and on I/O failure.
    ///
    /// # Safety
    ///
    /// `call_table` must be valid. `data_cache_buf` must still point to
    /// at least `sector_size` writable bytes.
    pub unsafe fn read_sector_bitmap_run(
        &mut self,
        call_table: &CallTable,
        bitmap_host_offset: u64,
        first_sector: u32,
        sector_count: u32,
        sector_size: usize,
        input_capacity: u64,
        bytes_read: &mut u64,
    ) -> Option<SectorOwnershipRun> {
        let sectors_per_group = self.sectors_per_chunk_group()?;
        let device_idx = self.device_idx;
        let cache_buf = self.data_cache_buf;
        let cached_sector = &mut self.data_cached_sector;

        coalesce_ownership_run(
            first_sector,
            sector_count,
            sectors_per_group,
            SB_BLOCK_SIZE,
            |byte_index| {
                let byte_offset = bitmap_host_offset.checked_add(u64::from(byte_index))?;
                read_u8_cached(
                    call_table,
                    device_idx,
                    byte_offset,
                    sector_size,
                    input_capacity,
                    cached_sector,
                    cache_buf,
                    bytes_read,
                )
            },
        )
    }

    /// Walk the BAT and produce an `AllocationSummary`.
    ///
    /// Reads the BAT region in `MAX_SECTOR_SIZE`-sized cached sector
    /// chunks, threads a running BAT entry index through
    /// [`count_allocated_in_bat_chunk`] so interleaved sector-bitmap
    /// entries are correctly skipped across chunk boundaries, and
    /// multiplies the resulting payload-block count by `block_size`.
    ///
    /// Returns `None` if any I/O call fails. The caller treats `None`
    /// as an unrecoverable format error.
    ///
    /// # Safety
    ///
    /// `call_table` must be valid. `bat_cache_buf` must still be valid
    /// and point to at least `MAX_SECTOR_SIZE` writable bytes.
    // NOTE: Single-table sector-walking loop below is duplicated
    // near-verbatim in `vhd::VhdState::scan_allocation`. See the
    // matching NOTE there for the rationale on deferring the
    // shared helper extraction. The qcow2 and vmdk scanners have
    // a two-level walk structure (L1→L2, GD→GT) that doesn't fit
    // the same shape.
    pub unsafe fn scan_allocation(
        &mut self,
        call_table: &CallTable,
        sector_size: usize,
        input_capacity: u64,
        bytes_read: &mut u64,
    ) -> Option<AllocationSummary> {
        let virtual_size = self.virtual_disk_size;
        // Guard against degenerate input: zero virtual size or zero
        // BAT entries means nothing to scan.
        if virtual_size == 0 || self.total_bat_entries == 0 || self.chunk_ratio == 0 {
            return Some(AllocationSummary::clamp(
                virtual_size,
                0,
                // TODO(#286): populate from target_unit_size when this
                // scanner is converted to target-aware accounting.
                0,
            ));
        }

        let total_payload_blocks_u64 = virtual_size.div_ceil(self.block_size as u64);
        // Already validated to fit u32 in init.
        let total_payload_blocks = u32::try_from(total_payload_blocks_u64).ok()?;

        let total_bat_bytes = (self.total_bat_entries as u64).checked_mul(8)?;
        let bat_start_sector = self.bat_offset / sector_size as u64;
        let bat_end_byte = self.bat_offset.checked_add(total_bat_bytes)?;
        // Round up to the next sector boundary so we cover any partial
        // sector at the end of the BAT.
        let bat_end_sector = bat_end_byte.checked_add(sector_size as u64 - 1)? / sector_size as u64;

        let mut allocated_blocks: u64 = 0;
        // Global BAT entry index (counts both payload and sector-bitmap
        // slots) of the next u64 to be visited.
        let mut entry_index: u64 = 0;
        let mut payload_seen: u64 = 0;
        // Bytes of BAT we have logically consumed so far (used to bound
        // the slice handed to the helper so sector padding is ignored).
        let mut bat_bytes_consumed: u64 = 0;

        let mut sector = bat_start_sector;
        while sector < bat_end_sector {
            if sector >= input_capacity {
                return None;
            }
            if !(call_table.read_input_sector)(
                self.device_idx,
                sector,
                self.bat_cache_buf,
                sector_size,
            ) {
                return None;
            }
            // Invalidate the byte-level BAT cache: scan_allocation
            // overwrites bat_cache_buf with its own raw reads, so any
            // future read_u64_le_cached must reload from disk.
            self.bat_cached_sector = u64::MAX;
            *bytes_read += sector_size as u64;

            let sector_byte_start = sector * sector_size as u64;
            // Offset of the first BAT byte within this sector's buffer.
            let buf_start = if sector_byte_start < self.bat_offset {
                (self.bat_offset - sector_byte_start) as usize
            } else {
                0
            };
            let buf_end =
                sector_size.min((bat_end_byte.saturating_sub(sector_byte_start)) as usize);
            if buf_end <= buf_start {
                sector += 1;
                continue;
            }
            let chunk =
                core::slice::from_raw_parts(self.bat_cache_buf.add(buf_start), buf_end - buf_start);

            // Clamp to the meaningful BAT bytes (ignore sector padding
            // at the tail of the final sector).
            let meaningful_len =
                (total_bat_bytes - bat_bytes_consumed).min((buf_end - buf_start) as u64) as usize;
            let meaningful = &chunk[..meaningful_len];

            // Trim to an 8-byte boundary — the global entry rotation
            // requires that each chunk processed by the helper start
            // on a BAT entry boundary. The BAT itself is u64-aligned
            // by construction (offset is 1MB-aligned, length is a
            // multiple of 8), but a sector may end mid-entry.
            let aligned_len = meaningful_len - (meaningful_len % 8);
            let aligned = &meaningful[..aligned_len];

            // Count this chunk's present payload blocks, refusing the
            // image outright if any of them names a file offset the
            // read paths will not read. The counter this walk replaced
            // saw only entry states and never formed a file offset, so
            // `measure` used to answer with a size that counted a
            // block `convert` refuses to read.
            //
            // Both of `block_lookup`'s guards are applied, and applied
            // as two separate tests for the reason its own comment
            // gives: neither subsumes the other. A block at offset
            // zero sits on the file identifier and the headers, which
            // are fixed structure rather than region table entries, so
            // the overlap test cannot see it -- and a block whose range
            // ends exactly where the first declared region begins
            // touches without overlapping, which is precisely the
            // geometry an offset of zero produces. Conversely a block
            // inside a declared region has a perfectly non-zero
            // offset. Killing either test must therefore fail a test
            // of its own.
            //
            // Refusing rather than skipping the block is deliberate:
            // a skipped block would be reported as a smaller required
            // size, which reads as "this image is sparse" when what
            // is true is "this image's block table contradicts the
            // rest of the image". The read paths refuse the identical
            // conditions, and an operation that answers where the
            // reader refuses is the inconsistency this closes.
            let block_size = u64::from(self.block_size);
            let mut chunk_count: u64 = 0;
            let mut malformed = false;
            let new_payload_seen = for_each_payload_bat_entry(
                aligned,
                self.chunk_ratio,
                total_payload_blocks,
                entry_index,
                payload_seen,
                |entry| {
                    let state = entry & BAT_ENTRY_STATE_MASK;
                    if state != PAYLOAD_BLOCK_FULLY_PRESENT
                        && state != PAYLOAD_BLOCK_PARTIALLY_PRESENT
                    {
                        return true;
                    }
                    let file_offset = entry & BAT_ENTRY_OFFSET_MASK;
                    if file_offset == 0 {
                        malformed = true;
                        return false;
                    }
                    if self.block_overlaps_a_declared_region(file_offset, block_size) {
                        malformed = true;
                        return false;
                    }
                    chunk_count += 1;
                    true
                },
            );
            if malformed {
                self.block_table_malformed = true;
                return None;
            }
            allocated_blocks += chunk_count;
            // Advance the global entry index by the number of complete
            // entries we processed.
            entry_index += (aligned_len / 8) as u64;
            payload_seen = new_payload_seen;
            bat_bytes_consumed += aligned_len as u64;

            // If we trimmed bytes off this sector (mid-entry tail),
            // we must NOT advance to the next sector — we need to
            // re-read so the trailing bytes are included. But because
            // sector_size is a multiple of 8 in practice (>= 512) and
            // the BAT is u64-aligned, aligned_len == meaningful_len in
            // all real cases. Still, be defensive: if aligned_len <
            // meaningful_len we skip the trailing partial entry, since
            // it cannot be a complete BAT entry by definition.
            sector += 1;
        }

        // `block_size` (default 32 MiB) is often larger than
        // `virtual_size` for small images, so the per-block count can
        // overshoot. AllocationSummary::clamp enforces the invariant
        // allocated_bytes <= virtual_size at construction;
        // `measure_<fmt>` would otherwise reject the summary as
        // InvalidSize. Mirrors the qcow2 allocation scan, which parses
        // but does not count clusters mapped past virtual_size.
        let allocated_bytes = allocated_blocks.saturating_mul(self.block_size as u64);

        Some(AllocationSummary::clamp(
            virtual_size,
            allocated_bytes,
            // TODO(#286): populate from target_unit_size when this
            // scanner is converted to target-aware accounting.
            0,
        ))
    }

    /// Walk the VHDX BAT (skipping interleaved sector-bitmap
    /// entries) and emit a coalesced `MapExtent` stream covering
    /// `[0, virtual_disk_size)`.
    ///
    /// Mirrors `scan_allocation`'s sector-walking shell and
    /// chunk_ratio-aware BAT-entry rotation, but classifies each
    /// payload entry via [`classify_vhdx_bat_entry`] and pushes the
    /// result through a `MapExtentCoalescer` that persists for the
    /// whole walk. Sector-bitmap entries (every `chunk_ratio`
    /// payload entries) are skipped, as are payload entries past
    /// `total_payload_blocks` (BAT tail padding).
    ///
    /// A trailing `Hole` covers any virtual range past the last
    /// walked block up to `virtual_disk_size` so emitted extents
    /// partition `[0, virtual_disk_size)`.
    ///
    /// PAYLOAD_BLOCK_PARTIALLY_PRESENT is treated as Data (v1
    /// simplification matching scan_allocation; the per-sector-bitmap
    /// walk is future work).
    ///
    /// Returns `Some(())` on success (including early termination);
    /// `None` on I/O failure.
    ///
    /// # Safety
    ///
    /// `call_table` must be valid. `bat_cache_buf` must still point
    /// to at least `MAX_SECTOR_SIZE` writable bytes.
    pub unsafe fn map_extents<F: FnMut(MapExtent) -> bool>(
        &mut self,
        call_table: &CallTable,
        sector_size: usize,
        input_capacity: u64,
        bytes_read: &mut u64,
        emit: &mut F,
    ) -> Option<()> {
        let virtual_size = self.virtual_disk_size;
        if virtual_size == 0 || self.total_bat_entries == 0 || self.chunk_ratio == 0 {
            return Some(());
        }

        let block_size = self.block_size as u64;
        let total_payload_blocks_u64 = virtual_size.div_ceil(block_size);
        let total_payload_blocks = u32::try_from(total_payload_blocks_u64).ok()?;

        let total_bat_bytes = (self.total_bat_entries as u64).checked_mul(8)?;
        let bat_start_sector = self.bat_offset / sector_size as u64;
        let bat_end_byte = self.bat_offset.checked_add(total_bat_bytes)?;
        let bat_end_sector = bat_end_byte.checked_add(sector_size as u64 - 1)? / sector_size as u64;

        let mut coalescer = MapExtentCoalescer::new(emit);
        let mut next_unwalked: u64 = 0;
        let group = self.chunk_ratio as u64 + 1;
        let mut entry_index: u64 = 0;
        let mut payload_seen: u64 = 0;
        let mut bat_bytes_consumed: u64 = 0;

        let mut sector = bat_start_sector;
        'walk: while sector < bat_end_sector {
            if sector >= input_capacity {
                return None;
            }
            if !(call_table.read_input_sector)(
                self.device_idx,
                sector,
                self.bat_cache_buf,
                sector_size,
            ) {
                return None;
            }
            self.bat_cached_sector = u64::MAX;
            *bytes_read += sector_size as u64;

            let sector_byte_start = sector * sector_size as u64;
            let buf_start = if sector_byte_start < self.bat_offset {
                (self.bat_offset - sector_byte_start) as usize
            } else {
                0
            };
            let buf_end =
                sector_size.min((bat_end_byte.saturating_sub(sector_byte_start)) as usize);
            if buf_end <= buf_start {
                sector += 1;
                continue;
            }
            let chunk =
                core::slice::from_raw_parts(self.bat_cache_buf.add(buf_start), buf_end - buf_start);
            let meaningful_len =
                (total_bat_bytes - bat_bytes_consumed).min((buf_end - buf_start) as u64) as usize;
            let meaningful = &chunk[..meaningful_len];
            let aligned_len = meaningful_len - (meaningful_len % 8);
            let aligned = &meaningful[..aligned_len];

            for (offset, raw) in aligned.as_chunks::<8>().0.iter().enumerate() {
                let i = entry_index + offset as u64;
                let slot_in_group = i % group;
                if slot_in_group >= self.chunk_ratio as u64 {
                    // Sector-bitmap entry — skip.
                    continue;
                }
                // Payload entry.
                if payload_seen >= total_payload_blocks as u64 {
                    // BAT tail past the last payload block; nothing
                    // more to emit.
                    break 'walk;
                }
                let block_virt = payload_seen.saturating_mul(block_size);
                if block_virt >= virtual_size {
                    break 'walk;
                }
                let block_visible = block_size.min(virtual_size - block_virt);
                let entry = u64::from_le_bytes([
                    raw[0], raw[1], raw[2], raw[3], raw[4], raw[5], raw[6], raw[7],
                ]);

                let mut ext = classify_vhdx_bat_entry(entry, block_virt, block_size);
                // An extent that carries a file offset is about to tell
                // the user where this block's bytes live, so the offset
                // has to be one a read would accept. Both of the
                // offsets `block_lookup` refuses are refused here, as
                // two separate tests because neither subsumes the
                // other.
                //
                // Offset zero: a BAT entry's offset is always a whole
                // megabyte (the mask clears the low 20 bits), so the
                // only value a zeroed or truncated entry that still
                // reads as present can name is exactly zero -- the file
                // identifier and the headers, which are fixed structure
                // rather than region table entries. The overlap test
                // cannot see them, and a block starting at zero ends
                // exactly where the first declared region begins, which
                // touches without overlapping. Reporting it would hand
                // the user offset 0 as the location of their data.
                //
                // Inside a declared region: the block's bytes are the
                // BAT's or the metadata's, and `block_lookup` refuses
                // them, so `convert` would fail on the very block `map`
                // is about to name a location for.
                //
                // Refusing the image rather than emitting the block as a
                // hole is the point either way. Reporting it unallocated
                // would make `map` claim this image is sparse where it
                // is actually malformed, and the user would never learn
                // that anything was wrong with it. The length tested is
                // the whole block, not the visible remainder, because
                // the block occupies its full size in the file whatever
                // the virtual disk size cuts off.
                if let MapExtentState::Data { file_offset } = ext.state {
                    if file_offset == 0 {
                        self.block_table_malformed = true;
                        return None;
                    }
                    if self.block_overlaps_a_declared_region(file_offset, block_size) {
                        self.block_table_malformed = true;
                        return None;
                    }
                }
                if ext.length > block_visible {
                    ext.length = block_visible;
                }
                let cont = coalescer.push(ext);
                next_unwalked = block_virt.saturating_add(block_visible);
                payload_seen += 1;
                if !cont {
                    break 'walk;
                }
            }

            entry_index += (aligned_len / 8) as u64;
            bat_bytes_consumed += aligned_len as u64;
            sector += 1;
        }

        if next_unwalked < virtual_size {
            let _ = coalescer.push(MapExtent {
                start: next_unwalked,
                length: virtual_size - next_unwalked,
                state: MapExtentState::Hole,
            });
        }
        let _ = coalescer.finish();
        Some(())
    }
}

// ============================================================================
// Output builders
// ============================================================================

/// Build a VHDX file identifier (64KB region at offset 0).
///
/// `buf` must be at least 64KB and should be pre-zeroed.
/// Writes the "vhdxfile" signature and creator string.
pub fn build_file_identifier(buf: &mut [u8]) {
    // Signature: "vhdxfile" at offset 0 (LE u64)
    write_le_u64(buf, 0, FILE_IDENTIFIER_SIGNATURE);
    // Creator: UTF-16LE "instar" starting at offset 8
    let creator = b"instar";
    for (i, &ch) in creator.iter().enumerate() {
        buf[8 + i * 2] = ch;
        buf[8 + i * 2 + 1] = 0;
    }
}

/// Build a VHDX header (4KB).
///
/// `buf` must be at least 4096 bytes and should be pre-zeroed.
/// CRC-32C checksum is computed and written automatically.
pub fn build_header(buf: &mut [u8], sequence_number: u64) {
    // Signature
    write_le_u32(buf, 0, HEADER_SIGNATURE);
    // Sequence number
    write_le_u64(buf, HEADER_SEQUENCE_NUMBER_OFFSET, sequence_number);
    // file_write_guid (16 bytes at offset 16): set deterministically
    // based on sequence number
    let seq_bytes = sequence_number.to_le_bytes();
    buf[HEADER_FILE_WRITE_GUID_OFFSET..HEADER_FILE_WRITE_GUID_OFFSET + 8]
        .copy_from_slice(&seq_bytes);
    buf[HEADER_FILE_WRITE_GUID_OFFSET + 8] = 0x01;
    // data_write_guid: same pattern
    buf[HEADER_DATA_WRITE_GUID_OFFSET..HEADER_DATA_WRITE_GUID_OFFSET + 8]
        .copy_from_slice(&seq_bytes);
    buf[HEADER_DATA_WRITE_GUID_OFFSET + 8] = 0x02;
    // log_guid: all zeros (clean image)
    // log_version: 0
    // version: 1
    write_le_u16(buf, HEADER_VERSION_OFFSET, VHDX_VERSION);
    // The log is where `layout` places it, so the header and the
    // region tables a writer emits cannot disagree about it.
    write_le_u32(buf, HEADER_LOG_LENGTH_OFFSET, LOG_LENGTH);
    write_le_u64(buf, HEADER_LOG_OFFSET_OFFSET, LOG_OFFSET);

    // Compute CRC-32C
    let checksum = compute_crc32c(&buf[..HEADER_SIZE], HEADER_CHECKSUM_OFFSET);
    write_le_u32(buf, HEADER_CHECKSUM_OFFSET, checksum);
}

/// Build a VHDX region table (64KB).
///
/// `buf` must be at least 64KB and should be pre-zeroed.
/// CRC-32C checksum is computed and written automatically.
///
/// Both entries are written with Required clear, as qemu-img writes
/// them: `vhdx_create_new_region_table` (qemu 7.0.0, `block/vhdx.c`)
/// never sets a region entry's flags. Other writers set it (Disk2VHD
/// and the sample image in qemu's iotests both do), and nothing a
/// reader does depends on it for these two regions. SPEC(VHDX) 2.3.2
/// makes Required mean "refuse the image if you do not recognise this
/// region", and the BAT and metadata regions are the two every reader
/// must recognise to read the image at all. qemu's value is the one
/// written because instar's output is compared field by field with
/// qemu-img's.
pub fn build_region_table(
    buf: &mut [u8],
    bat_offset: u64,
    bat_length: u32,
    metadata_offset: u64,
    metadata_length: u32,
) {
    // The Required flag of both entries: clear, as above.
    let required: u32 = 0;

    // Signature
    write_le_u32(buf, 0, REGION_TABLE_SIGNATURE);
    // Entry count: 2 (BAT + Metadata)
    write_le_u32(buf, REGION_TABLE_ENTRY_COUNT_OFFSET, 2);

    // Entry 0: BAT
    let e0 = REGION_TABLE_HEADER_SIZE;
    buf[e0..e0 + 16].copy_from_slice(&BAT_REGION_GUID);
    write_le_u64(buf, e0 + 16, bat_offset);
    write_le_u32(buf, e0 + 24, bat_length);
    write_le_u32(buf, e0 + 28, required);

    // Entry 1: Metadata
    let e1 = e0 + REGION_TABLE_ENTRY_SIZE;
    buf[e1..e1 + 16].copy_from_slice(&METADATA_REGION_GUID);
    write_le_u64(buf, e1 + 16, metadata_offset);
    write_le_u32(buf, e1 + 24, metadata_length);
    write_le_u32(buf, e1 + 28, required);

    // CRC-32C over full 64KB
    let crc_len = if buf.len() >= 65536 { 65536 } else { buf.len() };
    let checksum = compute_crc32c(&buf[..crc_len], REGION_TABLE_CHECKSUM_OFFSET);
    write_le_u32(buf, REGION_TABLE_CHECKSUM_OFFSET, checksum);
}

// Where `build_metadata` places each of its five items, relative to
// the start of the item data at `METADATA_ITEMS_MIN_OFFSET`: qemu's
// order, packed with no gaps, File Parameters, Virtual Disk Size,
// Page 83 Data, Logical Sector Size and Physical Sector Size
// (`vhdx_create_new_metadata`, qemu 7.0.0, `block/vhdx.c`).
const ITEM_FILE_PARAMETERS: usize = 0;
const ITEM_VIRTUAL_DISK_SIZE: usize = 8;
const ITEM_PAGE_83_DATA: usize = 16;
const ITEM_LOGICAL_SECTOR_SIZE: usize = 32;
const ITEM_PHYSICAL_SECTOR_SIZE: usize = 36;

/// The bytes of item data [`build_metadata`] writes: 8 + 8 + 16 + 4 + 4.
pub const METADATA_ITEMS_LEN: usize = 40;

/// The flags of every item but File Parameters, which qemu marks
/// IsRequired alone.
const VIRTUAL_DISK_ITEM: u32 = METADATA_ENTRY_IS_REQUIRED | METADATA_ENTRY_IS_VIRTUAL_DISK;

/// The metadata table entries [`build_metadata`] writes, in table
/// order: item GUID, offset relative to the item data, length and
/// flags. The table lists the items in the order they sit in the
/// region, as qemu's does.
const BUILT_METADATA_ITEMS: [([u8; 16], usize, u32, u32); 5] = [
    (
        FILE_PARAMETERS_GUID,
        ITEM_FILE_PARAMETERS,
        8,
        METADATA_ENTRY_IS_REQUIRED,
    ),
    (
        VIRTUAL_DISK_SIZE_GUID,
        ITEM_VIRTUAL_DISK_SIZE,
        8,
        VIRTUAL_DISK_ITEM,
    ),
    (PAGE_83_DATA_GUID, ITEM_PAGE_83_DATA, 16, VIRTUAL_DISK_ITEM),
    (
        LOGICAL_SECTOR_SIZE_GUID,
        ITEM_LOGICAL_SECTOR_SIZE,
        4,
        VIRTUAL_DISK_ITEM,
    ),
    (
        PHYSICAL_SECTOR_SIZE_GUID,
        ITEM_PHYSICAL_SECTOR_SIZE,
        4,
        VIRTUAL_DISK_ITEM,
    ),
];

/// Build VHDX metadata region content.
///
/// Writes the metadata table header, its five entries, and (when `buf`
/// reaches far enough) the item data, into `buf`, which is the
/// metadata region from its first byte and should be pre-zeroed. The
/// table needs the first 192 bytes. The item data starts at
/// [`METADATA_ITEMS_MIN_OFFSET`] and takes [`METADATA_ITEMS_LEN`]
/// bytes; a `buf` shorter than that end gets the table alone, and the
/// caller writes the items with [`build_metadata_items`] into a
/// buffer of its own.
///
/// The structure is qemu-img's (`vhdx_create_new_metadata`, qemu
/// 7.0.0, `block/vhdx.c`): the five items in the order and at the
/// offsets `BUILT_METADATA_ITEMS` lists, File Parameters flagged
/// IsRequired and the other four IsRequired | IsVirtualDisk. The one
/// field instar writes differently is the Page 83 Data, which qemu
/// fills with a random GUID and instar derives from the image's size,
/// so that two runs of the same command write the same bytes.
///
/// `leave_blocks_allocated` and `has_parent` are File Parameters bits
/// 0 and 1, in that order; see [`build_metadata_items`].
///
/// Returns the offset, relative to the region start, at which the
/// item data ends: where a further item such as a parent locator may
/// go.
pub fn build_metadata(
    buf: &mut [u8],
    block_size: u32,
    virtual_disk_size: u64,
    logical_sector_size: u32,
    physical_sector_size: u32,
    leave_blocks_allocated: bool,
    has_parent: bool,
) -> usize {
    let items_base = METADATA_ITEMS_MIN_OFFSET as usize;

    // Metadata table header (32 bytes): signature, a reserved u16, the
    // entry count, and 20 reserved bytes.
    write_le_u64(buf, 0, METADATA_TABLE_SIGNATURE);
    write_le_u16(
        buf,
        METADATA_TABLE_ENTRY_COUNT_OFFSET,
        BUILT_METADATA_ITEMS.len() as u16,
    );

    // The table entries: item GUID, offset from the region start,
    // length, flags, and a reserved u32 left zero.
    for (i, (guid, offset, length, flags)) in BUILT_METADATA_ITEMS.iter().enumerate() {
        let e = METADATA_TABLE_HEADER_SIZE + i * METADATA_TABLE_ENTRY_SIZE;
        buf[e..e + 16].copy_from_slice(guid);
        write_le_u32(buf, e + 16, (items_base + offset) as u32);
        write_le_u32(buf, e + 20, *length);
        write_le_u32(buf, e + 24, *flags);
    }

    if let Some(items) = buf
        .get_mut(items_base..)
        .and_then(|rest| rest.first_chunk_mut::<METADATA_ITEMS_LEN>())
    {
        build_metadata_items(
            items,
            block_size,
            virtual_disk_size,
            logical_sector_size,
            physical_sector_size,
            leave_blocks_allocated,
            has_parent,
        );
    }

    items_base + METADATA_ITEMS_LEN
}

/// Write the item data of the five items [`build_metadata`] lists into
/// `items`, whose first byte is [`METADATA_ITEMS_MIN_OFFSET`] in the
/// metadata region.
///
/// For a writer that cannot hold the region's first 64 KiB and its
/// items in one buffer: it builds the table with [`build_metadata`]
/// over the first 64 KiB, and the items with this, from the same
/// arguments. Both functions place the items by
/// `BUILT_METADATA_ITEMS`, so the table and the data cannot
/// disagree about where an item is. `items` is exactly
/// [`METADATA_ITEMS_LEN`] bytes, so the type rules out a short buffer
/// and nothing outside it can be touched.
///
/// The File Parameters flags are bit 0, `LeaveBlocksAllocated`
/// ([`FILE_PARAMETERS_LEAVE_BLOCKS_ALLOCATED`]), which qemu sets for a
/// fixed image only, and bit 1, `HasParent`. The physical sector size
/// is written as given; [`PHYSICAL_SECTOR_SIZE`] says what instar's
/// writers pass.
pub fn build_metadata_items(
    items: &mut [u8; METADATA_ITEMS_LEN],
    block_size: u32,
    virtual_disk_size: u64,
    logical_sector_size: u32,
    physical_sector_size: u32,
    leave_blocks_allocated: bool,
    has_parent: bool,
) {
    let mut flags: u32 = 0;
    if leave_blocks_allocated {
        flags |= FILE_PARAMETERS_LEAVE_BLOCKS_ALLOCATED;
    }
    if has_parent {
        flags |= FILE_PARAMETERS_HAS_PARENT;
    }

    // File Parameters: the block size, then the flags.
    write_le_u32(items, ITEM_FILE_PARAMETERS, block_size);
    write_le_u32(items, ITEM_FILE_PARAMETERS + 4, flags);

    write_le_u64(items, ITEM_VIRTUAL_DISK_SIZE, virtual_disk_size);

    // Page 83 Data: 16 bytes that identify the disk to a SCSI guest.
    // Derived from the size and block size rather than random, so that
    // the output of one command does not change from run to run. The
    // cost is that two instar images of the same size and block size
    // carry the same identifier, where qemu-img writes a random GUID;
    // the header GUIDs are constant the same way, and #566 tracks
    // giving created images a real identity.
    let p83 = &mut items[ITEM_PAGE_83_DATA..ITEM_PAGE_83_DATA + 16];
    p83[..8].copy_from_slice(&virtual_disk_size.to_le_bytes());
    p83[8..12].copy_from_slice(&block_size.to_le_bytes());
    p83[12..].copy_from_slice(b"VHDX");

    write_le_u32(items, ITEM_LOGICAL_SECTOR_SIZE, logical_sector_size);
    write_le_u32(items, ITEM_PHYSICAL_SECTOR_SIZE, physical_sector_size);
}

/// What an output builder in this crate refuses to write.
///
/// Shaped after `vhd::VhdBuildError` so the two differencing emitters
/// read the same way, but deliberately not the same list: VHDX has no
/// fixed-size parent name field and no eight-slot locator table, so
/// there is no analogue of `LocatorSlotOutOfRange` or
/// `LocatorLengthExceedsSpace`, and it does have a key namespace, which
/// VHD's platform codes are not.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum VhdxBuildError {
    /// The metadata region handed in is shorter than the parent locator
    /// item would need. Checked before anything is written, so a
    /// refusal leaves the region exactly as it was -- see
    /// [`build_parent_locator`] on why that ordering matters.
    BufferTooSmall,
    /// The path's UTF-16 encoding exceeds
    /// [`MAX_PARENT_LOCATOR_VALUE_UTF16_BYTES`], which this crate's own
    /// parser marks [`VhdxParentLocatorDefect::ValueTooLong`]. Counted
    /// during encoding, never estimated from the UTF-8 length: a
    /// character outside the BMP costs two code units, and a BMP
    /// character can cost three UTF-8 bytes.
    PathTooLong,
    /// The path is empty. An empty value would give the entry
    /// `ValueLength == 0`, and a path key naming nothing is not a path
    /// key SPEC(VHDX) 2.6.2.6.3's "at least one entry" is satisfied by.
    PathEmpty,
    /// The path key is neither [`KEY_RELATIVE_PATH`] nor
    /// [`KEY_ABSOLUTE_WIN32_PATH`]. [`KEY_VOLUME_PATH`] is refused like
    /// any other: it needs a Windows volume GUID no Linux producer can
    /// obtain, so instar never writes it.
    UnknownKey,
}

/// Bytes in the braced GUID string `parent_linkage` carries:
/// `{xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx}`.
pub const GUID_STRING_LEN: usize = 38;

/// Write one byte as two lowercase hex digits.
///
/// Does nothing when `dst` cannot hold the pair, so the caller's
/// arithmetic is never load-bearing for memory safety.
fn write_hex_pair(dst: &mut [u8], byte: u8) {
    const HEX: [u8; 16] = *b"0123456789abcdef";
    if dst.len() < 2 {
        return;
    }
    // Both indices are masked to 0..16, so neither can leave HEX.
    dst[0] = HEX[(byte >> 4) as usize];
    dst[1] = HEX[(byte & 0x0f) as usize];
}

/// Render a 16-byte GUID as the lowercase braced string SPEC(VHDX)
/// 2.6.2.6.3 requires of `parent_linkage`.
///
/// VHDX stores GUIDs in "bytes_le" form, so the rendering is
/// mixed-endian: the first three groups are byte-reversed and the last
/// two are not. Getting that wrong produces a string that round-trips
/// through instar perfectly -- [`VhdxParentLocator::linkage_matches`]
/// compares it as an opaque byte string -- and is rejected by Hyper-V,
/// which is why this is one function rather than something each caller
/// spells out. The worked example pinned by measurement
/// (`docs/plans/PLAN-differencing-phase-01-pin.md`, "parent_linkage is
/// the parent's DataWriteGuid") is parent header bytes
/// `92 4d 8d f8 cc 6f 8d 40 9b ef 9b 7c 89 f1 5c 89` rendering as
/// `{f88d4d92-6fcc-408d-9bef-9b7c89f15c89}`.
///
/// The crate is `no_std` with no allocator, so the result is returned
/// by value in a fixed array rather than formatted into a string.
pub fn render_guid_braced(guid: &[u8; 16]) -> [u8; GUID_STRING_LEN] {
    // (source byte, output offset) for each of the sixteen hex pairs.
    // The first three groups read their bytes backwards -- 3,2,1,0 then
    // 5,4 then 7,6 -- and the last two read them in stored order, which
    // is the whole of the bytes_le rule written out where it can be
    // checked against the pin by eye.
    const PAIRS: [(usize, usize); 16] = [
        (3, 1),
        (2, 3),
        (1, 5),
        (0, 7),
        (5, 10),
        (4, 12),
        (7, 15),
        (6, 17),
        (8, 20),
        (9, 22),
        (10, 25),
        (11, 27),
        (12, 29),
        (13, 31),
        (14, 33),
        (15, 35),
    ];

    // Every position a hex pair does not claim is a separator, so
    // starting from dashes leaves 9, 14, 19 and 24 correct for free.
    let mut out = [b'-'; GUID_STRING_LEN];
    out[0] = b'{';
    out[GUID_STRING_LEN - 1] = b'}';
    for &(src, dst) in PAIRS.iter() {
        if let Some(slot) = out.get_mut(dst..dst + 2) {
            write_hex_pair(slot, guid[src]);
        }
    }
    out
}

/// Expand an ASCII string into UTF-16 little endian, returning the
/// bytes written.
///
/// `shared::utf8_to_utf16` encodes the caller-supplied path, which may
/// hold any character. The two path keys, `parent_linkage` and the
/// rendered GUID are ASCII by construction -- they are this crate's own
/// constants and its own output -- so expanding them here avoids
/// turning a `&[u8]` constant back into a `&str` purely to hand it to
/// an encoder that would take the same branch for every byte. A byte
/// above `0x7F` cannot reach this function, and would be expanded as a
/// Latin-1 code unit if one did.
///
/// Stops at whatever `dst` holds, so the caller's arithmetic is never
/// load-bearing for memory safety.
fn write_ascii_utf16le(dst: &mut [u8], src: &[u8]) -> usize {
    let mut written = 0usize;
    for &byte in src.iter() {
        match dst.get_mut(written..written + 2) {
            Some(unit) => {
                unit[0] = byte;
                unit[1] = 0;
            }
            None => break,
        }
        written += 2;
    }
    written
}

/// Append a parent locator metadata item to an already-built metadata
/// region, making the image a differencing child.
///
/// `metadata` is the metadata region [`build_metadata`] has already
/// written, starting at the metadata table signature.
/// `parent_data_write_guid` is the parent's active-header
/// `DataWriteGuid`, which SPEC(VHDX) 2.6.2.6.3 makes the value of
/// `parent_linkage`; it is rendered here by [`render_guid_braced`]
/// rather than by the caller, because the mixed-endian rendering is a
/// property of the format and a second implementation of it is a second
/// chance to get it wrong. `path_key` must be [`KEY_RELATIVE_PATH`] or
/// [`KEY_ABSOLUTE_WIN32_PATH`]; anything else, [`KEY_VOLUME_PATH`]
/// included, is [`VhdxBuildError::UnknownKey`].
///
/// This is a *second* function rather than arguments on
/// [`build_metadata`], for the same reason
/// `vhd::build_dynamic_header_parent` is separate from
/// `vhd::build_dynamic_header`: a non-differencing image must keep
/// taking exactly the path it takes today, byte for byte, and a diff
/// that touches [`build_metadata`] cannot show that.
///
/// # What it writes
///
/// The item lands at `item_offset` -- pass [`build_metadata`]'s return
/// value -- and is registered
/// by table entry index 5, at
/// `METADATA_TABLE_HEADER_SIZE + 5 * METADATA_TABLE_ENTRY_SIZE`, with
/// `Offset` the item offset, `Length` the item's exact byte length,
/// flags `0x00000004` (IsRequired only, measured from Hyper-V) and
/// `Reserved2` zero. The table's entry count is rewritten from five to
/// six. The item itself carries two entries -- `parent_linkage` and the
/// one path key -- with the keys laid out before the values and no
/// padding, so the item is exactly `148 + key + value` bytes.
///
/// Strings are UTF-16 **little** endian with **no** terminator
/// (SPEC(VHDX) 2.6.2.6.2). That is the opposite endianness to VHD's
/// parent unicode name field, which is UTF-16 big endian; the two
/// formats' emitters are separate functions in separate crates partly
/// so that the flag cannot be carried across by copy and paste.
/// `path_value` is encoded exactly as given: a `str` may legally hold
/// an embedded NUL, and SPEC(VHDX) 2.6.2.6.2 forbids one in a locator
/// string, but no path a caller can obtain from a filesystem API
/// contains one, so it is not refused here.
///
/// # Ordering, and what a refusal leaves behind
///
/// Every refusal happens before a byte is written, and the item body is
/// written before the table entry, which is written before the entry
/// count. A metadata region can therefore never be left claiming six
/// items with five present -- a half-applied write is a region that
/// still describes exactly the five items [`build_metadata`] wrote.
///
/// Returns the item's length in bytes.
pub fn build_parent_locator(
    metadata: &mut [u8],
    item_offset: u32,
    parent_data_write_guid: &[u8; 16],
    path_key: &[u8],
    path_value: &str,
) -> Result<usize, VhdxBuildError> {
    if path_key != KEY_RELATIVE_PATH && path_key != KEY_ABSOLUTE_WIN32_PATH {
        return Err(VhdxBuildError::UnknownKey);
    }
    if path_value.is_empty() {
        return Err(VhdxBuildError::PathEmpty);
    }

    // Encode the path into scratch first, and let the scratch's size be
    // what enforces the length limit. Counting code units separately
    // would be a second implementation of the same rule, and the one
    // this crate's parser applies is a byte count against
    // MAX_PARENT_LOCATOR_VALUE_UTF16_BYTES -- so the cap is enforced by
    // handing the encoder exactly that many bytes. A character outside
    // the BMP costs two code units here because it costs two there.
    let mut value_utf16 = [0u8; MAX_PARENT_LOCATOR_VALUE_UTF16_BYTES];
    let value_len =
        utf8_to_utf16(path_value, false, &mut value_utf16).ok_or(VhdxBuildError::PathTooLong)?;

    let linkage = render_guid_braced(parent_data_write_guid);

    // Item-relative offsets, in the order the item is laid out:
    // header, both entries, both keys, both values. Hyper-V interleaves
    // its keys and values instead; SPEC(VHDX) 2.6.2.6.2 fixes no
    // ordering ("there is no ordering to the entries") and grouping
    // them makes the item's length a sum of five terms rather than of
    // ten. Every term is bounded -- the keys by their own constants,
    // the value by the scratch above -- so none of this arithmetic can
    // overflow.
    let linkage_key_len = KEY_PARENT_LINKAGE.len() * 2;
    let linkage_value_len = GUID_STRING_LEN * 2;
    let path_key_len = path_key.len() * 2;

    let entry_parent_linkage = PARENT_LOCATOR_HEADER_SIZE;
    let entry_path = entry_parent_linkage + PARENT_LOCATOR_ENTRY_SIZE;
    let linkage_key_off = entry_path + PARENT_LOCATOR_ENTRY_SIZE;
    let path_key_off = linkage_key_off + linkage_key_len;
    let linkage_value_off = path_key_off + path_key_len;
    let path_value_off = linkage_value_off + linkage_value_len;
    let item_len = path_value_off + value_len;

    // Where this entry goes is read from the region rather than
    // assumed. The table says how many items it already describes, and
    // the caller says where item data ends -- `build_metadata` returns
    // exactly that. Hardcoding "entry five, and the item at 0x10028"
    // would encode "build_metadata wrote five items totalling 40
    // bytes" in three places with no assertion, and a sixth built-in
    // item would then be silently overwritten. That failure would not
    // announce itself: an image whose metadata items overlap is read
    // back as sound by this crate's own parser.
    if metadata.len() < METADATA_TABLE_HEADER_SIZE {
        return Err(VhdxBuildError::BufferTooSmall);
    }
    let entry_count = le_u16(metadata, METADATA_TABLE_ENTRY_COUNT_OFFSET) as usize;
    let table_entry_off = METADATA_TABLE_HEADER_SIZE + entry_count * METADATA_TABLE_ENTRY_SIZE;

    // SPEC(VHDX) 2.6.1.2 puts item data at least 64 KB into the region;
    // callers in this tree get the offset from `build_metadata`, which
    // satisfies it by construction.
    debug_assert!(item_offset >= METADATA_ITEMS_MIN_OFFSET);

    let item_start = item_offset as usize;
    let item_end = item_start + item_len;

    // Every bound is checked before anything is written: the item must
    // fit, the new table entry must fit, and the growing table must not
    // have reached the item data it describes.
    if metadata.len() < item_end
        || metadata.len() < table_entry_off + METADATA_TABLE_ENTRY_SIZE
        || table_entry_off + METADATA_TABLE_ENTRY_SIZE > item_start
    {
        return Err(VhdxBuildError::BufferTooSmall);
    }

    // The item body. Every index below is inside item_len, which is
    // item.len() by construction.
    let item = &mut metadata[item_start..item_end];
    item[..16].copy_from_slice(&VHDX_PARENT_LOCATOR_TYPE_GUID);
    write_le_u16(item, 16, 0);
    write_le_u16(item, 18, 2);

    write_le_u32(item, entry_parent_linkage, linkage_key_off as u32);
    write_le_u32(item, entry_parent_linkage + 4, linkage_value_off as u32);
    write_le_u16(item, entry_parent_linkage + 8, linkage_key_len as u16);
    write_le_u16(item, entry_parent_linkage + 10, linkage_value_len as u16);

    write_le_u32(item, entry_path, path_key_off as u32);
    write_le_u32(item, entry_path + 4, path_value_off as u32);
    write_le_u16(item, entry_path + 8, path_key_len as u16);
    write_le_u16(item, entry_path + 10, value_len as u16);

    // `write_ascii_utf16le` stops short if its destination is too
    // small, so what it wrote is checked against what the entries
    // above declare. The slices are exactly sized by construction and
    // the two cannot disagree today; if they ever did, the item would
    // declare more bytes than exist and a reader would take whatever
    // followed -- silent truncation rather than a refusal.
    // The calls are bound to locals first: `debug_assert_eq!` does not
    // evaluate its arguments in a release build, so asserting on the
    // call itself would compile the writes away.
    let wrote_linkage_key =
        write_ascii_utf16le(&mut item[linkage_key_off..path_key_off], KEY_PARENT_LINKAGE);
    let wrote_path_key = write_ascii_utf16le(&mut item[path_key_off..linkage_value_off], path_key);
    let wrote_linkage_value =
        write_ascii_utf16le(&mut item[linkage_value_off..path_value_off], &linkage);
    debug_assert_eq!(wrote_linkage_key, linkage_key_len);
    debug_assert_eq!(wrote_path_key, path_key_len);
    debug_assert_eq!(wrote_linkage_value, linkage_value_len);
    item[path_value_off..].copy_from_slice(&value_utf16[..value_len]);

    // Then the table entry, and only then the count: see "Ordering"
    // above.
    let e = table_entry_off;
    metadata[e..e + 16].copy_from_slice(&PARENT_LOCATOR_GUID);
    write_le_u32(metadata, e + 16, item_offset);
    write_le_u32(metadata, e + 20, item_len as u32);
    // Flags: bit 2, IsRequired, and nothing else -- measured from
    // Hyper-V's own entry, whose raw bytes are in the pin. IsUser (bit
    // 0) and IsVirtualDisk (bit 1) stay clear: a parent locator is
    // neither user metadata nor a property of the virtual disk the
    // image presents.
    write_le_u32(metadata, e + 24, 0x0000_0004);
    write_le_u32(metadata, e + 28, 0);
    write_le_u16(
        metadata,
        METADATA_TABLE_ENTRY_COUNT_OFFSET,
        (entry_count + 1) as u16,
    );

    Ok(item_len)
}

/// Construct a BAT entry from state and file offset.
///
/// `file_offset` must be MB-aligned (low 20 bits zero).
#[inline]
pub fn build_bat_entry(state: u64, file_offset: u64) -> u64 {
    (file_offset & BAT_ENTRY_OFFSET_MASK) | (state & BAT_ENTRY_STATE_MASK)
}

/// Calculate the total number of BAT entries needed for a given
/// virtual size and block size.
///
/// Returns `(total_bat_entries, chunk_ratio, total_payload_blocks)`.
/// Returns `None` if the layout overflows u32 (e.g. extreme
/// virtual_disk_size from a malicious image).
///
/// `has_parent` selects between the format's two BAT sizing rules, and
/// is required rather than defaulted because the two differ by up to
/// `chunk_ratio` entries and a caller that guessed would emit a
/// region a conforming reader refuses:
///
/// * An image with no parent stops at the last entry it needs: one
///   entry per payload block, plus the sector bitmap entry between
///   each whole group of `chunk_ratio` payload blocks and the next
///   payload block. The group the last payload block is in has no
///   bitmap entry in the count, because no payload entry follows it.
/// * A differencing image reserves whole groups of `chunk_ratio + 1`
///   entries, because a group's bitmap entry sits at the end of the
///   group whether or not every payload entry ahead of it is backed by
///   virtual disk.
///
/// [`bat_entry_count`] is both rules, and the one place they are
/// written down.
///
/// A degenerate `chunk_ratio` of zero yields `None` for a differencing
/// image: with no group size there is no group to pad out to, and
/// guessing one would size a region by arithmetic the format does not
/// define. The no-parent rule has no group to reserve and so keeps
/// counting payload blocks alone.
pub fn calculate_bat_layout(
    virtual_disk_size: u64,
    block_size: u32,
    logical_sector_size: u32,
    has_parent: bool,
) -> Option<(u32, u32, u32)> {
    let total_blocks_u64 = virtual_disk_size.div_ceil(block_size as u64);
    let chunk_ratio_u64 = (1u64 << 23) * logical_sector_size as u64 / block_size as u64;
    let total_blocks = u32::try_from(total_blocks_u64).ok()?;
    let chunk_ratio = u32::try_from(chunk_ratio_u64).ok()?;
    let total_bat_entries =
        u32::try_from(bat_entry_count(total_blocks_u64, chunk_ratio, has_parent)?).ok()?;
    Some((total_bat_entries, chunk_ratio, total_blocks))
}

// ============================================================================
// Writer layout
// ============================================================================
//
// Everything below is for writing a new image. Readers size a BAT walk
// with `calculate_bat_layout` from the geometry the image declares and
// never call `layout`: the ceiling and the 512-byte rounding are rules
// for creating an image, and qemu opens images it would refuse to
// create (its 64 TiB check sits in `vhdx_co_create`, and nothing on its
// open path refers to `VHDX_MAX_IMAGE_SIZE`, qemu 7.0.0). A reader that
// applied them would refuse well-formed images qemu and Hyper-V open.

/// Largest virtual size a writer creates: 64 TiB.
///
/// qemu refuses a larger image in `vhdx_co_create` (`block/vhdx.c`,
/// qemu 7.0.0, against `VHDX_MAX_IMAGE_SIZE` in `block/vhdx.h`) with
/// "Image size too large; max of 64TB", and compares the size it has
/// already rounded up to 512 bytes with a strict `>`, so exactly 64 TiB
/// is accepted. [`layout`] applies the same rule.
pub const MAX_VIRTUAL_SIZE: u64 = 64 << 40;

/// File offset of the log a writer places: 1 MiB, the end of the
/// header section.
///
/// qemu writes `VHDX_HEADER_SECTION_END` here (`vhdx_create_new_headers`,
/// `block/vhdx.c`, qemu 7.0.0).
pub const LOG_OFFSET: u64 = 1024 * 1024;

/// Length of the log a writer places: 1 MiB, qemu's
/// `DEFAULT_LOG_SIZE` (`block/vhdx.h`, qemu 7.0.0) and the smallest
/// log `vhdx_co_create` accepts. A freshly written image has nothing
/// to replay, so the log is empty whatever its length.
pub const LOG_LENGTH: u32 = 1024 * 1024;

/// File offset of the BAT region a writer places: 2 MiB, the first
/// 1 MiB boundary after the log.
///
/// qemu places it at `ROUND_UP(VHDX_HEADER_SECTION_END + log_size, MiB)`
/// (`vhdx_create_new_region_table`, `block/vhdx.c`, qemu 7.0.0). Both
/// log constants are already whole MiB, so no rounding is needed here;
/// writing the sum rather than a literal keeps the BAT from overlapping
/// the log if either log constant ever changes.
pub const BAT_OFFSET: u64 = LOG_OFFSET + LOG_LENGTH as u64;

/// Length of the metadata region a writer places: 1 MiB.
///
/// qemu uses `1 * MiB` ("min size, and more than enough",
/// `vhdx_create_new_region_table`, qemu 7.0.0). The metadata table
/// and its items, a parent locator included, use well under that.
pub const METADATA_REGION_LENGTH: u32 = 1024 * 1024;

/// Logical sector size a writer declares: 512 bytes.
pub const LOGICAL_SECTOR_SIZE: u32 = 512;

/// Physical sector size a writer declares: 512 bytes, the logical
/// sector size.
///
/// qemu-img writes its logical sector size into both items
/// (`vhdx_create_new_metadata`, qemu 7.0.0, `block/vhdx.c`), and every
/// pinned qemu-img build (6.0.0 to 10.2.0, in
/// `tests/golden/qemu-create-pins.json`) declares 512 here. Other
/// writers do not agree with each other: Disk2VHD declares 512, and the
/// sample image in qemu's iotests 4096. instar follows qemu-img, whose
/// output its own is compared with field by field. A hypervisor that
/// passes the value on to its guest reports 512-byte physical sectors
/// for an instar VHDX, as it does for one qemu-img wrote.
pub const PHYSICAL_SECTOR_SIZE: u32 = LOGICAL_SECTOR_SIZE;

/// The block size qemu chooses when it is not given one.
///
/// The thresholds are qemu's (`vhdx_co_create`, `block/vhdx.c`, qemu
/// 7.0.0), each a strict `>`:
///
/// | Virtual size                   | Block size |
/// |--------------------------------|------------|
/// | above 32 TiB                   | 64 MiB     |
/// | above 100 GiB, up to 32 TiB    | 32 MiB     |
/// | above 1 GiB, up to 100 GiB     | 16 MiB     |
/// | 1 GiB or less                  | 8 MiB      |
///
/// qemu compares the size after rounding it up to 512 bytes. Every
/// threshold is a multiple of 512, so rounding first or not gives the
/// same answer; [`layout`] passes the rounded size so that the size the
/// block size is chosen from is the size the image records.
///
/// The answer above 64 TiB is still 64 MiB. This function chooses a
/// block size and does not refuse anything: [`layout`] applies the
/// ceiling.
pub const fn default_block_size(virtual_size: u64) -> u32 {
    const MIB: u32 = 1024 * 1024;
    if virtual_size > 32 << 40 {
        64 * MIB
    } else if virtual_size > 100 << 30 {
        32 * MIB
    } else if virtual_size > 1 << 30 {
        16 * MIB
    } else {
        8 * MIB
    }
}

/// Why [`layout`] could not place an image.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum LayoutError {
    /// The block size is not a power of two between 1 MiB and 256 MiB
    /// inclusive (SPEC(VHDX) 2.6.2.1; qemu's `VHDX_BLOCK_SIZE_MIN` and
    /// `VHDX_BLOCK_SIZE_MAX` in `block/vhdx.h` are the same bounds). A
    /// block size of 0 is not this error: it asks for qemu's default.
    InvalidBlockSize,
    /// The virtual size, rounded up to 512 bytes, is above
    /// [`MAX_VIRTUAL_SIZE`]. A size so close to `u64::MAX` that the
    /// rounding itself overflows is above the ceiling too, and is this
    /// error rather than [`LayoutError::Overflow`].
    TooLarge,
    /// A count or offset did not fit its type. Under the ceiling and
    /// with a valid block size this cannot happen (64 TiB at 1 MiB
    /// blocks is about 537 MB of BAT), so it is a backstop that keeps
    /// the arithmetic checked rather than an answer any real input
    /// gets.
    Overflow,
}

/// Where everything in a newly written VHDX goes.
///
/// [`layout`] is the one place a writer's geometry is decided, so the
/// region tables, the header, the metadata items and the BAT a writer
/// emits cannot disagree with each other or with another writer.
///
/// Offsets are file offsets in bytes. Region lengths are `u32` because
/// that is the width of the on-disk fields they are written to (the
/// region table entry's Length and the header's LogLength), and
/// [`layout`] has checked that they fit.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct VhdxLayout {
    /// The virtual size the image records, rounded up to 512 bytes.
    /// SPEC(VHDX) requires `VirtualDiskSize` to be a multiple of the
    /// logical sector size, and qemu rounds silently
    /// (`vhdx_co_create_opts`, `block/vhdx.c`, qemu 7.0.0: "The image
    /// size is rounded to 512 bytes").
    pub virtual_size: u64,
    /// The block size, resolved: the caller's, or
    /// [`default_block_size`] of `virtual_size` when the caller passed
    /// 0.
    pub block_size: u32,
    /// Payload blocks per sector bitmap block.
    pub chunk_ratio: u32,
    /// Payload blocks needed to cover `virtual_size`.
    pub payload_blocks: u32,
    /// BAT entries, payload and sector bitmap together, by the rule for
    /// an image with or without a parent ([`bat_entry_count`]).
    pub bat_entries: u32,
    /// [`LOG_OFFSET`].
    pub log_offset: u64,
    /// [`LOG_LENGTH`].
    pub log_length: u32,
    /// [`BAT_OFFSET`].
    pub bat_offset: u64,
    /// The BAT region's length: `bat_entries` entries of 8 bytes,
    /// rounded up to 1 MiB, and never less than 1 MiB.
    pub bat_region_len: u32,
    /// The metadata region's offset, straight after the BAT region.
    pub metadata_offset: u64,
    /// [`METADATA_REGION_LENGTH`].
    pub metadata_region_len: u32,
    /// The end of the metadata region, where instar's dynamic writers
    /// place payload (convert packs blocks from here, and measure
    /// predicts that it does).
    ///
    /// This is not where qemu-img puts a fixed image's data, nor where
    /// its dynamic file ends: both are [`VhdxLayout::fixed_data_start`],
    /// [`FIXED_DATA_GAP`] later. A fixed writer that packed blocks from
    /// here would write a well-formed image whose every BAT offset
    /// differs from qemu's.
    pub data_start: u64,
    /// Where qemu-img places the first payload block of a fixed image:
    /// `bat_offset + bat_region_len + 5 MiB`, which is the end of the
    /// metadata region plus [`FIXED_DATA_GAP`]. `vhdx_create_bat`
    /// (`block/vhdx.c`, qemu 7.0.0) computes `data_file_offset` as the
    /// BAT region's offset plus its length plus `5 * MiB`, where the
    /// extra 4 MiB past the metadata region are "a 4 MB buffer for
    /// future expansion". qemu also truncates a dynamic file to this
    /// offset, so it is where a qemu-created dynamic image ends.
    ///
    /// Every `FULLY_PRESENT` entry a fixed BAT holds is this plus a
    /// whole number of blocks ([`fill_fixed_bat`]). Not to be confused
    /// with [`VhdxLayout::data_start`], 4 MiB earlier, which instar's
    /// dynamic writers use.
    pub fixed_data_start: u64,
    /// The length qemu-img truncates a fixed image to:
    /// [`VhdxLayout::fixed_data_start`] plus `virtual_size`, the size
    /// already rounded to 512 bytes (`vhdx_create_bat`, qemu 7.0.0).
    /// A last block the virtual size ends inside is not padded out, so
    /// the file can end part way through the block its last BAT entry
    /// points at.
    pub fixed_file_length: u64,
    /// [`LOGICAL_SECTOR_SIZE`].
    pub logical_sector_size: u32,
    /// [`PHYSICAL_SECTOR_SIZE`].
    pub physical_sector_size: u32,
}

/// The gap qemu-img leaves between the end of the BAT region and the
/// first payload block of a fixed image: 5 MiB, which is the 1 MiB
/// metadata region plus a 4 MiB "buffer for future expansion"
/// (`vhdx_create_bat`, `block/vhdx.c`, qemu 7.0.0). Measured against
/// every fixed pin case in `tests/golden/qemu-create-pins.json`: with a
/// 1 MiB BAT region at 2 MiB, the first `FULLY_PRESENT` entry is at
/// 8 MiB.
pub const FIXED_DATA_GAP: u64 = 5 * MB_ALIGN;

/// Lay out a new VHDX of `virtual_size` bytes.
///
/// `block_size` of 0 asks for qemu's default for the size
/// ([`default_block_size`]); anything else must be a power of two from
/// 1 MiB to 256 MiB. `has_parent` selects the BAT count rule for a
/// differencing image, as for [`calculate_bat_layout`].
///
/// In order:
///
/// 1. The size is rounded up to 512 bytes, as `vhdx_co_create_opts`
///    does before anything else looks at it (qemu 7.0.0).
/// 2. A rounded size above [`MAX_VIRTUAL_SIZE`] is
///    [`LayoutError::TooLarge`], checked before the block size as
///    `vhdx_co_create` does.
/// 3. The block size is resolved and checked.
/// 4. The regions are placed as `vhdx_create_new_region_table` places
///    them (qemu 7.0.0): the log at 1 MiB, the BAT at the first MiB
///    boundary after the log, the metadata region straight after the
///    BAT, 1 MiB long.
///
/// One rule differs from qemu on purpose: the BAT region is never
/// shorter than 1 MiB. It matters only at a virtual size of zero, where
/// there are no payload blocks and so no entries, and sizing the region
/// from the count alone would declare an empty BAT region. qemu refuses
/// a file whose BAT region is empty (measured: `qemu-img info` from
/// qemu 6.0.0, 10.0.13 and 10.2.0 fails with "Invalid argument" on an
/// image patched to a zero-length BAT region, at virtual size 0 and at
/// 64 MiB alike).
///
/// qemu does not take the floor itself. At zero blocks its
/// `vhdx_calc_bat_entries` computes `data_blocks_cnt +
/// ((data_blocks_cnt - 1) >> chunk_ratio_bits)` in `uint32_t`, so the
/// subtraction wraps and the count is `0xFFFFFFFF >> chunk_ratio_bits`
/// (8388607 at its 8 MiB default), and `qemu-img create -f vhdx z 0`
/// writes a 64 MiB BAT region for an image with no blocks. Its open
/// path then demands a region that large (`vhdx_open` refuses when
/// `bat_entries > bat_rt.length / sizeof(VHDXBatEntry)`), which is why
/// qemu also refuses a zero-size image with a 1 MiB BAT region
/// (measured on the same three builds). Matching qemu there means
/// copying an integer underflow into the geometry, so instar does not:
/// a zero-size image gets the smallest BAT region that is not empty.
///
/// Every step is checked arithmetic, and nothing here panics on any
/// input.
pub fn layout(
    virtual_size: u64,
    block_size: u32,
    has_parent: bool,
) -> Result<VhdxLayout, LayoutError> {
    // A size whose rounding overflows u64 is far above the ceiling, so
    // it is refused as too large rather than as an arithmetic failure.
    let virtual_size = virtual_size
        .checked_next_multiple_of(u64::from(LOGICAL_SECTOR_SIZE))
        .ok_or(LayoutError::TooLarge)?;
    if virtual_size > MAX_VIRTUAL_SIZE {
        return Err(LayoutError::TooLarge);
    }

    let block_size = if block_size == 0 {
        default_block_size(virtual_size)
    } else {
        block_size
    };
    // The same rule the metadata parser applies to an image it reads,
    // so a writer cannot emit a block size its own reader refuses.
    if !is_valid_metadata_block_size(block_size) {
        return Err(LayoutError::InvalidBlockSize);
    }

    let (bat_entries, chunk_ratio, payload_blocks) =
        calculate_bat_layout(virtual_size, block_size, LOGICAL_SECTOR_SIZE, has_parent)
            .ok_or(LayoutError::Overflow)?;

    let bat_bytes = u64::from(bat_entries)
        .checked_mul(8)
        .ok_or(LayoutError::Overflow)?;
    let bat_region_len = bat_bytes
        .checked_next_multiple_of(MB_ALIGN)
        .ok_or(LayoutError::Overflow)?
        .max(MB_ALIGN);
    let bat_region_len = u32::try_from(bat_region_len).map_err(|_| LayoutError::Overflow)?;

    let metadata_offset = BAT_OFFSET
        .checked_add(u64::from(bat_region_len))
        .ok_or(LayoutError::Overflow)?;
    let data_start = metadata_offset
        .checked_add(u64::from(METADATA_REGION_LENGTH))
        .ok_or(LayoutError::Overflow)?;

    // qemu's fixed data start is computed from the BAT region's end, as
    // `vhdx_create_bat` does, and not from `data_start`, so that the two
    // stay independent definitions: a reader of either doc comment can
    // check it against the code without unwinding the other.
    let fixed_data_start = metadata_offset
        .checked_add(FIXED_DATA_GAP)
        .ok_or(LayoutError::Overflow)?;
    let fixed_file_length = fixed_data_start
        .checked_add(virtual_size)
        .ok_or(LayoutError::Overflow)?;

    Ok(VhdxLayout {
        virtual_size,
        block_size,
        chunk_ratio,
        payload_blocks,
        bat_entries,
        log_offset: LOG_OFFSET,
        log_length: LOG_LENGTH,
        bat_offset: BAT_OFFSET,
        bat_region_len,
        metadata_offset,
        metadata_region_len: METADATA_REGION_LENGTH,
        data_start,
        fixed_data_start,
        fixed_file_length,
        logical_sector_size: LOGICAL_SECTOR_SIZE,
        physical_sector_size: PHYSICAL_SECTOR_SIZE,
    })
}

// ============================================================================
// Fixed BAT filler
// ============================================================================

/// The state every payload entry of a fixed image's BAT is written in.
///
/// qemu-img writes `PAYLOAD_BLOCK_FULLY_PRESENT` for a fixed image and
/// overrides it to `PAYLOAD_BLOCK_ZERO` when `block_state_zero` is on,
/// which it is by default (`vhdx_create_bat`, `block/vhdx.c`, qemu
/// 7.0.0). The whole BAT takes one state or the other; there is no
/// per-block choice.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum FixedBlockState {
    /// `PAYLOAD_BLOCK_ZERO`, with FileOffsetMB 0. qemu forces the offset
    /// to zero on a ZERO entry (`vhdx_update_bat_table_entry`) because
    /// Hyper-V refuses a ZERO block that names a file offset.
    Zero,
    /// `PAYLOAD_BLOCK_FULLY_PRESENT`, with FileOffsetMB naming the
    /// block's place in the data region.
    FullyPresent,
}

/// Why [`fill_fixed_bat`] wrote nothing.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum BatFillError {
    /// The output buffer's length is not a multiple of 8, so it cannot
    /// hold a whole number of entries.
    UnalignedBuffer,
    /// The buffer would hold an entry at or past the BAT region's
    /// capacity, `bat_region_len / 8`.
    PastRegion,
    /// The layout's chunk ratio is zero, so there is no group size to
    /// interleave sector bitmap entries by. [`layout`] never produces
    /// one, and every reader refuses an image that declares one.
    DegenerateChunkRatio,
    /// An entry's offset or index did not fit `u64`. With a layout from
    /// [`layout`] this cannot happen, since the largest offset is the
    /// 64 TiB ceiling plus a few hundred MiB, so it is a backstop that
    /// keeps the arithmetic checked rather than an answer any real
    /// layout gets.
    Overflow,
}

/// Fill one buffer's worth of a fixed image's BAT.
///
/// `out` receives `out.len() / 8` little-endian entries, the ones at BAT
/// indices `first_entry` onwards. Every entry is a pure function of its
/// index and `layout`, so a caller streams a BAT of any size through
/// one buffer by advancing `first_entry` by the buffer's entry count,
/// and the function neither allocates nor keeps state between calls.
/// The region tables the caller writes and the BAT it fills must come
/// from the same `layout`, which is why this takes the layout rather
/// than computing one: a BAT sized by one geometry and declared by
/// another is an image a reader refuses.
///
/// Each index `j` is one of four things, decided in this order:
///
/// * `j >= layout.bat_entries` is padding, which is 0. qemu writes the
///   whole region in one call, and everything past the last needed
///   entry is zero (`vhdx_create_bat`, `block/vhdx.c`, qemu 7.0.0).
/// * The last index of each group of `chunk_ratio + 1` is a sector
///   bitmap slot, which is 0. qemu fills the BAT by emulating one write
///   per payload block, and `vhdx_block_translate` places payload block
///   `p` at BAT index `p + p / chunk_ratio`, so the slot after every
///   `chunk_ratio` payload entries is never written. Which index is a
///   slot is this function's one piece of arithmetic that is not a
///   plain multiply: `(j + 1) % (chunk_ratio + 1) == 0`.
/// * Otherwise `j` holds payload block `p = j - j / (chunk_ratio + 1)`,
///   which is qemu's forward map inverted: the `j / (chunk_ratio + 1)`
///   groups before `j` each gave up one index to a slot. For
///   [`FixedBlockState::Zero`] the entry is `PAYLOAD_BLOCK_ZERO` with
///   offset 0. For [`FixedBlockState::FullyPresent`] it is
///   `PAYLOAD_BLOCK_FULLY_PRESENT` with the block's file offset,
///   `fixed_data_start + p * block_size`. That offset is a whole number
///   of MiB, so its low 20 bits are clear and the bytes above them are
///   FileOffsetMB, the encoding `build_bat_entry` applies. qemu rounds
///   the same sum up to a MiB (`vhdx_create_bat`), which changes
///   nothing because both terms are already MiB multiples. A block the
///   virtual size ends inside still gets a whole-block offset; the file
///   simply ends before the block does.
///
/// The map is the one the crate's readers apply when they look a block
/// up (`block_index + block_index / chunk_ratio`), so an image filled
/// here is read back by the same rule that wrote it.
///
/// This is for an image with no parent, the only kind of fixed VHDX
/// qemu-img can create: a differencing BAT has sector bitmap entries of
/// its own to write, and its entries do not describe whole blocks. The
/// planner that calls this refuses a fixed image with a backing file.
///
/// A buffer whose length is not a multiple of 8 is
/// [`BatFillError::UnalignedBuffer`], and one that would reach an index
/// at or past `bat_region_len / 8` is [`BatFillError::PastRegion`].
/// Every error is decided before anything is written, so a caller never
/// has a half-filled buffer to write out. Every count and offset is
/// checked arithmetic, nothing indexes past the buffer, and nothing
/// panics.
pub fn fill_fixed_bat(
    layout: &VhdxLayout,
    state: FixedBlockState,
    first_entry: u64,
    out: &mut [u8],
) -> Result<(), BatFillError> {
    const ENTRY_LEN: usize = 8;
    if !out.len().is_multiple_of(ENTRY_LEN) {
        return Err(BatFillError::UnalignedBuffer);
    }
    let count = u64::try_from(out.len() / ENTRY_LEN).map_err(|_| BatFillError::Overflow)?;
    let capacity = u64::from(layout.bat_region_len) / ENTRY_LEN as u64;
    let end = first_entry
        .checked_add(count)
        .ok_or(BatFillError::Overflow)?;
    if end > capacity {
        return Err(BatFillError::PastRegion);
    }
    // Each group of `chunk_ratio` payload entries is followed by one
    // sector bitmap slot, so the BAT repeats every `chunk_ratio + 1`
    // entries. A zero ratio has no group to repeat.
    let chunk_ratio = u64::from(layout.chunk_ratio);
    if chunk_ratio == 0 {
        return Err(BatFillError::DegenerateChunkRatio);
    }
    let group = chunk_ratio.checked_add(1).ok_or(BatFillError::Overflow)?;
    let bat_entries = u64::from(layout.bat_entries);
    let block_size = u64::from(layout.block_size);
    // Every payload block number is below `bat_entries`, so if this
    // bound fits, no entry's offset below can overflow, and the checks
    // inside the loop cannot fail after a byte has been written.
    bat_entries
        .checked_mul(block_size)
        .and_then(|bytes| bytes.checked_add(layout.fixed_data_start))
        .ok_or(BatFillError::Overflow)?;

    for (slot, index) in out
        .as_chunks_mut::<ENTRY_LEN>()
        .0
        .iter_mut()
        .zip(first_entry..end)
    {
        let entry = if index >= bat_entries {
            // Padding: past the last entry the image needs.
            0
        } else {
            let position_in_group = index.checked_rem(group).ok_or(BatFillError::Overflow)?;
            let is_sector_bitmap = position_in_group == chunk_ratio;
            if is_sector_bitmap {
                0
            } else {
                let groups_before = index.checked_div(group).ok_or(BatFillError::Overflow)?;
                let payload_block = index
                    .checked_sub(groups_before)
                    .ok_or(BatFillError::Overflow)?;
                let offset = payload_block
                    .checked_mul(block_size)
                    .and_then(|bytes| bytes.checked_add(layout.fixed_data_start))
                    .ok_or(BatFillError::Overflow)?;
                match state {
                    FixedBlockState::Zero => PAYLOAD_BLOCK_ZERO,
                    FixedBlockState::FullyPresent => {
                        build_bat_entry(PAYLOAD_BLOCK_FULLY_PRESENT, offset)
                    }
                }
            }
        };
        *slot = entry.to_le_bytes();
    }
    Ok(())
}

// ============================================================================
// Tests
// ============================================================================

// The parent locator staging tests need a lock around the global
// fixture their `extern "C"` reader serves from. Same reason, and the
// same shape, as `crates/qcow2`.
#[cfg(test)]
extern crate std;

#[cfg(test)]
mod tests {
    use super::*;

    // ====================================================================
    // CRC-32C tests
    // ====================================================================

    #[test]
    fn crc32c_empty() {
        let data = [];
        assert_eq!(compute_crc32c(&data, usize::MAX), 0x0000_0000);
    }

    #[test]
    fn crc32c_check_value() {
        // Standard CRC-32C check value for "123456789"
        let data = b"123456789";
        assert_eq!(compute_crc32c(data, usize::MAX), 0xE306_9283);
    }

    #[test]
    fn crc32c_zeros_512() {
        let data = [0u8; 512];
        let crc = compute_crc32c(&data, usize::MAX);
        // All-zeros should produce a consistent non-zero CRC
        assert_ne!(crc, 0);
    }

    #[test]
    fn crc32c_skips_checksum_field() {
        let mut data = [0u8; 16];
        data[0] = 0x42;
        // Place some non-zero at the checksum offset
        data[4] = 0xFF;
        data[5] = 0xFF;
        data[6] = 0xFF;
        data[7] = 0xFF;
        // CRC should treat bytes 4..8 as zero
        let crc_with_field = compute_crc32c(&data, 4);

        data[4] = 0;
        data[5] = 0;
        data[6] = 0;
        data[7] = 0;
        let crc_zeroed = compute_crc32c(&data, usize::MAX);

        assert_eq!(crc_with_field, crc_zeroed);
    }

    // ====================================================================
    // VhdxHeader tests
    // ====================================================================

    fn make_valid_header(seq: u64) -> [u8; HEADER_SIZE] {
        let mut buf = [0u8; HEADER_SIZE];
        write_le_u32(&mut buf, 0, HEADER_SIGNATURE);
        write_le_u64(&mut buf, HEADER_SEQUENCE_NUMBER_OFFSET, seq);
        write_le_u16(&mut buf, HEADER_VERSION_OFFSET, VHDX_VERSION);
        write_le_u32(&mut buf, HEADER_LOG_LENGTH_OFFSET, MB_ALIGN as u32);
        write_le_u64(&mut buf, HEADER_LOG_OFFSET_OFFSET, 0x10_0000);
        let crc = compute_crc32c(&buf, HEADER_CHECKSUM_OFFSET);
        write_le_u32(&mut buf, HEADER_CHECKSUM_OFFSET, crc);
        buf
    }

    #[test]
    fn header_parse_valid() {
        let buf = make_valid_header(42);
        let hdr = VhdxHeader::parse(&buf).unwrap();
        assert_eq!(hdr.signature, HEADER_SIGNATURE);
        assert_eq!(hdr.sequence_number, 42);
        assert_eq!(hdr.log_guid, [0u8; 16]);
    }

    #[test]
    fn header_parse_bad_signature() {
        let mut buf = make_valid_header(1);
        buf[0] = 0; // Corrupt signature
        assert!(VhdxHeader::parse(&buf).is_none());
    }

    #[test]
    fn header_parse_bad_crc() {
        let mut buf = make_valid_header(1);
        buf[100] ^= 0xFF; // Corrupt data
        assert!(VhdxHeader::parse(&buf).is_none());
    }

    #[test]
    fn header_parse_short_buffer() {
        assert!(VhdxHeader::parse(&[0u8; 100]).is_none());
    }

    #[test]
    fn header_select_higher_sequence() {
        let h1 = make_valid_header(10);
        let h2 = make_valid_header(20);
        let hdr1 = VhdxHeader::parse(&h1).unwrap();
        let hdr2 = VhdxHeader::parse(&h2).unwrap();
        assert!(hdr2.sequence_number > hdr1.sequence_number);
    }

    // ====================================================================
    // BAT entry tests
    // ====================================================================

    #[test]
    fn bat_entry_encode_decode() {
        let offset: u64 = 4 * MB_ALIGN; // 4MB
        let entry = build_bat_entry(PAYLOAD_BLOCK_FULLY_PRESENT, offset);

        let state = entry & BAT_ENTRY_STATE_MASK;
        let decoded_offset = entry & BAT_ENTRY_OFFSET_MASK;

        assert_eq!(state, PAYLOAD_BLOCK_FULLY_PRESENT);
        assert_eq!(decoded_offset, offset);
    }

    #[test]
    fn bat_entry_not_present() {
        let entry = build_bat_entry(PAYLOAD_BLOCK_NOT_PRESENT, 0);
        assert_eq!(entry, 0);
    }

    #[test]
    fn bat_entry_zero_state() {
        let entry = build_bat_entry(PAYLOAD_BLOCK_ZERO, 0);
        assert_eq!(entry & BAT_ENTRY_STATE_MASK, PAYLOAD_BLOCK_ZERO);
        assert_eq!(entry & BAT_ENTRY_OFFSET_MASK, 0);
    }

    // ====================================================================
    // BAT layout calculation tests
    // ====================================================================

    /// The 32 MiB block size the BAT layout tests below use.
    const BLOCK_32_MIB: u32 = 32 * 1024 * 1024;

    #[test]
    fn bat_layout_1gb_32mb_blocks() {
        let (total, chunk_ratio, payload_blocks) =
            calculate_bat_layout(1024 * 1024 * 1024, BLOCK_32_MIB, 512, false).unwrap();
        assert_eq!(payload_blocks, 32); // 1GB / 32MB
        assert_eq!(chunk_ratio, 128); // (2^23 * 512) / 32MB
                                      // 32 + (32 - 1) / 128 = 32 + 0: the
                                      // one group has no payload block
                                      // after it, so no bitmap entry.
        assert_eq!(total, 32);

        // The same disk as a differencing child: one whole group of
        // 128 payload entries plus its bitmap entry, 96 of whose
        // payload entries the 1 GiB virtual disk never reaches.
        let (total, chunk_ratio, payload_blocks) =
            calculate_bat_layout(1024 * 1024 * 1024, BLOCK_32_MIB, 512, true).unwrap();
        assert_eq!(payload_blocks, 32);
        assert_eq!(chunk_ratio, 128);
        assert_eq!(total, 129);
    }

    #[test]
    fn bat_layout_4gb_32mb_blocks() {
        let (total, chunk_ratio, payload_blocks) =
            calculate_bat_layout(4u64 * 1024 * 1024 * 1024, BLOCK_32_MIB, 512, false).unwrap();
        assert_eq!(payload_blocks, 128);
        assert_eq!(chunk_ratio, 128);
        // 128 + (128 - 1) / 128 = 128 + 0. The virtual disk is exactly
        // one chunk group, and still the group's bitmap entry is not
        // counted, because no payload entry follows it.
        assert_eq!(total, 128);

        // The geometry where the two rules come closest: the virtual
        // disk is an exact whole number of chunk groups, so the padded
        // count adds only the last group's bitmap entry. They still
        // differ by that one entry, which the old no-parent rule of
        // `n + ceil(n / c)` used to count as well.
        let (total, _chunk_ratio, _payload_blocks) =
            calculate_bat_layout(4u64 * 1024 * 1024 * 1024, BLOCK_32_MIB, 512, true).unwrap();
        assert_eq!(total, 129);
    }

    #[test]
    fn bat_layout_256mb_1mb_blocks() {
        let (total, chunk_ratio, payload_blocks) =
            calculate_bat_layout(256 * 1024 * 1024, 1024 * 1024, 512, false).unwrap();
        assert_eq!(payload_blocks, 256);
        assert_eq!(chunk_ratio, 4096); // (2^23 * 512) / 1MB
                                       // 256 + (256 - 1) / 4096 = 256 + 0
        assert_eq!(total, 256);

        // A disk smaller than one group still reserves the whole
        // group: 4096 payload entries and the bitmap entry at their
        // end, which is BAT index 4096 and so out of reach of the
        // 256-entry no-parent count.
        let (total, _chunk_ratio, _payload_blocks) =
            calculate_bat_layout(256 * 1024 * 1024, 1024 * 1024, 512, true).unwrap();
        assert_eq!(total, 4097);
        assert_eq!(sb_bat_index(0, 4096), Some(4096));
    }

    /// The padded count is what `differencing_bat_entry_count` says,
    /// not an independent third derivation.
    ///
    /// Swept across both logical sector sizes and the whole block-size
    /// range, because `chunk_ratio` is a function of both and the two
    /// rules diverge by up to `chunk_ratio` entries.
    #[test]
    fn bat_layout_differencing_count_matches_the_padded_rule() {
        // Not a whole number of chunk groups at every block size, which
        // is the case the two rules disagree about.
        const SIZES: [u64; 5] = [1 << 20, 1 << 30, (1 << 30) + (1 << 20), 1 << 32, 1 << 40];
        for &lss in &[512u32, 4096] {
            for bs_log in 20..=28u32 {
                let block_size = 1u32 << bs_log;
                for &virtual_size in &SIZES {
                    let (total, chunk_ratio, payload_blocks) =
                        calculate_bat_layout(virtual_size, block_size, lss, true).unwrap();
                    assert_eq!(
                        u64::from(total),
                        differencing_bat_entry_count(u64::from(payload_blocks), chunk_ratio)
                            .unwrap(),
                        "lss={lss} bs={block_size} vsize={virtual_size}",
                    );
                    // And the last payload block's own group bitmap
                    // entry is inside the count, which is the whole
                    // point of padding it.
                    let last = u64::from(payload_blocks) - 1;
                    assert!(
                        sb_bat_index(last, chunk_ratio).unwrap() < u64::from(total),
                        "lss={lss} bs={block_size} vsize={virtual_size}: the last \
                         group's bitmap entry is past the BAT",
                    );
                }
            }
        }
    }

    #[test]
    fn bat_layout_overflow_returns_none() {
        // Extreme virtual_disk_size that would overflow u32
        assert!(calculate_bat_layout(u64::MAX, 1024 * 1024, 512, false).is_none());
        assert!(calculate_bat_layout(u64::MAX, 1024 * 1024, 512, true).is_none());
        // Large enough to overflow u32 total_blocks with 1MB blocks:
        // 1 << 53 bytes / 1MB = 1 << 33 blocks > u32::MAX
        assert!(calculate_bat_layout(1u64 << 53, 1024 * 1024, 512, false).is_none());
        assert!(calculate_bat_layout(1u64 << 53, 1024 * 1024, 512, true).is_none());
    }

    #[test]
    fn bat_layout_large_but_valid() {
        // 1 PiB (1 << 50) with 1MB blocks = 1 << 30 blocks,
        // fits in u32 — should succeed
        assert!(calculate_bat_layout(1u64 << 50, 1024 * 1024, 512, false).is_some());
        // 1 << 30 blocks at a chunk ratio of 4096 is exactly 1 << 18
        // groups: (1 << 30) + ((1 << 30) - 1) / 4096 = 1_073_741_824 +
        // 262_143 = 1_074_003_967 entries with no parent.
        let (total, _chunk_ratio, _payload_blocks) =
            calculate_bat_layout(1u64 << 50, 1024 * 1024, 512, false).unwrap();
        assert_eq!(total, 1_074_003_967);
        // The padded count fits at that size too: 1 << 18 groups of
        // 4097 entries is 1_074_003_968, one more than the no-parent
        // count because the last group's bitmap entry is reserved.
        let (total, _chunk_ratio, _payload_blocks) =
            calculate_bat_layout(1u64 << 50, 1024 * 1024, 512, true).unwrap();
        assert_eq!(total, 1_074_003_968);
    }

    /// The boundary geometry of issue #626: 131041 MiB at 1 MiB blocks.
    ///
    /// 131041 payload blocks at a chunk ratio of 4096 need 131041 +
    /// (131041 - 1) / 4096 = 131041 + 31 = 131072 entries, which is
    /// 1048576 bytes: exactly one 1 MiB region, as qemu lays it out.
    /// The old rule's 131041 + ceil(131041 / 4096) = 131073 entries
    /// needed a second MiB, so instar's writers put the metadata region
    /// 1 MiB later than qemu's and its readers refused qemu's image.
    #[test]
    fn bat_layout_131041_mib_fits_one_mib_region() {
        let (total, chunk_ratio, payload_blocks) =
            calculate_bat_layout(131_041 * 1024 * 1024, 1024 * 1024, 512, false).unwrap();
        assert_eq!(payload_blocks, 131_041);
        assert_eq!(chunk_ratio, 4096);
        assert_eq!(total, 131_072);
        assert_eq!(u64::from(total) * 8, 1024 * 1024);
    }

    /// `bat_entry_count` at the edges of a chunk group, with and
    /// without a parent.
    ///
    /// For each payload count the three columns are the no-parent
    /// count `n + (n - 1) / c`, the padded count `ceil(n / c) * (c +
    /// 1)`, and, for the record, what the old no-parent rule `n +
    /// ceil(n / c)` gave: one more than the first column at every
    /// non-zero `n`.
    #[test]
    fn bat_entry_count_at_group_edges() {
        const C: u32 = 4096;
        const C64: u64 = C as u64;
        let cases: [(u64, u64, u64, u64); 7] = [
            // (n, no parent, with parent, old no-parent rule)
            (0, 0, 0, 0),
            // 1 + 0 / 4096; one group of 4097.
            (1, 1, 4097, 2),
            // 4096 + 4095 / 4096 = 4096 + 0; one group.
            (C64, C64, C64 + 1, C64 + 1),
            // 4097 + 4096 / 4096 = 4097 + 1; two groups.
            (C64 + 1, C64 + 2, 2 * (C64 + 1), C64 + 3),
            // 8192 + 8191 / 4096 = 8192 + 1; two groups.
            (2 * C64, 2 * C64 + 1, 2 * (C64 + 1), 2 * C64 + 2),
            // 8193 + 8192 / 4096 = 8193 + 2; three groups.
            (2 * C64 + 1, 2 * C64 + 3, 3 * (C64 + 1), 2 * C64 + 4),
            // 131041 + 131040 / 4096 = 131041 + 31; 32 groups.
            (131_041, 131_072, 32 * (C64 + 1), 131_073),
        ];
        for (n, no_parent, with_parent, old_rule) in cases {
            assert_eq!(
                bat_entry_count(n, C, false),
                Some(no_parent),
                "n={n} no parent"
            );
            assert_eq!(
                bat_entry_count(n, C, true),
                Some(with_parent),
                "n={n} with parent"
            );
            assert_eq!(
                bat_entry_count(n, C, true),
                differencing_bat_entry_count(n, C),
                "n={n}: the parent arm is the padded rule"
            );
            assert_eq!(n + n.div_ceil(C64), old_rule, "n={n}: old rule column");
            if n > 0 {
                assert_eq!(old_rule, no_parent + 1, "n={n}: the old rule was one over");
            }
        }
    }

    /// With no parent the count ends exactly at the last payload
    /// entry: the entry after the last payload block's BAT index is
    /// the end of the table, whatever the geometry.
    #[test]
    fn bat_entry_count_ends_at_the_last_payload_entry() {
        for &c in &[1u32, 2, 16, 128, 4096, 32_768] {
            let c64 = u64::from(c);
            for n in 1..=(3 * c64 + 2).min(20_000) {
                let last = n - 1;
                let last_bat_index = last + last / c64;
                assert_eq!(
                    bat_entry_count(n, c, false),
                    Some(last_bat_index + 1),
                    "n={n} c={c}"
                );
            }
        }
    }

    #[test]
    fn bat_entry_count_degenerate_and_overflow() {
        // A zero chunk ratio with no parent counts payload blocks
        // alone; with a parent there is no group to pad to.
        assert_eq!(bat_entry_count(17, 0, false), Some(17));
        assert_eq!(bat_entry_count(0, 0, false), Some(0));
        assert_eq!(bat_entry_count(17, 0, true), None);
        // n + (n - 1) / 1 overflows for n = u64::MAX.
        assert_eq!(bat_entry_count(u64::MAX, 1, false), None);
        // And does not for a chunk ratio that keeps it in range.
        assert_eq!(
            bat_entry_count(u64::MAX / 2, 1, false),
            Some(u64::MAX / 2 + (u64::MAX / 2 - 1))
        );
        assert_eq!(bat_entry_count(u64::MAX, 4096, true), None);
    }

    // ====================================================================
    // Writer layout tests
    // ====================================================================

    const MIB: u64 = 1024 * 1024;

    // qemu's default block size on each side of each threshold. The
    // thresholds and the strict `>` are `vhdx_co_create`'s (qemu 7.0.0);
    // the boundary sizes and one sector above them were measured with
    // qemu-img 6.0.0, 8.2.0 and 10.2.0. One sector below each threshold
    // is included so that moving a threshold down is caught as well as
    // turning `>` into `>=`.
    #[test]
    fn default_block_size_thresholds() {
        let cases: &[(u64, u64)] = &[
            (0, 8),
            (512, 8),
            (1073741824 - 512, 8),
            (1073741824, 8),
            (1073742336, 16),
            (107374182400 - 512, 16),
            (107374182400, 16),
            (107374182912, 32),
            (35184372088832 - 512, 32),
            (35184372088832, 32),
            (35184372089344, 64),
            (70368744177664 - 512, 64),
            (70368744177664, 64),
            (70368744178176, 64),
        ];
        for &(size, mib) in cases {
            assert_eq!(
                u64::from(default_block_size(size)),
                mib * MIB,
                "default block size for {size}"
            );
        }
    }

    /// Expected placement of one qemu create pin case, copied from
    /// `tests/golden/qemu-create-pins.json` (the crate tests cannot read
    /// the JSON). Every value below is the same on all 80 pinned qemu
    /// builds.
    struct PinnedLayout {
        case: &'static str,
        virtual_size: u64,
        block_size: u32,
        chunk_ratio: u32,
        bat_entries: u32,
        bat_offset: u64,
        bat_len: u32,
        metadata_offset: u64,
        metadata_len: u32,
    }

    // Every `vhdx-dynamic-*` pin case qemu created with no block size.
    // `vhdx-dynamic-64M-bsz-off` differs from `vhdx-dynamic-64M` only in
    // the BAT entry state qemu writes, not in where anything goes.
    const PINNED_DEFAULT: &[PinnedLayout] = &[
        PinnedLayout {
            case: "vhdx-dynamic-64M",
            virtual_size: 67108864,
            block_size: 8388608,
            chunk_ratio: 512,
            bat_entries: 8,
            bat_offset: 2097152,
            bat_len: 1048576,
            metadata_offset: 3145728,
            metadata_len: 1048576,
        },
        PinnedLayout {
            case: "vhdx-dynamic-64M-bsz-off",
            virtual_size: 67108864,
            block_size: 8388608,
            chunk_ratio: 512,
            bat_entries: 8,
            bat_offset: 2097152,
            bat_len: 1048576,
            metadata_offset: 3145728,
            metadata_len: 1048576,
        },
        PinnedLayout {
            case: "vhdx-dynamic-1024M",
            virtual_size: 1073741824,
            block_size: 8388608,
            chunk_ratio: 512,
            bat_entries: 128,
            bat_offset: 2097152,
            bat_len: 1048576,
            metadata_offset: 3145728,
            metadata_len: 1048576,
        },
        PinnedLayout {
            case: "vhdx-dynamic-1025M",
            virtual_size: 1074790400,
            block_size: 16777216,
            chunk_ratio: 256,
            bat_entries: 65,
            bat_offset: 2097152,
            bat_len: 1048576,
            metadata_offset: 3145728,
            metadata_len: 1048576,
        },
        PinnedLayout {
            case: "vhdx-dynamic-102400M",
            virtual_size: 107374182400,
            block_size: 16777216,
            chunk_ratio: 256,
            bat_entries: 6424,
            bat_offset: 2097152,
            bat_len: 1048576,
            metadata_offset: 3145728,
            metadata_len: 1048576,
        },
        PinnedLayout {
            case: "vhdx-dynamic-102401M",
            virtual_size: 107375230976,
            block_size: 33554432,
            chunk_ratio: 128,
            bat_entries: 3226,
            bat_offset: 2097152,
            bat_len: 1048576,
            metadata_offset: 3145728,
            metadata_len: 1048576,
        },
        PinnedLayout {
            case: "vhdx-dynamic-4161792M",
            virtual_size: 4363955208192,
            block_size: 33554432,
            chunk_ratio: 128,
            bat_entries: 131072,
            bat_offset: 2097152,
            bat_len: 1048576,
            metadata_offset: 3145728,
            metadata_len: 1048576,
        },
        PinnedLayout {
            case: "vhdx-dynamic-33554432M",
            virtual_size: 35184372088832,
            block_size: 33554432,
            chunk_ratio: 128,
            bat_entries: 1056767,
            bat_offset: 2097152,
            bat_len: 9437184,
            metadata_offset: 11534336,
            metadata_len: 1048576,
        },
        PinnedLayout {
            case: "vhdx-dynamic-33554433M",
            virtual_size: 35184373137408,
            block_size: 67108864,
            chunk_ratio: 64,
            bat_entries: 532481,
            bat_offset: 2097152,
            bat_len: 5242880,
            metadata_offset: 7340032,
            metadata_len: 1048576,
        },
        PinnedLayout {
            case: "vhdx-dynamic-64T",
            virtual_size: 70368744177664,
            block_size: 67108864,
            chunk_ratio: 64,
            bat_entries: 1064959,
            bat_offset: 2097152,
            bat_len: 9437184,
            metadata_offset: 11534336,
            metadata_len: 1048576,
        },
    ];

    fn assert_matches_pin(l: &VhdxLayout, pin: &PinnedLayout) {
        let case = pin.case;
        assert_eq!(l.virtual_size, pin.virtual_size, "{case}: virtual size");
        assert_eq!(l.block_size, pin.block_size, "{case}: block size");
        assert_eq!(l.chunk_ratio, pin.chunk_ratio, "{case}: chunk ratio");
        assert_eq!(l.bat_entries, pin.bat_entries, "{case}: BAT entry count");
        assert_eq!(l.bat_offset, pin.bat_offset, "{case}: BAT offset");
        assert_eq!(l.bat_region_len, pin.bat_len, "{case}: BAT region length");
        assert_eq!(
            l.metadata_offset, pin.metadata_offset,
            "{case}: metadata offset"
        );
        assert_eq!(
            l.metadata_region_len, pin.metadata_len,
            "{case}: metadata length"
        );
        // Every pin case records the log at 1 MiB, 1 MiB long.
        assert_eq!(l.log_offset, 1048576, "{case}: log offset");
        assert_eq!(l.log_length, 1048576, "{case}: log length");
    }

    #[test]
    fn layout_default_block_size_matches_qemu_pins() {
        for pin in PINNED_DEFAULT {
            let l = layout(pin.virtual_size, 0, false)
                .unwrap_or_else(|e| panic!("{}: {e:?}", pin.case));
            assert_matches_pin(&l, pin);
        }
    }

    #[test]
    fn layout_explicit_block_size_matches_qemu_pin() {
        // vhdx-dynamic-131041M-block-1M: 131072 entries fill exactly
        // 1 MiB, the geometry issue #626 was found at.
        let pin = PinnedLayout {
            case: "vhdx-dynamic-131041M-block-1M",
            virtual_size: 137406447616,
            block_size: 1048576,
            chunk_ratio: 4096,
            bat_entries: 131072,
            bat_offset: 2097152,
            bat_len: 1048576,
            metadata_offset: 3145728,
            metadata_len: 1048576,
        };
        let l = layout(pin.virtual_size, 1024 * 1024, false).unwrap();
        assert_matches_pin(&l, &pin);
    }

    #[test]
    fn layout_ceiling_is_64_tib() {
        // vhdx-dynamic-64T is created; vhdx-dynamic-65T is refused by
        // every pinned build ("Image size too large; max of 64TB").
        let l = layout(MAX_VIRTUAL_SIZE, 0, false).unwrap();
        assert_eq!(l.virtual_size, MAX_VIRTUAL_SIZE);
        assert_eq!(
            layout(MAX_VIRTUAL_SIZE, 1024 * 1024, false)
                .unwrap()
                .virtual_size,
            MAX_VIRTUAL_SIZE
        );
        for size in [MAX_VIRTUAL_SIZE + 1, MAX_VIRTUAL_SIZE + 512, 65 << 40] {
            assert_eq!(layout(size, 0, false), Err(LayoutError::TooLarge), "{size}");
            assert_eq!(
                layout(size, 1024 * 1024, true),
                Err(LayoutError::TooLarge),
                "{size}"
            );
        }
    }

    #[test]
    fn layout_rounds_virtual_size_up_to_512() {
        // qemu-img create -f vhdx t 1073741825 records 1073742336
        // (measured on 6.0.0 and 10.2.0).
        let l = layout(1073741825, 0, false).unwrap();
        assert_eq!(l.virtual_size, 1073742336);
        assert_eq!(l.block_size, 16 * 1024 * 1024);
        assert_eq!(layout(1, 0, false).unwrap().virtual_size, 512);
        assert_eq!(layout(512, 0, false).unwrap().virtual_size, 512);
        assert_eq!(layout(513, 1024 * 1024, false).unwrap().virtual_size, 1024);
    }

    #[test]
    fn layout_zero_size_has_a_1_mib_bat_region() {
        for has_parent in [false, true] {
            let l = layout(0, 0, has_parent).unwrap();
            assert_eq!(l.virtual_size, 0);
            assert_eq!(l.block_size, 8 * 1024 * 1024);
            assert_eq!(l.payload_blocks, 0);
            assert_eq!(l.bat_entries, 0);
            assert_eq!(l.bat_offset, 2 * MIB);
            assert_eq!(u64::from(l.bat_region_len), MIB, "has_parent {has_parent}");
            assert_eq!(l.metadata_offset, 3 * MIB);
            assert_eq!(l.data_start, 4 * MIB);
        }
    }

    #[test]
    fn layout_refuses_invalid_block_sizes() {
        for bs in [0x8_0000, 3 * 1024 * 1024, 512 * 1024 * 1024, 1, u32::MAX] {
            assert_eq!(
                layout(64 * MIB, bs, false),
                Err(LayoutError::InvalidBlockSize),
                "{bs:#x}"
            );
            assert_eq!(
                layout(64 * MIB, bs, true),
                Err(LayoutError::InvalidBlockSize),
                "{bs:#x}"
            );
        }
        // Both ends of the valid range are accepted.
        assert_eq!(
            layout(64 * MIB, 1024 * 1024, false).unwrap().block_size,
            1024 * 1024
        );
        assert_eq!(
            layout(64 * MIB, 256 * 1024 * 1024, false)
                .unwrap()
                .block_size,
            256 * 1024 * 1024
        );
    }

    #[test]
    fn layout_extreme_sizes_do_not_panic() {
        for size in [u64::MAX, u64::MAX - 511, 1u64 << 53, 1u64 << 63] {
            for bs in [0, 1024 * 1024, 256 * 1024 * 1024, 0x8_0000, u32::MAX] {
                for has_parent in [false, true] {
                    assert_eq!(
                        layout(size, bs, has_parent),
                        Err(LayoutError::TooLarge),
                        "{size} {bs}"
                    );
                }
            }
        }
    }

    #[test]
    fn layout_with_parent_uses_the_differencing_count() {
        let sizes = [
            0,
            512,
            64 * MIB,
            1073741824,
            131_041 * MIB,
            137406447616 + 512,
            4363955208192,
            MAX_VIRTUAL_SIZE,
        ];
        for size in sizes {
            for bs in [
                0u32,
                1024 * 1024,
                2 * 1024 * 1024,
                32 * 1024 * 1024,
                256 * 1024 * 1024,
            ] {
                let l = layout(size, bs, true).unwrap();
                let (entries, chunk_ratio, blocks) =
                    calculate_bat_layout(l.virtual_size, l.block_size, 512, true).unwrap();
                assert_eq!(l.bat_entries, entries, "{size} {bs}");
                assert_eq!(l.chunk_ratio, chunk_ratio, "{size} {bs}");
                assert_eq!(l.payload_blocks, blocks, "{size} {bs}");
                let expected_len = (u64::from(entries) * 8).div_ceil(MIB).max(1) * MIB;
                assert_eq!(u64::from(l.bat_region_len), expected_len, "{size} {bs}");
            }
        }
        // 131041 payload blocks at 1 MiB fill one MiB of BAT without a
        // parent, but a differencing image pads to 32 whole groups of
        // 4097 entries and needs a second MiB, which moves the metadata.
        let child = layout(131_041 * MIB, 1024 * 1024, true).unwrap();
        assert_eq!(child.bat_entries, 32 * 4097);
        assert_eq!(u64::from(child.bat_region_len), 2 * MIB);
        assert_eq!(child.metadata_offset, 4 * MIB);
        let flat = layout(131_041 * MIB, 1024 * 1024, false).unwrap();
        assert_eq!(u64::from(flat.bat_region_len), MIB);
    }

    #[test]
    fn layout_regions_are_contiguous_and_fixed() {
        let sizes = [
            0,
            512,
            1073741825,
            131_041 * MIB,
            35184373137408,
            MAX_VIRTUAL_SIZE,
        ];
        for size in sizes {
            for has_parent in [false, true] {
                let l = layout(size, 0, has_parent).unwrap();
                assert_eq!(
                    l.data_start,
                    l.metadata_offset + u64::from(l.metadata_region_len),
                    "{size}"
                );
                assert_eq!(
                    l.metadata_offset,
                    l.bat_offset + u64::from(l.bat_region_len)
                );
                assert_eq!(l.bat_offset, l.log_offset + u64::from(l.log_length));
                assert_eq!(l.bat_region_len % (1024 * 1024), 0);
                assert_eq!(l.logical_sector_size, 512);
                assert_eq!(l.physical_sector_size, 512);
                // A chunk is 2^23 logical sectors whatever the block
                // size, so the ratio and the block size trade off.
                assert_eq!(
                    u64::from(l.chunk_ratio) * u64::from(l.block_size),
                    (1u64 << 23) * 512
                );
            }
        }
    }

    // ====================================================================
    // qemu's fixed layout and the fixed BAT filler
    // ====================================================================

    /// One run of a fixed BAT as `tests/golden/qemu-create-pins.json`
    /// records it: `count` entries from BAT index `start`, each in
    /// `state` with a file offset of `offset` plus `stride` per entry.
    /// A sector bitmap slot or padding is state 0, offset 0.
    struct BatRun {
        start: u64,
        count: u64,
        state: u64,
        offset: u64,
        stride: u64,
    }

    /// A fixed BAT as the pin file describes it, with the layout values
    /// the comparator records beside it. `repeated` recurs `repeat`
    /// times, each repeat `index_step` entries and `offset_step` bytes
    /// after the last (the pin file's `repeat`, `index_step` and
    /// `offset_steps[0]`), and `tail` follows the repeats.
    struct PinnedFixedBat {
        case: &'static str,
        virtual_size: u64,
        /// 0 asks for qemu's default, as the pin case did.
        block_size: u32,
        chunk_ratio: u32,
        bat_entries: u32,
        bat_region_len: u32,
        fixed_data_start: u64,
        file_length: u64,
        state: FixedBlockState,
        repeat: u64,
        index_step: u64,
        offset_step: u64,
        repeated: &'static [BatRun],
        tail: &'static [BatRun],
    }

    const PADDING: BatRun = BatRun {
        start: 0,
        count: 0,
        state: 0,
        offset: 0,
        stride: 0,
    };

    /// Seven pin cases, every value the same on all 80 pinned qemu
    /// builds, and two geometries too large to pin that check the
    /// layout's arithmetic where the BAT region grows past 1 MiB.
    const PINNED_FIXED: &[PinnedFixedBat] = &[
        PinnedFixedBat {
            // 17 MiB ends 1 MiB into its third 8 MiB block, and the
            // third entry still names the whole block.
            case: "vhdx-fixed-17M-bsz-off",
            virtual_size: 17825792,
            block_size: 0,
            chunk_ratio: 512,
            bat_entries: 3,
            bat_region_len: 1048576,
            fixed_data_start: 8388608,
            file_length: 26214400,
            state: FixedBlockState::FullyPresent,
            repeat: 0,
            index_step: 0,
            offset_step: 0,
            repeated: &[],
            tail: &[
                BatRun {
                    start: 0,
                    count: 3,
                    state: 6,
                    offset: 8388608,
                    stride: 8388608,
                },
                BatRun {
                    start: 3,
                    count: 131069,
                    ..PADDING
                },
            ],
        },
        PinnedFixedBat {
            case: "vhdx-fixed-17M",
            virtual_size: 17825792,
            block_size: 0,
            chunk_ratio: 512,
            bat_entries: 3,
            bat_region_len: 1048576,
            fixed_data_start: 8388608,
            file_length: 26214400,
            state: FixedBlockState::Zero,
            repeat: 0,
            index_step: 0,
            offset_step: 0,
            repeated: &[],
            tail: &[
                BatRun {
                    start: 0,
                    count: 3,
                    state: 2,
                    offset: 0,
                    stride: 0,
                },
                BatRun {
                    start: 3,
                    count: 131069,
                    ..PADDING
                },
            ],
        },
        PinnedFixedBat {
            case: "vhdx-fixed-64M",
            virtual_size: 67108864,
            block_size: 0,
            chunk_ratio: 512,
            bat_entries: 8,
            bat_region_len: 1048576,
            fixed_data_start: 8388608,
            file_length: 75497472,
            state: FixedBlockState::Zero,
            repeat: 0,
            index_step: 0,
            offset_step: 0,
            repeated: &[],
            tail: &[
                BatRun {
                    start: 0,
                    count: 8,
                    state: 2,
                    offset: 0,
                    stride: 0,
                },
                BatRun {
                    start: 8,
                    count: 131064,
                    ..PADDING
                },
            ],
        },
        PinnedFixedBat {
            case: "vhdx-fixed-64M-block-1M-bsz-off",
            virtual_size: 67108864,
            block_size: 1048576,
            chunk_ratio: 4096,
            bat_entries: 64,
            bat_region_len: 1048576,
            fixed_data_start: 8388608,
            file_length: 75497472,
            state: FixedBlockState::FullyPresent,
            repeat: 0,
            index_step: 0,
            offset_step: 0,
            repeated: &[],
            tail: &[
                BatRun {
                    start: 0,
                    count: 64,
                    state: 6,
                    offset: 8388608,
                    stride: 1048576,
                },
                BatRun {
                    start: 64,
                    count: 131008,
                    ..PADDING
                },
            ],
        },
        PinnedFixedBat {
            // 131041 blocks of 1 MiB: 31 full groups of 4096 payload
            // entries, each followed by a sector bitmap slot, then the
            // 4065 entries of the last group, which fill the region's
            // last entry exactly. No padding.
            case: "vhdx-fixed-131041M-block-1M-bsz-off",
            virtual_size: 137406447616,
            block_size: 1048576,
            chunk_ratio: 4096,
            bat_entries: 131072,
            bat_region_len: 1048576,
            fixed_data_start: 8388608,
            file_length: 137414836224,
            state: FixedBlockState::FullyPresent,
            repeat: 31,
            index_step: 4097,
            offset_step: 4294967296,
            repeated: &[
                BatRun {
                    start: 0,
                    count: 4096,
                    state: 6,
                    offset: 8388608,
                    stride: 1048576,
                },
                BatRun {
                    start: 4096,
                    count: 1,
                    ..PADDING
                },
            ],
            tail: &[BatRun {
                start: 127007,
                count: 4065,
                state: 6,
                offset: 133152374784,
                stride: 1048576,
            }],
        },
        PinnedFixedBat {
            // Not a pin case: too large for the pin harness. 2 TiB at
            // 1 MiB blocks is 2097152 payload blocks and 511 sector
            // bitmap slots, 16781304 bytes of BAT in a 17 MiB region,
            // so the data starts at 2 + 17 + 5 = 24 MiB (measured with
            // qemu-img 10.0.13). The run structure is derived from
            // those counts, not measured.
            case: "2T at 1M blocks",
            virtual_size: 2199023255552,
            block_size: 1048576,
            chunk_ratio: 4096,
            bat_entries: 2097663,
            bat_region_len: 17825792,
            fixed_data_start: 25165824,
            file_length: 2199048421376,
            state: FixedBlockState::FullyPresent,
            repeat: 511,
            index_step: 4097,
            offset_step: 4294967296,
            repeated: &[
                BatRun {
                    start: 0,
                    count: 4096,
                    state: 6,
                    offset: 25165824,
                    stride: 1048576,
                },
                BatRun {
                    start: 4096,
                    count: 1,
                    ..PADDING
                },
            ],
            tail: &[
                BatRun {
                    start: 2093567,
                    count: 4096,
                    state: 6,
                    offset: 2194753454080,
                    stride: 1048576,
                },
                BatRun {
                    start: 2097663,
                    count: 130561,
                    ..PADDING
                },
            ],
        },
        PinnedFixedBat {
            // Not a pin case, and not measured: the ceiling, computed.
            // 64 TiB at 1 MiB blocks is 67108864 payload blocks, 16384
            // whole groups of 4096 with 16383 slots between them, so
            // 67125247 entries, 537001976 bytes of BAT in a 513 MiB
            // region, and the data starts at 2 + 513 + 5 = 520 MiB.
            case: "64T at 1M blocks",
            virtual_size: 70368744177664,
            block_size: 1048576,
            chunk_ratio: 4096,
            bat_entries: 67125247,
            bat_region_len: 537919488,
            fixed_data_start: 545259520,
            file_length: 70369289437184,
            state: FixedBlockState::FullyPresent,
            repeat: 16383,
            index_step: 4097,
            offset_step: 4294967296,
            repeated: &[
                BatRun {
                    start: 0,
                    count: 4096,
                    state: 6,
                    offset: 545259520,
                    stride: 1048576,
                },
                BatRun {
                    start: 4096,
                    count: 1,
                    ..PADDING
                },
            ],
            tail: &[
                BatRun {
                    start: 67121151,
                    count: 4096,
                    state: 6,
                    offset: 70364994469888,
                    stride: 1048576,
                },
                BatRun {
                    start: 67125247,
                    count: 114689,
                    ..PADDING
                },
            ],
        },
    ];

    /// Expand a pin's run description into one run per entry range, in
    /// index order, covering the whole region with no gap.
    fn expand_runs(pin: &PinnedFixedBat) -> std::vec::Vec<BatRun> {
        let mut runs = std::vec::Vec::new();
        for r in 0..pin.repeat {
            for run in pin.repeated {
                runs.push(BatRun {
                    start: run.start + r * pin.index_step,
                    count: run.count,
                    state: run.state,
                    offset: if run.state == 0 {
                        0
                    } else {
                        run.offset + r * pin.offset_step
                    },
                    stride: run.stride,
                });
            }
        }
        for run in pin.tail {
            runs.push(BatRun {
                start: run.start,
                count: run.count,
                state: run.state,
                offset: run.offset,
                stride: run.stride,
            });
        }
        let mut next = 0;
        for run in &runs {
            assert_eq!(run.start, next, "{}: run gap at {next}", pin.case);
            next += run.count;
        }
        assert_eq!(
            next,
            u64::from(pin.bat_region_len) / 8,
            "{}: runs do not cover the region",
            pin.case
        );
        runs
    }

    fn pinned_layout(pin: &PinnedFixedBat) -> VhdxLayout {
        let l = layout(pin.virtual_size, pin.block_size, false)
            .unwrap_or_else(|e| panic!("{}: {e:?}", pin.case));
        let case = pin.case;
        assert_eq!(l.virtual_size, pin.virtual_size, "{case}: virtual size");
        assert_eq!(l.chunk_ratio, pin.chunk_ratio, "{case}: chunk ratio");
        assert_eq!(l.bat_entries, pin.bat_entries, "{case}: BAT entries");
        assert_eq!(l.bat_region_len, pin.bat_region_len, "{case}: BAT region");
        assert_eq!(
            l.fixed_data_start, pin.fixed_data_start,
            "{case}: data start"
        );
        assert_eq!(l.fixed_file_length, pin.file_length, "{case}: file length");
        l
    }

    /// Fill the whole BAT region through `buf_len`-byte buffers and
    /// hand each entry to `check` with its index.
    fn stream_bat(
        l: &VhdxLayout,
        state: FixedBlockState,
        buf_len: usize,
        mut check: impl FnMut(u64, u64),
    ) {
        let capacity = u64::from(l.bat_region_len) / 8;
        let mut buf = std::vec![0u8; buf_len];
        let per_buffer = buf_len as u64 / 8;
        let mut first = 0;
        while first < capacity {
            let n = per_buffer.min(capacity - first);
            let out = &mut buf[..n as usize * 8];
            fill_fixed_bat(l, state, first, out).unwrap();
            for (i, slot) in out.chunks_exact(8).enumerate() {
                check(first + i as u64, le_u64(slot, 0));
            }
            first += n;
        }
    }

    #[test]
    fn fill_fixed_bat_matches_qemu_pins() {
        for pin in PINNED_FIXED {
            let case = pin.case;
            let l = pinned_layout(pin);
            let runs = expand_runs(pin);
            let mut cursor = 0;
            let mut last_offset = None;
            stream_bat(&l, pin.state, 65536, |index, entry| {
                while index >= runs[cursor].start + runs[cursor].count {
                    cursor += 1;
                }
                let run = &runs[cursor];
                let expected_offset = run.offset + (index - run.start) * run.stride;
                let expected = build_bat_entry(run.state, expected_offset);
                assert_eq!(entry, expected, "{case}: entry {index}");
                if run.state == 6 {
                    last_offset = Some(expected_offset);
                }
            });
            assert_eq!(cursor, runs.len() - 1, "{case}: every run was visited");
            // The file ends inside, or exactly at the end of, the last
            // block a FULLY_PRESENT entry names.
            if let Some(last) = last_offset {
                assert!(l.fixed_file_length > last, "{case}");
                assert!(
                    l.fixed_file_length <= last + u64::from(l.block_size),
                    "{case}"
                );
            }
        }
    }

    #[test]
    fn fill_fixed_bat_is_the_same_through_any_buffer_size() {
        // The whole region in one call, through 512-byte buffers, and
        // through 64 KiB buffers must agree byte for byte; an
        // off-by-one at a buffer edge shows here and nowhere else.
        for case in [
            "vhdx-fixed-17M-bsz-off",
            "vhdx-fixed-131041M-block-1M-bsz-off",
        ] {
            let pin = PINNED_FIXED.iter().find(|p| p.case == case).unwrap();
            let l = pinned_layout(pin);
            let capacity = (u64::from(l.bat_region_len) / 8) as usize;
            let mut whole = std::vec![0u8; capacity * 8];
            fill_fixed_bat(&l, pin.state, 0, &mut whole).unwrap();
            for buf_len in [512, 65536] {
                let mut streamed = std::vec![0u8; capacity * 8];
                stream_bat(&l, pin.state, buf_len, |index, entry| {
                    streamed[index as usize * 8..index as usize * 8 + 8]
                        .copy_from_slice(&entry.to_le_bytes());
                });
                assert!(streamed == whole, "{case}: {buf_len}-byte buffers");
            }
        }
    }

    /// 40 blocks of 256 MiB: the smallest chunk ratio `layout` can
    /// produce, 16, so a whole region holds every kind of index.
    fn small_chunk_ratio_layout() -> VhdxLayout {
        let l = layout(40 * 256 * MIB, 256 * 1024 * 1024, false).unwrap();
        assert_eq!(l.chunk_ratio, 16);
        assert_eq!(l.payload_blocks, 40);
        // 40 payload entries and the two slots after blocks 15 and 31.
        assert_eq!(l.bat_entries, 42);
        l
    }

    #[test]
    fn fill_fixed_bat_partitions_every_index_like_qemus_forward_map() {
        let l = small_chunk_ratio_layout();
        let capacity = (u64::from(l.bat_region_len) / 8) as usize;
        for state in [FixedBlockState::FullyPresent, FixedBlockState::Zero] {
            let mut region = std::vec![0u8; capacity * 8];
            fill_fixed_bat(&l, state, 0, &mut region).unwrap();
            let entry = |j: usize| le_u64(&region, j * 8);

            // qemu's forward map: payload block p sits at p + p / 16
            // (vhdx_block_translate). Every payload block has its own
            // entry, with the offset qemu's fixed writer gives it.
            let mut is_payload = std::vec![false; capacity];
            for p in 0..40u64 {
                let j = p + p / 16;
                assert!(!is_payload[j as usize], "block {p} collides");
                is_payload[j as usize] = true;
                let expected = match state {
                    // A ZERO entry names no offset, whatever block it is.
                    FixedBlockState::Zero => build_bat_entry(PAYLOAD_BLOCK_ZERO, 0),
                    FixedBlockState::FullyPresent => build_bat_entry(
                        PAYLOAD_BLOCK_FULLY_PRESENT,
                        l.fixed_data_start + p * 256 * MIB,
                    ),
                };
                assert_eq!(entry(j as usize), expected, "{state:?}: block {p} at {j}");
            }
            // Everything else below the entry count is a sector bitmap
            // slot, which is the last index of a group of 17, and is 0.
            let mut slots = 0;
            for j in 0..42 {
                if !is_payload[j] {
                    assert_eq!((j + 1) % 17, 0, "{j} is not a slot");
                    assert_eq!(entry(j), 0, "slot {j}");
                    slots += 1;
                }
            }
            assert_eq!(slots, 2);
            // Everything from the entry count to the region's capacity
            // is padding, 0.
            for j in 42..capacity {
                assert_eq!(entry(j), 0, "padding {j}");
            }
            // And nothing at or past the capacity can be asked for.
            let mut one = [0u8; 8];
            assert_eq!(
                fill_fixed_bat(&l, state, capacity as u64, &mut one),
                Err(BatFillError::PastRegion)
            );
        }
    }

    #[test]
    fn fill_fixed_bat_starting_mid_chunk_crosses_a_sector_bitmap_slot() {
        let l = small_chunk_ratio_layout();
        let capacity = (u64::from(l.bat_region_len) / 8) as usize;
        let mut whole = std::vec![0u8; capacity * 8];
        fill_fixed_bat(&l, FixedBlockState::FullyPresent, 0, &mut whole).unwrap();
        // Windows that begin part way through a group and run over the
        // slot at 16 or 33, over the entry count at 42, or up to the
        // capacity, must equal the same slice of a whole-region fill.
        let windows = [
            (15u64, 4usize),
            (16, 1),
            (16, 2),
            (17, 1),
            (30, 9),
            (33, 1),
            (40, 5),
            (41, 1),
            (42, 3),
            (capacity as u64 - 2, 2),
        ];
        for (first, count) in windows {
            let mut part = std::vec![0xa5u8; count * 8];
            fill_fixed_bat(&l, FixedBlockState::FullyPresent, first, &mut part).unwrap();
            let lo = first as usize * 8;
            assert!(part == whole[lo..lo + count * 8], "window {first}+{count}");
        }
        // The window over 15..19 holds block 15, the slot, then blocks
        // 16 and 17, so the offsets step by one block across the slot.
        let mut part = [0u8; 32];
        fill_fixed_bat(&l, FixedBlockState::FullyPresent, 15, &mut part).unwrap();
        let bs = 256 * MIB;
        assert_eq!(le_u64(&part, 0), (l.fixed_data_start + 15 * bs) | 6);
        assert_eq!(le_u64(&part, 8), 0);
        assert_eq!(le_u64(&part, 16), (l.fixed_data_start + 16 * bs) | 6);
        assert_eq!(le_u64(&part, 24), (l.fixed_data_start + 17 * bs) | 6);
    }

    #[test]
    fn fill_fixed_bat_partial_last_block_entry_names_the_whole_block() {
        // vhdx-fixed-17M-bsz-off: 17 MiB is two whole 8 MiB blocks and
        // 1 MiB of a third. qemu's third entry is FULLY_PRESENT at
        // 8388608 + 2 * 8388608, a whole block past the second, and the
        // file is truncated to 26214400, 1 MiB into that block.
        let l = layout(17825792, 0, false).unwrap();
        assert_eq!(l.bat_entries, 3);
        let mut bat = [0u8; 32];
        fill_fixed_bat(&l, FixedBlockState::FullyPresent, 0, &mut bat).unwrap();
        assert_eq!(le_u64(&bat, 0), 8388608 | 6);
        assert_eq!(le_u64(&bat, 8), 16777216 | 6);
        assert_eq!(le_u64(&bat, 16), 25165824 | 6);
        assert_eq!(le_u64(&bat, 24), 0);
        assert_eq!(l.fixed_file_length, 26214400);
        assert_eq!(l.fixed_file_length - 25165824, MIB);
        // vhdx-fixed-17M: the same geometry at the default
        // block_state_zero, every entry ZERO with no offset, and the
        // same file length.
        let mut bat = [0u8; 32];
        fill_fixed_bat(&l, FixedBlockState::Zero, 0, &mut bat).unwrap();
        assert_eq!(le_u64(&bat, 0), 2);
        assert_eq!(le_u64(&bat, 8), 2);
        assert_eq!(le_u64(&bat, 16), 2);
        assert_eq!(le_u64(&bat, 24), 0);
    }

    #[test]
    fn fill_fixed_bat_errors_leave_the_buffer_untouched() {
        let l = small_chunk_ratio_layout();
        let capacity = u64::from(l.bat_region_len) / 8;
        let state = FixedBlockState::FullyPresent;

        let mut buf = [0xa5u8; 24];
        assert_eq!(
            fill_fixed_bat(&l, state, 0, &mut buf[..12]),
            Err(BatFillError::UnalignedBuffer)
        );
        assert_eq!(
            fill_fixed_bat(&l, state, 0, &mut buf[..1]),
            Err(BatFillError::UnalignedBuffer)
        );
        assert_eq!(buf, [0xa5u8; 24]);

        // The last entry fits; one more does not, from either end.
        assert_eq!(fill_fixed_bat(&l, state, capacity - 3, &mut buf), Ok(()));
        let mut buf = [0xa5u8; 24];
        assert_eq!(
            fill_fixed_bat(&l, state, capacity - 2, &mut buf),
            Err(BatFillError::PastRegion)
        );
        assert_eq!(
            fill_fixed_bat(&l, state, capacity, &mut buf[..8]),
            Err(BatFillError::PastRegion)
        );
        assert_eq!(
            fill_fixed_bat(&l, state, u64::MAX, &mut buf[..8]),
            Err(BatFillError::Overflow)
        );
        assert_eq!(buf, [0xa5u8; 24]);

        // An empty buffer asks for nothing and gets nothing, even at
        // the capacity; past it there is no index to name.
        assert_eq!(fill_fixed_bat(&l, state, capacity, &mut buf[..0]), Ok(()));
        assert_eq!(
            fill_fixed_bat(&l, state, capacity + 1, &mut buf[..0]),
            Err(BatFillError::PastRegion)
        );

        // A layout that `layout` never produces: no group size.
        let degenerate = VhdxLayout {
            chunk_ratio: 0,
            ..l
        };
        assert_eq!(
            fill_fixed_bat(&degenerate, state, 0, &mut buf),
            Err(BatFillError::DegenerateChunkRatio)
        );
        // Nor one whose offsets cannot be represented.
        let huge = VhdxLayout {
            fixed_data_start: u64::MAX - MIB,
            ..l
        };
        assert_eq!(
            fill_fixed_bat(&huge, state, 0, &mut buf),
            Err(BatFillError::Overflow)
        );
        assert_eq!(buf, [0xa5u8; 24]);
    }

    #[test]
    fn layout_fixed_data_start_is_4_mib_past_data_start_at_every_pin() {
        // The two data starts are defined independently (one from the
        // metadata region's end, one from the BAT region's end plus
        // qemu's 5 MiB), and at every geometry they must differ by
        // exactly the 4 MiB qemu leaves "for future expansion".
        let mut geometries = std::vec::Vec::new();
        for pin in PINNED_DEFAULT {
            geometries.push((pin.case, pin.virtual_size, 0u32));
        }
        geometries.push(("vhdx-dynamic-131041M-block-1M", 137406447616, 1024 * 1024));
        for pin in PINNED_FIXED {
            geometries.push((pin.case, pin.virtual_size, pin.block_size));
        }
        geometries.push(("zero", 0, 0));
        for (case, size, bs) in geometries {
            for has_parent in [false, true] {
                let l = layout(size, bs, has_parent).unwrap();
                assert_eq!(l.fixed_data_start - l.data_start, 4 * MIB, "{case}");
                assert_eq!(
                    l.fixed_data_start,
                    l.bat_offset + u64::from(l.bat_region_len) + 5 * MIB,
                    "{case}"
                );
                assert_eq!(
                    l.fixed_file_length,
                    l.fixed_data_start + l.virtual_size,
                    "{case}"
                );
                assert_eq!(l.fixed_data_start % MIB, 0, "{case}");
            }
        }
        // And the one every small pin case shares: a 1 MiB BAT region at
        // 2 MiB puts the first FULLY_PRESENT entry at 8 MiB.
        assert_eq!(
            layout(64 * MIB, 0, false).unwrap().fixed_data_start,
            8388608
        );
    }

    #[test]
    fn header_builder_places_the_log_where_layout_does() {
        let mut buf = [0u8; HEADER_SIZE];
        build_header(&mut buf, 1);
        let hdr = VhdxHeader::parse(&buf).unwrap();
        let l = layout(64 * MIB, 0, false).unwrap();
        assert_eq!(hdr.log_offset, l.log_offset);
        assert_eq!(hdr.log_length, l.log_length);
        assert_eq!(hdr.log_offset, 1048576);
        assert_eq!(hdr.log_length, 1048576);
    }

    // ====================================================================
    // Output builder tests
    // ====================================================================

    #[test]
    fn file_identifier_signature() {
        let mut buf = [0u8; 512];
        build_file_identifier(&mut buf);
        let sig = le_u64(&buf, 0);
        assert_eq!(sig, FILE_IDENTIFIER_SIGNATURE);
        // Check creator "instar" in UTF-16LE (6 chars, each followed
        // by a zero byte)
        let creator = b"instar";
        for (i, &ch) in creator.iter().enumerate() {
            assert_eq!(buf[8 + i * 2], ch);
            assert_eq!(buf[8 + i * 2 + 1], 0);
        }
    }

    #[test]
    fn header_builder_crc_valid() {
        let mut buf = [0u8; HEADER_SIZE];
        build_header(&mut buf, 1);
        // The built header should parse successfully (CRC validates)
        let hdr = VhdxHeader::parse(&buf).unwrap();
        assert_eq!(hdr.sequence_number, 1);
    }

    #[test]
    fn header_builder_data_write_guid_matches_written_bytes() {
        let mut buf = [0u8; HEADER_SIZE];
        build_header(&mut buf, 7);
        let hdr = VhdxHeader::parse(&buf).unwrap();
        let mut expected = [0u8; 16];
        expected.copy_from_slice(
            &buf[HEADER_DATA_WRITE_GUID_OFFSET..HEADER_DATA_WRITE_GUID_OFFSET + 16],
        );
        assert_eq!(hdr.data_write_guid, expected);
    }

    #[test]
    fn region_table_builder() {
        let mut buf = [0u8; 65536];
        build_region_table(&mut buf, 0x200000, 0x100000, 0x300000, 0x100000);

        // Should parse back
        let sig = le_u32(&buf, 0);
        assert_eq!(sig, REGION_TABLE_SIGNATURE);

        let entry_count = le_u32(&buf, REGION_TABLE_ENTRY_COUNT_OFFSET);
        assert_eq!(entry_count, 2);

        // Verify CRC
        let stored_crc = le_u32(&buf, REGION_TABLE_CHECKSUM_OFFSET);
        let computed_crc = compute_crc32c(&buf, REGION_TABLE_CHECKSUM_OFFSET);
        assert_eq!(stored_crc, computed_crc);

        // Each entry as qemu-img writes it for `vhdx-dynamic-64M-bsz-off`
        // in tests/golden/qemu-create-pins.json, Required clear on both:
        // BAT at 2 MiB, metadata at 3 MiB, 1 MiB each, in that order.
        let ([bat, metadata], _) = parse_region_table(&buf).expect("table should parse");
        assert_eq!(
            (bat.guid, bat.file_offset, bat.length, bat.required),
            (BAT_REGION_GUID, 0x200000, 0x100000, 0)
        );
        assert_eq!(
            (
                metadata.guid,
                metadata.file_offset,
                metadata.length,
                metadata.required
            ),
            (METADATA_REGION_GUID, 0x300000, 0x100000, 0)
        );
        let e = REGION_TABLE_HEADER_SIZE;
        assert_eq!(&buf[e..e + 16], &BAT_REGION_GUID);
        assert_eq!(le_u32(&buf, e + 28), 0, "BAT entry Required");
        let e = REGION_TABLE_HEADER_SIZE + REGION_TABLE_ENTRY_SIZE;
        assert_eq!(&buf[e..e + 16], &METADATA_REGION_GUID);
        assert_eq!(le_u32(&buf, e + 28), 0, "metadata entry Required");
    }

    #[test]
    fn required_is_written_clear_over_a_reused_buffer() {
        // The doc asks for a pre-zeroed buffer, but the flag is written,
        // not left to the zeroing: a caller reusing a buffer that held
        // an older table gets qemu's value all the same.
        let mut buf = [0xffu8; 65536];
        build_region_table(&mut buf, 0x200000, 0x100000, 0x300000, 0x100000);
        assert_eq!(le_u32(&buf, REGION_TABLE_HEADER_SIZE + 28), 0);
        assert_eq!(
            le_u32(
                &buf,
                REGION_TABLE_HEADER_SIZE + REGION_TABLE_ENTRY_SIZE + 28
            ),
            0
        );
    }

    // ====================================================================
    // count_allocated_in_bat tests
    // ====================================================================

    /// Build an 8-byte LE BAT entry with the given state and a deterministic
    /// nonzero offset (so we can detect accidental state/offset confusion).
    fn make_bat_entry(state: u64, offset_mb: u64) -> [u8; 8] {
        let entry = (state & BAT_ENTRY_STATE_MASK) | ((offset_mb << 20) & BAT_ENTRY_OFFSET_MASK);
        entry.to_le_bytes()
    }

    #[test]
    fn count_allocated_in_bat_empty() {
        assert_eq!(count_allocated_in_bat(&[], 128, 0), 0);
    }

    #[test]
    fn count_allocated_in_bat_single_fully_present() {
        let buf = make_bat_entry(PAYLOAD_BLOCK_FULLY_PRESENT, 4);
        assert_eq!(count_allocated_in_bat(&buf, 128, 1), 1);
    }

    #[test]
    fn count_allocated_in_bat_total_zero_caps_count() {
        // One fully-present entry but the caller says zero payload blocks;
        // the cap clips the count to zero.
        let buf = make_bat_entry(PAYLOAD_BLOCK_FULLY_PRESENT, 4);
        assert_eq!(count_allocated_in_bat(&buf, 128, 0), 0);
    }

    /// Write an 8-byte LE BAT entry into `buf` at position `i * 8`.
    fn put_bat_entry(buf: &mut [u8], i: usize, state: u64, offset_mb: u64) {
        let bytes = make_bat_entry(state, offset_mb);
        buf[i * 8..i * 8 + 8].copy_from_slice(&bytes);
    }

    #[test]
    fn count_allocated_in_bat_group_with_bitmap_skipped() {
        // chunk_ratio=8: layout is 8 payload entries then 1 bitmap.
        // All 8 payload entries are FULLY_PRESENT. The bitmap entry
        // (deliberately set to FULLY_PRESENT to verify it is skipped
        // by position, not by state) must not be counted.
        let mut buf = [0u8; 9 * 8];
        for i in 0..8 {
            put_bat_entry(&mut buf, i, PAYLOAD_BLOCK_FULLY_PRESENT, (i + 1) as u64);
        }
        put_bat_entry(&mut buf, 8, PAYLOAD_BLOCK_FULLY_PRESENT, 99);
        assert_eq!(count_allocated_in_bat(&buf, 8, 8), 8);
    }

    #[test]
    fn count_allocated_in_bat_mixed_states() {
        // chunk_ratio=8: 3 FULLY_PRESENT + 1 PARTIALLY_PRESENT + 2 ZERO
        // + 1 NOT_PRESENT + 1 UNDEFINED, then a bitmap entry.
        let mut buf = [0u8; 9 * 8];
        put_bat_entry(&mut buf, 0, PAYLOAD_BLOCK_FULLY_PRESENT, 1);
        put_bat_entry(&mut buf, 1, PAYLOAD_BLOCK_FULLY_PRESENT, 2);
        put_bat_entry(&mut buf, 2, PAYLOAD_BLOCK_FULLY_PRESENT, 3);
        put_bat_entry(&mut buf, 3, PAYLOAD_BLOCK_PARTIALLY_PRESENT, 4);
        put_bat_entry(&mut buf, 4, PAYLOAD_BLOCK_ZERO, 0);
        put_bat_entry(&mut buf, 5, PAYLOAD_BLOCK_ZERO, 0);
        put_bat_entry(&mut buf, 6, PAYLOAD_BLOCK_NOT_PRESENT, 0);
        put_bat_entry(&mut buf, 7, PAYLOAD_BLOCK_UNDEFINED, 0);
        // Bitmap entry slot (the 9th, slot_in_group == chunk_ratio).
        put_bat_entry(&mut buf, 8, PAYLOAD_BLOCK_FULLY_PRESENT, 99);
        // 3 FULLY_PRESENT + 1 PARTIALLY_PRESENT = 4
        assert_eq!(count_allocated_in_bat(&buf, 8, 8), 4);
    }

    #[test]
    fn count_allocated_in_bat_chunk_ratio_zero_returns_zero() {
        let buf = make_bat_entry(PAYLOAD_BLOCK_FULLY_PRESENT, 1);
        // Bogus input — must not panic, must not divide by zero.
        assert_eq!(count_allocated_in_bat(&buf, 0, 1), 0);
        assert_eq!(count_allocated_in_bat(&[], 0, 0), 0);
    }

    #[test]
    fn count_allocated_in_bat_total_payload_blocks_clips() {
        // 10 payload entries all FULLY_PRESENT, chunk_ratio large enough
        // that no bitmap entry is interleaved within the first 10 slots.
        // Pass total_payload_blocks=5 → expect exactly 5.
        let mut buf = [0u8; 10 * 8];
        for i in 0..10 {
            put_bat_entry(&mut buf, i, PAYLOAD_BLOCK_FULLY_PRESENT, (i + 1) as u64);
        }
        assert_eq!(count_allocated_in_bat(&buf, 128, 5), 5);
    }

    #[test]
    fn count_allocated_in_bat_trailing_partial_entry_ignored() {
        // One complete FULLY_PRESENT entry, then 7 trailing bytes that
        // cannot form a u64. chunks_exact(8) drops the tail.
        let mut buf = [0u8; 8 + 7];
        let entry = make_bat_entry(PAYLOAD_BLOCK_FULLY_PRESENT, 1);
        buf[..8].copy_from_slice(&entry);
        for b in &mut buf[8..] {
            *b = 0xFF;
        }
        assert_eq!(count_allocated_in_bat(&buf, 128, 1), 1);
    }

    #[test]
    fn count_allocated_in_bat_partially_present_counts_as_one() {
        // Pin the documented overcount semantics: PARTIALLY_PRESENT
        // counts as one full block (not as a fraction of one).
        let buf = make_bat_entry(PAYLOAD_BLOCK_PARTIALLY_PRESENT, 7);
        assert_eq!(count_allocated_in_bat(&buf, 128, 1), 1);
    }

    #[test]
    fn count_allocated_in_bat_unmapped_and_reserved_states_do_not_count() {
        // UNMAPPED (3) and reserved states (4, 5) all count as 0 bytes.
        let mut buf = [0u8; 3 * 8];
        put_bat_entry(&mut buf, 0, PAYLOAD_BLOCK_UNMAPPED, 0);
        put_bat_entry(&mut buf, 1, 4, 0);
        put_bat_entry(&mut buf, 2, 5, 0);
        assert_eq!(count_allocated_in_bat(&buf, 128, 3), 0);
    }

    #[test]
    fn count_allocated_in_bat_two_full_groups() {
        // chunk_ratio=2: two groups of 2 payload + 1 bitmap = 6 entries.
        // Group 0 payload[0] = FULLY, payload[1] = ZERO, bitmap = whatever.
        // Group 1 payload[0] = FULLY, payload[1] = FULLY, bitmap = whatever.
        let mut buf = [0u8; 6 * 8];
        put_bat_entry(&mut buf, 0, PAYLOAD_BLOCK_FULLY_PRESENT, 1);
        put_bat_entry(&mut buf, 1, PAYLOAD_BLOCK_ZERO, 0);
        // Slot 2 is the bitmap (group 0, slot_in_group == chunk_ratio).
        put_bat_entry(&mut buf, 2, PAYLOAD_BLOCK_FULLY_PRESENT, 99);
        put_bat_entry(&mut buf, 3, PAYLOAD_BLOCK_FULLY_PRESENT, 2);
        put_bat_entry(&mut buf, 4, PAYLOAD_BLOCK_FULLY_PRESENT, 3);
        // Slot 5 is the second-group bitmap.
        put_bat_entry(&mut buf, 5, PAYLOAD_BLOCK_FULLY_PRESENT, 99);
        // Three FULLY_PRESENT payloads at positions 0, 3, 4. The two
        // bitmap-slot entries are skipped despite their state.
        let count = count_allocated_in_bat(&buf, 2, 4);
        assert_eq!(count, 3);
    }

    #[test]
    fn count_allocated_in_bat_chunk_incremental_matches_whole() {
        // Build a BAT spanning multiple "sector"-sized chunks and check
        // that incremental processing yields the same answer as a
        // whole-buffer call. chunk_ratio=4 → group of 5. Build 3 groups
        // (15 entries, 120 bytes).
        let mut buf = [0u8; 15 * 8];
        for group in 0..3 {
            for p in 0..4 {
                // Alternate FULLY_PRESENT and ZERO.
                let state = if (group + p) % 2 == 0 {
                    PAYLOAD_BLOCK_FULLY_PRESENT
                } else {
                    PAYLOAD_BLOCK_ZERO
                };
                put_bat_entry(&mut buf, group * 5 + p, state, (group * 4 + p + 1) as u64);
            }
            // Bitmap entry.
            put_bat_entry(&mut buf, group * 5 + 4, PAYLOAD_BLOCK_FULLY_PRESENT, 99);
        }
        let chunk_ratio = 4u32;
        let total_payload_blocks = 12u32;
        let whole = count_allocated_in_bat(&buf, chunk_ratio, total_payload_blocks);

        // Now process incrementally, splitting at an 8-byte boundary
        // mid-group (5 entries / 40 bytes — past one bitmap slot).
        let split = 5 * 8;
        let (count_a, payload_seen_a) =
            count_allocated_in_bat_chunk(&buf[..split], chunk_ratio, total_payload_blocks, 0, 0);
        let (count_b, _) = count_allocated_in_bat_chunk(
            &buf[split..],
            chunk_ratio,
            total_payload_blocks,
            (split / 8) as u64,
            payload_seen_a,
        );
        assert_eq!(count_a + count_b, whole);
    }

    #[test]
    fn metadata_builder() {
        let mut buf = [0u8; 0x10000 + 64];
        let written = build_metadata(
            &mut buf,
            BLOCK_32_MIB,
            1024 * 1024 * 1024,
            512,
            4096,
            false,
            false,
        );
        assert_eq!(written, 0x10028);
        assert_eq!(written, PARENT_LOCATOR_ITEM_OFFSET as usize);

        // Check signature
        let sig = le_u64(&buf, 0);
        assert_eq!(sig, METADATA_TABLE_SIGNATURE);

        // Check entry count
        let entry_count = le_u16(&buf, 10);
        assert_eq!(entry_count, 5);

        // Check block size at items area
        let bs = le_u32(&buf, 0x10000);
        assert_eq!(bs, BLOCK_32_MIB);

        // Check virtual disk size
        let vs = le_u64(&buf, 0x10000 + 8);
        assert_eq!(vs, 1024 * 1024 * 1024);

        // The sector sizes sit after the 16-byte Page 83 Data.
        assert_eq!(le_u32(&buf, 0x10020), 512);
        assert_eq!(le_u32(&buf, 0x10024), 4096);
    }

    /// The metadata table qemu-img writes, entry by entry, as every
    /// pinned build records it for `vhdx-dynamic-64M-bsz-off` (and every
    /// other create case) in tests/golden/qemu-create-pins.json:
    /// (item GUID, offset, length, flags), in table order.
    const QEMU_METADATA_TABLE: [([u8; 16], u32, u32, u32); 5] = [
        (FILE_PARAMETERS_GUID, 65536, 8, 4),
        (VIRTUAL_DISK_SIZE_GUID, 65544, 8, 6),
        (PAGE_83_DATA_GUID, 65552, 16, 6),
        (LOGICAL_SECTOR_SIZE_GUID, 65568, 4, 6),
        (PHYSICAL_SECTOR_SIZE_GUID, 65572, 4, 6),
    ];

    #[test]
    fn metadata_builder_writes_qemus_table() {
        let mut region = std::vec![0u8; 0x11000];
        build_metadata(
            &mut region,
            8 * 1024 * 1024,
            64 * 1024 * 1024,
            LOGICAL_SECTOR_SIZE,
            PHYSICAL_SECTOR_SIZE,
            false,
            false,
        );
        assert_eq!(
            le_u16(&region, METADATA_TABLE_ENTRY_COUNT_OFFSET) as usize,
            QEMU_METADATA_TABLE.len()
        );
        for (i, (guid, offset, length, flags)) in QEMU_METADATA_TABLE.iter().enumerate() {
            let e = METADATA_TABLE_HEADER_SIZE + i * METADATA_TABLE_ENTRY_SIZE;
            assert_eq!(&region[e..e + 16], guid, "entry {i} item");
            assert_eq!(le_u32(&region, e + 16), *offset, "entry {i} offset");
            assert_eq!(le_u32(&region, e + 20), *length, "entry {i} length");
            assert_eq!(le_u32(&region, e + 24), *flags, "entry {i} flags");
            assert_eq!(le_u32(&region, e + 28), 0, "entry {i} reserved");
        }
        // Nothing past the fifth entry.
        let e = METADATA_TABLE_HEADER_SIZE + 5 * METADATA_TABLE_ENTRY_SIZE;
        assert!(region[e..METADATA_ITEMS_MIN_OFFSET as usize]
            .iter()
            .all(|&b| b == 0));

        // And the item data sits where the table says it does.
        let items = parse_metadata_region(&region).expect("region should parse");
        assert_eq!(items.block_size, 8 * 1024 * 1024);
        assert_eq!(items.virtual_disk_size, 64 * 1024 * 1024);
        assert_eq!(items.virtual_disk_size_offset, 65544);
        assert_eq!(items.logical_sector_size, 512);
        assert_eq!(items.physical_sector_size, 512);
        assert!(!items.has_parent);
        assert!(!items.leave_blocks_allocated);
    }

    #[test]
    fn physical_sector_size_is_qemus() {
        // qemu-img writes its logical sector size as the physical one,
        // and every pinned build records 512.
        assert_eq!(PHYSICAL_SECTOR_SIZE, 512);
        assert_eq!(PHYSICAL_SECTOR_SIZE, LOGICAL_SECTOR_SIZE);
    }

    #[test]
    fn metadata_builder_sets_each_file_parameters_bit_alone() {
        // Bit 0 LeaveBlocksAllocated, bit 1 HasParent, each from its own
        // argument, and nothing else in the word.
        for (leave_blocks_allocated, has_parent, word) in [
            (false, false, 0u32),
            (true, false, 1),
            (false, true, 2),
            (true, true, 3),
        ] {
            let mut region = std::vec![0u8; 0x11000];
            build_metadata(
                &mut region,
                8 * 1024 * 1024,
                64 * 1024 * 1024,
                512,
                512,
                leave_blocks_allocated,
                has_parent,
            );
            assert_eq!(le_u32(&region, 0x10004), word);
            let items = parse_metadata_region(&region).expect("region should parse");
            assert_eq!(
                (items.leave_blocks_allocated, items.has_parent),
                (leave_blocks_allocated, has_parent)
            );
        }
    }

    #[test]
    fn metadata_items_written_apart_match_the_ones_written_in_place() {
        // A writer that builds the table over the first 64 KiB and the
        // items into a separate buffer must produce the same region as
        // one that builds both in one buffer.
        let mut whole = std::vec![0u8; 0x11000];
        build_metadata(&mut whole, 2 * 1024 * 1024, 5 << 30, 512, 512, true, false);

        let mut table = std::vec![0u8; 0x10000];
        let end = build_metadata(&mut table, 2 * 1024 * 1024, 5 << 30, 512, 512, true, false);
        let mut items = std::vec![0xa5u8; 512];
        build_metadata_items(
            items.first_chunk_mut().expect("512 bytes hold the items"),
            2 * 1024 * 1024,
            5 << 30,
            512,
            512,
            true,
            false,
        );

        let base = METADATA_ITEMS_MIN_OFFSET as usize;
        assert_eq!(&table[..], &whole[..base]);
        assert_eq!(&items[..METADATA_ITEMS_LEN], &whole[base..end]);
        // Nothing past the items is touched.
        assert!(items[METADATA_ITEMS_LEN..].iter().all(|&b| b == 0xa5));
    }

    // ====================================================================
    // classify_vhdx_bat_entry tests
    // ====================================================================

    fn make_bat_entry_u64(state: u64, file_offset_mb: u64) -> u64 {
        ((file_offset_mb << 20) & BAT_ENTRY_OFFSET_MASK) | (state & BAT_ENTRY_STATE_MASK)
    }

    #[test]
    fn classify_vhdx_not_present_is_hole() {
        let e = classify_vhdx_bat_entry(
            make_bat_entry_u64(PAYLOAD_BLOCK_NOT_PRESENT, 0),
            0,
            32 << 20,
        );
        assert_eq!(e.state, MapExtentState::Hole);
        assert_eq!(e.length, 32 << 20);
    }

    #[test]
    fn classify_vhdx_undefined_is_hole() {
        let e =
            classify_vhdx_bat_entry(make_bat_entry_u64(PAYLOAD_BLOCK_UNDEFINED, 10), 0, 32 << 20);
        assert_eq!(e.state, MapExtentState::Hole);
    }

    #[test]
    fn classify_vhdx_unmapped_is_hole() {
        let e = classify_vhdx_bat_entry(make_bat_entry_u64(PAYLOAD_BLOCK_UNMAPPED, 0), 0, 32 << 20);
        assert_eq!(e.state, MapExtentState::Hole);
    }

    #[test]
    fn classify_vhdx_zero_is_zero_alloc() {
        // PAYLOAD_BLOCK_ZERO (2) → ZeroAllocated regardless of any
        // file_offset bits.
        let e = classify_vhdx_bat_entry(make_bat_entry_u64(PAYLOAD_BLOCK_ZERO, 5), 0, 32 << 20);
        assert_eq!(e.state, MapExtentState::ZeroAllocated);
    }

    #[test]
    fn classify_vhdx_fully_present_is_data() {
        // file_offset is stored as 1 MiB units in the high bits.
        let e = classify_vhdx_bat_entry(
            make_bat_entry_u64(PAYLOAD_BLOCK_FULLY_PRESENT, 5),
            0,
            32 << 20,
        );
        assert_eq!(
            e.state,
            MapExtentState::Data {
                file_offset: 5 << 20
            }
        );
    }

    #[test]
    fn classify_vhdx_partially_present_is_data_in_v1() {
        // v1 simplification: treat PARTIALLY_PRESENT as Data with
        // the recorded file_offset. Per-sector-bitmap walking is
        // future work.
        let e = classify_vhdx_bat_entry(
            make_bat_entry_u64(PAYLOAD_BLOCK_PARTIALLY_PRESENT, 100),
            0,
            32 << 20,
        );
        assert_eq!(
            e.state,
            MapExtentState::Data {
                file_offset: 100 << 20
            }
        );
    }

    #[test]
    fn classify_vhdx_reserved_state_is_hole() {
        // States 4 and 5 are reserved by the VHDX spec — emit
        // defensively as Hole.
        let entry = make_bat_entry_u64(4, 5);
        let e = classify_vhdx_bat_entry(entry, 0, 32 << 20);
        assert_eq!(e.state, MapExtentState::Hole);
    }

    // ====================================================================
    // Parent locator metadata item tests
    // ====================================================================
    //
    // All in memory: the crate is no_std and must test without
    // instar-testdata present. The shapes are modelled on the Hyper-V
    // item measured in PLAN-differencing-phase-01-pin.md, "VHDX — the
    // parent locator metadata item".

    /// Encode `text` as UTF-16 little endian, returning bytes written.
    fn utf16le(text: &str, dst: &mut [u8]) -> usize {
        let mut written = 0usize;
        let mut units = [0u16; 2];
        for ch in text.chars() {
            for unit in ch.encode_utf16(&mut units) {
                dst[written..written + 2].copy_from_slice(&unit.to_le_bytes());
                written += 2;
            }
        }
        written
    }

    /// Build a parent locator item: header, one entry per pair, then
    /// the key and value strings laid out after the entry array.
    /// Returns the item length.
    fn build_locator_item(pairs: &[(&str, &str)], buf: &mut [u8]) -> usize {
        buf[..16].copy_from_slice(&VHDX_PARENT_LOCATOR_TYPE_GUID);
        write_le_u16(buf, 16, 0);
        write_le_u16(buf, 18, pairs.len() as u16);

        let mut data = PARENT_LOCATOR_HEADER_SIZE + pairs.len() * PARENT_LOCATOR_ENTRY_SIZE;
        for (i, (key, value)) in pairs.iter().enumerate() {
            let key_offset = data;
            let key_length = utf16le(key, &mut buf[data..]);
            data += key_length;
            let value_offset = data;
            let value_length = utf16le(value, &mut buf[data..]);
            data += value_length;

            let entry = PARENT_LOCATOR_HEADER_SIZE + i * PARENT_LOCATOR_ENTRY_SIZE;
            write_le_u32(buf, entry, key_offset as u32);
            write_le_u32(buf, entry + 4, value_offset as u32);
            write_le_u16(buf, entry + 8, key_length as u16);
            write_le_u16(buf, entry + 10, value_length as u16);
        }
        data
    }

    /// The offset of entry `i`'s 12-byte record within the item.
    fn entry_offset(i: usize) -> usize {
        PARENT_LOCATOR_HEADER_SIZE + i * PARENT_LOCATOR_ENTRY_SIZE
    }

    const HYPERV_LINKAGE: &str = "{f88d4d92-6fcc-408d-9bef-9b7c89f15c89}";

    #[test]
    fn parent_locator_well_formed_item() {
        // The five keys Hyper-V writes, minus parent_linkage2, in the
        // order the measured image lists them.
        let mut buf = [0u8; 1024];
        let len = build_locator_item(
            &[
                ("parent_linkage", HYPERV_LINKAGE),
                (
                    "absolute_win32_path",
                    r"C:\Projects\dfvfs\test_data\fat-parent.vhdx",
                ),
                ("relative_path", r".\fat-parent.vhdx"),
                (
                    "volume_path",
                    r"\\?\Volume{5e0bd954-71b2-4bff-a928-082af7ab0f8f}\fat-parent.vhdx",
                ),
            ],
            &mut buf,
        );

        let locator = parse_parent_locator(&buf[..len]).unwrap();
        assert!(locator.is_vhdx_locator_type());
        assert_eq!(locator.reserved, 0);
        assert_eq!(locator.key_value_count, 4);
        assert_eq!(locator.defect, None);
        assert_eq!(locator.entries().len(), 4);
        for entry in locator.entries() {
            assert_eq!(entry.defect, None);
        }

        assert_eq!(locator.parent_linkage(), Some(HYPERV_LINKAGE.as_bytes()));
        assert_eq!(
            locator.absolute_win32_path(),
            Some(r"C:\Projects\dfvfs\test_data\fat-parent.vhdx".as_bytes())
        );
        assert_eq!(
            locator.relative_path(),
            Some(r".\fat-parent.vhdx".as_bytes())
        );
        assert_eq!(
            locator.volume_path(),
            Some(r"\\?\Volume{5e0bd954-71b2-4bff-a928-082af7ab0f8f}\fat-parent.vhdx".as_bytes())
        );

        // The raw fields survive alongside the decoded strings.
        let linkage = locator.find(b"parent_linkage").unwrap();
        assert_eq!(linkage.key_offset as usize, entry_offset(4));
        assert_eq!(linkage.key_length, 28); // 14 characters
        assert_eq!(linkage.value_length, 76); // 38 characters
    }

    #[test]
    fn parent_locator_item_too_short_for_header() {
        let buf = [0u8; PARENT_LOCATOR_HEADER_SIZE - 1];
        assert!(parse_parent_locator(&buf).is_none());
    }

    #[test]
    fn parent_locator_key_value_count_exceeds_item() {
        let mut buf = [0u8; 1024];
        let len = build_locator_item(&[("relative_path", r".\parent.vhdx")], &mut buf);
        // Claim far more entries than the item's bytes can describe.
        write_le_u16(&mut buf, 18, 4096);

        let locator = parse_parent_locator(&buf[..len]).unwrap();
        assert_eq!(locator.key_value_count, 4096);
        assert_eq!(
            locator.defect,
            Some(VhdxParentLocatorDefect::EntryCountExceedsItem)
        );
        // Never more entries than the item can hold, and never more
        // than the parser retains.
        assert!(
            locator.entries().len()
                <= (len - PARENT_LOCATOR_HEADER_SIZE) / PARENT_LOCATOR_ENTRY_SIZE
        );
        assert!(locator.entries().len() <= MAX_PARENT_LOCATOR_ENTRIES);
    }

    #[test]
    fn parent_locator_key_value_count_exceeds_capacity() {
        // Nine well-formed entries: the item can hold them all, the
        // parser retains eight and says so.
        let mut buf = [0u8; 2048];
        let pairs = [
            ("k0", "v0"),
            ("k1", "v1"),
            ("k2", "v2"),
            ("k3", "v3"),
            ("k4", "v4"),
            ("k5", "v5"),
            ("k6", "v6"),
            ("k7", "v7"),
            ("k8", "v8"),
        ];
        let len = build_locator_item(&pairs, &mut buf);

        let locator = parse_parent_locator(&buf[..len]).unwrap();
        assert_eq!(locator.key_value_count, 9);
        assert_eq!(
            locator.defect,
            Some(VhdxParentLocatorDefect::EntryCountExceedsCapacity)
        );
        assert_eq!(locator.entries().len(), MAX_PARENT_LOCATOR_ENTRIES);
    }

    #[test]
    fn a_locator_with_more_entries_than_retained_is_still_usable() {
        // Hyper-V's five entries plus four more: spec-legal (SPEC(VHDX)
        // 2.6.2.6.1 sets no bound), past what the parser retains, and
        // the preferred path is among the entries that were read. The
        // capacity is instar's limit, not a fault of the image, so the
        // locator must still resolve its parent.
        let mut buf = [0u8; 2048];
        let pairs = [
            ("parent_linkage", HYPERV_LINKAGE),
            ("relative_path", r".\parent.vhdx"),
            ("k2", "v2"),
            ("k3", "v3"),
            ("k4", "v4"),
            ("k5", "v5"),
            ("k6", "v6"),
            ("k7", "v7"),
            ("k8", "v8"),
        ];
        let len = build_locator_item(&pairs, &mut buf);
        let locator = parse_parent_locator(&buf[..len]).unwrap();
        assert_eq!(
            locator.defect,
            Some(VhdxParentLocatorDefect::EntryCountExceedsCapacity)
        );
        let usable = locator.usable().expect("a parser bound refused the image");
        assert_eq!(usable.preferred_path(), Some(&br".\parent.vhdx"[..]));
    }

    #[test]
    fn a_locator_whose_count_exceeds_its_item_is_not_usable() {
        let mut buf = [0u8; 1024];
        let len = build_locator_item(&[("relative_path", r".\parent.vhdx")], &mut buf);
        write_le_u16(&mut buf, 18, 0xFFFF);
        let locator = parse_parent_locator(&buf[..len]).unwrap();
        assert_eq!(
            locator.usable().err(),
            Some(VhdxParentLocatorRefusal::Malformed(
                VhdxParentLocatorDefect::EntryCountExceedsItem
            ))
        );
    }

    #[test]
    fn a_locator_of_a_foreign_type_is_not_usable() {
        let mut buf = [0u8; 1024];
        let len = build_locator_item(&[("relative_path", r".\parent.vhdx")], &mut buf);
        buf[..16].copy_from_slice(&[0xde, 0xad, 0xbe, 0xef].repeat(4));
        let locator = parse_parent_locator(&buf[..len]).unwrap();
        assert!(locator.defect.is_none());
        assert_eq!(
            locator.usable().err(),
            Some(VhdxParentLocatorRefusal::ForeignLocatorType)
        );
        // And a sound one is.
        let len = build_locator_item(&[("relative_path", r".\parent.vhdx")], &mut buf);
        assert!(parse_parent_locator(&buf[..len]).unwrap().usable().is_ok());
    }

    #[test]
    fn parent_locator_key_offset_past_region_end() {
        let mut buf = [0u8; 1024];
        let len = build_locator_item(&[("relative_path", r".\parent.vhdx")], &mut buf);
        // Point the key one byte past the end of the item.
        write_le_u32(&mut buf, entry_offset(0), len as u32);

        let locator = parse_parent_locator(&buf[..len]).unwrap();
        let entry = &locator.entries()[0];
        assert_eq!(entry.defect, Some(VhdxParentLocatorDefect::KeyOutOfBounds));
        // The key is resolved first, so a key this broken leaves the
        // value undecoded too — but both raw descriptors survive, which
        // is what lets a caller say which entry it refused.
        assert_eq!(entry.key(), b"");
        assert_eq!(entry.value(), b"");
        assert_eq!(entry.key_offset as usize, len);
        assert_eq!(entry.key_length, 26);
        assert!(locator.find(b"relative_path").is_none());
    }

    #[test]
    fn parent_locator_key_offset_overflows() {
        let mut buf = [0u8; 1024];
        let len = build_locator_item(&[("relative_path", r".\parent.vhdx")], &mut buf);
        // key_offset + key_length wraps a u32. The parser widens to
        // usize and uses checked_add, so this is a refusal rather than
        // a wrap into a legal-looking in-item range.
        write_le_u32(&mut buf, entry_offset(0), u32::MAX);
        write_le_u16(&mut buf, entry_offset(0) + 8, 26);

        let locator = parse_parent_locator(&buf[..len]).unwrap();
        assert_eq!(
            locator.entries()[0].defect,
            Some(VhdxParentLocatorDefect::KeyOutOfBounds)
        );
    }

    #[test]
    fn parent_locator_value_longer_than_parser_decodes() {
        let mut buf = [0u8; 4096];
        let len = build_locator_item(&[("relative_path", r".\parent.vhdx")], &mut buf);
        // Claim a value one code unit past the parser's bound, still
        // inside the item so the bounds check passes and the length
        // check is what fires.
        let over = (MAX_PARENT_LOCATOR_VALUE_UTF16_BYTES + 2) as u16;
        write_le_u32(&mut buf, entry_offset(0) + 4, 32);
        write_le_u16(&mut buf, entry_offset(0) + 10, over);
        let item_len = 32 + over as usize;
        assert!(item_len > len);

        let locator = parse_parent_locator(&buf[..item_len]).unwrap();
        let entry = &locator.entries()[0];
        assert_eq!(entry.defect, Some(VhdxParentLocatorDefect::ValueTooLong));
        // A resource bound, not a verdict on the image: the key still
        // decoded, and the raw descriptor is preserved precisely so a
        // caller that wants the value can go and read it.
        assert_eq!(entry.key(), b"relative_path");
        assert_eq!(entry.value_offset, 32);
        assert_eq!(entry.value_length, over);
    }

    #[test]
    fn parent_locator_value_decodes_as_nothing() {
        let mut buf = [0u8; 1024];
        let len = build_locator_item(&[("relative_path", r".\parent.vhdx")], &mut buf);
        // Unpaired high surrogate (0xD800 little endian) at the start
        // of the value. Refused, not replaced with U+FFFD: a locator
        // value becomes a path the host opens, and a substituted
        // character manufactures a path the image never contained.
        let value_offset = le_u32(&buf, entry_offset(0) + 4) as usize;
        buf[value_offset] = 0x00;
        buf[value_offset + 1] = 0xD8;

        let locator = parse_parent_locator(&buf[..len]).unwrap();
        let entry = &locator.entries()[0];
        assert_eq!(
            entry.defect,
            Some(VhdxParentLocatorDefect::ValueUndecodable)
        );
        assert_eq!(entry.key(), b"relative_path");
        assert_eq!(entry.value(), b"");
        // Findable by key, but the accessor still hands back nothing.
        assert!(locator.find(b"relative_path").is_some());
        assert_eq!(locator.relative_path(), None);
    }

    #[test]
    fn parent_locator_value_of_odd_length_decodes_as_nothing() {
        let mut buf = [0u8; 1024];
        let len = build_locator_item(&[("relative_path", r".\parent.vhdx")], &mut buf);
        // An odd byte length cannot be UTF-16 at all.
        write_le_u16(&mut buf, entry_offset(0) + 10, 25);

        let locator = parse_parent_locator(&buf[..len]).unwrap();
        assert_eq!(
            locator.entries()[0].defect,
            Some(VhdxParentLocatorDefect::ValueUndecodable)
        );
    }

    #[test]
    fn parent_locator_value_offset_past_region_end() {
        let mut buf = [0u8; 1024];
        let len = build_locator_item(&[("relative_path", r".\parent.vhdx")], &mut buf);
        // Point the value one byte past the end of the item.
        write_le_u32(&mut buf, entry_offset(0) + 4, len as u32);

        let locator = parse_parent_locator(&buf[..len]).unwrap();
        assert_eq!(locator.entries().len(), 1);
        let entry = &locator.entries()[0];
        assert_eq!(
            entry.defect,
            Some(VhdxParentLocatorDefect::ValueOutOfBounds)
        );
        // Marked, not dropped: the raw fields are still readable, and
        // the key that did decode is still there.
        assert_eq!(entry.value_offset as usize, len);
        assert_eq!(entry.value_length, 26);
        assert_eq!(entry.key(), b"relative_path");
        assert_eq!(entry.value(), b"");
        // ... but nothing hands the caller a value from a bad entry.
        assert_eq!(locator.relative_path(), None);
    }

    #[test]
    fn parent_locator_value_length_overflows_offset() {
        let mut buf = [0u8; 1024];
        let len = build_locator_item(&[("relative_path", r".\parent.vhdx")], &mut buf);
        // offset + length as far out as the fields can express it. The
        // sum is representable in a 64-bit usize, so it is the bounds
        // comparison that refuses it; on a narrower usize the
        // checked_add refuses it first. Either way the entry is marked
        // and no byte outside the item is read.
        write_le_u32(&mut buf, entry_offset(0) + 4, u32::MAX);
        write_le_u16(&mut buf, entry_offset(0) + 10, u16::MAX);

        let locator = parse_parent_locator(&buf[..len]).unwrap();
        let entry = &locator.entries()[0];
        assert_eq!(
            entry.defect,
            Some(VhdxParentLocatorDefect::ValueOutOfBounds)
        );
        assert_eq!(entry.value_offset, u32::MAX);
        assert_eq!(entry.value_length, u16::MAX);
    }

    #[test]
    fn parent_locator_duplicate_key() {
        let mut buf = [0u8; 1024];
        let len = build_locator_item(
            &[
                ("relative_path", r".\first.vhdx"),
                ("relative_path", r".\second.vhdx"),
            ],
            &mut buf,
        );

        let locator = parse_parent_locator(&buf[..len]).unwrap();
        assert_eq!(locator.entries().len(), 2);
        // The first use of the key stands; the repeat is marked.
        assert_eq!(locator.entries()[0].defect, None);
        assert_eq!(
            locator.entries()[1].defect,
            Some(VhdxParentLocatorDefect::DuplicateKey)
        );
        // The duplicate keeps its decoded value, so a caller can
        // report what the two entries disagreed about.
        assert_eq!(locator.entries()[1].value(), r".\second.vhdx".as_bytes());
        // find() and value_of() resolve to the first entry.
        assert_eq!(locator.relative_path(), Some(r".\first.vhdx".as_bytes()));
    }

    #[test]
    fn parent_locator_key_decodes_as_nothing() {
        let mut buf = [0u8; 1024];
        let len = build_locator_item(&[("relative_path", r".\parent.vhdx")], &mut buf);
        // Overwrite the first code unit of the key with an unpaired
        // high surrogate (0xD800 little endian). utf16_to_utf8 refuses
        // it rather than substituting U+FFFD.
        let key_offset = le_u32(&buf, entry_offset(0)) as usize;
        buf[key_offset] = 0x00;
        buf[key_offset + 1] = 0xD8;

        let locator = parse_parent_locator(&buf[..len]).unwrap();
        let entry = &locator.entries()[0];
        assert_eq!(entry.defect, Some(VhdxParentLocatorDefect::KeyUndecodable));
        assert_eq!(entry.key(), b"");
        assert_eq!(entry.value(), b"");
        // An entry with no usable key is not findable, but it is still
        // present and still carries its raw fields.
        assert_eq!(locator.entries().len(), 1);
        assert_eq!(entry.key_length, 26);
        assert!(locator.find(b"relative_path").is_none());
    }

    #[test]
    fn parent_locator_key_longer_than_parser_decodes() {
        let mut buf = [0u8; 1024];
        // 33 code units, one past MAX_PARENT_LOCATOR_KEY_UTF16_BYTES / 2.
        let len = build_locator_item(&[("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "value")], &mut buf);

        let locator = parse_parent_locator(&buf[..len]).unwrap();
        let entry = &locator.entries()[0];
        assert_eq!(
            entry.key_length as usize,
            MAX_PARENT_LOCATOR_KEY_UTF16_BYTES + 2
        );
        assert_eq!(entry.defect, Some(VhdxParentLocatorDefect::KeyTooLong));
    }

    #[test]
    fn parent_locator_linkage_compares_case_insensitively() {
        // SPEC(VHDX) fixes no case for the braced GUID string: qemu and
        // libuuid write it lowercase, Hyper-V uppercase.
        let upper = "{F88D4D92-6FCC-408D-9BEF-9B7C89F15C89}";
        let lower = HYPERV_LINKAGE;

        let mut buf = [0u8; 1024];
        let len = build_locator_item(&[("parent_linkage", upper)], &mut buf);
        let locator = parse_parent_locator(&buf[..len]).unwrap();

        // Parsed faithfully: what the image wrote is what comes back.
        assert_eq!(locator.parent_linkage(), Some(upper.as_bytes()));
        // Compared case-insensitively, in both directions.
        assert!(locator.linkage_matches(lower.as_bytes()));
        assert!(locator.linkage_matches(upper.as_bytes()));
        // And it is a comparison, not a shrug: a different GUID, and a
        // GUID missing its braces, both fail.
        assert!(!locator.linkage_matches("{00000000-0000-0000-0000-000000000000}".as_bytes()));
        assert!(!locator.linkage_matches("f88d4d92-6fcc-408d-9bef-9b7c89f15c89".as_bytes()));

        let mut lower_buf = [0u8; 1024];
        let lower_len = build_locator_item(&[("parent_linkage", lower)], &mut lower_buf);
        let lower_locator = parse_parent_locator(&lower_buf[..lower_len]).unwrap();
        assert!(lower_locator.linkage_matches(upper.as_bytes()));
    }

    #[test]
    fn parent_locator_missing_linkage_matches_nothing() {
        let mut buf = [0u8; 1024];
        let len = build_locator_item(&[("relative_path", r".\parent.vhdx")], &mut buf);
        let locator = parse_parent_locator(&buf[..len]).unwrap();
        assert_eq!(locator.parent_linkage(), None);
        assert!(!locator.linkage_matches(HYPERV_LINKAGE.as_bytes()));
    }

    // ------------------------------------------------------------------
    // preferred_path()
    // ------------------------------------------------------------------

    #[test]
    fn preferred_path_prefers_relative_path() {
        let mut buf = [0u8; 1024];
        let len = build_locator_item(
            &[
                ("parent_linkage", HYPERV_LINKAGE),
                (
                    "absolute_win32_path",
                    r"C:\instar-testdata\vhdx-diff-parent.vhdx",
                ),
                ("relative_path", r".\vhdx-diff-parent.vhdx"),
            ],
            &mut buf,
        );
        let locator = parse_parent_locator(&buf[..len]).unwrap();

        assert_eq!(
            locator.preferred_path(),
            Some(&br".\vhdx-diff-parent.vhdx"[..])
        );
    }

    #[test]
    fn preferred_path_falls_back_to_absolute_win32_path() {
        let mut buf = [0u8; 1024];
        let len = build_locator_item(
            &[
                ("parent_linkage", HYPERV_LINKAGE),
                (
                    "absolute_win32_path",
                    r"C:\instar-testdata\vhdx-diff-parent.vhdx",
                ),
            ],
            &mut buf,
        );
        let locator = parse_parent_locator(&buf[..len]).unwrap();

        assert_eq!(
            locator.preferred_path(),
            Some(&br"C:\instar-testdata\vhdx-diff-parent.vhdx"[..])
        );
    }

    #[test]
    fn preferred_path_falls_back_to_volume_path() {
        let mut buf = [0u8; 1024];
        let value = r"\\?\Volume{5e0bd954-71b2-4bff-a928-082af7ab0f8f}\vhdx-diff-parent.vhdx";
        let len = build_locator_item(&[("volume_path", value)], &mut buf);
        let locator = parse_parent_locator(&buf[..len]).unwrap();

        assert_eq!(locator.preferred_path(), Some(value.as_bytes()));
    }

    #[test]
    fn preferred_path_none_when_no_path_key_present() {
        let mut buf = [0u8; 1024];
        let len = build_locator_item(&[("parent_linkage", HYPERV_LINKAGE)], &mut buf);
        let locator = parse_parent_locator(&buf[..len]).unwrap();

        assert_eq!(locator.preferred_path(), None);
    }

    // ================================================================
    // preferred_path_with_convention() and posix_relative_path()
    //
    // The read side of the `.\` normalisation `crates/create` applies
    // when it emits `relative_path`. `info` is a `no_main` guest binary
    // and cannot run `cargo test`, so the rendering lives here.
    // ================================================================

    #[test]
    fn only_the_relative_key_is_flagged_as_windows_convention() {
        let mut buf = [0u8; 1024];
        let len = build_locator_item(&[("relative_path", r".\vhdx-diff-parent.vhdx")], &mut buf);
        let locator = parse_parent_locator(&buf[..len]).unwrap();
        assert_eq!(
            locator.preferred_path_with_convention(),
            Some((&br".\vhdx-diff-parent.vhdx"[..], true))
        );

        // The two absolute keys are reported verbatim. Rewriting their
        // separators would turn a real Win32 path into something that
        // is neither Win32 nor POSIX, and instar's own absolute key
        // already holds POSIX bytes that need no rewriting.
        let mut buf = [0u8; 1024];
        let len = build_locator_item(
            &[("absolute_win32_path", r"C:\images\parent.vhdx")],
            &mut buf,
        );
        let locator = parse_parent_locator(&buf[..len]).unwrap();
        assert_eq!(
            locator.preferred_path_with_convention(),
            Some((&br"C:\images\parent.vhdx"[..], false))
        );

        let mut buf = [0u8; 1024];
        let len = build_locator_item(
            &[("volume_path", r"\\?\Volume{deadbeef}\parent.vhdx")],
            &mut buf,
        );
        let locator = parse_parent_locator(&buf[..len]).unwrap();
        assert_eq!(
            locator.preferred_path_with_convention(),
            Some((&br"\\?\Volume{deadbeef}\parent.vhdx"[..], false))
        );

        let mut buf = [0u8; 1024];
        let len = build_locator_item(&[("parent_linkage", HYPERV_LINKAGE)], &mut buf);
        let locator = parse_parent_locator(&buf[..len]).unwrap();
        assert_eq!(locator.preferred_path_with_convention(), None);
    }

    #[test]
    fn posix_relative_path_undoes_the_windows_rendering() {
        let mut out = [0u8; 256];
        // The shape instar itself writes, and the shape a Hyper-V child
        // carries: both read back as something a POSIX resolver opens.
        assert_eq!(
            posix_relative_path(br".\parent.vhdx", &mut out),
            Some(&b"parent.vhdx"[..])
        );
        let mut out = [0u8; 256];
        assert_eq!(
            posix_relative_path(br".\sub\parent.vhdx", &mut out),
            Some(&b"sub/parent.vhdx"[..])
        );
        let mut out = [0u8; 256];
        assert_eq!(
            posix_relative_path(br"..\sub\parent.vhdx", &mut out),
            Some(&b"../sub/parent.vhdx"[..])
        );
        // A value with no `.\` prefix still has its separators mapped.
        let mut out = [0u8; 256];
        assert_eq!(
            posix_relative_path(br"sub\parent.vhdx", &mut out),
            Some(&b"sub/parent.vhdx"[..])
        );
    }

    #[test]
    fn posix_relative_path_refuses_what_names_no_file() {
        // A bare `.\` names the containing directory. The write side
        // refuses to emit one; the read side refuses to report one.
        let mut out = [0u8; 256];
        assert_eq!(posix_relative_path(br".\", &mut out), None);
        let mut out = [0u8; 256];
        assert_eq!(posix_relative_path(b"", &mut out), None);

        // Too small an output buffer is a refusal, not a truncation:
        // reporting half a path would be worse than reporting none.
        let mut out = [0u8; 4];
        assert_eq!(posix_relative_path(br".\parent.vhdx", &mut out), None);

        // Exactly big enough is enough -- the rendering never grows.
        let mut out = [0u8; 11];
        assert_eq!(
            posix_relative_path(br".\parent.vhdx", &mut out),
            Some(&b"parent.vhdx"[..])
        );
    }

    #[test]
    fn parent_locator_declined_item_is_distinguishable_from_absent() {
        // The state `parse_metadata` records when the metadata table
        // lists no parent locator item at all.
        let absent = VhdxParentLocatorState::Absent;
        assert!(absent.is_absent());
        assert!(absent.parsed().is_none());

        // The decision `stage_parent_locator` makes for a differencing
        // image whose table *does* list an item, one byte past the
        // parser's staging bound. This is the same function the staging
        // path calls, so the test exercises the real decision rather
        // than a hand-built state.
        let over_cap = (MAX_PARENT_LOCATOR_ITEM + 1) as u32;
        // 0x10028 is where Hyper-V and instar both place the item, and
        // 1 MiB is the metadata region every real writer declares, so
        // only the length is on trial here.
        let reason = plan_parent_locator_staging(0x1_0028, over_cap, 0x10_0000).unwrap_err();
        assert_eq!(reason, VhdxParentLocatorNotStaged::ItemExceedsParserBound);

        let declined = VhdxParentLocatorState::NotStaged {
            // 0x10028 is where Hyper-V and instar both place the item.
            item_offset: 0x1_0028,
            item_length: over_cap,
            reason,
        };

        // The two are told apart: a refusal is not an absence.
        assert!(!declined.is_absent());
        assert!(declined.parsed().is_none());

        // And the refusal keeps the facts that explain it, so a
        // caller can report the length it declined and, if it wants,
        // re-read the item with a bigger buffer.
        match declined {
            VhdxParentLocatorState::NotStaged {
                item_offset,
                item_length,
                reason,
            } => {
                assert_eq!(item_offset, 0x1_0028);
                assert_eq!(item_length, over_cap);
                assert_eq!(reason, VhdxParentLocatorNotStaged::ItemExceedsParserBound);
            }
            _ => panic!("expected NotStaged"),
        }

        // The bound is a bound, not a blanket refusal: the measured
        // Hyper-V item stages, and an item too short for its own header
        // is refused for a different, distinguishable reason.
        assert_eq!(
            plan_parent_locator_staging(0x1_0028, 674, 0x10_0000),
            Ok(674)
        );
        assert_eq!(
            plan_parent_locator_staging(
                0x1_0028,
                (PARENT_LOCATOR_HEADER_SIZE - 1) as u32,
                0x10_0000
            ),
            Err(VhdxParentLocatorNotStaged::ItemTooShort)
        );
        assert_eq!(
            plan_parent_locator_staging(0x1_0028, MAX_PARENT_LOCATOR_ITEM as u32, 0x10_0000),
            Ok(MAX_PARENT_LOCATOR_ITEM)
        );

        // The region bound is checked before the parser's own bound,
        // so an item that is both outside the region and too large
        // reports the structural problem rather than instar's limit.
        assert_eq!(
            plan_parent_locator_staging(0x8000_0000, over_cap, 0x10_0000),
            Err(VhdxParentLocatorNotStaged::ItemOutsideMetadataRegion)
        );
        // A region large enough to contain it puts it back on trial
        // for its length.
        assert_eq!(
            plan_parent_locator_staging(0x1_0028, over_cap, 0xFFFF_FFFF),
            Err(VhdxParentLocatorNotStaged::ItemExceedsParserBound)
        );
        // Overflowing the end offset is a refusal, not a wrap.
        assert_eq!(
            plan_parent_locator_staging(0xFFFF_FFFF, 674, 0xFFFF_FFFF),
            Err(VhdxParentLocatorNotStaged::ItemOutsideMetadataRegion)
        );
    }

    #[test]
    fn parent_locator_foreign_locator_type_is_reported_not_refused() {
        let mut buf = [0u8; 1024];
        let len = build_locator_item(&[("relative_path", r".\parent.vhdx")], &mut buf);
        buf[0] ^= 0xFF;

        let locator = parse_parent_locator(&buf[..len]).unwrap();
        assert!(!locator.is_vhdx_locator_type());
        assert_eq!(
            locator.locator_type[0],
            VHDX_PARENT_LOCATOR_TYPE_GUID[0] ^ 0xFF
        );
        assert_eq!(locator.relative_path(), Some(r".\parent.vhdx".as_bytes()));
    }

    // ====================================================================
    // Parent locator staging: the sector-assembly path
    // ====================================================================

    /// Bytes of the metadata region the staging fixture serves.
    ///
    /// 64 KB of metadata table plus room for items above
    /// `METADATA_ITEMS_MIN_OFFSET`, which is where a real item has to
    /// start.
    const STAGE_REGION_LEN: usize = 0x11000;

    /// A whole VHDX metadata region in memory, served one sector at a
    /// time through a `CallTable`, so the staging loop can be driven
    /// without a device.
    ///
    /// The region sits at file offset 0 in this fixture, so the sector
    /// arithmetic the test reasons about is the arithmetic the loop
    /// does — a non-zero `metadata_offset` would only hide it.
    struct StageFixture {
        region: [u8; STAGE_REGION_LEN],
        /// Sector reads to serve before the reader starts refusing.
        /// `u32::MAX` means "never refuse".
        reads_before_failure: u32,
        /// Sector reads served so far.
        reads: u32,
    }

    // The reader is an `extern "C" fn` and so closes over nothing: the
    // fixture has to be a global, and the lock is what keeps
    // concurrently-running tests off each other's bytes. Same shape as
    // `crates/qcow2`'s `STREAMING_FIXTURE`.
    static STAGE_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    static mut STAGE_FIXTURE: StageFixture = StageFixture {
        region: [0u8; STAGE_REGION_LEN],
        reads_before_failure: u32::MAX,
        reads: 0,
    };

    /// Serve one sector out of the fixture, refusing once the read
    /// budget is spent.
    ///
    /// Every access goes through a raw pointer rather than a reference,
    /// because a reference to a `static mut` is what `static_mut_refs`
    /// forbids.
    unsafe extern "C" fn stage_read_sector(
        _device_idx: u32,
        sector: u64,
        out_buf: *mut u8,
        sector_size: usize,
    ) -> bool {
        let served = core::ptr::addr_of_mut!(STAGE_FIXTURE.reads);
        let budget = core::ptr::addr_of!(STAGE_FIXTURE.reads_before_failure).read();
        if served.read() >= budget {
            return false;
        }
        served.write(served.read() + 1);

        let start = (sector as usize).saturating_mul(sector_size);
        match start.checked_add(sector_size) {
            Some(end) if end <= STAGE_REGION_LEN => {}
            _ => return false,
        }
        let base = core::ptr::addr_of!(STAGE_FIXTURE.region) as *const u8;
        core::ptr::copy_nonoverlapping(base.add(start), out_buf, sector_size);
        true
    }

    /// Zero the fixture, place `item` at `item_offset` inside the
    /// region, and set the read budget.
    ///
    /// # Safety
    ///
    /// The caller must hold `STAGE_LOCK` for as long as it then uses
    /// the fixture.
    unsafe fn install_staged_item(item: &[u8], item_offset: usize, reads_before_failure: u32) {
        assert!(item_offset + item.len() <= STAGE_REGION_LEN);
        let region = core::ptr::addr_of_mut!(STAGE_FIXTURE.region) as *mut u8;
        core::ptr::write_bytes(region, 0, STAGE_REGION_LEN);
        core::ptr::copy_nonoverlapping(item.as_ptr(), region.add(item_offset), item.len());
        core::ptr::addr_of_mut!(STAGE_FIXTURE.reads).write(0);
        core::ptr::addr_of_mut!(STAGE_FIXTURE.reads_before_failure).write(reads_before_failure);
    }

    /// A `CallTable` with every function pointer set to a
    /// trivially-correct stub, so a test can override the one entry it
    /// cares about.
    ///
    /// Duplicated from `crates/qcow2`'s test module rather than shared,
    /// because the type is 40-odd `extern "C"` pointers with distinct
    /// signatures and `shared` has no test-support surface to put it
    /// behind. If a third crate needs one, that is the point to factor
    /// it out.
    fn stub_call_table() -> shared::CallTable {
        unsafe extern "C" fn s_get_dev_count() -> u32 {
            1
        }
        unsafe extern "C" fn s_read_in(_: u32, _: u64, _: *mut u8, _: usize) -> bool {
            false
        }
        unsafe extern "C" fn s_in_cap(_: u32) -> u64 {
            8
        }
        unsafe extern "C" fn s_in_secsz(_: u32) -> usize {
            512
        }
        unsafe extern "C" fn s_write_out(_: u64, _: *const u8, _: usize) -> bool {
            false
        }
        unsafe extern "C" fn s_out_cap() -> u64 {
            0
        }
        unsafe extern "C" fn s_out_secsz() -> usize {
            512
        }
        unsafe extern "C" fn s_prog_int() -> u32 {
            100
        }
        unsafe extern "C" fn s_send_prog(_: *const u8, _: u64, _: u64, _: u32) {}
        unsafe extern "C" fn s_send_err(_: *const u8, _: *const u8, _: u64, _: u32) {}
        unsafe extern "C" fn s_send_complete(_: *const u8, _: u64, _: bool) {}
        unsafe extern "C" fn s_dbg(_: *const u8) {}
        unsafe extern "C" fn s_verb(_: *const u8) {}
        unsafe extern "C" fn s_get_op_cfg() -> shared::ConfigResult {
            shared::ConfigResult {
                ptr: core::ptr::null(),
                len: 0,
            }
        }
        unsafe extern "C" fn s_get_chain_cfg() -> shared::ConfigResult {
            shared::ConfigResult {
                ptr: core::ptr::null(),
                len: 0,
            }
        }
        unsafe extern "C" fn s_get_output_cfg() -> shared::ConfigResult {
            shared::ConfigResult {
                ptr: core::ptr::null(),
                len: 0,
            }
        }
        unsafe extern "C" fn s_send_info(
            _: *const u8,
            _: u32,
            _: u64,
            _: u64,
            _: u32,
            _: u32,
            _: *const u8,
            _: *const u8,
        ) {
        }
        unsafe extern "C" fn s_send_info_q(
            _: *const u8,
            _: u32,
            _: u64,
            _: u64,
            _: u32,
            _: u32,
            _: *const u8,
            _: *const u8,
            _: *const shared::Qcow2Info,
        ) {
        }
        unsafe extern "C" fn s_send_info_v(
            _: *const u8,
            _: u32,
            _: u64,
            _: u64,
            _: u32,
            _: u32,
            _: *const u8,
            _: *const u8,
            _: *const shared::VmdkInfo,
        ) {
        }
        unsafe extern "C" fn s_send_info_vdi(
            _: *const u8,
            _: u32,
            _: u64,
            _: u64,
            _: u32,
            _: u32,
            _: *const u8,
            _: *const u8,
            _: *const shared::VdiInfo,
        ) {
        }
        unsafe extern "C" fn s_send_info_l(
            _: *const u8,
            _: u32,
            _: u64,
            _: u64,
            _: u32,
            _: u32,
            _: *const u8,
            _: *const u8,
            _: *const shared::LuksInfo,
        ) {
        }
        unsafe extern "C" fn s_send_check(_: *const shared::CheckResult) {}
        unsafe extern "C" fn s_send_compare(_: *const shared::CompareResult) {}
        unsafe extern "C" fn s_send_measure(_: *const shared::MeasureResult) {}
        unsafe extern "C" fn s_send_create(_: *const shared::CreateResult) {}
        unsafe extern "C" fn s_read_out(_: u64, _: *mut u8, _: usize) -> bool {
            false
        }
        unsafe extern "C" fn s_send_resize(_: *const shared::ResizeResult) {}
        unsafe extern "C" fn s_send_rebase(_: *const shared::RebaseResult) {}
        unsafe extern "C" fn s_send_commit(_: *const shared::CommitResult) {}
        unsafe extern "C" fn s_write_in(_: u32, _: u64, _: *const u8, _: usize) -> bool {
            false
        }
        unsafe extern "C" fn s_send_map_ex(_: *const shared::MapExtentRecord) {}
        unsafe extern "C" fn s_send_map_res(_: *const shared::MapResult) {}
        unsafe extern "C" fn s_send_snap_ent(_: *const shared::SnapshotEntryRecord) {}
        unsafe extern "C" fn s_send_snap_res(_: *const shared::SnapshotResult) {}
        unsafe extern "C" fn s_fsync_in(_: u32) -> bool {
            true
        }
        unsafe extern "C" fn s_send_amend(_: *const shared::AmendResult) {}
        unsafe extern "C" fn s_send_bitmap(_: *const shared::BitmapResult) {}
        unsafe extern "C" fn s_send_bench_start() {}
        unsafe extern "C" fn s_send_bench_result(_: *const shared::BenchResult) {}
        shared::CallTable {
            magic: shared::CallTable::MAGIC,
            version: shared::CallTable::VERSION,
            get_input_device_count: s_get_dev_count,
            read_input_sector: s_read_in,
            get_input_capacity: s_in_cap,
            get_input_sector_size: s_in_secsz,
            write_output_sector: s_write_out,
            get_output_capacity: s_out_cap,
            get_output_sector_size: s_out_secsz,
            get_progress_interval: s_prog_int,
            send_progress: s_send_prog,
            send_error: s_send_err,
            send_complete: s_send_complete,
            debug_print: s_dbg,
            verbose_print: s_verb,
            get_operation_config: s_get_op_cfg,
            get_chain_config: s_get_chain_cfg,
            get_output_config: s_get_output_cfg,
            send_info_result: s_send_info,
            send_info_result_qcow2: s_send_info_q,
            send_info_result_vmdk: s_send_info_v,
            send_info_result_vdi: s_send_info_vdi,
            send_info_result_luks: s_send_info_l,
            send_check_result: s_send_check,
            send_compare_result: s_send_compare,
            send_measure_result: s_send_measure,
            send_create_result: s_send_create,
            read_output_sector: s_read_out,
            send_resize_result: s_send_resize,
            send_rebase_result: s_send_rebase,
            send_commit_result: s_send_commit,
            write_input_sector: s_write_in,
            send_map_extent: s_send_map_ex,
            send_map_result: s_send_map_res,
            send_snapshot_entry: s_send_snap_ent,
            send_snapshot_result: s_send_snap_res,
            fsync_input: s_fsync_in,
            send_amend_result: s_send_amend,
            send_bitmap_result: s_send_bitmap,
            send_bench_start: s_send_bench_start,
            send_bench_result: s_send_bench_result,
        }
    }
    /// Take the fixture lock, ignoring poisoning.
    ///
    /// A test that fails while holding the lock would otherwise turn
    /// every other staging test into a `PoisonError`, hiding the one
    /// real failure behind a screen of unrelated ones.
    fn stage_lock() -> std::sync::MutexGuard<'static, ()> {
        STAGE_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Replace the whole fixture region and reset the read budget.
    ///
    /// # Safety
    ///
    /// The caller must hold `STAGE_LOCK` for as long as it then uses
    /// the fixture.
    unsafe fn install_staged_region(bytes: &[u8]) {
        assert!(bytes.len() <= STAGE_REGION_LEN);
        let region = core::ptr::addr_of_mut!(STAGE_FIXTURE.region) as *mut u8;
        core::ptr::write_bytes(region, 0, STAGE_REGION_LEN);
        core::ptr::copy_nonoverlapping(bytes.as_ptr(), region, bytes.len());
        core::ptr::addr_of_mut!(STAGE_FIXTURE.reads).write(0);
        core::ptr::addr_of_mut!(STAGE_FIXTURE.reads_before_failure).write(u32::MAX);
    }

    /// A call table whose only working entry is the fixture reader.
    fn stage_call_table() -> shared::CallTable {
        shared::CallTable {
            read_input_sector: stage_read_sector,
            ..stub_call_table()
        }
    }

    /// Drive `stage_parent_locator` against the fixture.
    ///
    /// # Safety
    ///
    /// The caller must hold `STAGE_LOCK`.
    unsafe fn stage(
        item_offset: u32,
        item_length: u32,
        metadata_length: u32,
        sector_size: usize,
        input_capacity: u64,
    ) -> (VhdxParentLocatorState, u64) {
        let call_table = stage_call_table();
        let mut buffer = [0u8; MAX_SECTOR_SIZE];
        let mut bytes_read = 0u64;
        let state = stage_parent_locator(
            &call_table,
            0,
            0,
            item_offset,
            item_length,
            metadata_length,
            sector_size,
            input_capacity,
            &mut bytes_read,
            &mut buffer,
        );
        (state, bytes_read)
    }

    /// The reason a `NotStaged` state carries, or a panic.
    fn not_staged_reason(state: &VhdxParentLocatorState) -> VhdxParentLocatorNotStaged {
        match state {
            VhdxParentLocatorState::NotStaged { reason, .. } => *reason,
            _ => panic!("expected NotStaged"),
        }
    }

    #[test]
    fn staged_item_straddling_sector_boundaries_is_assembled() {
        let _guard = stage_lock();

        // A long absolute path pads the item past 1 KB so that it
        // covers a whole middle sector as well as two partial ones.
        let long_path = {
            let mut path = std::string::String::from(r"C:\vms\");
            while path.len() < 240 {
                path.push('a');
            }
            path.push_str(".vhdx");
            path
        };
        let mut item = [0u8; 1024];
        let len = build_locator_item(
            &[
                ("parent_linkage", HYPERV_LINKAGE),
                ("relative_path", r".\parent.vhdx"),
                ("absolute_win32_path", long_path.as_str()),
            ],
            &mut item,
        );

        // Deliberately not sector-aligned, and long enough to span
        // three 512-byte sectors: the assembly loop's offset-in-sector
        // arithmetic and its `available`/`remaining` minimum are the
        // point of the test, and an aligned item exercises neither.
        // Three sectors also means one iteration copies a whole sector,
        // which two sectors would never reach.
        let item_offset = METADATA_ITEMS_MIN_OFFSET as usize + 500;
        assert!(item_offset % 512 != 0);
        assert!((item_offset % 512) + len > 512);

        let (state, bytes_read) = unsafe {
            install_staged_item(&item[..len], item_offset, u32::MAX);
            stage(
                item_offset as u32,
                len as u32,
                0x10_0000,
                512,
                (STAGE_REGION_LEN / 512) as u64,
            )
        };

        let locator = match &state {
            VhdxParentLocatorState::Parsed(locator) => locator,
            other => panic!("expected Parsed, got {:?}", not_staged_reason(other)),
        };
        assert!(locator.is_vhdx_locator_type());
        assert_eq!(locator.parent_linkage(), Some(HYPERV_LINKAGE.as_bytes()));
        assert_eq!(locator.relative_path(), Some(r".\parent.vhdx".as_bytes()));

        // Reassembly across sectors is the claim, so the sector count
        // is asserted rather than left implied.
        let first = item_offset / 512;
        let last = (item_offset + len - 1) / 512;
        assert_eq!(bytes_read, ((last - first + 1) * 512) as u64);
        assert!(last > first + 1, "fixture should span three sectors");
    }

    #[test]
    fn staged_item_past_input_capacity_is_declined() {
        let _guard = stage_lock();

        let mut item = [0u8; 1024];
        let len = build_locator_item(&[("relative_path", r".\parent.vhdx")], &mut item);
        let item_offset = METADATA_ITEMS_MIN_OFFSET as usize;

        // The item is inside the metadata region the table declares,
        // and inside the fixture, but the device says it has only two
        // sectors. The region bound and the device bound are different
        // facts, and this is the one that catches a region declared
        // larger than the image.
        let (state, bytes_read) = unsafe {
            install_staged_item(&item[..len], item_offset, u32::MAX);
            stage(item_offset as u32, len as u32, 0x10_0000, 512, 2)
        };

        assert_eq!(
            not_staged_reason(&state),
            VhdxParentLocatorNotStaged::ItemOutsideInput
        );
        // Declined before any read: a refusal must not cost I/O.
        assert_eq!(bytes_read, 0);
    }

    #[test]
    fn staged_item_is_declined_when_a_read_fails_partway() {
        let _guard = stage_lock();

        let mut item = [0u8; 1024];
        let len = build_locator_item(
            &[
                ("parent_linkage", HYPERV_LINKAGE),
                ("relative_path", r".\parent.vhdx"),
            ],
            &mut item,
        );
        let item_offset = METADATA_ITEMS_MIN_OFFSET as usize + 500;

        // One sector is served, then the device refuses. A partially
        // assembled item must not be parsed: half an item parses to
        // plausible-looking nonsense, which is worse than no answer.
        let (state, bytes_read) = unsafe {
            install_staged_item(&item[..len], item_offset, 1);
            stage(
                item_offset as u32,
                len as u32,
                0x10_0000,
                512,
                (STAGE_REGION_LEN / 512) as u64,
            )
        };

        assert_eq!(
            not_staged_reason(&state),
            VhdxParentLocatorNotStaged::ReadFailed
        );
        // The one successful read is still accounted for.
        assert_eq!(bytes_read, 512);
    }

    #[test]
    fn staged_item_outside_the_metadata_region_is_declined() {
        let _guard = stage_lock();

        let mut item = [0u8; 1024];
        let len = build_locator_item(&[("relative_path", r".\parent.vhdx")], &mut item);

        // A crafted table entry pointing far past the region. Without
        // the region bound this reads unrelated image bytes and parses
        // them as a parent locator; the sector loop alone would not
        // stop it on a large enough image.
        let capacity = (STAGE_REGION_LEN / 512) as u64;
        let (state, bytes_read) = unsafe {
            install_staged_item(&item[..len], METADATA_ITEMS_MIN_OFFSET as usize, u32::MAX);
            stage(0x8000_0000, len as u32, 0x10_0000, 512, capacity)
        };
        assert_eq!(
            not_staged_reason(&state),
            VhdxParentLocatorNotStaged::ItemOutsideMetadataRegion
        );
        assert_eq!(bytes_read, 0);

        // And the floor: the first 64 KB of the region is the metadata
        // table itself, so an item claiming to start inside it is
        // refused even though those bytes are readable.
        let (state, _) = unsafe { stage(0x8000, len as u32, 0x10_0000, 512, capacity) };
        assert_eq!(
            not_staged_reason(&state),
            VhdxParentLocatorNotStaged::ItemOutsideMetadataRegion
        );

        // An item that starts legally but runs off the end of the
        // region is refused for the same reason.
        let (state, _) = unsafe { stage(0xF_F000, 0x2000, 0x10_0000, 512, capacity) };
        assert_eq!(
            not_staged_reason(&state),
            VhdxParentLocatorNotStaged::ItemOutsideMetadataRegion
        );
    }

    // ====================================================================
    // parse_metadata: the parent locator gate
    // ====================================================================

    /// Build a whole metadata region: the five items `build_metadata`
    /// writes, plus optionally a sixth table entry and item for a
    /// parent locator, laid out the way Hyper-V lays out its own.
    fn metadata_region(has_parent: bool, with_locator: bool) -> std::vec::Vec<u8> {
        let mut region = std::vec![0u8; STAGE_REGION_LEN];
        build_metadata(
            &mut region,
            1024 * 1024,
            64 * 1024 * 1024,
            512,
            512,
            false,
            has_parent,
        );

        if with_locator {
            let mut item = [0u8; 1024];
            let len = build_locator_item(
                &[
                    ("parent_linkage", HYPERV_LINKAGE),
                    ("relative_path", r".\parent.vhdx"),
                ],
                &mut item,
            );
            // 0x10028 is the first free byte above the five existing
            // items, and is where Hyper-V puts its locator too.
            let item_offset: u32 = 0x1_0028;
            let at = item_offset as usize;
            region[at..at + len].copy_from_slice(&item[..len]);

            let e = 32 + 5 * METADATA_TABLE_ENTRY_SIZE;
            region[e..e + 16].copy_from_slice(&PARENT_LOCATOR_GUID);
            write_le_u32(&mut region, e + 16, item_offset);
            write_le_u32(&mut region, e + 20, len as u32);
            write_le_u32(&mut region, e + 24, 0x04);
            write_le_u16(&mut region, 10, 6);
        }
        region
    }

    /// Parse the fixture region as metadata sitting at file offset 0.
    ///
    /// # Safety
    ///
    /// The caller must hold `STAGE_LOCK`.
    unsafe fn parse_fixture_metadata() -> (Option<VhdxMetadata>, u64) {
        let call_table = stage_call_table();
        let mut bytes_read = 0u64;
        let metadata = parse_metadata(
            &call_table,
            0,
            0,
            0x10_0000,
            512,
            (STAGE_REGION_LEN / 512) as u64,
            &mut bytes_read,
        );
        (metadata, bytes_read)
    }

    #[test]
    fn metadata_region_reads_the_items_build_metadata_writes() {
        let items = parse_metadata_region(&metadata_region(false, false)).unwrap();
        assert_eq!(items.block_size, 1024 * 1024);
        assert!(!items.has_parent);
        assert_eq!(items.virtual_disk_size, 64 * 1024 * 1024);
        assert_eq!(items.virtual_disk_size_offset, 0x10008);
        assert_eq!(items.logical_sector_size, 512);
        assert_eq!(items.physical_sector_size, 512);
    }

    #[test]
    fn metadata_region_reports_has_parent() {
        let items = parse_metadata_region(&metadata_region(true, true)).unwrap();
        assert!(items.has_parent);
    }

    /// A fixture region with the File Parameters flags word replaced.
    /// `build_metadata` puts File Parameters at 0x10000, its flags
    /// after the block size.
    fn metadata_region_with_flags(flags: u32) -> std::vec::Vec<u8> {
        let mut region = metadata_region(false, false);
        write_le_u32(&mut region, 0x10004, flags);
        region
    }

    /// Both metadata parsers' reading of `LeaveBlocksAllocated` and
    /// `HasParent` for one flags word, `parse_metadata_region`'s first.
    fn parsed_flags(flags: u32) -> ((bool, bool), (bool, bool)) {
        let region = metadata_region_with_flags(flags);
        let items = parse_metadata_region(&region).unwrap();
        let _guard = stage_lock();
        let (metadata, _) = unsafe {
            install_staged_region(&region);
            parse_fixture_metadata()
        };
        let metadata = metadata.expect("metadata should parse");
        (
            (items.leave_blocks_allocated, items.has_parent),
            (metadata.leave_blocks_allocated, metadata.has_parent),
        )
    }

    #[test]
    fn both_parsers_report_leave_blocks_allocated_set() {
        // qemu writes exactly this flags word for every fixed image.
        let (region, sectors) = parsed_flags(FILE_PARAMETERS_LEAVE_BLOCKS_ALLOCATED);
        assert_eq!(region, (true, false));
        assert_eq!(sectors, (true, false));
    }

    #[test]
    fn both_parsers_report_leave_blocks_allocated_clear() {
        let (region, sectors) = parsed_flags(0);
        assert_eq!(region, (false, false));
        assert_eq!(sectors, (false, false));
    }

    #[test]
    fn both_parsers_read_the_two_flags_independently() {
        // Each flag is its own bit: setting one reports nothing about
        // the other, and the reserved bits above them are ignored.
        for flags in [
            0u32,
            1,
            2,
            3,
            0xffff_fffc,
            0xffff_fffd,
            0xffff_fffe,
            u32::MAX,
        ] {
            let expected = (flags & 1 != 0, flags & 2 != 0);
            let (region, sectors) = parsed_flags(flags);
            assert_eq!(region, expected, "parse_metadata_region, flags {flags:#x}");
            assert_eq!(sectors, expected, "parse_metadata, flags {flags:#x}");
        }
    }

    /// SPEC(VHDX) 2.6.1.2 fixes no order for items, so the parser must
    /// follow the table rather than assume `build_metadata`'s layout.
    #[test]
    fn metadata_region_follows_the_table_to_a_moved_item() {
        let mut region = metadata_region(false, false);
        // The Virtual Disk Size entry is table entry 1. Move its item
        // past the others and plant a decoy at the old offset.
        let e = METADATA_TABLE_HEADER_SIZE + METADATA_TABLE_ENTRY_SIZE;
        write_le_u32(&mut region, e + 16, 0x10100);
        write_le_u64(&mut region, 0x10100, 3 * 1024 * 1024);
        write_le_u64(&mut region, 0x10008, 0xdead_beef);

        let items = parse_metadata_region(&region).unwrap();
        assert_eq!(items.virtual_disk_size, 3 * 1024 * 1024);
        assert_eq!(items.virtual_disk_size_offset, 0x10100);
    }

    #[test]
    fn metadata_region_refuses_two_items_that_overlap() {
        // SPEC(VHDX) 2.6.1.2: an item must not overlap another region.
        // Point the Physical Sector Size entry at the Logical Sector
        // Size item: both are four-byte sector sizes and both read 512,
        // so each item is individually valid and the image reads as
        // sound -- which is exactly the shape nothing caught (#576).
        // Measured: libvhdi reports this image as a sound differencing
        // disk, so the specification is the authority here, not an
        // implementation.
        let mut region = metadata_region(false, false);
        let logical = METADATA_TABLE_HEADER_SIZE + 3 * METADATA_TABLE_ENTRY_SIZE;
        let physical = METADATA_TABLE_HEADER_SIZE + 4 * METADATA_TABLE_ENTRY_SIZE;
        assert_eq!(&region[logical..logical + 16], &LOGICAL_SECTOR_SIZE_GUID);
        assert_eq!(&region[physical..physical + 16], &PHYSICAL_SECTOR_SIZE_GUID);
        let logical_offset = le_u32(&region, logical + 16);

        // Sound as written.
        assert!(parse_metadata_region(&region).is_some());

        write_le_u32(&mut region, physical + 16, logical_offset);
        assert!(
            parse_metadata_region(&region).is_none(),
            "two metadata items at the same offset were read as sound"
        );
    }

    #[test]
    fn metadata_region_refuses_a_locator_laid_over_the_fixed_items() {
        // The shape the issue describes: a parent locator item placed
        // on top of a fixed item rather than above it. Its own bytes
        // are copied to the new offset, so the locator still parses;
        // what is wrong is that two items claim the same bytes.
        //
        // It is laid over Virtual Disk Size, whose value no reader
        // validates, and the two sector-size items it would otherwise
        // also cover are moved above it. So every item still reads as
        // individually valid and only the overlap check can refuse the
        // image. An earlier version laid the locator over File
        // Parameters, which made the block size the locator's GUID
        // bytes: the image was refused for an invalid block size, and
        // the test passed with the overlap check deleted.
        let mut region = metadata_region(true, true);
        assert!(parse_metadata_region(&region).is_some());

        let e = METADATA_TABLE_HEADER_SIZE + 5 * METADATA_TABLE_ENTRY_SIZE;
        assert_eq!(&region[e..e + 16], &PARENT_LOCATOR_GUID);
        let item_offset = le_u32(&region, e + 16) as usize;
        let item_len = le_u32(&region, e + 20) as usize;
        let item: std::vec::Vec<u8> = region[item_offset..item_offset + item_len].to_vec();

        // Move the sector-size items clear of where the locator goes.
        for (n, guid, at) in [
            (3, LOGICAL_SECTOR_SIZE_GUID, 0x1_0800u32),
            (4, PHYSICAL_SECTOR_SIZE_GUID, 0x1_0804u32),
        ] {
            let entry = METADATA_TABLE_HEADER_SIZE + n * METADATA_TABLE_ENTRY_SIZE;
            assert_eq!(&region[entry..entry + 16], &guid);
            write_le_u32(&mut region, at as usize, 512);
            write_le_u32(&mut region, entry + 16, at);
        }
        let vds = METADATA_TABLE_HEADER_SIZE + METADATA_TABLE_ENTRY_SIZE;
        assert_eq!(&region[vds..vds + 16], &VIRTUAL_DISK_SIZE_GUID);
        let over_vds = le_u32(&region, vds + 16) as usize;
        assert!(over_vds + item_len <= 0x1_0800);

        region[over_vds..over_vds + item_len].copy_from_slice(&item);
        write_le_u32(&mut region, e + 16, over_vds as u32);
        let items = parse_metadata_region(&region);
        assert!(
            items.is_none(),
            "a parent locator covering the Virtual Disk Size item was read as sound"
        );
    }

    /// Append one metadata table entry to `region` and bump the count.
    fn append_metadata_entry(region: &mut [u8], guid: &[u8; 16], offset: u32, length: u32) {
        let count = le_u16(region, METADATA_TABLE_ENTRY_COUNT_OFFSET) as usize;
        let e = METADATA_TABLE_HEADER_SIZE + count * METADATA_TABLE_ENTRY_SIZE;
        region[e..e + 16].copy_from_slice(guid);
        write_le_u32(region, e + 16, offset);
        write_le_u32(region, e + 20, length);
        write_le_u16(
            region,
            METADATA_TABLE_ENTRY_COUNT_OFFSET,
            (count + 1) as u16,
        );
    }

    #[test]
    fn metadata_region_refuses_a_recognised_item_listed_twice() {
        // The same item, the same offset: harmless-looking, and still
        // two answers to one question. qemu-img 10.0.13 refuses this
        // exact shape (a Page 83 entry relabelled File Parameters at
        // the real item's offset) with EINVAL.
        let mut region = metadata_region(false, false);
        let fp = METADATA_TABLE_HEADER_SIZE;
        assert_eq!(&region[fp..fp + 16], &FILE_PARAMETERS_GUID);
        let fp_offset = le_u32(&region, fp + 16);
        append_metadata_entry(&mut region, &FILE_PARAMETERS_GUID, fp_offset, 8);
        assert!(
            parse_metadata_region(&region).is_none(),
            "a File Parameters item listed twice was read as sound"
        );
    }

    #[test]
    fn metadata_region_refuses_a_locator_over_the_items_after_many_entries() {
        // The shape that defeated a fixed six-slot extent array: enough
        // recognised entries ahead of the locator to fill it, so the
        // locator -- laid over the fixed items -- was never recorded
        // and never checked. Six extra Logical Sector Size entries at
        // distinct, non-overlapping offsets, then the locator.
        //
        // With one slot per GUID there is no longer an array to fill:
        // seven recognised entries means a GUID repeated, which is
        // refused on its own. This pins that the shape stays refused
        // whichever rule catches it; the rules are guarded one at a
        // time by the tests either side.
        let mut region = metadata_region(true, true);
        let e = METADATA_TABLE_HEADER_SIZE + 5 * METADATA_TABLE_ENTRY_SIZE;
        assert_eq!(&region[e..e + 16], &PARENT_LOCATOR_GUID);
        let item_offset = le_u32(&region, e + 16) as usize;
        let item_len = le_u32(&region, e + 20) as usize;
        let item: std::vec::Vec<u8> = region[item_offset..item_offset + item_len].to_vec();
        // Drop the locator entry, add the padding entries, then put the
        // locator back last, on top of the fixed items.
        write_le_u16(&mut region, METADATA_TABLE_ENTRY_COUNT_OFFSET, 5);
        for k in 0..6u32 {
            let at = 0x1_0800 + k * 0x10;
            write_le_u32(&mut region, at as usize, 512);
            append_metadata_entry(&mut region, &LOGICAL_SECTOR_SIZE_GUID, at, 4);
        }
        let over_the_items = METADATA_ITEMS_MIN_OFFSET as usize;
        region[over_the_items..over_the_items + item_len].copy_from_slice(&item);
        append_metadata_entry(
            &mut region,
            &PARENT_LOCATOR_GUID,
            over_the_items as u32,
            item_len as u32,
        );
        assert_eq!(le_u16(&region, METADATA_TABLE_ENTRY_COUNT_OFFSET), 12);
        assert!(
            parse_metadata_region(&region).is_none(),
            "a locator over the fixed items, listed after six other entries, was read as sound"
        );
    }

    #[test]
    fn metadata_region_refuses_an_item_over_one_declaring_a_short_length() {
        // File Parameters declares Length = 0, and Virtual Disk Size is
        // pointed at the same bytes. The reader still reads eight bytes
        // of each, so they overlap whatever the table says the File
        // Parameters item's length is. qemu-img reads a zero Length as
        // normal, so only the overlap is refused, not the short Length.
        let mut region = metadata_region(false, false);
        let fp = METADATA_TABLE_HEADER_SIZE;
        let vds = METADATA_TABLE_HEADER_SIZE + METADATA_TABLE_ENTRY_SIZE;
        assert_eq!(&region[fp..fp + 16], &FILE_PARAMETERS_GUID);
        assert_eq!(&region[vds..vds + 16], &VIRTUAL_DISK_SIZE_GUID);

        write_le_u32(&mut region, fp + 20, 0);
        assert!(
            parse_metadata_region(&region).is_some(),
            "a short declared Length on its own is not a refusal"
        );

        // Both declare Length 0, so neither declared extent covers a
        // byte: only the read size makes the overlap visible.
        write_le_u32(&mut region, vds + 20, 0);
        let fp_offset = le_u32(&region, fp + 16);
        write_le_u32(&mut region, vds + 16, fp_offset);
        assert!(
            parse_metadata_region(&region).is_none(),
            "an item laid over one declaring Length 0 was read as sound"
        );
    }

    #[test]
    fn metadata_region_still_accepts_items_that_merely_abut() {
        // The guard is about overlap, not adjacency: the five items
        // `build_metadata` writes are back to back, and the locator
        // starts at the first free byte above them. If a half-open
        // range were compared as closed, every image instar writes
        // would be refused.
        assert!(parse_metadata_region(&metadata_region(false, false)).is_some());
        assert!(parse_metadata_region(&metadata_region(true, true)).is_some());
    }

    #[test]
    fn metadata_region_refuses_an_item_past_the_staged_bytes() {
        let region = metadata_region(false, false);
        assert!(parse_metadata_region(&region[..0x10010]).is_none());
    }

    #[test]
    fn metadata_region_refuses_an_item_inside_the_table() {
        let mut region = metadata_region(false, false);
        let e = METADATA_TABLE_HEADER_SIZE + METADATA_TABLE_ENTRY_SIZE;
        write_le_u32(&mut region, e + 16, 0x100);
        assert!(parse_metadata_region(&region).is_none());
    }

    #[test]
    fn metadata_region_refuses_a_missing_required_item() {
        let mut region = metadata_region(false, false);
        // Overwrite the Logical Sector Size entry's GUID: table entry 3,
        // after the Page 83 Data.
        let e = METADATA_TABLE_HEADER_SIZE + 3 * METADATA_TABLE_ENTRY_SIZE;
        assert_eq!(&region[e..e + 16], &LOGICAL_SECTOR_SIZE_GUID);
        region[e..e + 16].fill(0);
        assert!(parse_metadata_region(&region).is_none());
    }

    #[test]
    fn metadata_region_refuses_an_out_of_spec_sector_size() {
        for bad in [0u32, 1024, 8192] {
            let mut region = std::vec![0u8; STAGE_REGION_LEN];
            build_metadata(
                &mut region,
                1024 * 1024,
                64 * 1024 * 1024,
                bad,
                512,
                false,
                false,
            );
            assert!(parse_metadata_region(&region).is_none(), "logical {bad}");

            let mut region = std::vec![0u8; STAGE_REGION_LEN];
            build_metadata(
                &mut region,
                1024 * 1024,
                64 * 1024 * 1024,
                512,
                bad,
                false,
                false,
            );
            assert!(parse_metadata_region(&region).is_none(), "physical {bad}");
        }
    }

    #[test]
    fn metadata_region_accepts_4k_sectors() {
        let mut region = std::vec![0u8; STAGE_REGION_LEN];
        build_metadata(
            &mut region,
            32 * 1024 * 1024,
            1 << 30,
            4096,
            4096,
            false,
            false,
        );
        let items = parse_metadata_region(&region).unwrap();
        assert_eq!(items.logical_sector_size, 4096);
        assert_eq!(items.physical_sector_size, 4096);
        assert_eq!(items.block_size, 32 * 1024 * 1024);
    }

    #[test]
    fn metadata_region_refuses_a_bad_signature() {
        let mut region = metadata_region(false, false);
        region[0] ^= 0xff;
        assert!(parse_metadata_region(&region).is_none());
    }

    #[test]
    fn ordinary_image_has_no_parent_locator_and_reads_nothing_extra() {
        let _guard = stage_lock();

        let region = metadata_region(false, false);
        let (metadata, bytes_read) = unsafe {
            install_staged_region(&region);
            parse_fixture_metadata()
        };

        let metadata = metadata.expect("ordinary metadata should parse");
        assert!(!metadata.has_parent);
        assert!(!metadata.leave_blocks_allocated);
        // Absent, not a stale or garbage locator: the table listed no
        // item, which is the only thing `Absent` is allowed to mean.
        assert!(metadata.parent_locator.is_absent());
        assert!(metadata.parent_locator.parsed().is_none());

        // The five reads this function always did — table, file
        // parameters, virtual size, logical and physical sector size —
        // and not one more. Parsing the parent locator must not change
        // what an image without a parent costs: it costs exactly what
        // it cost before parent locators were read.
        assert_eq!(bytes_read, 5 * 512);
    }

    #[test]
    fn locator_item_without_has_parent_is_reported_not_read() {
        let _guard = stage_lock();

        // A metadata table listing a parent locator item while the file
        // parameters item denies having a parent. Anomalous, and the
        // anomaly is the interesting fact — so it comes back as a
        // distinct refusal rather than as `Absent` (which would claim
        // the table listed nothing) or as a parse (which would spend
        // reads on an image that will never use the answer).
        let region = metadata_region(false, true);
        let (metadata, bytes_read) = unsafe {
            install_staged_region(&region);
            parse_fixture_metadata()
        };

        let metadata = metadata.expect("metadata should parse");
        assert!(!metadata.has_parent);
        assert!(!metadata.parent_locator.is_absent());
        assert!(metadata.parent_locator.parsed().is_none());
        match metadata.parent_locator {
            VhdxParentLocatorState::NotStaged {
                item_offset,
                item_length,
                reason,
            } => {
                assert_eq!(item_offset, 0x1_0028);
                assert!(item_length > 0);
                assert_eq!(reason, VhdxParentLocatorNotStaged::ImageClaimsNoParent);
            }
            _ => panic!("expected NotStaged"),
        }
        // Reported without reading the item.
        assert_eq!(bytes_read, 5 * 512);
    }

    #[test]
    fn differencing_image_parses_its_parent_locator() {
        let _guard = stage_lock();

        let region = metadata_region(true, true);
        let (metadata, bytes_read) = unsafe {
            install_staged_region(&region);
            parse_fixture_metadata()
        };

        let metadata = metadata.expect("differencing metadata should parse");
        assert!(metadata.has_parent);
        let locator = metadata
            .parent_locator
            .parsed()
            .expect("a differencing image's locator should be staged and parsed");
        assert!(locator.is_vhdx_locator_type());
        assert_eq!(locator.parent_linkage(), Some(HYPERV_LINKAGE.as_bytes()));
        assert_eq!(locator.relative_path(), Some(r".\parent.vhdx".as_bytes()));

        // The five metadata reads, plus whatever the item cost. The
        // extra reads land only here, which is what the `has_parent`
        // gate buys.
        assert!(bytes_read > 5 * 512);
    }

    // ====================================================================
    // Parent locator emitting (build_parent_locator, render_guid_braced)
    // ====================================================================

    /// A metadata region with the five items `build_metadata` writes,
    /// sized to hold a parent locator item above them.
    fn built_metadata_region() -> std::vec::Vec<u8> {
        let mut region = std::vec![0u8; 0x11000];
        build_metadata(
            &mut region,
            2 * 1024 * 1024,
            64 * 1024 * 1024,
            512,
            4096,
            false,
            true,
        );
        region
    }

    /// `utf16le` into a fresh buffer. The encoder is this module's
    /// existing one, which goes through `char::encode_utf16` rather
    /// than through the builder's own ASCII expander, so a test
    /// comparing against it is not comparing the builder with itself.
    fn utf16le_vec(text: &str) -> std::vec::Vec<u8> {
        let mut buf = std::vec![0u8; text.len() * 4];
        let written = utf16le(text, &mut buf);
        buf.truncate(written);
        buf
    }

    /// The parent's DataWriteGuid measured in
    /// `docs/plans/PLAN-differencing-phase-01-pin.md`, whose child's
    /// `parent_linkage` was measured to be
    /// `{f88d4d92-6fcc-408d-9bef-9b7c89f15c89}`.
    const PIN_PARENT_DATA_WRITE_GUID: [u8; 16] = [
        0x92, 0x4d, 0x8d, 0xf8, 0xcc, 0x6f, 0x8d, 0x40, 0x9b, 0xef, 0x9b, 0x7c, 0x89, 0xf1, 0x5c,
        0x89,
    ];

    #[test]
    fn render_guid_braced_matches_pin_worked_example() {
        // Asserted against the *measured* pair in the pin -- a real
        // parent's header bytes and the string a real Hyper-V child
        // carries for them -- and not against instar's own output,
        // because a wrong group order round-trips through instar
        // perfectly and fails only against Hyper-V.
        assert_eq!(
            &render_guid_braced(&PIN_PARENT_DATA_WRITE_GUID),
            b"{f88d4d92-6fcc-408d-9bef-9b7c89f15c89}"
        );
    }

    #[test]
    fn render_guid_braced_group_order_is_mixed_endian() {
        // Sixteen distinct bytes, so every position in the output
        // identifies the source byte it came from. A rendering that
        // byte-reversed all five groups, or none of them, differs from
        // this in the bytes it prints rather than only in their case.
        let guid: [u8; 16] = [
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d,
            0x0e, 0x0f,
        ];
        assert_eq!(
            &render_guid_braced(&guid),
            b"{03020100-0504-0706-0809-0a0b0c0d0e0f}"
        );
    }

    #[test]
    fn build_parent_locator_appends_where_the_table_says_it_ends() {
        // The entry index, the new count and the item offset are all
        // read rather than assumed, so that adding a sixth built-in
        // metadata item moves the locator instead of overwriting it.
        // A region whose table already claims three items must get the
        // locator as entry three, and a count of four -- if any of the
        // three were hardcoded for `build_metadata`'s five, this test
        // reports the hardcoded value.
        let mut region = built_metadata_region();
        write_le_u16(&mut region, METADATA_TABLE_ENTRY_COUNT_OFFSET, 3);

        let item_offset = PARENT_LOCATOR_ITEM_OFFSET + 0x200;
        let item_len = build_parent_locator(
            &mut region,
            item_offset,
            &PIN_PARENT_DATA_WRITE_GUID,
            KEY_RELATIVE_PATH,
            "parent.vhdx",
        )
        .expect("locator should build");

        assert_eq!(le_u16(&region, METADATA_TABLE_ENTRY_COUNT_OFFSET), 4);

        let e = METADATA_TABLE_HEADER_SIZE + 3 * METADATA_TABLE_ENTRY_SIZE;
        assert_eq!(&region[e..e + 16], &PARENT_LOCATOR_GUID);
        assert_eq!(le_u32(&region, e + 16), item_offset);
        assert_eq!(le_u32(&region, e + 20) as usize, item_len);

        // Entry four is whatever `build_metadata` left there -- the
        // builder appended at the declared index and reached no
        // further. (It is not zero: `build_metadata` writes five
        // entries, so index four is its Physical Sector Size entry.)
        let pristine = built_metadata_region();
        let e4 = METADATA_TABLE_HEADER_SIZE + 4 * METADATA_TABLE_ENTRY_SIZE;
        assert_eq!(
            &region[e4..e4 + METADATA_TABLE_ENTRY_SIZE],
            &pristine[e4..e4 + METADATA_TABLE_ENTRY_SIZE]
        );
        let item = &region[item_offset as usize..item_offset as usize + item_len];
        assert_eq!(&item[..16], &VHDX_PARENT_LOCATOR_TYPE_GUID);
    }

    #[test]
    fn build_parent_locator_refuses_a_table_that_reaches_the_item() {
        // The growing table must not run into the item data it
        // describes. A count that puts the next entry past the item
        // offset is refused rather than written over the item.
        let mut region = built_metadata_region();
        let item_offset = PARENT_LOCATOR_ITEM_OFFSET;
        let reaches = ((item_offset as usize - METADATA_TABLE_HEADER_SIZE)
            / METADATA_TABLE_ENTRY_SIZE) as u16;
        write_le_u16(&mut region, METADATA_TABLE_ENTRY_COUNT_OFFSET, reaches);
        assert_eq!(
            build_parent_locator(
                &mut region,
                item_offset,
                &PIN_PARENT_DATA_WRITE_GUID,
                KEY_RELATIVE_PATH,
                "parent.vhdx",
            ),
            Err(VhdxBuildError::BufferTooSmall)
        );
        // Refused before writing: the count is as it was left.
        assert_eq!(le_u16(&region, METADATA_TABLE_ENTRY_COUNT_OFFSET), reaches);
    }

    #[test]
    fn build_parent_locator_lays_out_every_field_at_the_pinned_offset() {
        let mut region = built_metadata_region();
        let item_len = build_parent_locator(
            &mut region,
            PARENT_LOCATOR_ITEM_OFFSET,
            &PIN_PARENT_DATA_WRITE_GUID,
            KEY_RELATIVE_PATH,
            "parent.vhdx",
        )
        .expect("locator should build");

        // 148 + key + value, with no padding: relative_path is 13
        // characters (26 bytes) and "parent.vhdx" 11 (22 bytes).
        assert_eq!(item_len, 148 + 26 + 22);

        let start = PARENT_LOCATOR_ITEM_OFFSET as usize;
        assert_eq!(start, 0x10028);
        let item = &region[start..start + item_len];

        // Header: locator type GUID, reserved, KeyValueCount.
        assert_eq!(&item[..16], &VHDX_PARENT_LOCATOR_TYPE_GUID);
        assert_eq!(le_u16(item, 16), 0);
        assert_eq!(le_u16(item, 18), 2);

        // Entry 0, parent_linkage: key at +44 (28 bytes), value at +98
        // (76 bytes).
        assert_eq!(le_u32(item, 20), 44);
        assert_eq!(le_u32(item, 24), 98);
        assert_eq!(le_u16(item, 28), 28);
        assert_eq!(le_u16(item, 30), 76);

        // Entry 1, the path key: key at +72 (26 bytes), value at +174
        // (22 bytes).
        assert_eq!(le_u32(item, 32), 72);
        assert_eq!(le_u32(item, 36), 174);
        assert_eq!(le_u16(item, 40), 26);
        assert_eq!(le_u16(item, 42), 22);

        // Keys before values, each UTF-16 little endian with no NUL
        // terminator and no padding between them.
        assert_eq!(&item[44..72], &utf16le_vec("parent_linkage")[..]);
        assert_eq!(&item[72..98], &utf16le_vec("relative_path")[..]);
        assert_eq!(
            &item[98..174],
            &utf16le_vec("{f88d4d92-6fcc-408d-9bef-9b7c89f15c89}")[..]
        );
        assert_eq!(&item[174..196], &utf16le_vec("parent.vhdx")[..]);
    }

    #[test]
    fn build_parent_locator_writes_the_metadata_table_entry() {
        let mut region = built_metadata_region();
        assert_eq!(le_u16(&region, METADATA_TABLE_ENTRY_COUNT_OFFSET), 5);

        let item_len = build_parent_locator(
            &mut region,
            PARENT_LOCATOR_ITEM_OFFSET,
            &PIN_PARENT_DATA_WRITE_GUID,
            KEY_RELATIVE_PATH,
            "parent.vhdx",
        )
        .expect("locator should build");

        assert_eq!(le_u16(&region, METADATA_TABLE_ENTRY_COUNT_OFFSET), 6);

        let e = METADATA_TABLE_HEADER_SIZE + 5 * METADATA_TABLE_ENTRY_SIZE;
        assert_eq!(e, 0xC0);
        assert_eq!(&region[e..e + 16], &PARENT_LOCATOR_GUID);
        assert_eq!(le_u32(&region, e + 16), 0x10028);
        assert_eq!(le_u32(&region, e + 20), item_len as u32);
        assert_eq!(le_u32(&region, e + 24), 0x0000_0004);
        assert_eq!(le_u32(&region, e + 28), 0);

        // The five entries build_metadata wrote are untouched: the
        // locator is appended, not rewritten over one of them.
        let file_params = METADATA_TABLE_HEADER_SIZE;
        assert_eq!(le_u32(&region, file_params + 16), 0x10000);
        assert_eq!(le_u32(&region, file_params + 20), 8);
    }

    #[test]
    fn build_parent_locator_round_trips_through_parse_parent_locator() {
        let mut region = built_metadata_region();
        let item_len = build_parent_locator(
            &mut region,
            PARENT_LOCATOR_ITEM_OFFSET,
            &PIN_PARENT_DATA_WRITE_GUID,
            KEY_RELATIVE_PATH,
            "../images/parent.vhdx",
        )
        .expect("locator should build");

        let start = PARENT_LOCATOR_ITEM_OFFSET as usize;
        let locator =
            parse_parent_locator(&region[start..start + item_len]).expect("item should parse");

        assert_eq!(locator.defect, None);
        assert!(locator.is_vhdx_locator_type());
        assert_eq!(locator.reserved, 0);
        assert_eq!(locator.key_value_count, 2);
        assert_eq!(locator.entries().len(), 2);
        for entry in locator.entries() {
            assert_eq!(entry.defect, None);
        }
        assert_eq!(
            locator.parent_linkage(),
            Some(&b"{f88d4d92-6fcc-408d-9bef-9b7c89f15c89}"[..])
        );
        assert!(locator.linkage_matches(&render_guid_braced(&PIN_PARENT_DATA_WRITE_GUID)));
        assert_eq!(
            locator.preferred_path(),
            Some(&b"../images/parent.vhdx"[..])
        );
        assert_eq!(locator.relative_path(), Some(&b"../images/parent.vhdx"[..]));
        assert_eq!(locator.absolute_win32_path(), None);
        assert_eq!(locator.volume_path(), None);
    }

    #[test]
    fn build_parent_locator_round_trips_an_absolute_win32_path_key() {
        let mut region = built_metadata_region();
        let item_len = build_parent_locator(
            &mut region,
            PARENT_LOCATOR_ITEM_OFFSET,
            &PIN_PARENT_DATA_WRITE_GUID,
            KEY_ABSOLUTE_WIN32_PATH,
            "/srv/images/parent.vhdx",
        )
        .expect("locator should build");

        // absolute_win32_path is six characters longer than
        // relative_path, and the item grows by exactly those twelve
        // bytes plus the longer value.
        assert_eq!(item_len, 148 + 38 + 46);

        let start = PARENT_LOCATOR_ITEM_OFFSET as usize;
        let locator =
            parse_parent_locator(&region[start..start + item_len]).expect("item should parse");
        assert_eq!(locator.defect, None);
        assert_eq!(
            locator.absolute_win32_path(),
            Some(&b"/srv/images/parent.vhdx"[..])
        );
        assert_eq!(locator.relative_path(), None);
        assert_eq!(
            locator.preferred_path(),
            Some(&b"/srv/images/parent.vhdx"[..])
        );
    }

    #[test]
    fn build_parent_locator_refuses_a_key_it_does_not_emit() {
        let mut region = built_metadata_region();
        let pristine = region.clone();

        // volume_path is a real spec key, and refused like any other:
        // it needs a Windows volume GUID no Linux producer can obtain.
        assert_eq!(
            build_parent_locator(
                &mut region,
                PARENT_LOCATOR_ITEM_OFFSET,
                &PIN_PARENT_DATA_WRITE_GUID,
                KEY_VOLUME_PATH,
                "x"
            ),
            Err(VhdxBuildError::UnknownKey)
        );
        assert_eq!(
            build_parent_locator(
                &mut region,
                PARENT_LOCATOR_ITEM_OFFSET,
                &PIN_PARENT_DATA_WRITE_GUID,
                KEY_PARENT_LINKAGE,
                "x"
            ),
            Err(VhdxBuildError::UnknownKey)
        );
        assert_eq!(
            build_parent_locator(
                &mut region,
                PARENT_LOCATOR_ITEM_OFFSET,
                &PIN_PARENT_DATA_WRITE_GUID,
                b"relative_pat",
                "x"
            ),
            Err(VhdxBuildError::UnknownKey)
        );
        assert_eq!(region, pristine);
    }

    #[test]
    fn build_parent_locator_refuses_an_empty_path() {
        let mut region = built_metadata_region();
        let pristine = region.clone();
        assert_eq!(
            build_parent_locator(
                &mut region,
                PARENT_LOCATOR_ITEM_OFFSET,
                &PIN_PARENT_DATA_WRITE_GUID,
                KEY_RELATIVE_PATH,
                ""
            ),
            Err(VhdxBuildError::PathEmpty)
        );
        assert_eq!(region, pristine);
    }

    #[test]
    fn build_parent_locator_path_limit_is_260_utf16_code_units() {
        // 260 code units is MAX_PARENT_LOCATOR_VALUE_UTF16_BYTES (520 bytes),
        // the bound this crate's own parser marks ValueTooLong past --
        // so 260 must build and parse clean, and 261 must be refused
        // rather than written and then flagged by our own reader.
        let longest = core::str::from_utf8(&[b'a'; 260]).expect("ascii is utf-8");
        let too_long = core::str::from_utf8(&[b'a'; 261]).expect("ascii is utf-8");

        let mut region = built_metadata_region();
        let item_len = build_parent_locator(
            &mut region,
            PARENT_LOCATOR_ITEM_OFFSET,
            &PIN_PARENT_DATA_WRITE_GUID,
            KEY_RELATIVE_PATH,
            longest,
        )
        .expect("260 code units should build");
        assert_eq!(item_len, 148 + 26 + 520);

        let start = PARENT_LOCATOR_ITEM_OFFSET as usize;
        let locator =
            parse_parent_locator(&region[start..start + item_len]).expect("item should parse");
        assert_eq!(locator.defect, None);
        assert_eq!(locator.preferred_path(), Some(&[b'a'; 260][..]));

        let mut fresh = built_metadata_region();
        let pristine = fresh.clone();
        assert_eq!(
            build_parent_locator(
                &mut fresh,
                PARENT_LOCATOR_ITEM_OFFSET,
                &PIN_PARENT_DATA_WRITE_GUID,
                KEY_RELATIVE_PATH,
                too_long
            ),
            Err(VhdxBuildError::PathTooLong)
        );
        assert_eq!(fresh, pristine);
    }

    #[test]
    fn build_parent_locator_counts_a_non_bmp_character_as_two_code_units() {
        // U+1F600 is one character, one `char`, four UTF-8 bytes and
        // *two* UTF-16 code units. The limit is code units, so 130 of
        // them exhaust the same budget 260 ASCII characters do, and 131
        // overruns it -- even though 131 characters is half the
        // character count the ASCII case accepts.
        let mut buf = [0u8; 131 * 4];
        for chunk in buf.chunks_mut(4) {
            chunk.copy_from_slice("\u{1F600}".as_bytes());
        }
        let at_limit = core::str::from_utf8(&buf[..130 * 4]).expect("well-formed utf-8");
        let over_limit = core::str::from_utf8(&buf).expect("well-formed utf-8");
        assert_eq!(at_limit.chars().count(), 130);
        assert_eq!(over_limit.chars().count(), 131);

        let mut region = built_metadata_region();
        let item_len = build_parent_locator(
            &mut region,
            PARENT_LOCATOR_ITEM_OFFSET,
            &PIN_PARENT_DATA_WRITE_GUID,
            KEY_RELATIVE_PATH,
            at_limit,
        )
        .expect("260 code units should build");
        assert_eq!(item_len, 148 + 26 + 520);

        let mut fresh = built_metadata_region();
        assert_eq!(
            build_parent_locator(
                &mut fresh,
                PARENT_LOCATOR_ITEM_OFFSET,
                &PIN_PARENT_DATA_WRITE_GUID,
                KEY_RELATIVE_PATH,
                over_limit
            ),
            Err(VhdxBuildError::PathTooLong)
        );
    }

    #[test]
    fn build_parent_locator_refuses_a_short_region_without_writing() {
        // One byte short of the item's end. Nothing may be written --
        // in particular the entry count must still say five, or the
        // region would describe an item that is not there.
        let mut region = std::vec![0u8; 0x11000];
        build_metadata(
            &mut region,
            2 * 1024 * 1024,
            64 * 1024 * 1024,
            512,
            4096,
            false,
            true,
        );
        let item_len = 148 + 26 + 22;
        region.truncate(PARENT_LOCATOR_ITEM_OFFSET as usize + item_len - 1);
        let pristine = region.clone();

        assert_eq!(
            build_parent_locator(
                &mut region,
                PARENT_LOCATOR_ITEM_OFFSET,
                &PIN_PARENT_DATA_WRITE_GUID,
                KEY_RELATIVE_PATH,
                "parent.vhdx"
            ),
            Err(VhdxBuildError::BufferTooSmall)
        );
        assert_eq!(region, pristine);
        assert_eq!(le_u16(&region, METADATA_TABLE_ENTRY_COUNT_OFFSET), 5);

        // And exactly the item's length is enough.
        let mut exact = std::vec![0u8; 0x11000];
        build_metadata(
            &mut exact,
            2 * 1024 * 1024,
            64 * 1024 * 1024,
            512,
            4096,
            false,
            true,
        );
        exact.truncate(PARENT_LOCATOR_ITEM_OFFSET as usize + item_len);
        assert_eq!(
            build_parent_locator(
                &mut exact,
                PARENT_LOCATOR_ITEM_OFFSET,
                &PIN_PARENT_DATA_WRITE_GUID,
                KEY_RELATIVE_PATH,
                "parent.vhdx"
            ),
            Ok(item_len)
        );
    }

    // ====================================================================
    // Active-header selection
    // ====================================================================

    /// Enough of a VHDX file to hold both headers: header 2 starts at
    /// `HEADER2_OFFSET` and is `HEADER_SIZE` long.
    const HEADERS_REGION_LEN: usize = HEADER2_OFFSET as usize + HEADER_SIZE;

    /// The two header slots of a VHDX file, served one sector at a time
    /// through a `CallTable`, so `read_active_header` can be driven
    /// without a device. Nothing else in the file is populated —
    /// selection reads the headers and nothing further.
    struct HeadersFixture {
        region: [u8; HEADERS_REGION_LEN],
    }

    // Same shape and the same reason as `STAGE_FIXTURE`: the reader is
    // an `extern "C" fn` and closes over nothing, so the fixture has to
    // be a global and the lock is what keeps concurrent tests off each
    // other's bytes.
    static HEADERS_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    static mut HEADERS_FIXTURE: HeadersFixture = HeadersFixture {
        region: [0u8; HEADERS_REGION_LEN],
    };

    fn headers_lock() -> std::sync::MutexGuard<'static, ()> {
        HEADERS_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Serve one sector out of the headers fixture.
    ///
    /// Every access goes through a raw pointer rather than a reference,
    /// because a reference to a `static mut` is what `static_mut_refs`
    /// forbids.
    unsafe extern "C" fn headers_read_sector(
        _device_idx: u32,
        sector: u64,
        out_buf: *mut u8,
        sector_size: usize,
    ) -> bool {
        let start = (sector as usize).saturating_mul(sector_size);
        match start.checked_add(sector_size) {
            Some(end) if end <= HEADERS_REGION_LEN => {}
            _ => return false,
        }
        let base = core::ptr::addr_of!(HEADERS_FIXTURE.region) as *const u8;
        core::ptr::copy_nonoverlapping(base.add(start), out_buf, sector_size);
        true
    }

    /// Zero the fixture and place each supplied header image in its
    /// slot. A `None` slot is left as zeros, which fails
    /// `VhdxHeader::parse`'s signature check — an unparseable header.
    ///
    /// # Safety
    ///
    /// The caller must hold `HEADERS_LOCK` for as long as it then uses
    /// the fixture.
    unsafe fn install_headers(header1: Option<&[u8]>, header2: Option<&[u8]>) {
        let region = core::ptr::addr_of_mut!(HEADERS_FIXTURE.region) as *mut u8;
        core::ptr::write_bytes(region, 0, HEADERS_REGION_LEN);
        for (offset, image) in [
            (HEADER1_OFFSET as usize, header1),
            (HEADER2_OFFSET as usize, header2),
        ] {
            if let Some(bytes) = image {
                assert_eq!(bytes.len(), HEADER_SIZE);
                core::ptr::copy_nonoverlapping(bytes.as_ptr(), region.add(offset), HEADER_SIZE);
            }
        }
    }

    /// Run `VhdxState::read_active_header` against the fixture.
    ///
    /// # Safety
    ///
    /// The caller must hold `HEADERS_LOCK`.
    unsafe fn read_active(sector_size: usize) -> Option<VhdxHeader> {
        let call_table = shared::CallTable {
            read_input_sector: headers_read_sector,
            ..stub_call_table()
        };
        let mut bytes_read = 0u64;
        VhdxState::read_active_header(
            &call_table,
            0,
            sector_size,
            (HEADERS_REGION_LEN / sector_size) as u64,
            &mut bytes_read,
        )
    }

    /// A header with the given sequence number, as `build_header`
    /// writes it — including the `DataWriteGuid` it derives from that
    /// sequence number, which is what makes the two headers in a test
    /// distinguishable.
    fn header_image(sequence_number: u64) -> [u8; HEADER_SIZE] {
        let mut buf = [0u8; HEADER_SIZE];
        build_header(&mut buf, sequence_number);
        buf
    }

    fn guid_of(buf: &[u8]) -> [u8; 16] {
        let mut guid = [0u8; 16];
        guid.copy_from_slice(
            &buf[HEADER_DATA_WRITE_GUID_OFFSET..HEADER_DATA_WRITE_GUID_OFFSET + 16],
        );
        guid
    }

    #[test]
    fn active_header_is_the_higher_sequence_number() {
        // Header 2 is the newer one, so its DataWriteGuid is the
        // identity a differencing child of this parent must record.
        for sector_size in [512usize, 4096] {
            let _guard = headers_lock();
            let h1 = header_image(1);
            let h2 = header_image(9);
            let active = unsafe {
                install_headers(Some(&h1), Some(&h2));
                read_active(sector_size)
            }
            .expect("both headers parse");
            assert_eq!(active.sequence_number, 9, "sector_size {sector_size}");
            assert_eq!(
                active.data_write_guid,
                guid_of(&h2),
                "sector_size {sector_size}"
            );
            assert_ne!(active.data_write_guid, guid_of(&h1));
        }
    }

    #[test]
    fn active_header_is_header_one_when_sequence_numbers_tie() {
        // `build_header` derives the GUID from the sequence number, so
        // two headers with the same sequence number would be
        // indistinguishable. Give header 2 a marker GUID and re-checksum
        // it, so a wrong tie-break is visible rather than silent.
        for sector_size in [512usize, 4096] {
            let _guard = headers_lock();
            let h1 = header_image(5);
            let mut h2 = header_image(5);
            let marker = [0xa5u8; 16];
            h2[HEADER_DATA_WRITE_GUID_OFFSET..HEADER_DATA_WRITE_GUID_OFFSET + 16]
                .copy_from_slice(&marker);
            let checksum = compute_crc32c(&h2[..HEADER_SIZE], HEADER_CHECKSUM_OFFSET);
            write_le_u32(&mut h2, HEADER_CHECKSUM_OFFSET, checksum);
            assert!(VhdxHeader::parse(&h2).is_some(), "re-checksummed header 2");

            let active = unsafe {
                install_headers(Some(&h1), Some(&h2));
                read_active(sector_size)
            }
            .expect("both headers parse");
            assert_eq!(active.sequence_number, 5, "sector_size {sector_size}");
            assert_eq!(
                active.data_write_guid,
                guid_of(&h1),
                "a tie must pick header 1, sector_size {sector_size}"
            );
            assert_ne!(active.data_write_guid, marker);
        }
    }

    #[test]
    fn active_header_falls_back_to_the_one_that_parses() {
        let h = header_image(3);

        let from_header2 = {
            let _guard = headers_lock();
            unsafe {
                install_headers(None, Some(&h));
                read_active(512)
            }
        }
        .expect("header 2 parses");
        assert_eq!(from_header2.data_write_guid, guid_of(&h));

        let from_header1 = {
            let _guard = headers_lock();
            unsafe {
                install_headers(Some(&h), None);
                read_active(512)
            }
        }
        .expect("header 1 parses");
        assert_eq!(from_header1.data_write_guid, guid_of(&h));
    }

    #[test]
    fn no_active_header_when_neither_parses() {
        let _guard = headers_lock();
        let active = unsafe {
            install_headers(None, None);
            read_active(512)
        };
        assert!(active.is_none());
    }

    // ====================================================================
    // Sector bitmap tests
    // ====================================================================

    /// Drive the coalescer over an in-memory bitmap, reporting how many
    /// byte fetches it needed.
    fn run_over(
        bitmap: &[u8],
        first_sector: u32,
        sector_count: u32,
        sectors_per_group: u32,
    ) -> (Option<SectorOwnershipRun>, usize) {
        let mut fetches = 0usize;
        let run = coalesce_ownership_run(
            first_sector,
            sector_count,
            sectors_per_group,
            bitmap.len() as u32,
            |byte_index| {
                fetches += 1;
                bitmap.get(byte_index as usize).copied()
            },
        );
        (run, fetches)
    }

    /// A `VhdxState` with no device behind it, for the arithmetic-only
    /// accessors. The cache pointers are never dereferenced because no
    /// I/O is performed.
    fn arithmetic_only_state(block_size: u32, logical_sector_size: u32) -> VhdxState {
        // The definition `init` uses, so the geometry under test is one
        // a real image could have.
        let chunk_ratio = ((1u64 << 23) * logical_sector_size as u64) / block_size as u64;
        VhdxState {
            device_idx: 0,
            block_size,
            virtual_disk_size: 16 * 1024 * 1024,
            logical_sector_size,
            bat_offset: 3 * 1024 * 1024,
            total_bat_entries: 16,
            // 16 blocks of this size are a fraction of one chunk
            // group, so the group's bitmap entry is the last entry a
            // differencing BAT of this geometry holds.
            sb_bat_entry_bound: chunk_ratio as u32 + 1,
            chunk_ratio: chunk_ratio as u32,
            // Unused by the arithmetic-only accessors this state is
            // built for.
            regions: [(0, 0); 8],
            region_count: 0,
            has_parent: true,
            block_table_malformed: false,
            bat_cached_sector: u64::MAX,
            bat_cache_buf: core::ptr::null_mut(),
            data_cached_sector: u64::MAX,
            data_cache_buf: core::ptr::null_mut(),
        }
    }

    #[test]
    fn sector_bitmap_is_least_significant_bit_first() {
        // The property that separates VHDX from VHD. Under VHD's
        // most-significant-bit-first order these two assertions would
        // be exactly swapped.
        assert!(sector_bit_is_child_owned(0x01, 0));
        assert!(!sector_bit_is_child_owned(0x01, 7));
        assert!(sector_bit_is_child_owned(0x80, 7));
        assert!(!sector_bit_is_child_owned(0x80, 0));

        for sector in 0..8u32 {
            assert_eq!(sector_bit_is_child_owned(0x01, sector), sector == 0);
            assert_eq!(sector_bit_is_child_owned(0x80, sector), sector == 7);
        }
        // 0x0F describes the chunk's sectors 0..4, not 4..8.
        for sector in 0..8u32 {
            assert_eq!(sector_bit_is_child_owned(0x0F, sector), sector < 4);
        }
    }

    #[test]
    fn sector_bitmap_set_bit_means_child_and_clear_means_parent() {
        for sector in 0..8u32 {
            assert!(sector_bit_is_child_owned(0xFF, sector));
            assert!(!sector_bit_is_child_owned(0x00, sector));
        }
    }

    #[test]
    fn sector_bitmap_bit_index_repeats_every_eight_sectors() {
        // The byte is the caller's choice; the helper only picks the
        // bit within it, so sector 8 tests the same bit as sector 0.
        assert!(sector_bit_is_child_owned(0x01, 8));
        assert!(sector_bit_is_child_owned(0x01, 8_388_600));
        assert!(!sector_bit_is_child_owned(0x01, 9));
    }

    #[test]
    fn ownership_run_all_ones_covers_the_whole_request() {
        let bitmap = [0xFFu8; 512];
        let (run, fetches) = run_over(&bitmap, 0, 128, 4096);
        assert_eq!(
            run,
            Some(SectorOwnershipRun {
                child_owned: true,
                sectors: 128,
            })
        );
        // One fetch per bitmap byte the run touches, not one per
        // sector.
        assert_eq!(fetches, 16);
    }

    #[test]
    fn ownership_run_all_zeros_covers_the_whole_request() {
        let bitmap = [0x00u8; 512];
        let (run, fetches) = run_over(&bitmap, 0, 128, 4096);
        assert_eq!(
            run,
            Some(SectorOwnershipRun {
                child_owned: false,
                sectors: 128,
            })
        );
        assert_eq!(fetches, 16);
    }

    #[test]
    fn ownership_run_stops_where_ownership_changes() {
        let mut bitmap = [0x00u8; 512];
        // 0x0F is asymmetric: read most significant bit first it would
        // describe sectors 4..8 instead, and this run would be zero
        // sectors long rather than four.
        bitmap[0] = 0x0F;
        let (run, _) = run_over(&bitmap, 0, 128, 4096);
        assert_eq!(
            run,
            Some(SectorOwnershipRun {
                child_owned: true,
                sectors: 4,
            })
        );
    }

    #[test]
    fn ownership_run_crosses_a_bitmap_byte_boundary() {
        let mut bitmap = [0x00u8; 512];
        bitmap[0] = 0x0F;
        bitmap[2] = 0xFF;
        // Sectors 4..8 are the parent's (the high nibble of byte 0) and
        // so is all of byte 1, so the run is 12 sectors long and ends
        // where byte 2 hands ownership back to the child.
        let (run, _) = run_over(&bitmap, 4, 128, 4096);
        assert_eq!(
            run,
            Some(SectorOwnershipRun {
                child_owned: false,
                sectors: 12,
            })
        );
    }

    #[test]
    fn ownership_run_may_start_and_end_part_way_through_a_byte() {
        let mut bitmap = [0x00u8; 512];
        // Sectors 3..8 are the child's, and byte 1 continues the run
        // for two more before handing it back.
        bitmap[0] = 0xF8;
        bitmap[1] = 0x03;
        let (run, fetches) = run_over(&bitmap, 3, 128, 4096);
        assert_eq!(
            run,
            Some(SectorOwnershipRun {
                child_owned: true,
                sectors: 7,
            })
        );
        assert_eq!(fetches, 2);
        // The sectors either side of that run belong to the parent.
        assert_eq!(
            run_over(&bitmap, 0, 128, 4096).0,
            Some(SectorOwnershipRun {
                child_owned: false,
                sectors: 3,
            })
        );
        assert_eq!(
            run_over(&bitmap, 10, 128, 4096).0,
            Some(SectorOwnershipRun {
                child_owned: false,
                sectors: 128,
            })
        );
    }

    #[test]
    fn ownership_run_of_a_single_sector() {
        let bitmap = [0xFFu8; 512];
        let (run, fetches) = run_over(&bitmap, 7, 1, 4096);
        assert_eq!(
            run,
            Some(SectorOwnershipRun {
                child_owned: true,
                sectors: 1,
            })
        );
        assert_eq!(fetches, 1);
    }

    #[test]
    fn ownership_run_is_clamped_to_the_chunks_own_sectors() {
        let bitmap = [0xFFu8; 512];
        // A caller's chunk can ask for more sectors than the bitmap
        // covers; the run must stop at the chunk's last sector.
        let (run, _) = run_over(&bitmap, 0, 128, 4);
        assert_eq!(
            run,
            Some(SectorOwnershipRun {
                child_owned: true,
                sectors: 4,
            })
        );
        let (run, _) = run_over(&bitmap, 3, 128, 4);
        assert_eq!(
            run,
            Some(SectorOwnershipRun {
                child_owned: true,
                sectors: 1,
            })
        );
    }

    #[test]
    fn ownership_run_refuses_a_request_outside_the_chunk() {
        let bitmap = [0xFFu8; 512];
        assert_eq!(run_over(&bitmap, 4, 1, 4).0, None);
        assert_eq!(run_over(&bitmap, 0, 0, 4).0, None);
        assert_eq!(run_over(&bitmap, 0, 1, 0).0, None);
    }

    #[test]
    fn ownership_run_refuses_a_chunk_without_a_bitmap() {
        assert_eq!(run_over(&[], 0, 1, 4096).0, None);
    }

    #[test]
    fn ownership_run_refuses_to_read_past_a_short_bitmap() {
        // A one-byte bitmap describes only the first eight sectors.
        // Asking about a later one is refused rather than answered
        // from whatever follows the bitmap.
        assert_eq!(run_over(&[0xFF], 8, 1, 4096).0, None);
        let (run, fetches) = run_over(&[0xFF], 0, 128, 4096);
        assert_eq!(
            run,
            Some(SectorOwnershipRun {
                child_owned: true,
                sectors: 8,
            })
        );
        assert_eq!(fetches, 1);
    }

    #[test]
    fn ownership_run_propagates_a_fetch_failure() {
        assert_eq!(coalesce_ownership_run(0, 128, 4096, 512, |_| None), None);
        // A failure part way through a run fails the whole run rather
        // than returning the sectors read so far.
        let mut calls = 0usize;
        let run = coalesce_ownership_run(0, 128, 4096, 512, |_| {
            calls += 1;
            if calls > 1 {
                None
            } else {
                Some(0xFF)
            }
        });
        assert_eq!(run, None);
    }

    #[test]
    fn a_differencing_bat_holds_its_last_groups_sector_bitmap() {
        // At the common geometry -- 1 MiB blocks and 512-byte logical
        // sectors -- a chunk group is 4096 payload blocks, so 4 GiB of
        // virtual disk. `dynamic` is the entry count an image with no
        // parent needs: one per payload block plus the bitmap entry
        // between each whole group and the payload block after it. A
        // differencing image pads to whole groups instead, because the
        // group's bitmap entry sits at the end of the group however
        // little of the group the disk fills.
        for (blocks, dynamic, last_sb) in [
            // A 16 MiB disk: a fraction of one group, and the shape of
            // the project's own differencing fixture.
            (16u64, 16u64, 4096u64),
            // 4 GiB: exactly one group.
            (4096, 4096, 4096),
            // 8 GiB: exactly two.
            (8192, 8193, 8193),
        ] {
            assert_eq!(bat_entry_count(blocks, 4096, false), Some(dynamic));
            let padded = differencing_bat_entry_count(blocks, 4096).unwrap();
            let sb = sb_bat_index(blocks - 1, 4096).unwrap();
            assert_eq!(sb, last_sb, "last bitmap entry of a {blocks}-block disk");
            assert!(
                sb < padded,
                "a {blocks}-block differencing BAT of {padded} entries must \
                 reach its last bitmap entry at {sb}"
            );
            // And the point of the padding: the shorter rule never
            // reaches the last group's bitmap entry, not even when the
            // disk ends on a group boundary, because nothing follows
            // that entry in an image with no parent.
            assert!(
                sb >= dynamic,
                "the dynamic count of {dynamic} entries must stop short \
                 of the last bitmap entry at {sb}"
            );
        }
    }

    #[test]
    fn sb_bat_index_lands_at_the_end_of_its_own_group() {
        // The first group is BAT 0..4095 plus its bitmap entry at
        // 4096; the second is 4097..8192 plus its bitmap entry at
        // 8193. Block 5000 sits at 4097 + 904 = 5001, so its bitmap
        // entry is 8193 and not, as the payload-side arithmetic alone
        // would suggest, something near 5001.
        assert_eq!(sb_bat_index(5000, 4096), Some(8193));
        assert_eq!(sb_bat_index(0, 4096), Some(4096));
        assert_eq!(sb_bat_index(4095, 4096), Some(4096));
        assert_eq!(sb_bat_index(4096, 4096), Some(8193));
        assert_eq!(sb_bat_index(8191, 4096), Some(8193));
        assert_eq!(sb_bat_index(8192, 4096), Some(12290));
        // A one-block chunk still interleaves one bitmap entry per
        // payload entry.
        assert_eq!(sb_bat_index(0, 1), Some(1));
        assert_eq!(sb_bat_index(1, 1), Some(3));
        assert_eq!(sb_bat_index(2, 1), Some(5));
    }

    #[test]
    fn sb_bat_index_refuses_a_degenerate_chunk_ratio() {
        assert_eq!(sb_bat_index(0, 0), None);
        assert_eq!(sb_bat_index(u64::MAX, 1), None);
    }

    #[test]
    fn sector_in_chunk_group_is_relative_to_the_group() {
        // 1 MiB blocks with 512 byte sectors give chunk_ratio 4096, so
        // a group covers 4096 MiB and block 5000 is 904 MiB into the
        // second group.
        let block_size = 1024 * 1024;
        let offset = 5000u64 * 1024 * 1024;
        assert_eq!(
            sector_in_chunk_group(offset, block_size, 4096, 512),
            Some(904 * 1024 * 1024 / 512)
        );
        // The first group starts the numbering again at zero.
        assert_eq!(sector_in_chunk_group(0, block_size, 4096, 512), Some(0));
        assert_eq!(sector_in_chunk_group(512, block_size, 4096, 512), Some(1));
        assert_eq!(
            sector_in_chunk_group(4096 * 1024 * 1024, block_size, 4096, 512),
            Some(0)
        );
    }

    #[test]
    fn sector_in_chunk_group_counts_the_images_own_sector_size() {
        // Unlike VHD, which always counts 512 byte sectors, VHDX
        // counts logical_sector_size, so the same byte offset is a
        // different bit index in a 4096 byte sector image.
        let block_size = 32 * 1024 * 1024;
        assert_eq!(sector_in_chunk_group(8192, block_size, 1024, 4096), Some(2));
        assert_eq!(sector_in_chunk_group(8192, block_size, 2048, 512), Some(16));
        // A 4096 byte sector image's second group begins at
        // 1024 * 32 MiB.
        let group_bytes = 1024u64 * 32 * 1024 * 1024;
        assert_eq!(
            sector_in_chunk_group(group_bytes + 4096, block_size, 1024, 4096),
            Some(1)
        );
    }

    #[test]
    fn sector_in_chunk_group_refuses_a_degenerate_geometry() {
        assert_eq!(sector_in_chunk_group(0, 0, 4096, 512), None);
        assert_eq!(sector_in_chunk_group(0, 1024 * 1024, 0, 512), None);
        assert_eq!(sector_in_chunk_group(0, 1024 * 1024, 4096, 0), None);
    }

    #[test]
    fn a_chunk_covers_exactly_one_bitmap_blocks_worth_of_sectors() {
        // 2^20 bitmap bytes is 2^23 bits, and the definition of
        // chunk_ratio makes a chunk 2^23 sectors however large the
        // blocks and the sectors are. Both legal sector sizes.
        assert_eq!(
            arithmetic_only_state(2 * 1024 * 1024, 512).sectors_per_chunk_group(),
            Some(1 << 23)
        );
        assert_eq!(
            arithmetic_only_state(32 * 1024 * 1024, 512).sectors_per_chunk_group(),
            Some(1 << 23)
        );
        assert_eq!(
            arithmetic_only_state(32 * 1024 * 1024, 4096).sectors_per_chunk_group(),
            Some(1 << 23)
        );
        assert_eq!(
            arithmetic_only_state(1024 * 1024, 4096).sectors_per_chunk_group(),
            Some(1 << 23)
        );
        assert_eq!(u64::from(SB_BLOCK_SIZE) * 8, 1 << 23);
    }

    #[test]
    fn sectors_per_chunk_group_refuses_a_degenerate_geometry() {
        let mut state = arithmetic_only_state(2 * 1024 * 1024, 512);
        state.logical_sector_size = 0;
        assert_eq!(state.sectors_per_chunk_group(), None);
        let mut state = arithmetic_only_state(2 * 1024 * 1024, 512);
        state.chunk_ratio = 0;
        // A group spanning no sectors describes nothing, so it is
        // refused here rather than passed on as a group of size zero.
        assert_eq!(state.sectors_per_chunk_group(), None);
    }
}
