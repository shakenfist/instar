//! Format detection for disk images.
//!
//! This module provides shared format detection logic for identifying disk image
//! formats from their headers. It is used by multiple operations (info, check,
//! convert, resize) to avoid code duplication.

use crate::ImageFormat;

// Magic numbers for format detection (big-endian where noted)
/// QCOW2 magic: "QFI\xfb" (big-endian at offset 0)
pub const QCOW2_MAGIC: u32 = 0x514649fb;
/// QCOW header version that identifies the v1 ("qcow") format. QCOW1 and
/// QCOW2 share the [`QCOW2_MAGIC`] 4-byte magic; the BE u32 version field
/// at offset 4 is what tells them apart (1 == qcow1).
pub const QCOW_VERSION_1: u32 = 1;
/// VMDK4 magic: "VMDK" (little-endian at offset 0)
pub const VMDK4_MAGIC: u32 = 0x564d444b;
/// VMDK3 magic: "COWD" (little-endian at offset 0)
pub const VMDK3_MAGIC: u32 = 0x434f5744;
/// VHD cookie: "conectix" (big-endian at footer offset 0)
pub const VHD_COOKIE: u64 = 0x636f6e6563746978;
/// Size of a VHD footer in bytes.
pub const VHD_FOOTER_SIZE: usize = 512;
/// Byte offset of the checksum field within a VHD footer.
pub const VHD_FOOTER_CHECKSUM_OFFSET: usize = 64;
/// VDI magic signature (little-endian at offset 64)
pub const VDI_MAGIC: u32 = 0xbeda107f;
/// QED magic: "QED\0" (little-endian at offset 0)
pub const QED_MAGIC: u32 = 0x00444551;
/// VHDX signature: "vhdxfile" (little-endian at offset 0)
pub const VHDX_SIGNATURE: u64 = 0x656c696678646876;
/// VDI signature offset in header
pub const VDI_SIGNATURE_OFFSET: usize = 64;
/// LUKS magic: "LUKS\xba\xbe" (6 bytes at offset 0)
pub const LUKS_MAGIC: [u8; 6] = [0x4c, 0x55, 0x4b, 0x53, 0xba, 0xbe];
/// VMDK text descriptor leading comment. A monolithicFlat VMDK has
/// a descriptor file (distinct from the flat extent file) whose
/// first line is exactly this string — no binary magic. Detection
/// is strict on this prefix so random text files can't be
/// misidentified.
pub const VMDK_DESCRIPTOR_MAGIC: &[u8] = b"# Disk DescriptorFile";

// ISO 9660 format constants
/// ISO 9660 Primary Volume Descriptor byte offset (sector 16 for 2048-byte CD sectors)
pub const ISO_MAGIC_BYTE_OFFSET: usize = 32769;
/// ISO 9660 standard identifier "CD001"
pub const ISO_MAGIC: [u8; 5] = *b"CD001";

// Parallels format constants (qemu block/parallels.c `parallels_probe`)
/// Legacy Parallels magic (16 bytes at offset 0, no NUL terminator).
pub const PARALLELS_MAGIC_V1: [u8; 16] = *b"WithoutFreeSpace";
/// Extended Parallels magic (16 bytes at offset 0, no NUL terminator).
pub const PARALLELS_MAGIC_V2: [u8; 16] = *b"WithouFreSpacExt";
/// Offset of the LE u32 version field, which must equal 2.
pub const PARALLELS_VERSION_OFFSET: usize = 16;
/// Only version 2 headers are recognised by qemu's probe.
pub const PARALLELS_VERSION: u32 = 2;
/// qemu's probe requires a 64-byte buffer even though only the first
/// 20 bytes are inspected.
pub const PARALLELS_HEADER_MIN_LEN: usize = 64;

// Bochs format constants (qemu block/bochs.c `bochs_probe`)
/// qemu's probe requires a full 512-byte header buffer.
pub const BOCHS_HEADER_MIN_LEN: usize = 512;
/// "Bochs Virtual HD Image" magic, NUL-terminated within the 32-byte
/// field at bytes 0..32.
pub const BOCHS_MAGIC: &[u8] = b"Bochs Virtual HD Image";
/// "Redolog" type string, NUL-terminated within the 16-byte field at
/// bytes 32..48.
pub const BOCHS_REDOLOG_TYPE: &[u8] = b"Redolog";
/// "Growing" subtype string, NUL-terminated within the 16-byte field
/// at bytes 48..64.
pub const BOCHS_GROWING_TYPE: &[u8] = b"Growing";
/// Offset of the LE u32 version field.
pub const BOCHS_VERSION_OFFSET: usize = 64;
/// Bochs header version 1 (`HEADER_V1` in qemu).
pub const BOCHS_VERSION_1: u32 = 0x0001_0000;
/// Bochs header version 2 (`HEADER_VERSION` in qemu).
pub const BOCHS_VERSION_2: u32 = 0x0002_0000;

// cloop format constants (qemu block/cloop.c `cloop_probe`)
/// Exact V2.0 shell-script magic at offset 0. qemu's probe compares
/// `min(strlen(magic), buf_size)` bytes, so a truncated file that
/// prefix-matches still probes as cloop there; instar deliberately
/// requires the full magic (recorded as a quirk — degenerate
/// truncated files only). The length used for detection is derived
/// from this literal (`CLOOP_MAGIC.len()`), not hard-coded, so the
/// two can never drift apart.
pub const CLOOP_MAGIC: &[u8] =
    b"#!/bin/sh\n#V2.0 Format\nmodprobe cloop file=$0 && mount -r -t iso9660 /dev/cloop $1\n";

// DMG format constants (qemu block/dmg.c `dmg_find_koly_offset` / trailer layout)
/// "koly" trailer magic (4 bytes, big-endian layout follows).
pub const DMG_KOLY_MAGIC: [u8; 4] = *b"koly";
/// Size of the koly trailer block.
pub const DMG_KOLY_TRAILER_LEN: usize = 512;
/// Offset within the koly trailer of the BE u64 DataForkOffset field
/// (`dmg_open` reads `offset + 0x18`; must be `<=` the koly file offset).
pub const DMG_KOLY_DATA_FORK_OFFSET_OFFSET: usize = 0x18;
/// Offset within the koly trailer of the BE u64 RsrcForkOffset field
/// (`dmg_open` reads `offset + 0x28`).
pub const DMG_KOLY_RSRC_FORK_OFFSET_OFFSET: usize = 0x28;
/// Offset within the koly trailer of the BE u64 RsrcForkLength field
/// (`dmg_open` reads `offset + 0x30`).
pub const DMG_KOLY_RSRC_FORK_LENGTH_OFFSET: usize = 0x30;
/// Offset within the koly trailer of the BE u64 XMLOffset field
/// (`dmg_open` reads `offset + 0xd8`).
pub const DMG_KOLY_XML_OFFSET_OFFSET: usize = 0xd8;
/// Offset within the koly trailer of the BE u64 XMLLength field
/// (`dmg_open` reads `offset + 0xe0`).
pub const DMG_KOLY_XML_LENGTH_OFFSET: usize = 0xe0;
/// Offset within the koly trailer of the BE u64 SectorCount field.
pub const DMG_KOLY_SECTOR_COUNT_OFFSET: usize = 0x1ec;

/// Compare a NUL-terminated ASCII string against a fixed-width field.
///
/// Mirrors qemu's `strcmp` against a fixed-size buffer field (used by
/// the Bochs probe): `field` must start with `expected` followed
/// immediately by a NUL byte. Bytes after that NUL are not inspected —
/// `strcmp` never looks past the first terminator in either string —
/// so trailing garbage beyond the NUL does not affect the result.
fn field_matches_nul_terminated(field: &[u8], expected: &[u8]) -> bool {
    field.len() > expected.len()
        && field[..expected.len()] == *expected
        && field[expected.len()] == 0
}

/// Detect image format from header bytes.
///
/// This function examines the first bytes of an image to identify its format
/// based on magic numbers and header structures.
///
/// # Arguments
///
/// * `buffer` - Buffer containing at least the first sector of the image
/// * `len` - Number of valid bytes in the buffer
/// * `extra_detail` - If true, detect additional formats like LUKS that qemu-img
///   doesn't recognize. If false, these are left as Raw for compatibility.
///
/// # Returns
///
/// The detected `ImageFormat`. Returns `Raw` if no known format is detected
/// from the header (this may be overridden by VHD footer detection or partition
/// table validation depending on the caller).
pub fn detect_format_from_header(buffer: &[u8], len: usize, _extra_detail: bool) -> ImageFormat {
    if len < 8 {
        return ImageFormat::Unknown;
    }

    // Check QCOW magic (big-endian). QCOW1 and QCOW2 share the same
    // 4-byte magic ("QFI\xfb"); only the BE u32 version field at offset 4
    // distinguishes them — version 1 is qcow1, anything else routes to
    // the qcow2 driver (whose open-time version check produces qemu's
    // refusal for unsupported versions, mirroring qemu's own probe). The
    // len >= 8 guard above covers reading offset 4..8.
    let magic_be = u32::from_be_bytes([buffer[0], buffer[1], buffer[2], buffer[3]]);
    if magic_be == QCOW2_MAGIC {
        let version = u32::from_be_bytes([buffer[4], buffer[5], buffer[6], buffer[7]]);
        if version == QCOW_VERSION_1 {
            return ImageFormat::Qcow1;
        }
        return ImageFormat::Qcow2;
    }

    // Check VMDK magic (little-endian)
    let magic_le = u32::from_le_bytes([buffer[0], buffer[1], buffer[2], buffer[3]]);
    if magic_le == VMDK4_MAGIC {
        return ImageFormat::Vmdk4;
    }
    if magic_le == VMDK3_MAGIC {
        return ImageFormat::Vmdk3;
    }

    // Check QED magic (little-endian "QED\0")
    if magic_le == QED_MAGIC {
        return ImageFormat::Qed;
    }

    // Check VHDX magic (little-endian, "vhdxfile" signature)
    let vhdx_sig = u64::from_le_bytes([
        buffer[0], buffer[1], buffer[2], buffer[3], buffer[4], buffer[5], buffer[6], buffer[7],
    ]);
    if vhdx_sig == VHDX_SIGNATURE {
        return ImageFormat::Vhdx;
    }

    // Check for VHD/VPC magic "conectix" (big-endian)
    // Dynamic VHDs have a footer copy at the start of the file
    let vhd_cookie = u64::from_be_bytes([
        buffer[0], buffer[1], buffer[2], buffer[3], buffer[4], buffer[5], buffer[6], buffer[7],
    ]);
    // A cookie at offset 0 is a VHD by probe, whether or not the copy's
    // checksum holds -- as qemu's `vpc_probe` decides it. The checksum
    // is then the *reader's* to verify, and every reader that acts on
    // these 512 bytes does (`VhdState::init`, `info`, `resize`), so a
    // bad copy refuses the image, as qemu's vpc driver does ("Incorrect
    // header checksum"), while `check` can still decode it and report
    // the mismatch (issue #583).
    //
    // Calling such a file `Raw` here instead is not a refusal: it is a
    // verdict every operation then acts on. Measured: with that rule,
    // `convert` of a dynamic VHD whose copy at 0 fails its checksum
    // exited 0 and wrote the VHD's own footer, dynamic header and BAT
    // out as disk content -- the bug class #662 closes, reached from
    // detection instead.
    //
    // The trailing-footer probe, `detect_vhd_footer` below, is
    // different, and does verify: a fixed VHD keeps no copy at offset
    // 0, so a planted tail is the only evidence, and qemu itself reads
    // a fixed VHD whose footer fails as raw.
    if vhd_cookie == VHD_COOKIE {
        return ImageFormat::Vhd;
    }

    // Check VDI magic at offset 64 (little-endian)
    // VDI header starts with text signature, magic is at offset 64
    if len >= VDI_SIGNATURE_OFFSET + 4 {
        let vdi_magic = u32::from_le_bytes([
            buffer[VDI_SIGNATURE_OFFSET],
            buffer[VDI_SIGNATURE_OFFSET + 1],
            buffer[VDI_SIGNATURE_OFFSET + 2],
            buffer[VDI_SIGNATURE_OFFSET + 3],
        ]);
        if vdi_magic == VDI_MAGIC {
            return ImageFormat::Vdi;
        }
    }

    // Check LUKS magic at offset 0 (6 bytes: "LUKS\xba\xbe")
    // Always detect LUKS so chain discovery and convert can handle it.
    // The info output display uses extra_detail to control LUKS-specific
    // reporting for qemu-img compatibility.
    if len >= 6 && buffer[0..6] == LUKS_MAGIC {
        return ImageFormat::Luks;
    }

    // Check Parallels magic (16 bytes @0, legacy or extended) with a
    // version LE u32 == 2 @16. Detection and info only — no read path.
    if len >= PARALLELS_HEADER_MIN_LEN
        && (buffer[0..16] == PARALLELS_MAGIC_V1 || buffer[0..16] == PARALLELS_MAGIC_V2)
    {
        let version = u32::from_le_bytes([
            buffer[PARALLELS_VERSION_OFFSET],
            buffer[PARALLELS_VERSION_OFFSET + 1],
            buffer[PARALLELS_VERSION_OFFSET + 2],
            buffer[PARALLELS_VERSION_OFFSET + 3],
        ]);
        if version == PARALLELS_VERSION {
            return ImageFormat::Parallels;
        }
    }

    // Check Bochs growing-disk magic: three NUL-terminated strings in
    // fixed-width fields plus a version field, requiring a full
    // 512-byte header buffer (mirrors qemu's `strcmp`-against-buffer
    // probe, which only cares that a NUL follows the expected prefix —
    // it does not require the rest of the fixed-width field to be
    // zero). Detection and info only — no read path.
    if len >= BOCHS_HEADER_MIN_LEN
        && field_matches_nul_terminated(&buffer[0..32], BOCHS_MAGIC)
        && field_matches_nul_terminated(&buffer[32..48], BOCHS_REDOLOG_TYPE)
        && field_matches_nul_terminated(&buffer[48..64], BOCHS_GROWING_TYPE)
    {
        let version = u32::from_le_bytes([
            buffer[BOCHS_VERSION_OFFSET],
            buffer[BOCHS_VERSION_OFFSET + 1],
            buffer[BOCHS_VERSION_OFFSET + 2],
            buffer[BOCHS_VERSION_OFFSET + 3],
        ]);
        if version == BOCHS_VERSION_1 || version == BOCHS_VERSION_2 {
            return ImageFormat::Bochs;
        }
    }

    // Check cloop's exact 83-byte V2.0 shell-script magic @0.
    // Deliberate divergence from qemu: qemu's probe compares
    // min(strlen(magic), buf_size) bytes, so a truncated file that
    // prefix-matches still probes as cloop there; instar requires the
    // full magic (quirk: degenerate truncated files only). Detection
    // and info only — no read path.
    if len >= CLOOP_MAGIC.len() && buffer[..CLOOP_MAGIC.len()] == *CLOOP_MAGIC {
        return ImageFormat::Cloop;
    }

    // Check for a VMDK text descriptor (monolithicFlat and related
    // two-file formats). Done after every binary magic check so
    // real VMDK4 sparse files (which begin with KDMV) are never
    // misclassified.
    if len >= VMDK_DESCRIPTOR_MAGIC.len()
        && &buffer[..VMDK_DESCRIPTOR_MAGIC.len()] == VMDK_DESCRIPTOR_MAGIC
    {
        return ImageFormat::VmdkDescriptor;
    }

    // Fixed VHD has its signature only at the end, handled separately by caller
    // If no known format detected from header, assume raw (may be overridden)
    ImageFormat::Raw
}

/// The virtual size of a LUKS container's payload: what `info` reports for
/// the image, and the size a conversion of it writes.
///
/// `file_length` must be the file's own and not the device's capacity,
/// which is that length rounded up to a whole input sector. Taking the
/// capacity put a payload past the end of the file -- 28 KiB of it for
/// every LUKS image qemu-img writes, whose length is 36864 bytes past a
/// 64 KiB sector -- and a `convert` of one then failed at the offset
/// where the real payload ran out (issue #1150).
///
/// The result is rounded *up* to a whole 512-byte sector, which is what
/// qemu-img reports: measured against qemu-img 10.0.13, a 100000-byte
/// payload is `virtual size: 100352`. That is the block layer's sector
/// granularity rather than the input sector size, so it is 512 whatever
/// the device was given.
///
/// A payload that starts at or past the end of the file is an empty one,
/// reported as 0 bytes, which is what qemu-img reports for a container
/// created at size 0 and what it converts to a zero-byte output.
pub fn luks_payload_virtual_size(file_length: u64, payload_offset_sectors: u32) -> u64 {
    let payload_byte_offset = payload_offset_sectors as u64 * 512;
    match file_length.checked_sub(payload_byte_offset) {
        Some(payload) => payload.div_ceil(512).saturating_mul(512),
        None => 0,
    }
}

/// Where a fixed VHD's footer lies on the device: the sector holding it,
/// and its offset within that sector.
///
/// The footer is the file's last 512 bytes. `file_length` must therefore
/// be the file's own and not the device's capacity, which is that length
/// rounded up to a whole input sector: counting back from the capacity
/// finds the footer only when the file ends exactly 512 bytes into its
/// final sector, and lands in the padding after the image for every other
/// length (issue #1162). qemu-img's own default fixed VHDs are
/// CHS-rounded, so they are the misread case.
///
/// `None` when there is no footer to read: a file shorter than one, a
/// footer past the device's last sector, or one straddling two sectors,
/// which a file whose length is not a whole number of 512-byte sectors
/// can produce and no fixed VHD has.
pub fn vhd_footer_location(
    file_length: u64,
    input_capacity: u64,
    input_sector_size: usize,
) -> Option<(u64, usize)> {
    // Before the division below: a guest operation that triple-faults on a
    // zero sector size is a worse answer than no footer. A sector too small
    // to hold a footer is refused by the straddle test further down
    // whatever this says, so this guard is here for the divisor alone.
    if input_sector_size == 0 {
        return None;
    }
    let footer_byte_offset = file_length.checked_sub(VHD_FOOTER_SIZE as u64)?;
    let footer_sector = footer_byte_offset / input_sector_size as u64;
    if footer_sector >= input_capacity {
        return None;
    }
    let offset_in_sector = (footer_byte_offset % input_sector_size as u64) as usize;
    if offset_in_sector + VHD_FOOTER_SIZE > input_sector_size {
        return None;
    }
    Some((footer_sector, offset_in_sector))
}

/// Detect VHD format from file footer (last 512 bytes).
///
/// Fixed VHDs store their footer only at the end of the file, so this function
/// should be called when the header-based detection returns Raw but the caller
/// suspects it might be a fixed VHD.
///
/// # Arguments
///
/// * `buffer` - Buffer containing the last sector of the file
///
/// # Returns
///
/// `ImageFormat::Vhd` if the buffer holds a whole footer whose cookie is
/// `conectix` and whose checksum is the one the rest of the footer
/// computes to; otherwise `Raw`.
///
/// The cookie alone is not enough. It is eight bytes of an image's own
/// payload, so any file ending in a sector that happens to start with
/// `conectix` promotes to VHD on the strength of it, and every field the
/// footer declares -- size, disk type, parent identity -- is then taken
/// from attacker-chosen bytes. qemu's vpc driver refuses such a file
/// ("Incorrect header checksum"), and the checksum is the only thing in a
/// footer that constrains the other 500 bytes, so it is verified here
/// rather than at each of the four sites that promote a tail to VHD.
///
/// A buffer shorter than a whole footer cannot be checked, and an
/// unverifiable footer is not a verified one, so it reads as `Raw`. Every
/// production caller passes at least one 512-byte sector.
pub fn detect_vhd_footer(buffer: &[u8]) -> ImageFormat {
    if buffer.len() < VHD_FOOTER_SIZE {
        return ImageFormat::Raw;
    }

    // VHD footer starts with "conectix" cookie (big-endian)
    let cookie = u64::from_be_bytes([
        buffer[0], buffer[1], buffer[2], buffer[3], buffer[4], buffer[5], buffer[6], buffer[7],
    ]);

    if cookie != VHD_COOKIE || !vhd_footer_checksum_holds(buffer) {
        return ImageFormat::Raw;
    }

    ImageFormat::Vhd
}

/// Whether the 512 bytes at the start of `buffer` carry the checksum
/// their own contents compute to.
///
/// The cookie says what a block claims to be; this says whether the
/// claim is self-consistent. Both VHD detection entry points go through
/// here -- [`detect_vhd_footer`] for the trailing footer of an
/// apparently-raw file, and [`detect_format_from_header`] for the copy a
/// dynamic VHD keeps at offset 0 -- so one rule decides, rather than
/// each caller deciding whether to bother (issue #583).
///
/// A buffer too short to hold a whole footer cannot be checked, and an
/// unverifiable footer is not a verified one, so it answers `false`.
#[must_use]
pub fn vhd_footer_checksum_holds(buffer: &[u8]) -> bool {
    if buffer.len() < VHD_FOOTER_SIZE {
        return false;
    }
    let stored = u32::from_be_bytes([
        buffer[VHD_FOOTER_CHECKSUM_OFFSET],
        buffer[VHD_FOOTER_CHECKSUM_OFFSET + 1],
        buffer[VHD_FOOTER_CHECKSUM_OFFSET + 2],
        buffer[VHD_FOOTER_CHECKSUM_OFFSET + 3],
    ]);
    stored == vhd_ones_complement_checksum(&buffer[..VHD_FOOTER_SIZE], VHD_FOOTER_CHECKSUM_OFFSET)
}

/// The VHD checksum of `buf`: the one's complement of the sum of its
/// bytes, with the four bytes of the checksum field itself treated as
/// zero.
///
/// Both VHD structures that carry a checksum use this rule -- the footer
/// at [`VHD_FOOTER_CHECKSUM_OFFSET`] and the dynamic header at its own
/// offset -- so the offset is a parameter.
///
/// It lives in `shared` rather than in the `vhd` crate because
/// [`detect_vhd_footer`] needs it and `vhd` depends on `shared`, not the
/// other way about. `vhd::compute_checksum` calls through to here, so
/// the readers, the writers and detection cannot drift onto different
/// arithmetic.
pub fn vhd_ones_complement_checksum(buf: &[u8], checksum_offset: usize) -> u32 {
    let mut sum: u32 = 0;
    for (i, &b) in buf.iter().enumerate() {
        if i >= checksum_offset && i < checksum_offset + 4 {
            continue;
        }
        sum = sum.wrapping_add(b as u32);
    }
    !sum
}

/// Locate a DMG "koly" trailer within a buffer holding the final
/// bytes of a file.
///
/// Mirrors qemu's `dmg_find_koly_offset`, which scans the last 1024
/// bytes of the file: candidate trailer start offsets run from
/// `len - 1023` to `len - 512` inclusive (the koly block is 512 bytes
/// and must end at or before `len`, but qemu tolerates up to 511
/// bytes of trailing padding after the real trailer). Files shorter
/// than 512 bytes can never hold a full trailer and are rejected
/// outright.
///
/// # Arguments
///
/// * `buffer` - the final `buffer.len()` bytes of the file, i.e.
///   `buffer[i]` is file byte `len - buffer.len() + i`. Callers are
///   expected to supply up to the last 1024 bytes (the fixed-VHD
///   `footer_buffer` pattern, sized for two 512-byte sectors); a
///   shorter buffer simply narrows how much of the candidate window
///   can be checked.
/// * `len` - total length of the file in bytes.
///
/// # Returns
///
/// The absolute file offset of the koly magic if found within both
/// qemu's candidate window and the supplied buffer, otherwise `None`.
pub fn detect_dmg_koly_offset(buffer: &[u8], len: usize) -> Option<usize> {
    if len < DMG_KOLY_TRAILER_LEN || buffer.is_empty() {
        return None;
    }

    // qemu's candidate window: [len - 1023, len - 512], clamped so it
    // never underflows for files just over the minimum length.
    let window_start = len.saturating_sub(1023);
    let window_end = len - DMG_KOLY_TRAILER_LEN;

    // buffer holds the final buffer.len() bytes of the file; map
    // absolute file offsets back to buffer indices.
    let buffer_base = len.saturating_sub(buffer.len());

    let mut offset = window_start;
    while offset <= window_end {
        if offset >= buffer_base {
            let idx = offset - buffer_base;
            if idx + 4 <= buffer.len() && buffer[idx..idx + 4] == DMG_KOLY_MAGIC {
                return Some(offset);
            }
        }
        offset += 1;
    }

    None
}

/// Read and validate a DMG trailer's SectorCount field.
///
/// SectorCount is a BE u64 at `koly_offset + 0x1ec`. qemu rejects a
/// negative (top-bit-set) sector count as a corrupt trailer
/// (`block/dmg.c`); mirror that rejection here.
///
/// # Arguments
///
/// * `buffer` - the same tail buffer passed to
///   `detect_dmg_koly_offset`.
/// * `len` - total length of the file in bytes.
/// * `koly_offset` - absolute file offset of the koly magic, as
///   returned by `detect_dmg_koly_offset`.
///
/// # Returns
///
/// `Some(sector_count)` if the field lies entirely within both
/// `buffer` and the file, and the top bit is clear. Otherwise `None`.
pub fn dmg_sector_count(buffer: &[u8], len: usize, koly_offset: usize) -> Option<u64> {
    let buffer_base = len.saturating_sub(buffer.len());
    let field_offset = koly_offset.checked_add(DMG_KOLY_SECTOR_COUNT_OFFSET)?;
    let field_end = field_offset.checked_add(8)?;

    if field_offset < buffer_base || field_end > len {
        return None;
    }

    let idx = field_offset - buffer_base;
    if idx + 8 > buffer.len() {
        return None;
    }

    let raw = u64::from_be_bytes([
        buffer[idx],
        buffer[idx + 1],
        buffer[idx + 2],
        buffer[idx + 3],
        buffer[idx + 4],
        buffer[idx + 5],
        buffer[idx + 6],
        buffer[idx + 7],
    ]);

    if raw & (1u64 << 63) != 0 {
        return None;
    }

    Some(raw)
}

/// The subset of the DMG koly trailer the UDIF reader needs, extracted
/// verbatim from the trailer bytes.
///
/// This is a *pure extraction*: the fields are returned raw (subject only
/// to lying within the supplied buffer). qemu's `dmg_open` validation
/// (`data_fork_offset <= koly_offset`; the resource-fork and XML region
/// bounds; the negative-SectorCount refusal) is applied by the reader
/// crate so it can attribute a distinct, typed refusal to each failing
/// check. `sector_count_raw` is the unmodified BE u64; callers reject a
/// set top bit (qemu's `bs->total_sectors < 0`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DmgKolyTrailer {
    /// Absolute file offset of the koly magic (== file length − 512).
    pub koly_offset: u64,
    /// DataForkOffset (BE u64 @ `koly + 0x18`).
    pub data_fork_offset: u64,
    /// RsrcForkOffset (BE u64 @ `koly + 0x28`).
    pub rsrc_fork_offset: u64,
    /// RsrcForkLength (BE u64 @ `koly + 0x30`).
    pub rsrc_fork_length: u64,
    /// XMLOffset (BE u64 @ `koly + 0xd8`).
    pub xml_offset: u64,
    /// XMLLength (BE u64 @ `koly + 0xe0`).
    pub xml_length: u64,
    /// Raw SectorCount (BE u64 @ `koly + 0x1ec`); caller refuses a set
    /// top bit.
    pub sector_count_raw: u64,
}

/// Find the LAST `koly` magic in a device tail buffer.
///
/// A virtio-block device reports a sector-rounded-up capacity, so the
/// real DMG trailer (the file's final 512 bytes) can sit mid-buffer with
/// a zero-filled tail after it; a stray earlier `koly` in the data would
/// be shadowed by the real one. This scans the whole buffer and returns
/// the index of the last occurrence, which the caller pairs with the
/// buffer's device base to recover the true file length. Mirrors the
/// last-match loop in the info op's `probe_dmg_trailer`; factored here so
/// the reader crate reuses it rather than duplicating the recovery math.
///
/// Returns the byte index of the last `koly` magic, or `None` if the
/// magic does not appear.
pub fn find_last_dmg_koly(tail: &[u8]) -> Option<usize> {
    let mut found: Option<usize> = None;
    let mut i = 0usize;
    while i + DMG_KOLY_MAGIC.len() <= tail.len() {
        if tail[i..i + DMG_KOLY_MAGIC.len()] == DMG_KOLY_MAGIC {
            found = Some(i);
        }
        i += 1;
    }
    found
}

/// Extract the koly trailer fields the UDIF reader needs.
///
/// `buffer` holds the final `buffer.len()` bytes of the file (so
/// `buffer[i]` is file byte `len - buffer.len() + i`), exactly like the
/// buffer passed to [`detect_dmg_koly_offset`]/[`dmg_sector_count`].
/// `koly_offset` is the absolute file offset of the koly magic as
/// returned by [`detect_dmg_koly_offset`].
///
/// Returns `Some` with the raw field values if every field lies entirely
/// within both `buffer` and the file. Applies NO semantic validation —
/// that is the reader crate's job (see [`DmgKolyTrailer`]). Returns
/// `None` only when a field cannot be read in-bounds.
pub fn parse_dmg_koly(buffer: &[u8], len: usize, koly_offset: usize) -> Option<DmgKolyTrailer> {
    let buffer_base = len.saturating_sub(buffer.len());

    // Read a BE u64 field at `koly_offset + field_off`, bounds-checked
    // against both the file length and the supplied buffer window.
    let read_field = |field_off: usize| -> Option<u64> {
        let field_offset = koly_offset.checked_add(field_off)?;
        let field_end = field_offset.checked_add(8)?;
        if field_offset < buffer_base || field_end > len {
            return None;
        }
        let idx = field_offset - buffer_base;
        if idx + 8 > buffer.len() {
            return None;
        }
        Some(u64::from_be_bytes([
            buffer[idx],
            buffer[idx + 1],
            buffer[idx + 2],
            buffer[idx + 3],
            buffer[idx + 4],
            buffer[idx + 5],
            buffer[idx + 6],
            buffer[idx + 7],
        ]))
    };

    Some(DmgKolyTrailer {
        koly_offset: koly_offset as u64,
        data_fork_offset: read_field(DMG_KOLY_DATA_FORK_OFFSET_OFFSET)?,
        rsrc_fork_offset: read_field(DMG_KOLY_RSRC_FORK_OFFSET_OFFSET)?,
        rsrc_fork_length: read_field(DMG_KOLY_RSRC_FORK_LENGTH_OFFSET)?,
        xml_offset: read_field(DMG_KOLY_XML_OFFSET_OFFSET)?,
        xml_length: read_field(DMG_KOLY_XML_LENGTH_OFFSET)?,
        sector_count_raw: read_field(DMG_KOLY_SECTOR_COUNT_OFFSET)?,
    })
}

/// Detect ISO 9660 format from buffer at the standard offset.
///
/// ISO 9660 format has the Primary Volume Descriptor at byte offset 32768.
/// The identifier "CD001" is at bytes 1-5 of the PVD.
///
/// # Arguments
///
/// * `buffer` - Buffer starting at byte offset `ISO_MAGIC_BYTE_OFFSET` (32769)
///
/// # Returns
///
/// `ImageFormat::Iso` if the buffer contains the ISO 9660 identifier, otherwise `Raw`.
pub fn detect_iso_at_offset(buffer: &[u8], offset: usize) -> ImageFormat {
    if buffer.len() >= offset + 5 && buffer[offset..offset + 5] == ISO_MAGIC {
        return ImageFormat::Iso;
    }
    ImageFormat::Raw
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A 512-byte footer carrying the cookie and a correct checksum,
    /// built the way the writers build one: fill the fields, then
    /// compute the checksum over the result.
    fn well_formed_footer() -> [u8; VHD_FOOTER_SIZE] {
        let mut footer = [0u8; VHD_FOOTER_SIZE];
        footer[0..8].copy_from_slice(&VHD_COOKIE.to_be_bytes());
        // A few non-zero fields, so the checksum is not the trivial one
        // a run of zeroes produces: format version 1.0, disk type 2
        // (fixed), and a size.
        footer[12..16].copy_from_slice(&0x0001_0000u32.to_be_bytes());
        footer[60..64].copy_from_slice(&2u32.to_be_bytes());
        footer[48..56].copy_from_slice(&(4 * 1024 * 1024u64).to_be_bytes());
        let checksum =
            vhd_ones_complement_checksum(&footer, VHD_FOOTER_CHECKSUM_OFFSET).to_be_bytes();
        footer[VHD_FOOTER_CHECKSUM_OFFSET..VHD_FOOTER_CHECKSUM_OFFSET + 4]
            .copy_from_slice(&checksum);
        footer
    }

    #[test]
    fn a_tail_footer_with_a_correct_checksum_detects_as_vhd() {
        assert_eq!(detect_vhd_footer(&well_formed_footer()), ImageFormat::Vhd);
    }

    #[test]
    fn a_tail_footer_with_a_wrong_checksum_stays_raw() {
        // The cookie is the only thing a planted footer needs today;
        // this is issue #583's `create -b` promotion, measured on the
        // detection side. qemu's vpc driver likewise refuses a footer
        // whose checksum disagrees.
        let mut footer = well_formed_footer();
        footer[VHD_FOOTER_CHECKSUM_OFFSET..VHD_FOOTER_CHECKSUM_OFFSET + 4]
            .copy_from_slice(&0xdead_beefu32.to_be_bytes());
        assert_eq!(detect_vhd_footer(&footer), ImageFormat::Raw);
    }

    #[test]
    fn a_tail_whose_payload_merely_starts_with_the_cookie_stays_raw() {
        // Image-derived bytes: the cookie followed by whatever the file
        // happened to hold. The checksum will not agree, so this is the
        // shape the verification is for.
        let mut tail = [0x41u8; VHD_FOOTER_SIZE];
        tail[0..8].copy_from_slice(&VHD_COOKIE.to_be_bytes());
        assert_eq!(detect_vhd_footer(&tail), ImageFormat::Raw);
    }

    #[test]
    fn a_header_footer_copy_is_a_vhd_by_its_cookie_alone() {
        // The copy a dynamic VHD keeps at offset 0 is probed as qemu's
        // `vpc_probe` probes it: by the cookie. A copy whose checksum
        // fails is still a VHD here, so that the VHD reader -- which
        // verifies it -- refuses the image. Calling it `Raw` instead
        // made `convert` write the VHD's own structures out as disk
        // content and exit 0.
        let good = well_formed_footer();
        assert_eq!(
            detect_format_from_header(&good, good.len(), false),
            ImageFormat::Vhd
        );

        let mut bad = good;
        bad[VHD_FOOTER_CHECKSUM_OFFSET] ^= 0xff;
        assert!(!vhd_footer_checksum_holds(&bad));
        assert_eq!(
            detect_format_from_header(&bad, bad.len(), false),
            ImageFormat::Vhd,
            "a footer copy whose checksum fails was handed on as another format"
        );
    }

    #[test]
    fn a_buffer_too_short_to_hold_a_footer_stays_raw() {
        // An unverifiable footer is not a verified one. Every
        // production caller passes a whole sector; the fuzz target does
        // not, and must not be told a truncated buffer is a VHD.
        let full = well_formed_footer();
        for len in [0usize, 8, 64, VHD_FOOTER_SIZE - 1] {
            assert_eq!(
                detect_vhd_footer(&full[..len]),
                ImageFormat::Raw,
                "a {len}-byte buffer cannot be verified"
            );
        }
    }

    #[test]
    fn the_checksum_ignores_the_checksum_field_itself() {
        // Both VHD structures compute the checksum with the field
        // treated as zero, so whatever is stored there cannot change
        // the answer. Without this the verification could never fail:
        // the stored value would feed its own expected value.
        let mut footer = well_formed_footer();
        let expected = vhd_ones_complement_checksum(&footer, VHD_FOOTER_CHECKSUM_OFFSET);
        footer[VHD_FOOTER_CHECKSUM_OFFSET..VHD_FOOTER_CHECKSUM_OFFSET + 4]
            .copy_from_slice(&0xffff_ffffu32.to_be_bytes());
        assert_eq!(
            vhd_ones_complement_checksum(&footer, VHD_FOOTER_CHECKSUM_OFFSET),
            expected
        );
    }

    #[test]
    fn detects_vmdk_descriptor_magic() {
        let desc = b"# Disk DescriptorFile\nversion=1\nCID=abcd\n";
        assert_eq!(
            detect_format_from_header(desc, desc.len(), false),
            ImageFormat::VmdkDescriptor
        );
    }

    #[test]
    fn does_not_misidentify_random_comment_file() {
        let junk = b"# Some random text file\nfoo bar\n";
        // Leading '#' isn't enough; the full descriptor prefix must match.
        assert_eq!(
            detect_format_from_header(junk, junk.len(), false),
            ImageFormat::Raw
        );
    }

    #[test]
    fn vmdk_sparse_binary_still_detected_as_vmdk4() {
        // KDMV magic at offset 0 (little-endian).
        let mut buf = [0u8; 16];
        buf[0..4].copy_from_slice(&VMDK4_MAGIC.to_le_bytes());
        assert_eq!(
            detect_format_from_header(&buf, buf.len(), false),
            ImageFormat::Vmdk4
        );
    }

    // ------------------------------------------------------------------
    // Parallels
    // ------------------------------------------------------------------

    // First 64 bytes of instar-testdata's downloaded/qemu-iotests/parallels-v1
    // fixture (WithoutFreeSpace magic, version 2).
    const PARALLELS_V1_FIXTURE_HEADER: [u8; 64] = [
        0x57, 0x69, 0x74, 0x68, 0x6f, 0x75, 0x74, 0x46, 0x72, 0x65, 0x65, 0x53, 0x70, 0x61, 0x63,
        0x65, 0x02, 0x00, 0x00, 0x00, 0x10, 0x00, 0x00, 0x00, 0x08, 0x00, 0x00, 0x00, 0x80, 0x00,
        0x00, 0x00, 0x20, 0x00, 0x00, 0x00, 0x00, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00,
    ];

    // First 64 bytes of instar-testdata's downloaded/qemu-iotests/parallels-v2
    // fixture (WithouFreSpacExt magic, version 2).
    const PARALLELS_V2_FIXTURE_HEADER: [u8; 64] = [
        0x57, 0x69, 0x74, 0x68, 0x6f, 0x75, 0x46, 0x72, 0x65, 0x53, 0x70, 0x61, 0x63, 0x45, 0x78,
        0x74, 0x02, 0x00, 0x00, 0x00, 0x10, 0x00, 0x00, 0x00, 0x08, 0x00, 0x00, 0x00, 0x80, 0x00,
        0x00, 0x00, 0x20, 0x00, 0x00, 0x00, 0x00, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00,
    ];

    #[test]
    fn detects_parallels_v1_from_fixture_header() {
        assert_eq!(
            detect_format_from_header(
                &PARALLELS_V1_FIXTURE_HEADER,
                PARALLELS_V1_FIXTURE_HEADER.len(),
                false
            ),
            ImageFormat::Parallels
        );
    }

    #[test]
    fn detects_parallels_v2_from_fixture_header() {
        assert_eq!(
            detect_format_from_header(
                &PARALLELS_V2_FIXTURE_HEADER,
                PARALLELS_V2_FIXTURE_HEADER.len(),
                false
            ),
            ImageFormat::Parallels
        );
    }

    #[test]
    fn parallels_wrong_version_is_raw() {
        let mut buf = PARALLELS_V1_FIXTURE_HEADER;
        buf[16..20].copy_from_slice(&1u32.to_le_bytes());
        assert_eq!(
            detect_format_from_header(&buf, buf.len(), false),
            ImageFormat::Raw
        );
    }

    #[test]
    fn parallels_truncated_header_is_raw() {
        // 63 bytes: one short of PARALLELS_HEADER_MIN_LEN.
        let buf = &PARALLELS_V1_FIXTURE_HEADER[..63];
        assert_eq!(
            detect_format_from_header(buf, buf.len(), false),
            ImageFormat::Raw
        );
    }

    // ------------------------------------------------------------------
    // Bochs
    // ------------------------------------------------------------------

    fn bochs_header(version: u32) -> [u8; BOCHS_HEADER_MIN_LEN] {
        let mut buf = [0u8; BOCHS_HEADER_MIN_LEN];
        buf[0..BOCHS_MAGIC.len()].copy_from_slice(BOCHS_MAGIC);
        buf[32..32 + BOCHS_REDOLOG_TYPE.len()].copy_from_slice(BOCHS_REDOLOG_TYPE);
        buf[48..48 + BOCHS_GROWING_TYPE.len()].copy_from_slice(BOCHS_GROWING_TYPE);
        buf[BOCHS_VERSION_OFFSET..BOCHS_VERSION_OFFSET + 4].copy_from_slice(&version.to_le_bytes());
        buf
    }

    #[test]
    fn detects_bochs_from_fixture_style_header() {
        // Matches instar-testdata's downloaded/qemu-iotests/empty.bochs
        // header layout (version 2 growing redolog).
        let buf = bochs_header(BOCHS_VERSION_2);
        assert_eq!(
            detect_format_from_header(&buf, buf.len(), false),
            ImageFormat::Bochs
        );
    }

    #[test]
    fn detects_bochs_version_1() {
        let buf = bochs_header(BOCHS_VERSION_1);
        assert_eq!(
            detect_format_from_header(&buf, buf.len(), false),
            ImageFormat::Bochs
        );
    }

    #[test]
    fn bochs_wrong_version_is_raw() {
        let buf = bochs_header(0x0003_0000);
        assert_eq!(
            detect_format_from_header(&buf, buf.len(), false),
            ImageFormat::Raw
        );
    }

    #[test]
    fn bochs_truncated_header_is_raw() {
        // 511 bytes: one short of BOCHS_HEADER_MIN_LEN.
        let full = bochs_header(BOCHS_VERSION_2);
        let buf = &full[..511];
        assert_eq!(
            detect_format_from_header(buf, buf.len(), false),
            ImageFormat::Raw
        );
    }

    // ------------------------------------------------------------------
    // cloop
    // ------------------------------------------------------------------

    #[test]
    fn detects_cloop_from_exact_magic() {
        // CLOOP_MAGIC is byte-identical to the first 83 bytes of
        // instar-testdata's downloaded/qemu-iotests/simple-pattern.cloop
        // fixture (verified by hexdump during implementation).
        assert_eq!(
            detect_format_from_header(CLOOP_MAGIC, CLOOP_MAGIC.len(), false),
            ImageFormat::Cloop
        );
    }

    #[test]
    fn cloop_truncated_magic_is_raw() {
        // One byte short of the full magic: instar requires the exact
        // magic (deliberate divergence from qemu's prefix-match probe;
        // documented as a quirk).
        let buf = &CLOOP_MAGIC[..CLOOP_MAGIC.len() - 1];
        assert_eq!(
            detect_format_from_header(buf, buf.len(), false),
            ImageFormat::Raw
        );
    }

    // ------------------------------------------------------------------
    // DMG koly trailer
    // ------------------------------------------------------------------

    #[test]
    fn detects_koly_within_window() {
        let len: usize = 2048;
        let mut buf = [0u8; 1024]; // last 1024 bytes of the file
        let koly_offset = 1200; // comfortably inside [1025, 1536]
        let idx = koly_offset - (len - buf.len());
        buf[idx..idx + 4].copy_from_slice(&DMG_KOLY_MAGIC);
        assert_eq!(detect_dmg_koly_offset(&buf, len), Some(koly_offset));
    }

    #[test]
    fn detects_koly_at_window_start_edge() {
        let len: usize = 2048;
        let mut buf = [0u8; 1024];
        let window_start = len - 1023; // 1025
        let idx = window_start - (len - buf.len());
        buf[idx..idx + 4].copy_from_slice(&DMG_KOLY_MAGIC);
        assert_eq!(detect_dmg_koly_offset(&buf, len), Some(window_start));
    }

    #[test]
    fn detects_koly_at_window_end_edge() {
        let len: usize = 2048;
        let mut buf = [0u8; 1024];
        let window_end = len - 512; // 1536
        let idx = window_end - (len - buf.len());
        buf[idx..idx + 4].copy_from_slice(&DMG_KOLY_MAGIC);
        assert_eq!(detect_dmg_koly_offset(&buf, len), Some(window_end));
    }

    #[test]
    fn koly_outside_window_below_start_is_none() {
        let len: usize = 2048;
        let mut buf = [0u8; 1024];
        let just_below_start = len - 1024; // window_start - 1
        let idx = just_below_start - (len - buf.len());
        buf[idx..idx + 4].copy_from_slice(&DMG_KOLY_MAGIC);
        assert_eq!(detect_dmg_koly_offset(&buf, len), None);
    }

    #[test]
    fn koly_outside_window_above_end_is_none() {
        let len: usize = 2048;
        let mut buf = [0u8; 1024];
        let just_above_end = len - 511; // window_end + 1
        let idx = just_above_end - (len - buf.len());
        buf[idx..idx + 4].copy_from_slice(&DMG_KOLY_MAGIC);
        assert_eq!(detect_dmg_koly_offset(&buf, len), None);
    }

    #[test]
    fn sub_512_byte_file_never_matches_koly() {
        let len: usize = 511;
        let mut buf = [0u8; 511];
        // Even with a koly magic present, files this short can never
        // hold a full trailer.
        buf[0..4].copy_from_slice(&DMG_KOLY_MAGIC);
        assert_eq!(detect_dmg_koly_offset(&buf, len), None);
    }

    #[test]
    fn dmg_sector_count_reads_valid_value() {
        let len: usize = 2048;
        let mut buf = [0u8; 1024];
        let koly_offset = 1200;
        let idx = koly_offset - (len - buf.len());
        buf[idx..idx + 4].copy_from_slice(&DMG_KOLY_MAGIC);
        let sector_count_idx = idx + DMG_KOLY_SECTOR_COUNT_OFFSET;
        buf[sector_count_idx..sector_count_idx + 8].copy_from_slice(&20480u64.to_be_bytes());
        assert_eq!(dmg_sector_count(&buf, len, koly_offset), Some(20480));
    }

    #[test]
    fn dmg_sector_count_rejects_top_bit_set() {
        let len: usize = 2048;
        let mut buf = [0u8; 1024];
        let koly_offset = 1200;
        let idx = koly_offset - (len - buf.len());
        buf[idx..idx + 4].copy_from_slice(&DMG_KOLY_MAGIC);
        let sector_count_idx = idx + DMG_KOLY_SECTOR_COUNT_OFFSET;
        // Top bit set: qemu rejects this as a corrupt/negative total.
        let negative: u64 = 0x8000_0000_0000_0001;
        buf[sector_count_idx..sector_count_idx + 8].copy_from_slice(&negative.to_be_bytes());
        assert_eq!(dmg_sector_count(&buf, len, koly_offset), None);
    }
    /// A device sector count for a file of `len` bytes, as the VMM
    /// advertises it: the length rounded up to a whole sector.
    fn capacity(len: u64, sector_size: usize) -> u64 {
        len.div_ceil(sector_size as u64)
    }

    #[test]
    fn vhd_footer_location_finds_a_chs_rounded_fixed_vhd() {
        // `qemu-img create -f vpc -o subformat=fixed f.vhd 10M` is 10514944
        // bytes, which is 29184 past a whole 64 KiB sector. Counting back
        // from the device's capacity put the footer at the start of sector
        // 160, where the payload's last bytes are; the file's last 512
        // bytes are 28672 into it.
        let len: u64 = 10514944;
        let sector_size = 65536;
        assert_eq!(
            vhd_footer_location(len, capacity(len, sector_size), sector_size),
            Some((160, 28672))
        );
    }

    #[test]
    fn vhd_footer_location_finds_a_force_size_fixed_vhd() {
        // The one length the old reading got right: 512 bytes past a whole
        // sector, so the footer is the start of the final partial sector.
        let len: u64 = 1049088;
        let sector_size = 65536;
        assert_eq!(
            vhd_footer_location(len, capacity(len, sector_size), sector_size),
            Some((16, 0))
        );
    }

    #[test]
    fn vhd_footer_location_follows_the_sector_size() {
        // The same file under `--sector-size 512`: a whole number of
        // sectors, so the footer is the last one of them.
        let len: u64 = 1049088;
        assert_eq!(
            vhd_footer_location(len, capacity(len, 512), 512),
            Some((2048, 0))
        );
    }

    #[test]
    fn vhd_footer_location_refuses_a_file_too_short_to_hold_one() {
        assert_eq!(vhd_footer_location(0, 0, 65536), None);
        assert_eq!(vhd_footer_location(511, 1, 65536), None);
    }

    #[test]
    fn vhd_footer_location_refuses_a_footer_past_the_device() {
        // A length the host overstated: the sector it points at is not on
        // the device, and reading it would fail or answer for another file.
        assert_eq!(vhd_footer_location(1049088, 2, 65536), None);
    }

    #[test]
    fn vhd_footer_location_refuses_a_straddling_footer() {
        // A file whose length is not a whole number of 512-byte sectors
        // puts its last 512 bytes across two device sectors. No fixed VHD
        // has such a length, and the readers take the footer from one
        // sector, so it is refused rather than read short.
        assert_eq!(vhd_footer_location(1000, capacity(1000, 512), 512), None);
    }

    #[test]
    fn vhd_footer_location_refuses_a_sector_smaller_than_a_footer() {
        // Refused by the straddle test: 512 bytes cannot sit inside 256.
        assert_eq!(vhd_footer_location(4096, 16, 256), None);
    }

    #[test]
    fn vhd_footer_location_refuses_a_zero_sector_size() {
        // The divisor. Without its guard this divides by zero, which in a
        // guest operation is a triple fault rather than a panic.
        assert_eq!(vhd_footer_location(4096, 16, 0), None);
    }
    #[test]
    fn luks_payload_virtual_size_matches_qemu_img() {
        // Measured against qemu-img 10.0.13: a container created at each
        // payload size, its file length, and the virtual size qemu-img
        // reports for it. The header is 2068480 bytes, which is 4040
        // 512-byte sectors and 36864 past a 64 KiB sector -- the rounding
        // that made every one of these 28 KiB too large.
        const HEADER_SECTORS: u32 = 4040;
        for (payload, file_length, expected) in [
            (0u64, 2068480u64, 0u64),
            (1, 2068481, 512),
            (511, 2068991, 512),
            (512, 2068992, 512),
            (513, 2068993, 1024),
            (4096, 2072576, 4096),
            (65536, 2134016, 65536),
            (100000, 2168480, 100352),
            (100001, 2168481, 100352),
            (1048576, 3117056, 1048576),
            (5242880, 7311360, 5242880),
        ] {
            assert_eq!(
                luks_payload_virtual_size(file_length, HEADER_SECTORS),
                expected,
                "payload {payload} in a file of {file_length}"
            );
        }
    }

    #[test]
    fn luks_payload_virtual_size_rejects_the_device_capacity() {
        // The defect, stated as a test: the device's capacity for the
        // 1 MiB container above is 3145728, and taking it as the length
        // adds a 28 KiB payload that is not in the file.
        const HEADER_SECTORS: u32 = 4040;
        assert_eq!(luks_payload_virtual_size(3117056, HEADER_SECTORS), 1048576);
        assert_eq!(luks_payload_virtual_size(3145728, HEADER_SECTORS), 1077248);
    }

    #[test]
    fn luks_payload_virtual_size_of_a_header_past_the_file_is_empty() {
        // A truncated or malformed container, where the payload offset is
        // past the end of the file: no payload, rather than an underflow.
        assert_eq!(luks_payload_virtual_size(1024, 4040), 0);
        assert_eq!(luks_payload_virtual_size(0, 4040), 0);
    }
}
