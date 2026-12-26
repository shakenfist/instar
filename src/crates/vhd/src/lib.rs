//! VHD/VPC (Virtual Hard Disk) format parsing.
//!
//! Provides VHD footer and dynamic header parsing, BAT (Block Allocation
//! Table) reading, and block lookup for dynamic VHD images. Fixed VHDs
//! (disk_type=2) are treated as raw data with a trailing footer.
//!
//! # Parent locators do no I/O
//!
//! The differencing-image parsers in this module ([`VhdParentInfo`],
//! [`VhdParentLocatorTable`]) take byte slices and never touch a
//! [`CallTable`]. Where locator platform data lives outside the 1024-byte
//! header, the caller reads it and hands it over as a [`VhdImageWindow`].
//!
//! This is a deliberate departure from the local precedent, and it is
//! worth naming so a later reader does not conclude the module is simply
//! inconsistent. `qcow2::read_backing_file` is the shape this module
//! follows in one respect — the header keeps the offset and length, and a
//! separate function produces the string — but it takes a `CallTable` and
//! reads sectors itself. This module does not, so that `fuzz_vhd_parent`
//! can drive [`VhdParentInfo::parse`] from a buffer the way
//! `fuzz_vhd_footer` drives [`VhdFooter::parse`].

#![no_std]
#![allow(clippy::too_many_arguments)]

use shared::{
    be_u16, be_u32, be_u64, utf16_to_utf8, utf8_to_utf16, write_be_u16, write_be_u32, write_be_u64,
    AllocationSummary, CallTable, MapExtent, MapExtentCoalescer, MapExtentState, MAX_SECTOR_SIZE,
};

// ============================================================================
// VHD footer field offsets (all big-endian)
// ============================================================================

/// Footer size in bytes.
pub const FOOTER_SIZE: usize = 512;

/// Footer cookie offset: "conectix" (8 bytes, big-endian).
pub const FOOTER_COOKIE_OFFSET: usize = 0;
/// Footer features offset (u32 BE).
pub const FOOTER_FEATURES_OFFSET: usize = 8;
/// Footer format version offset (u32 BE).
pub const FOOTER_FORMAT_VERSION_OFFSET: usize = 12;
/// Footer data offset (u64 BE) — offset to dynamic header.
pub const FOOTER_DATA_OFFSET_OFFSET: usize = 16;
/// Footer timestamp offset (u32 BE).
pub const FOOTER_TIMESTAMP_OFFSET: usize = 24;
/// Footer creator application offset (4 bytes).
pub const FOOTER_CREATOR_APP_OFFSET: usize = 28;
/// The CHS geometry qemu-img treats as "maximum": at these values the
/// geometry no longer addresses the whole disk, and the `disk_size`
/// field wins whatever the creator application is.
pub const MAX_CHS_CYLINDERS: u16 = 65535;
/// Heads of the maximum CHS geometry. See [`MAX_CHS_CYLINDERS`].
pub const MAX_CHS_HEADS: u8 = 16;
/// Sectors per track of the maximum CHS geometry. See
/// [`MAX_CHS_CYLINDERS`].
pub const MAX_CHS_SECTORS_PER_TRACK: u8 = 255;
/// Footer creator version offset (u32 BE).
pub const FOOTER_CREATOR_VERSION_OFFSET: usize = 32;
/// Footer creator host OS offset (u32 BE).
pub const FOOTER_CREATOR_HOST_OFFSET: usize = 36;
/// Footer original size offset (u64 BE).
pub const FOOTER_ORIGINAL_SIZE_OFFSET: usize = 40;
/// Footer current size offset (u64 BE).
pub const FOOTER_CURRENT_SIZE_OFFSET: usize = 48;
/// Footer disk geometry offset (4 bytes: CHS).
pub const FOOTER_GEOMETRY_OFFSET: usize = 56;
/// Footer disk type offset (u32 BE).
pub const FOOTER_DISK_TYPE_OFFSET: usize = 60;
/// Footer checksum offset (u32 BE).
pub const FOOTER_CHECKSUM_OFFSET: usize = 64;
/// Footer unique ID offset (16 bytes UUID).
pub const FOOTER_UUID_OFFSET: usize = 68;
/// Footer saved state offset (u8).
pub const FOOTER_SAVED_STATE_OFFSET: usize = 84;

// ============================================================================
// VHD dynamic header field offsets (all big-endian)
// ============================================================================

/// Dynamic header size in bytes.
pub const DYNAMIC_HEADER_SIZE: usize = 1024;

/// Dynamic header cookie offset: "cxsparse" (8 bytes).
pub const DYN_COOKIE_OFFSET: usize = 0;
/// Dynamic header data offset (u64 BE) — unused, should be 0xFFFFFFFFFFFFFFFF.
pub const DYN_DATA_OFFSET_OFFSET: usize = 8;
/// Dynamic header table offset (u64 BE) — byte offset to BAT.
pub const DYN_TABLE_OFFSET_OFFSET: usize = 16;
/// Dynamic header version offset (u32 BE).
pub const DYN_HEADER_VERSION_OFFSET: usize = 24;
/// Dynamic header max table entries (u32 BE) — number of BAT entries.
pub const DYN_MAX_TABLE_ENTRIES_OFFSET: usize = 28;
/// Dynamic header block size (u32 BE) — bytes per data block.
pub const DYN_BLOCK_SIZE_OFFSET: usize = 32;
/// Dynamic header checksum offset (u32 BE).
pub const DYN_CHECKSUM_OFFSET: usize = 36;

// ----------------------------------------------------------------------------
// Differencing-only dynamic header fields. Offsets and endiannesses were
// measured with xxd on Hyper-V-produced differencing VHDs (the dfvfs
// `fat-differential.vhd` and `ntfs-differential.vhd` chains, which agree on
// every structural value), not taken from SPEC(VHD) alone.
// ----------------------------------------------------------------------------

/// Parent unique id offset: 16 opaque bytes, the parent footer's bytes
/// 68..84 copied verbatim. Not byte-swapped and not a parsed UUID.
pub const DYN_PARENT_UNIQUE_ID_OFFSET: usize = 40;
/// Parent timestamp offset (u32 BE), seconds since 2000-01-01.
pub const DYN_PARENT_TIMESTAMP_OFFSET: usize = 56;
/// Parent unicode name offset. UTF-16 **BIG** endian — the opposite of the
/// locator platform data 512 bytes further on.
pub const DYN_PARENT_NAME_OFFSET: usize = 64;
/// Parent unicode name field size in bytes: 256 UTF-16 code units.
///
/// This is the bound for *parsing*: a name filling all 512 bytes with no
/// terminator is valid and complete, and a reader must never scan past the
/// field looking for one (libvhdi does exactly that, over-reading two bytes
/// into the locator table and reporting a 257th character). instar's own
/// *emitter* refuses at 256 code units and accepts at most 255, so that
/// everything instar writes keeps a terminating NUL inside the field and
/// reads back correctly through libvhdi. The two numbers are opposite
/// directions of the same field, not a typo in either.
pub const DYN_PARENT_NAME_SIZE: usize = 512;
/// Parent locator table offset: 8 entries of 24 bytes.
pub const DYN_PARENT_LOCATORS_OFFSET: usize = 576;

/// Number of parent locator entries. Fixed at 8 by SPEC(VHD).
pub const PARENT_LOCATOR_COUNT: usize = 8;
/// Size of one parent locator entry in bytes.
pub const PARENT_LOCATOR_ENTRY_SIZE: usize = 24;
/// Size of the whole parent locator table in bytes.
pub const PARENT_LOCATOR_TABLE_SIZE: usize = PARENT_LOCATOR_COUNT * PARENT_LOCATOR_ENTRY_SIZE;

/// Locator entry: platform code offset (4 ASCII bytes, not byte-swapped).
pub const LOC_PLATFORM_CODE_OFFSET: usize = 0;
/// Locator entry: platform data space offset (u32 BE, a byte count).
pub const LOC_DATA_SPACE_OFFSET: usize = 4;
/// Locator entry: platform data length offset (u32 BE, bytes).
pub const LOC_DATA_LENGTH_OFFSET: usize = 8;
/// Locator entry: reserved offset (u32 BE).
pub const LOC_RESERVED_OFFSET: usize = 12;
/// Locator entry: platform data offset (u64 BE, absolute in the file).
pub const LOC_DATA_OFFSET_OFFSET: usize = 16;

/// Worst-case UTF-8 length of a fully populated parent unicode name.
///
/// 256 UTF-16 code units; the worst case is 256 code units in
/// `U+0800..=U+FFFF` at three UTF-8 bytes each. Surrogate pairs are
/// cheaper (two code units produce four bytes), so 768 is the tight bound.
/// A caller passing `[0u8; MAX_PARENT_NAME_UTF8]` to
/// [`VhdParentInfo::decode_name`] can never be refused for want of space.
pub const MAX_PARENT_NAME_UTF8: usize = 768;

// ============================================================================
// VHD constants
// ============================================================================

/// VHD footer cookie: "conectix" (big-endian u64).
pub const VHD_COOKIE: u64 = 0x636f_6e65_6374_6978;

/// VHD dynamic header cookie: "cxsparse" (big-endian u64).
pub const CXSPARSE_COOKIE: u64 = 0x6378_7370_6172_7365;

/// VHD format version 1.0 (stored as major.minor in u32 BE).
pub const VHD_VERSION_1_0: u32 = 0x0001_0000;

/// Disk type: Fixed (raw data + footer).
pub const DISK_TYPE_FIXED: u32 = 2;
/// Disk type: Dynamic (footer + dynamic header + BAT + blocks).
pub const DISK_TYPE_DYNAMIC: u32 = 3;
/// Disk type: Differencing (has parent locators).
pub const DISK_TYPE_DIFFERENCING: u32 = 4;

/// BAT entry value indicating an unallocated block.
pub const BAT_UNALLOCATED: u32 = 0xFFFF_FFFF;

/// Default block size (2 MiB).
pub const DEFAULT_BLOCK_SIZE: u32 = 2 * 1024 * 1024;

/// VHD features: reserved bit (must be set).
pub const FEATURES_RESERVED: u32 = 0x0000_0002;

// ============================================================================
// VHD footer parsing
// ============================================================================

/// Parsed VHD footer fields.
pub struct VhdFooter {
    pub cookie: u64,
    pub features: u32,
    pub format_version: u32,
    pub data_offset: u64,
    /// Creation timestamp, in seconds since 2000-01-01 00:00:00 UTC (the
    /// VHD epoch). This is 946684800 seconds after the Unix epoch, so a
    /// caller that wants a Unix timestamp must add that offset.
    pub timestamp: u32,
    pub original_size: u64,
    pub current_size: u64,
    pub cylinders: u16,
    pub heads: u8,
    pub sectors_per_track: u8,
    pub disk_type: u32,
    pub checksum: u32,
    pub uuid: [u8; 16],
    /// Creator application, four ASCII bytes: `vpc `, `qemu`, `qem2`,
    /// `win `, and so on. It decides which of the two sizes in this
    /// footer is the virtual size; see [`Self::resolved_virtual_size`].
    pub creator_app: [u8; 4],
}

impl VhdFooter {
    /// Parse a VHD footer from raw bytes.
    ///
    /// `buf` must contain at least 512 bytes starting at the footer.
    /// Returns `None` if the buffer is too small or the cookie is invalid.
    pub fn parse(buf: &[u8]) -> Option<Self> {
        if buf.len() < FOOTER_SIZE {
            return None;
        }

        let cookie = be_u64(buf, FOOTER_COOKIE_OFFSET);
        if cookie != VHD_COOKIE {
            return None;
        }

        let features = be_u32(buf, FOOTER_FEATURES_OFFSET);
        let format_version = be_u32(buf, FOOTER_FORMAT_VERSION_OFFSET);
        let data_offset = be_u64(buf, FOOTER_DATA_OFFSET_OFFSET);
        let timestamp = be_u32(buf, FOOTER_TIMESTAMP_OFFSET);
        let original_size = be_u64(buf, FOOTER_ORIGINAL_SIZE_OFFSET);
        let current_size = be_u64(buf, FOOTER_CURRENT_SIZE_OFFSET);

        let cylinders = be_u16(buf, FOOTER_GEOMETRY_OFFSET);
        let heads = buf[FOOTER_GEOMETRY_OFFSET + 2];
        let sectors_per_track = buf[FOOTER_GEOMETRY_OFFSET + 3];

        let disk_type = be_u32(buf, FOOTER_DISK_TYPE_OFFSET);
        let checksum = be_u32(buf, FOOTER_CHECKSUM_OFFSET);

        let mut uuid = [0u8; 16];
        uuid.copy_from_slice(&buf[FOOTER_UUID_OFFSET..FOOTER_UUID_OFFSET + 16]);

        let mut creator_app = [0u8; 4];
        creator_app.copy_from_slice(&buf[FOOTER_CREATOR_APP_OFFSET..FOOTER_CREATOR_APP_OFFSET + 4]);

        Some(VhdFooter {
            cookie,
            features,
            format_version,
            data_offset,
            timestamp,
            original_size,
            current_size,
            cylinders,
            heads,
            sectors_per_track,
            disk_type,
            checksum,
            uuid,
            creator_app,
        })
    }

    /// Parse the VHD footer out of a buffer holding the image's final
    /// sector, locating it with [`find_footer_offset`] rather than
    /// assuming it starts at the beginning of that sector.
    ///
    /// Returns `None` if the sector carries no footer cookie at a
    /// 512-aligned offset, or if the footer found there does not parse.
    pub fn parse_last_sector(last_sector: &[u8]) -> Option<Self> {
        let offset = find_footer_offset(last_sector)?;
        Self::parse(last_sector.get(offset..)?)
    }

    /// Parse a VHD footer and verify its checksum, for a caller that
    /// will act on the fields it returns.
    ///
    /// [`Self::parse`] validates the length and the cookie and reads the
    /// stored checksum without checking it, which is what `check` wants:
    /// `check`'s job is to decode a corrupt footer and *report* the
    /// mismatch, so it cannot be handed a `None`. Every other reader is
    /// in the opposite position -- it is about to take a size, a disk
    /// type or a parent identity from these bytes and act on it -- and
    /// for those the checksum is the only field that constrains the
    /// other 500. qemu's vpc driver refuses a footer whose checksum
    /// disagrees ("Incorrect header checksum"), so these callers do too.
    ///
    /// Splitting the two is deliberate: tightening `parse` itself would
    /// take `check`'s diagnostic away, and leaving every consumer to
    /// verify for itself is how four of them end up disagreeing about
    /// whether they bothered.
    pub fn parse_verified(buf: &[u8]) -> Option<Self> {
        let footer = Self::parse(buf)?;
        let expected = compute_checksum(buf.get(..FOOTER_SIZE)?, FOOTER_CHECKSUM_OFFSET);
        if footer.checksum != expected {
            return None;
        }
        Some(footer)
    }

    /// [`Self::parse_last_sector`], with the checksum verified as
    /// [`Self::parse_verified`] verifies it.
    pub fn parse_last_sector_verified(last_sector: &[u8]) -> Option<Self> {
        let offset = find_footer_offset(last_sector)?;
        Self::parse_verified(last_sector.get(offset..)?)
    }

    /// Whether `buf` begins with the VHD footer cookie, whatever else is
    /// wrong with it.
    ///
    /// A reader that falls back to another location when a footer does
    /// not parse needs to tell "there is no footer here" from "there is
    /// a footer here and it is bad". Falling back on the second is how a
    /// corrupt footer gets replaced by a sound one from elsewhere in the
    /// file and the image opens anyway.
    pub fn has_cookie(buf: &[u8]) -> bool {
        buf.len() >= FOOTER_COOKIE_OFFSET + 8 && be_u64(buf, FOOTER_COOKIE_OFFSET) == VHD_COOKIE
    }
}

/// Locate the VHD footer inside a buffer holding the image's final
/// sector.
///
/// A VHD's footer is the last 512 bytes of the *file*, but a guest
/// reading through the call table sees only a sector count, and that
/// count is rounded up — `size_bytes.div_ceil(sector_size)` in
/// `vmm::virtio::block`, with reads past end-of-file zero-padded. The
/// parent's exact byte size is therefore unrecoverable: a capacity of
/// `n` says only that the size lies in `((n - 1) * ss, n * ss]`. So
/// the footer's offset within the final sector cannot be computed, and
/// it is zero only when the sector size is 512.
///
/// What is known is that a VHD's size is always a multiple of 512, so
/// the footer begins at one of the at most `ss / 512` 512-aligned
/// offsets inside that sector — eight of them for a 4096-byte sector.
/// This walks those candidates from the tail and returns the **last**
/// one carrying the `conectix` cookie.
///
/// Last, not first: a dynamic VHD also keeps a footer *copy* at file
/// offset 0, which for a small image falls inside this same sector,
/// and a fixed VHD's guest data can hold a cookie of its own. The
/// authoritative footer is the one nearest the tail. Zero padding past
/// end-of-file cannot produce a false match, because it is not the
/// cookie.
///
/// Returns the offset within `last_sector`, or `None` if no candidate
/// carries the cookie.
///
/// # A file whose length is not a multiple of 512
///
/// The 512-multiple rule above is what makes the candidate set
/// complete, and it is a property of the format rather than of any
/// particular file. A truncated or corrupt VHD can have a length that
/// is not a multiple of 512, and then the real footer begins at an
/// offset this scan never tests: it falls through to whatever earlier
/// candidate matches, which for a small dynamic VHD read at a
/// 4096-byte sector size is the footer *copy* at file offset 0. The
/// identity and size then come from the copy rather than from the
/// authoritative footer, with no signal that they did.
///
/// This is deliberately **out of scope here**. Distinguishing the two
/// needs the parent's exact byte size, which is precisely what the
/// call-table capacity cannot supply (see above) — so the check
/// belongs to a caller that has the size by some other route, not to
/// this function. It is also unreachable from `create` today, which
/// accepts only 512-byte sectors and so has a single candidate.
/// `a_non_aligned_length_falls_back_to_the_offset_zero_copy` pins the
/// current behaviour so that it stays a decision rather than becoming
/// an oversight when the sector-size restriction lifts.
pub fn find_footer_offset(last_sector: &[u8]) -> Option<usize> {
    // Candidates are the 512-byte slots that fit entirely within the
    // buffer, walked from the tail back towards the start.
    let mut slot = last_sector.len() / FOOTER_SIZE;
    while slot > 0 {
        slot -= 1;
        let offset = slot * FOOTER_SIZE;
        if let Some(candidate) = last_sector.get(offset..offset + FOOTER_SIZE) {
            if be_u64(candidate, FOOTER_COOKIE_OFFSET) == VHD_COOKIE {
                return Some(offset);
            }
        }
    }
    None
}

// ============================================================================
// VHD dynamic header parsing
// ============================================================================

impl VhdFooter {
    /// The virtual size qemu-img reports for this image, which is not
    /// always the `current_size` field.
    ///
    /// A VHD footer states its size twice: explicitly in `current_size`
    /// and implicitly in the CHS geometry. Which one wins depends on
    /// the creator application, because Virtual PC and original qemu
    /// wrote a `current_size` their geometry could not address, and
    /// reading such an image at its declared size would read past what
    /// the geometry covers. For `vpc ` and `qemu` the CHS product wins;
    /// for everything else, including instar's own `qem2`, the field
    /// does. At the maximum geometry (65535 x 16 x 255, about 127 GiB)
    /// the field wins whatever the creator, so a larger disk is not
    /// truncated into it.
    ///
    /// The measured table across qemu-img 6.0.0 to 10.2.0, including
    /// the rule's change at 10.0 for creator applications outside that
    /// list, is in the VHD virtual size section of `docs/quirks/output.md`.
    /// instar applies the 10.0+ rule on every profile.
    ///
    /// Having this here is the point of it: `info` implemented the rule
    /// for itself and the scanner path read `current_size` directly, so
    /// `instar info` and `instar measure` reported different sizes for
    /// the same Virtual PC image, about 2 MiB apart (#1015), and `map`
    /// walked the longer one.
    pub fn resolved_virtual_size(&self) -> u64 {
        let chs_at_max = self.cylinders == MAX_CHS_CYLINDERS
            && self.heads == MAX_CHS_HEADS
            && self.sectors_per_track == MAX_CHS_SECTORS_PER_TRACK;
        let chs_wins = matches!(&self.creator_app, b"vpc " | b"qemu") && !chs_at_max;
        if chs_wins {
            u64::from(self.cylinders)
                * u64::from(self.heads)
                * u64::from(self.sectors_per_track)
                * 512
        } else {
            self.current_size
        }
    }
}

/// Parsed VHD dynamic header fields.
pub struct VhdDynamicHeader {
    pub cookie: u64,
    pub table_offset: u64,
    pub header_version: u32,
    pub max_table_entries: u32,
    pub block_size: u32,
    pub checksum: u32,
}

impl VhdDynamicHeader {
    /// Parse a VHD dynamic header from raw bytes.
    ///
    /// `buf` must contain at least 1024 bytes starting at the dynamic
    /// header. Returns `None` if the buffer is too small or the cookie
    /// is invalid.
    pub fn parse(buf: &[u8]) -> Option<Self> {
        if buf.len() < DYNAMIC_HEADER_SIZE {
            return None;
        }

        let cookie = be_u64(buf, DYN_COOKIE_OFFSET);
        if cookie != CXSPARSE_COOKIE {
            return None;
        }

        let table_offset = be_u64(buf, DYN_TABLE_OFFSET_OFFSET);
        let header_version = be_u32(buf, DYN_HEADER_VERSION_OFFSET);
        let max_table_entries = be_u32(buf, DYN_MAX_TABLE_ENTRIES_OFFSET);
        let block_size = be_u32(buf, DYN_BLOCK_SIZE_OFFSET);
        let checksum = be_u32(buf, DYN_CHECKSUM_OFFSET);

        Some(VhdDynamicHeader {
            cookie,
            table_offset,
            header_version,
            max_table_entries,
            block_size,
            checksum,
        })
    }
}

// ============================================================================
// VHD parent locator parsing (differencing images)
// ============================================================================
//
// Layout authority: the dynamic header and the eight parent locator
// entries of the Hyper-V-produced dfvfs `fat-differential.vhd` and
// `ntfs-differential.vhd`, measured with xxd. Where SPEC(VHD) and Hyper-V
// disagree -- `platform_data_space` is a byte count, not the sector count
// the spec describes -- the field's interpretation follows Hyper-V.

/// Bytes the caller has read out of the image, tagged with the absolute
/// file offset of `bytes[0]`.
///
/// Locator platform data lives at an absolute file offset outside the
/// 1024-byte dynamic header, and this parser performs no I/O, so the
/// caller reads whatever it likes — a sector, two sectors, an mmap of the
/// whole file — and hands the bytes over tagged with where they came from.
/// The parser, rather than the caller, then turns an offset read out of
/// the image into a slice index: [`VhdImageWindow::slice_at`] is the only
/// place in this module where that conversion happens.
///
/// The same type serves both sides of the sandbox boundary. A guest
/// operation fills a `[u8; MAX_SECTOR_SIZE]` through the call table and
/// wraps it; the host wraps a `pread` buffer or a whole-file mapping.
#[derive(Debug, Clone, Copy)]
pub struct VhdImageWindow<'a> {
    /// Absolute file offset of `bytes[0]`.
    pub file_offset: u64,
    /// The bytes the caller has read.
    pub bytes: &'a [u8],
}

impl<'a> VhdImageWindow<'a> {
    /// The `len` bytes at absolute file offset `offset`, or `None` when
    /// that range is not wholly inside this window.
    ///
    /// Every step is checked: `offset >= self.file_offset`, both the
    /// relative start and the length convert to `usize` without
    /// truncation, and `rel.checked_add(len)` is compared against
    /// `bytes.len()` before any indexing.
    pub fn slice_at(&self, offset: u64, len: u64) -> Option<&'a [u8]> {
        if offset < self.file_offset {
            return None;
        }
        let rel = usize::try_from(offset - self.file_offset).ok()?;
        let len = usize::try_from(len).ok()?;
        let end = rel.checked_add(len)?;
        if end > self.bytes.len() {
            return None;
        }
        Some(&self.bytes[rel..end])
    }
}

/// The image extents a locator's platform data must not collide with.
///
/// A pair of bare `u64`s would be silently swappable at a call site, and
/// both bounds here police values read out of untrusted image data.
///
/// **The BAT is deliberately not covered.** A locator whose platform data
/// points into the block allocation table is not marked malformed, because
/// the only source for the BAT's extent is `table_offset` and
/// `max_table_entries` in the very header whose locators are being
/// validated — using an untrusted header to validate its own contents
/// proves nothing. Host-side chain walking must not assume this parser has
/// already refused such an image.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VhdImageBounds {
    /// Total image length in bytes.
    pub image_len: u64,
    /// Absolute file offset of the 1024-byte dynamic header — the
    /// footer's `data_offset`, 512 for everything in the corpus and for
    /// everything instar emits.
    pub header_offset: u64,
}

/// The platform code of a parent locator entry: four ASCII bytes stored in
/// file order and **not** byte-swapped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VhdPlatform {
    /// Four zero bytes: the slot is unused.
    Unused,
    /// `W2ku` — absolute Unicode (UTF-16LE) pathname on Windows.
    W2ku,
    /// `W2ru` — Unicode (UTF-16LE) path relative to the differencing disk.
    W2ru,
    /// `Wi2k` — deprecated absolute Windows path.
    Wi2k,
    /// `Wi2r` — deprecated relative Windows path.
    Wi2r,
    /// `MacX` — a UTF-8 `file://` URL. Not decoded by this crate.
    MacX,
    /// `Mac ` — an opaque Mac OS alias blob. Not decoded by this crate.
    Mac,
    /// Any other four bytes, preserved verbatim.
    Other([u8; 4]),
}

impl VhdPlatform {
    /// Decode four raw platform code bytes.
    pub fn from_code(code: [u8; 4]) -> Self {
        match &code {
            [0, 0, 0, 0] => VhdPlatform::Unused,
            b"W2ku" => VhdPlatform::W2ku,
            b"W2ru" => VhdPlatform::W2ru,
            b"Wi2k" => VhdPlatform::Wi2k,
            b"Wi2r" => VhdPlatform::Wi2r,
            b"MacX" => VhdPlatform::MacX,
            b"Mac " => VhdPlatform::Mac,
            _ => VhdPlatform::Other(code),
        }
    }

    /// Selection rank for [`VhdParentLocatorTable::preferred_locator`]:
    /// `W2ru` (0) before `W2ku` (1) before `Wi2r` (2) before `Wi2k` (3).
    /// `None` for every non-Windows code, which is never selected: which
    /// entry names the parent is settled by the platform code, so that the
    /// host and the guest cannot disagree about what a chain is.
    pub fn preference(self) -> Option<u8> {
        match self {
            VhdPlatform::W2ru => Some(0),
            VhdPlatform::W2ku => Some(1),
            VhdPlatform::Wi2r => Some(2),
            VhdPlatform::Wi2k => Some(3),
            _ => None,
        }
    }

    /// Whether this code's platform data is a UTF-16 **little** endian
    /// string that [`VhdParentLocator::decode_path`] will decode.
    pub fn is_utf16le_path(self) -> bool {
        matches!(
            self,
            VhdPlatform::W2ku | VhdPlatform::W2ru | VhdPlatform::Wi2k | VhdPlatform::Wi2r
        )
    }
}

/// Why a parent locator entry, or an attempt to decode its platform data,
/// was refused.
///
/// A malformed entry is *marked*, not dropped, and its raw fields are
/// preserved, so the read policy can say why it is refusing — a dropped
/// entry is indistinguishable from an absent one. The first six variants
/// are set at parse time and are purely structural; the last three arise
/// only when a caller asks for the string.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VhdLocatorDefect {
    /// The platform code is populated but `platform_data_length` is zero:
    /// a locator that names nothing.
    EmptyData,
    /// `platform_data_offset + platform_data_length` overflows `u64`.
    OffsetOverflow,
    /// The platform data range extends past the end of the image.
    DataOutsideImage,
    /// The platform data range intersects the footer, either the copy at
    /// file offset 0 or the trailing one.
    OverlapsFooter,
    /// The platform data range intersects the 1024-byte dynamic header.
    OverlapsHeader,
    /// `platform_data_length` exceeds `platform_data_space`.
    LengthExceedsSpace,
    /// The caller supplied no window, or one that does not cover this
    /// entry's platform data range. Distinguishable from a decode failure
    /// on purpose: the caller can widen the window and retry.
    DataNotSupplied,
    /// The platform code is not one this crate decodes (`MacX` is UTF-8,
    /// `Mac ` is opaque, anything else is unknown).
    UnsupportedPlatformCode,
    /// `shared::utf16_to_utf8` refused: an odd byte count, an unpaired
    /// surrogate, or output that did not fit the caller's buffer.
    Undecodable,
}

/// One parent locator entry: 24 bytes at header offset
/// `+576 + slot * 24`.
///
/// Every raw field is preserved whether or not the entry validated;
/// `defect` records the first structural problem found. All four numeric
/// fields are big-endian in the image. `platform_code` is ASCII in file
/// order and is **not** byte-swapped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VhdParentLocator {
    /// Raw platform code bytes, exactly as they lie at `+0`.
    pub platform_code: [u8; 4],
    /// Platform data space at `+4`. A **byte** count, not the 512-byte
    /// sector count SPEC(VHD)'s wording implies. On both measured
    /// Hyper-V images the sector reading is arithmetically impossible:
    /// `fat-differential.vhd`'s `W2ku` locator at `0x1000` has
    /// `data_space = 4096`, which as bytes ends exactly at the BAT at
    /// `0x2000` and as sectors would run 2 MiB to `0x201000`, over the
    /// BAT, the second locator at `0x3000` and the first data block at
    /// `0x13e00`.
    pub platform_data_space: u32,
    /// Platform data length at `+8`, in bytes, with no terminator.
    pub platform_data_length: u32,
    /// Reserved at `+12`. Preserved so later phases can assert that
    /// Hyper-V writes zero here.
    pub reserved: u32,
    /// Platform data offset at `+16`: an absolute byte offset in the file.
    pub platform_data_offset: u64,
    /// The first structural defect found, or `None`.
    pub defect: Option<VhdLocatorDefect>,
}

impl VhdParentLocator {
    /// An all-zero, unused entry.
    pub const EMPTY: VhdParentLocator = VhdParentLocator {
        platform_code: [0; 4],
        platform_data_space: 0,
        platform_data_length: 0,
        reserved: 0,
        platform_data_offset: 0,
        defect: None,
    };

    /// Parse one 24-byte entry and validate its offsets against `bounds`.
    ///
    /// Never returns `None` for a malformed entry: the entry comes back
    /// with `defect` set, raw fields intact, so a caller can say why it
    /// refuses. `None` means
    /// only that `entry` is shorter than [`PARENT_LOCATOR_ENTRY_SIZE`].
    pub fn parse(entry: &[u8], bounds: &VhdImageBounds) -> Option<Self> {
        if entry.len() < PARENT_LOCATOR_ENTRY_SIZE {
            return None;
        }

        let mut platform_code = [0u8; 4];
        platform_code
            .copy_from_slice(&entry[LOC_PLATFORM_CODE_OFFSET..LOC_PLATFORM_CODE_OFFSET + 4]);
        let platform_data_space = be_u32(entry, LOC_DATA_SPACE_OFFSET);
        let platform_data_length = be_u32(entry, LOC_DATA_LENGTH_OFFSET);
        let reserved = be_u32(entry, LOC_RESERVED_OFFSET);
        let platform_data_offset = be_u64(entry, LOC_DATA_OFFSET_OFFSET);

        let defect = locator_defect(
            platform_code,
            platform_data_space,
            platform_data_length,
            platform_data_offset,
            bounds,
        );

        Some(VhdParentLocator {
            platform_code,
            platform_data_space,
            platform_data_length,
            reserved,
            platform_data_offset,
            defect,
        })
    }

    /// The decoded platform code.
    pub fn platform(&self) -> VhdPlatform {
        VhdPlatform::from_code(self.platform_code)
    }

    /// Whether the slot is empty (four zero platform code bytes).
    ///
    /// An unused slot is not a defect, and an unused slot appearing after
    /// a populated one does **not** terminate the table: SPEC(VHD) defines
    /// no sentinel, and the ordinary Hyper-V shape is two populated
    /// entries followed by six zero slots.
    pub fn is_unused(&self) -> bool {
        self.platform_code == [0u8; 4]
    }

    /// Whether this entry could name the parent: populated, defect-free,
    /// and carrying a Windows platform code.
    pub fn is_candidate(&self) -> bool {
        !self.is_unused() && self.defect.is_none() && self.platform().preference().is_some()
    }

    /// This entry's raw platform data bytes, trimmed at the first `0x0000`
    /// UTF-16 code unit if there is one.
    ///
    /// This is what [`VhdParentLocatorTable::preferred_locator`] compares
    /// when two entries share a platform code: equal codes share an
    /// encoding, UTF-16 encoding is injective, and the only wrinkle — one
    /// blob carrying a terminating NUL where the other does not — is
    /// removed by the trim. So the comparison needs no decode and no
    /// scratch buffer. A `0x0000` code unit is two zero bytes in either
    /// byte order, so the trim does not depend on endianness.
    pub fn raw_path_bytes<'a>(
        &self,
        data: &VhdImageWindow<'a>,
    ) -> Result<&'a [u8], VhdLocatorDefect> {
        if let Some(defect) = self.defect {
            return Err(defect);
        }
        if self.is_unused() {
            return Err(VhdLocatorDefect::EmptyData);
        }
        let bytes = data
            .slice_at(self.platform_data_offset, self.platform_data_length as u64)
            .ok_or(VhdLocatorDefect::DataNotSupplied)?;
        Ok(trim_at_nul_code_unit(bytes))
    }

    /// Decode this entry's platform data into `dst` as UTF-8, returning
    /// the number of bytes written.
    ///
    /// The platform data of `W2ku` / `W2ru` / `Wi2k` / `Wi2r` is UTF-16
    /// **LITTLE** endian — the opposite of the parent unicode name field
    /// 512 bytes earlier in the header. This is the call site that passes
    /// `big_endian = false` to `shared::utf16_to_utf8`; the other, in
    /// [`VhdParentInfo::decode_name`], passes `true`.
    ///
    /// Any other platform code is refused with `UnsupportedPlatformCode`
    /// rather than guessed at: `MacX` platform data is UTF-8 and `Mac `
    /// is an opaque blob, and `vhd-diff-locator-conflicting.vhd` exists in
    /// part to catch a reader that decodes every entry the same way.
    pub fn decode_path(
        &self,
        data: &VhdImageWindow<'_>,
        dst: &mut [u8],
    ) -> Result<usize, VhdLocatorDefect> {
        if let Some(defect) = self.defect {
            return Err(defect);
        }
        if self.is_unused() {
            return Err(VhdLocatorDefect::EmptyData);
        }
        if !self.platform().is_utf16le_path() {
            return Err(VhdLocatorDefect::UnsupportedPlatformCode);
        }
        let bytes = self.raw_path_bytes(data)?;
        utf16_to_utf8(bytes, false, dst).ok_or(VhdLocatorDefect::Undecodable)
    }
}

/// The first structural defect of a locator entry, or `None`.
///
/// Checked in this order: empty data, offset overflow, past end of image,
/// footer overlap, header overlap, length beyond space. An unused slot
/// (four zero platform code bytes) has no defect.
///
/// Every comparison here is on values read out of the image, so the
/// addition uses `checked_add` and nothing is indexed.
fn locator_defect(
    platform_code: [u8; 4],
    platform_data_space: u32,
    platform_data_length: u32,
    platform_data_offset: u64,
    bounds: &VhdImageBounds,
) -> Option<VhdLocatorDefect> {
    if platform_code == [0u8; 4] {
        return None;
    }
    if platform_data_length == 0 {
        return Some(VhdLocatorDefect::EmptyData);
    }

    let start = platform_data_offset;
    let end = match start.checked_add(platform_data_length as u64) {
        Some(end) => end,
        None => return Some(VhdLocatorDefect::OffsetOverflow),
    };
    if end > bounds.image_len {
        return Some(VhdLocatorDefect::DataOutsideImage);
    }

    // The footer copy at file offset 0, and the trailing footer. Both are
    // refused under one defect: a locator naming either is equally wrong.
    if ranges_overlap(start, end, 0, FOOTER_SIZE as u64) {
        return Some(VhdLocatorDefect::OverlapsFooter);
    }
    if let Some(tail_start) = bounds.image_len.checked_sub(FOOTER_SIZE as u64) {
        if ranges_overlap(start, end, tail_start, bounds.image_len) {
            return Some(VhdLocatorDefect::OverlapsFooter);
        }
    }

    let header_end = bounds
        .header_offset
        .saturating_add(DYNAMIC_HEADER_SIZE as u64);
    if ranges_overlap(start, end, bounds.header_offset, header_end) {
        return Some(VhdLocatorDefect::OverlapsHeader);
    }

    if platform_data_length > platform_data_space {
        return Some(VhdLocatorDefect::LengthExceedsSpace);
    }

    None
}

/// Whether two half-open ranges intersect.
fn ranges_overlap(a_start: u64, a_end: u64, b_start: u64, b_end: u64) -> bool {
    a_start < b_end && b_start < a_end
}

/// The platform data range each sound, populated locator entry
/// declares, for [`VhdState::block_overlaps_a_declared_region`].
///
/// The range is the entry's *space*, the room the image set aside,
/// rather than its length: a block laid over the slack between them is
/// still laid over a region the image claims. An end past `u64::MAX`
/// is clamped there, so a region that cannot be computed still covers
/// everything from its offset up.
fn declared_locator_regions(
    table: &VhdParentLocatorTable,
) -> [Option<(u64, u64)>; PARENT_LOCATOR_COUNT] {
    let mut regions = [None; PARENT_LOCATOR_COUNT];
    for (region, entry) in regions.iter_mut().zip(table.entries.iter()) {
        if entry.is_unused() || entry.defect.is_some() {
            continue;
        }
        let start = entry.platform_data_offset;
        *region = Some((
            start,
            start.saturating_add(u64::from(entry.platform_data_space)),
        ));
    }
    regions
}

/// Truncate at the first `0x0000` UTF-16 code unit, if there is one.
fn trim_at_nul_code_unit(bytes: &[u8]) -> &[u8] {
    let mut i = 0usize;
    while i + 2 <= bytes.len() {
        if bytes[i] == 0 && bytes[i + 1] == 0 {
            return &bytes[..i];
        }
        i += 2;
    }
    bytes
}

/// Why [`VhdParentLocatorTable::preferred_locator`] could not choose.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AmbiguityReason {
    /// Both entries' platform data was available and the two differ.
    ContentsDiffer,
    /// No window covering both entries' platform data was supplied, so
    /// whether they agree is unknown. Conservatively ambiguous: this is a
    /// security boundary, and "I could not check whether they agree" must
    /// not read as "they agree".
    ContentsUnknown,
}

/// The outcome of selecting the entry that names the parent, by platform
/// code.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PreferredLocator {
    /// Exactly one entry wins. `slot` indexes
    /// [`VhdParentLocatorTable::entries`].
    ///
    /// `demoted_from` is `Some(slot)` when a *higher*-precedence entry
    /// existed and was passed over because it carries a defect — the
    /// lowest such slot. It is `None` in the ordinary case, including
    /// when the winner is already the highest-precedence code present.
    ///
    /// The field exists because the demotion is attacker-controllable:
    /// corrupting a `W2ru` entry's offset moves selection to the
    /// absolute `W2ku` path, which is a different file. Without this,
    /// a caller cannot tell that from an image that simply never had a
    /// relative locator, and would have to re-walk `entries` to find
    /// out. Whether to refuse, warn or proceed is the caller's policy;
    /// this only makes sure the fact reaches it.
    Found {
        slot: usize,
        demoted_from: Option<usize>,
    },
    /// No entry carries a Windows platform code, or every entry that does
    /// is unused or malformed. The caller reads `entries` to say why —
    /// malformed entries are marked rather than dropped, so the reason
    /// lives on the entries rather than being duplicated here.
    NotFound,
    /// Two entries share the winning platform code and do not agree.
    /// `first` is the lowest-slot winner; `second` is the lowest slot
    /// carrying the same code that disagrees with it. A third or later
    /// conflicting duplicate is not reported.
    Ambiguous {
        first: usize,
        second: usize,
        reason: AmbiguityReason,
    },
}

/// The eight parent locator entries, in slot order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VhdParentLocatorTable {
    /// Slots 1..8 of SPEC(VHD), indexed 0..8.
    pub entries: [VhdParentLocator; PARENT_LOCATOR_COUNT],
}

impl VhdParentLocatorTable {
    /// Parse the 192-byte locator table, validating each entry's offsets
    /// against `bounds`.
    ///
    /// Returns `None` only if `table` is shorter than
    /// [`PARENT_LOCATOR_TABLE_SIZE`]. Malformed entries are marked, not
    /// dropped.
    pub fn parse(table: &[u8], bounds: &VhdImageBounds) -> Option<Self> {
        if table.len() < PARENT_LOCATOR_TABLE_SIZE {
            return None;
        }
        let mut entries = [VhdParentLocator::EMPTY; PARENT_LOCATOR_COUNT];
        for (slot, entry) in entries.iter_mut().enumerate() {
            let off = slot * PARENT_LOCATOR_ENTRY_SIZE;
            *entry = VhdParentLocator::parse(&table[off..off + PARENT_LOCATOR_ENTRY_SIZE], bounds)?;
        }
        Some(VhdParentLocatorTable { entries })
    }

    /// Select the entry that names the parent: `W2ru` before `W2ku`
    /// before `Wi2r` before `Wi2k`, never a non-Windows code, never an
    /// unused slot, never one carrying a `defect`. Slot order is not a
    /// tiebreaker between *different* platform codes.
    ///
    /// If more than one entry carries the winning code, their platform
    /// data is compared byte-for-byte (see
    /// [`VhdParentLocator::raw_path_bytes`]). Equal contents are not
    /// ambiguous and yield the lowest such slot; a disagreement, or
    /// contents that cannot be reached because `data` is `None` or too
    /// narrow, yields `Ambiguous`.
    ///
    /// **This decides which entry names the parent, and nothing else.**
    /// Whether an ambiguous table is refused, warned about, or resolved to
    /// the relative entry is the caller's policy.
    ///
    /// Two consequences worth stating, because they surprise people:
    ///
    /// * A table whose eight entries name eight different parents can
    ///   still return `Found`. Ambiguity here means *two entries sharing a
    ///   platform code disagree*, not *the entries disagree*. Precedence
    ///   between different codes is a fact about the format, so a `W2ru`
    ///   entry legitimately beats seven dissenting others. That is what
    ///   `vhd-diff-locator-conflicting.vhd` exercises, and its manifest
    ///   description explicitly permits this branch: a reader must
    ///   "either select by platform code rather than by slot order, or
    ///   refuse a table where two entries share a platform code and
    ///   disagree". instar does the former.
    /// * A parent unicode name (header `+64`) that disagrees with the
    ///   winning locator is **not** ambiguity and is not checked at all in
    ///   this phase.
    /// * A malformed entry is not a candidate, so a table carrying a
    ///   corrupt `W2ru` and a sound `W2ku` selects the `W2ku` — the
    ///   absolute path rather than the relative one. That is a
    ///   *different parent file*, chosen because an attacker corrupted
    ///   the entry that would have won. `Found::demoted_from` reports
    ///   it rather than leaving the caller to notice.
    pub fn preferred_locator(&self, data: Option<&VhdImageWindow<'_>>) -> PreferredLocator {
        // Best (lowest) preference rank among candidate entries.
        let mut best_rank: Option<u8> = None;
        for entry in self.entries.iter() {
            if !entry.is_candidate() {
                continue;
            }
            // `is_candidate` proved the rank is Some.
            if let Some(rank) = entry.platform().preference() {
                best_rank = Some(match best_rank {
                    Some(current) if current <= rank => current,
                    _ => rank,
                });
            }
        }
        let best_rank = match best_rank {
            Some(rank) => rank,
            None => return PreferredLocator::NotFound,
        };

        // The lowest slot carrying a *better* rank than the winner's,
        // rejected only because of a defect. Computed before the winner
        // is chosen because it describes the entries the winner beat,
        // not the winner.
        let mut demoted_from: Option<usize> = None;
        for (slot, entry) in self.entries.iter().enumerate() {
            if entry.is_unused() || entry.defect.is_none() {
                continue;
            }
            // Slot order, so the first match is the lowest slot.
            if matches!(entry.platform().preference(), Some(rank) if rank < best_rank) {
                demoted_from = Some(slot);
                break;
            }
        }

        // Winner is the lowest slot carrying the best rank; every other
        // slot with that same rank carries the same platform code, so its
        // contents must agree.
        let mut winner: Option<usize> = None;
        for (slot, entry) in self.entries.iter().enumerate() {
            if !entry.is_candidate() || entry.platform().preference() != Some(best_rank) {
                continue;
            }
            let first = match winner {
                None => {
                    winner = Some(slot);
                    continue;
                }
                Some(first) => first,
            };

            let reason = match data {
                None => Some(AmbiguityReason::ContentsUnknown),
                Some(window) => {
                    match (
                        self.entries[first].raw_path_bytes(window),
                        entry.raw_path_bytes(window),
                    ) {
                        (Ok(a), Ok(b)) if a == b => None,
                        (Ok(_), Ok(_)) => Some(AmbiguityReason::ContentsDiffer),
                        _ => Some(AmbiguityReason::ContentsUnknown),
                    }
                }
            };
            if let Some(reason) = reason {
                return PreferredLocator::Ambiguous {
                    first,
                    second: slot,
                    reason,
                };
            }
        }

        match winner {
            Some(slot) => PreferredLocator::Found { slot, demoted_from },
            None => PreferredLocator::NotFound,
        }
    }
}

/// The parent identity of a differencing VHD: the dynamic header fields a
/// plain dynamic VHD leaves zero.
///
/// A sibling of [`VhdDynamicHeader`] rather than an extension of it, for
/// three reasons. Validating a locator offset needs the image length and
/// the header's file offset, which `VhdDynamicHeader::parse` does not take
/// and which its eight call sites have no reason to supply. Those call
/// sites build the header by value on the stack — `VhdState::init` does it
/// in a frame that already holds two `MAX_SECTOR_SIZE` buffers — and would
/// pay for parent fields none of them read. And keeping the two apart
/// means this phase changes nothing about how a non-differencing dynamic
/// VHD is parsed.
///
/// The parent unicode name is kept **undecoded**: `name_utf16_be` borrows
/// the 512-byte field, and a caller that wants a string calls
/// [`VhdParentInfo::decode_name`] with its own buffer, so the 768-byte
/// worst-case UTF-8 cost lands only in frames that ask for it.
#[derive(Debug, Clone, Copy)]
pub struct VhdParentInfo<'a> {
    /// Parent unique id at `+40`: 16 opaque bytes, the parent footer's
    /// bytes 68..84 copied verbatim. Not byte-swapped, not reformatted.
    pub unique_id: [u8; 16],
    /// Parent timestamp at `+56`, BE u32, seconds since 2000-01-01.
    /// Hyper-V writes zero, and so does instar.
    pub timestamp: u32,
    /// The 512 raw bytes of the parent unicode name field at `+64`,
    /// undecoded. Always exactly [`DYN_PARENT_NAME_SIZE`] long.
    pub name_utf16_be: &'a [u8],
    /// The eight parent locator entries at `+576`.
    pub locators: VhdParentLocatorTable,
}

impl<'a> VhdParentInfo<'a> {
    /// Parse the parent fields out of a 1024-byte dynamic header.
    ///
    /// `header` must be at least [`DYNAMIC_HEADER_SIZE`] bytes and carry
    /// the `cxsparse` cookie — the same precondition
    /// [`VhdDynamicHeader::parse`] enforces, so the two agree about what a
    /// dynamic header is. `bounds` describes the image the header came
    /// from and is used only to validate locator offsets.
    ///
    /// Returns `None` only for a short or non-`cxsparse` buffer. A hostile
    /// locator table does not fail the parse; its entries come back with
    /// `defect` set rather than being dropped.
    ///
    /// **This cannot check that the image is differencing.** `disk_type`
    /// lives in the footer, not the header, so the caller gates on
    /// `footer.disk_type == DISK_TYPE_DIFFERENCING`; this parses the
    /// fields where they lie. On a plain dynamic VHD they read as zero.
    ///
    /// No I/O and no allocation: this is the entry point `fuzz_vhd_parent`
    /// drives, handing it a buffer and a synthesised [`VhdImageBounds`].
    pub fn parse(header: &'a [u8], bounds: &VhdImageBounds) -> Option<Self> {
        if header.len() < DYNAMIC_HEADER_SIZE {
            return None;
        }
        if be_u64(header, DYN_COOKIE_OFFSET) != CXSPARSE_COOKIE {
            return None;
        }

        // Every offset below is a compile-time constant inside a length
        // already proven above: no arithmetic on image data happens here.
        let mut unique_id = [0u8; 16];
        unique_id.copy_from_slice(
            &header[DYN_PARENT_UNIQUE_ID_OFFSET..DYN_PARENT_UNIQUE_ID_OFFSET + 16],
        );
        let timestamp = be_u32(header, DYN_PARENT_TIMESTAMP_OFFSET);
        let name_utf16_be =
            &header[DYN_PARENT_NAME_OFFSET..DYN_PARENT_NAME_OFFSET + DYN_PARENT_NAME_SIZE];
        let locators = VhdParentLocatorTable::parse(
            &header[DYN_PARENT_LOCATORS_OFFSET
                ..DYN_PARENT_LOCATORS_OFFSET + PARENT_LOCATOR_TABLE_SIZE],
            bounds,
        )?;

        Some(VhdParentInfo {
            unique_id,
            timestamp,
            name_utf16_be,
            locators,
        })
    }

    /// Decode the parent unicode name into `dst` as UTF-8, returning the
    /// number of bytes written.
    ///
    /// The name is UTF-16 **BIG** endian — the opposite of the locator
    /// platform data. This is the call site that passes
    /// `big_endian = true` to `shared::utf16_to_utf8`; the other, in
    /// [`VhdParentLocator::decode_path`], passes `false`.
    ///
    /// The 512-byte field is the bound: the decode stops at the first
    /// `0x0000` code unit if there is one, and otherwise consumes all 256
    /// code units. It never looks past the field for a terminator
    /// (libvhdi does, over-reading two bytes into the locator table and
    /// reporting a 257th character; `vhd-diff-locator-overlong.vhd`
    /// exists to catch it).
    ///
    /// A `dst` of [`MAX_PARENT_NAME_UTF8`] bytes can never be too small.
    pub fn decode_name(&self, dst: &mut [u8]) -> Option<usize> {
        utf16_to_utf8(self.name_utf16_be, true, dst)
    }
}

// ============================================================================
// Checksum computation
// ============================================================================

/// Compute the VHD checksum for a buffer.
///
/// The checksum is the one's complement of the sum of all bytes in the
/// structure, with the checksum field itself set to zero during computation.
///
/// The arithmetic itself is
/// [`shared::format_detection::vhd_ones_complement_checksum`], where
/// format detection can reach it: a footer's checksum is what decides
/// whether a tail sector is a footer at all, and detection cannot depend
/// on this crate.
pub fn compute_checksum(buf: &[u8], checksum_offset: usize) -> u32 {
    shared::format_detection::vhd_ones_complement_checksum(buf, checksum_offset)
}

// ============================================================================
// CHS geometry calculation (VPC algorithm)
// ============================================================================

/// Maximum CHS-addressable sector count (16-bit cylinders × 16 heads ×
/// 255 sectors/track): qemu vpc.c's `VHD_MAX_SECTORS` / `VHD_MAX_GEOMETRY`.
pub const VHD_MAX_SECTORS: u64 = 65535 * 16 * 255;

/// CHS geometry from a sector count — an exact mirror of qemu vpc.c's
/// `calculate_geometry` (itself the VHD-spec / Virtual PC algorithm).
/// All divisions floor, `heads` rounds up, and the 17 → 31 → 63
/// sectors-per-track ladder escalates whenever `cylinders × heads`
/// would overflow the current head count; disks of at least
/// `65535 * 16 * 63` sectors use 255 sectors/track. The returned
/// product `cylinders * heads * spt` may be slightly below
/// `total_sectors` (everything floors) — qemu's create path compensates
/// with the upward search in [`chs_rounded_size`].
fn calculate_geometry(total_sectors: u64) -> (u16, u8, u8) {
    let total_sectors = total_sectors.min(VHD_MAX_SECTORS);

    if total_sectors >= 65535 * 16 * 63 {
        let cyl_times_heads = total_sectors / 255;
        return ((cyl_times_heads / 16) as u16, 16, 255);
    }

    let mut sectors_per_track: u64 = 17;
    let mut cyl_times_heads = total_sectors / sectors_per_track;
    let mut heads = cyl_times_heads.div_ceil(1024);
    if heads < 4 {
        heads = 4;
    }

    if cyl_times_heads >= (heads * 1024) || heads > 16 {
        sectors_per_track = 31;
        heads = 16;
        cyl_times_heads = total_sectors / sectors_per_track;
    }

    if cyl_times_heads >= (heads * 1024) {
        sectors_per_track = 63;
        heads = 16;
        cyl_times_heads = total_sectors / sectors_per_track;
    }

    (
        (cyl_times_heads / heads) as u16,
        heads as u8,
        sectors_per_track as u8,
    )
}

/// Compute CHS geometry for a VHD from a size in bytes (floor to whole
/// sectors), mirroring qemu vpc.c's `calculate_geometry`.
///
/// Returns `(cylinders, heads, sectors_per_track)`.
pub fn compute_vhd_geometry(size: u64) -> (u16, u8, u8) {
    calculate_geometry(size / 512)
}

/// The upward candidate search shared by [`chs_rounded_size`] and
/// [`chs_rounded_geometry`] — the loop inside qemu vpc.c's
/// `calculate_rounded_image_size`. Walks candidate sector counts up
/// from `requested` (already clamped to `VHD_MAX_SECTORS`) until the
/// floor [`calculate_geometry`] product covers the request, and returns
/// the geometry of that final candidate. For `requested == 0` the loop
/// never runs and the geometry stays `(0, 0, 0)`, exactly as qemu's
/// zero-initialised cyls/heads/secs do.
///
/// NOTE: the returned geometry is generally NOT the floor geometry of
/// its own product. The search evaluates geometry at the CANDIDATE
/// (e.g. 104465 sectors → heads = ceil(6145/1024) = 7) while the
/// product can sit below a head-count boundary (104363 sectors →
/// heads = ceil(6139/1024) = 6), so `calculate_geometry(product)` may
/// return different, smaller-product CHS — the divergence behind
/// issue #413. Re-running the search on the product DOES reproduce the
/// same geometry: every candidate in `[product, final)` was already
/// rejected with a product `< requested <= product`, so the re-search
/// stops at the same final candidate (`fuzz_chs_rounded_size`
/// invariant 5 pins this).
fn chs_covering_search(requested: u64) -> (u16, u8, u8) {
    let mut geometry = (0u16, 0u8, 0u8);
    let mut candidate = requested;
    while requested > geometry.0 as u64 * geometry.1 as u64 * geometry.2 as u64 {
        geometry = calculate_geometry(candidate);
        candidate += 1;
    }
    geometry
}

/// Compute the CHS-rounded virtual size that `qemu-img dd -O vpc` /
/// `qemu-img create -f vpc` declare for an arbitrary requested size —
/// an exact mirror of qemu vpc.c's `calculate_rounded_image_size`.
///
/// qemu rounds the request up to whole sectors, then searches upward
/// from that sector count for the first candidate whose (floor)
/// [`calculate_geometry`] product covers the request; the product
/// becomes the footer's current_size (what `qemu-img info` reports as
/// the virtual size) and the candidate's geometry — returned by
/// [`chs_rounded_geometry`], NOT the floor geometry of the product —
/// becomes the footer CHS.
///
/// Two edges depart from the plain search:
///   * The max-geometry window: when only the full `(65535,16,255)`
///     ceiling can cover the request, qemu keeps the EXACT sector-
///     rounded request as the size (the footer CHS then addresses
///     slightly more than current_size). Mirrored here.
///   * Oversize requests: qemu refuses anything past 2040 GiB
///     (`VHD_MAX_SECTORS`); instar's convert path instead clamps to
///     the ceiling, preserving long-standing saturation behaviour
///     (`fuzz_chs_rounded_size` invariant 3).
pub fn chs_rounded_size(size: u64) -> u64 {
    // An empty window (size 0) has no CHS geometry; qemu-img dd produces a
    // 0-virtual-size VHD for count=0.
    if size == 0 {
        return 0;
    }
    let requested = size.div_ceil(512).min(VHD_MAX_SECTORS);

    let (c, h, s) = chs_covering_search(requested);
    let product = c as u64 * h as u64 * s as u64;
    if product == VHD_MAX_SECTORS {
        requested * 512
    } else {
        product * 512
    }
}

/// The footer CHS that `qemu-img create -f vpc` / `convert -O vpc` /
/// `dd -O vpc` write for a request of `size` bytes: the geometry of
/// the candidate qemu's `calculate_rounded_image_size` search lands on
/// (see [`chs_covering_search`]). Its product covers the request
/// exactly ([`chs_rounded_size`]`(size) / 512`) except in the
/// max-geometry window, where the ceiling geometry addresses slightly
/// more than the kept size. A zero request has no geometry (qemu
/// writes CHS `(0, 0, 0)` for a count=0 dd, empirically verified
/// against qemu-img 10.0.8).
pub fn chs_rounded_geometry(size: u64) -> (u16, u8, u8) {
    if size == 0 {
        return (0, 0, 0);
    }
    chs_covering_search(size.div_ceil(512).min(VHD_MAX_SECTORS))
}

/// Footer CHS for a VHD declaring `current_size` bytes.
///
/// For sizes qemu-img itself would declare — fixed points of
/// [`chs_rounded_size`], which is what instar's dd path stamps — this
/// is the upward-search geometry [`chs_rounded_geometry`], reproducing
/// qemu's footer bytes exactly. The floor geometry of the same size
/// can differ AND under-address it (issue #413: 53433856 bytes is
/// 104363 sectors = 877×7×17, but the floor geometry is 1023×6×17 =
/// only 104346 sectors), so recomputing via [`compute_vhd_geometry`]
/// here would truncate the disk for CHS-honouring readers.
///
/// For any other size — instar's verbatim-size convert/create/resize
/// paths, whose declared sizes qemu-img never produces — keep the
/// VHD-spec floor geometry, matching Hyper-V/disk2vhd-style writers
/// (current_size authoritative, CHS a floor approximation) and prior
/// instar behaviour.
pub fn footer_geometry(current_size: u64) -> (u16, u8, u8) {
    if chs_rounded_size(current_size) == current_size {
        chs_rounded_geometry(current_size)
    } else {
        compute_vhd_geometry(current_size)
    }
}

/// Classify one dynamic-VHD BAT entry into a single `MapExtent`.
///
/// Mirrors `VhdState::block_lookup`'s dynamic-VHD decision tree:
///
/// - `entry == BAT_UNALLOCATED` (0xFFFF_FFFF): `Hole`.
/// - Otherwise: `Data { file_offset = entry * 512 +
///   block_data_offset }`. The BAT entry is the absolute sector
///   number of the block's sector-bitmap; the payload starts
///   `block_data_offset` bytes later.
///
/// `block_size_bytes` is the extent's length. `virtual_offset` is
/// the virtual address of the block's first byte; the caller is
/// responsible for clamping `length` against virtual_size if the
/// block straddles end-of-image.
pub fn classify_vhd_bat_entry(
    entry: u32,
    virtual_offset: u64,
    block_size_bytes: u64,
    block_data_offset: u64,
) -> MapExtent {
    let state = if entry == BAT_UNALLOCATED {
        MapExtentState::Hole
    } else {
        let block_host_offset = (entry as u64).saturating_mul(512);
        MapExtentState::Data {
            file_offset: block_host_offset.saturating_add(block_data_offset),
        }
    };
    MapExtent {
        start: virtual_offset,
        length: block_size_bytes,
        state,
    }
}

// ============================================================================
// Block lookup result
// ============================================================================

/// Result of looking up a virtual offset in the VHD BAT.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BlockLookup {
    /// The block is not allocated (reads as zeros or from parent).
    Unallocated,
    /// The block is allocated at the given host byte offset
    /// (past the sector bitmap, pointing to the data region).
    Allocated { host_byte_offset: u64 },
}

/// Result of looking up a virtual offset in a differencing VHD's BAT.
///
/// A differencing child's allocated block is only *partly* the child's:
/// the block's leading sector bitmap says, per 512-byte sector, whether
/// that sector's data lives in this file or in the parent image. A chain
/// reader therefore needs the bitmap's location as well as the payload's,
/// which is why this is a separate result type from [`BlockLookup`] --
/// every other reader of a VHD in this tree serves a single image, where
/// the bitmap carries nothing it must act on, and should not be made to
/// handle a case it cannot see.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DifferencingBlockLookup {
    /// The block is not allocated, which in a differencing image means
    /// the whole block's data lives in the parent.
    Unallocated,
    /// The block is allocated, and its sector bitmap decides each
    /// sector's owner.
    Allocated {
        /// Host byte offset of the payload byte holding the looked-up
        /// virtual offset: exactly what [`BlockLookup::Allocated`]
        /// reports for the same offset.
        host_byte_offset: u64,
        /// Host byte offset of this block's sector bitmap, which is the
        /// BAT entry's absolute 512-byte sector number times 512. The
        /// payload begins `block_data_offset` bytes later, which is the
        /// distance `host_byte_offset` has already skipped.
        bitmap_host_offset: u64,
        /// Index of the looked-up offset's 512-byte sector within the
        /// block, which is the bitmap bit index that describes it.
        sector_in_block: u32,
    },
}

/// A run of consecutive 512-byte sectors within one block that share an
/// owner.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SectorOwnershipRun {
    /// `true` when this file holds the run's data, `false` when the run
    /// must be read from the parent image.
    pub child_owned: bool,
    /// Length of the run in 512-byte sectors, counted from the first
    /// sector asked about. Never zero.
    pub sectors: u32,
}

/// Test one sector's ownership bit in a differencing VHD's per-block
/// sector bitmap.
///
/// The bitmap is most-significant-bit first: sector `i` of the block is
/// bit `7 - (i % 8)` of bitmap byte `i / 8`.
///
/// `sector_in_block` counts 512-byte sectors, which is the unit VHD
/// addresses bitmaps and BAT entries in, whatever the device's own
/// sector size happens to be.
pub fn sector_bit_is_child_owned(bitmap_byte: u8, sector_in_block: u32) -> bool {
    let bit = 7 - (sector_in_block % 8);
    // A SET bit means this file -- the differencing child -- holds the
    // sector's data; a CLEAR bit means the sector must be read from the
    // parent image. This is the VHD specification's polarity, and it is
    // asserted here rather than inferred from an image, because a block
    // that happens to be wholly one or wholly the other cannot tell the
    // two polarities apart.
    (bitmap_byte >> bit) & 1 == 1
}

/// Coalesce the maximal run of equally-owned sectors starting at
/// `first_sector`, fetching sector-bitmap bytes through `fetch_byte`.
///
/// `fetch_byte` is handed a byte index within the block's sector bitmap
/// and returns that byte, or `None` if it could not be read. It is
/// called once per bitmap byte the run touches rather than once per
/// sector, so a run of 128 sectors costs 16 fetches.
///
/// The run is clamped to `sector_count` and to `sectors_per_block`, so a
/// caller serving a chunk larger than a block may ask for more sectors
/// than the block holds. Returns `None` when the request names no sector
/// the bitmap can describe, and when a fetch fails.
fn coalesce_ownership_run<F: FnMut(u32) -> Option<u8>>(
    first_sector: u32,
    sector_count: u32,
    sectors_per_block: u32,
    bitmap_bytes: u32,
    mut fetch_byte: F,
) -> Option<SectorOwnershipRun> {
    if sector_count == 0 || bitmap_bytes == 0 || first_sector >= sectors_per_block {
        return None;
    }
    // Never describe more sectors than the block has, however many were
    // asked for: a caller's chunk can be larger than a VHD block.
    let wanted = sector_count.min(sectors_per_block.checked_sub(first_sector)?);

    let mut byte_index = first_sector / 8;
    if byte_index >= bitmap_bytes {
        // A bitmap too short for the block it precedes. Refuse rather
        // than read a byte of payload as if it described ownership.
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

// ============================================================================
// VHD state for BAT I/O
// ============================================================================

/// Runtime state for reading VHD blocks from a device.
///
/// Analogous to `qcow2::Qcow2State` and `vmdk::VmdkState`. Maintains
/// a sector cache for BAT reads.
pub struct VhdState {
    pub device_idx: u32,
    pub disk_type: u32,
    pub block_size: u32,
    pub block_data_offset: u32,
    pub max_table_entries: u32,
    pub table_offset: u64,
    /// File offset of the dynamic header, from the footer's
    /// `data_offset`. Zero for a fixed VHD, which has none.
    ///
    /// Kept so that the BAT-placement guard can name the regions the
    /// image itself declares; see
    /// [`Self::block_overlaps_a_declared_region`].
    pub header_offset: u64,
    /// The platform data range `[offset, offset + space)` of each
    /// parent locator entry a differencing VHD declares, for the same
    /// guard. `None` for an unused slot, for an entry the locator parse
    /// marked defective -- nothing reads such an entry's bytes as a
    /// locator, so there is no structure there to serve -- and for
    /// every slot of a dynamic or fixed VHD, whose locator fields are
    /// not parent locators at all.
    pub locator_regions: [Option<(u64, u64)>; PARENT_LOCATOR_COUNT],
    /// The image's virtual size, as [`VhdFooter::resolved_virtual_size`]
    /// resolves it: the footer's `current_size` for most images, the CHS
    /// product for a `vpc ` or `qemu` one. Named for what it is rather
    /// than for the field it usually comes from, because reading
    /// `current_size` directly here is what made `measure` and `map`
    /// disagree with `info` (#1015).
    pub virtual_size: u64,
    /// Set when a whole-BAT walk -- [`Self::scan_allocation`] or
    /// [`Self::map_extents`] -- refused the image because an allocated
    /// BAT entry places a block on the image's own structure: a byte
    /// range overlapping a region the image itself declares, which at
    /// an entry of zero is the footer copy and the dynamic header.
    /// That is the condition [`Self::block_lookup`] refuses a single
    /// read on, and the walks apply it too.
    ///
    /// Both walks answer every failure with `None`, and an I/O failure
    /// and a malformed block table are not the same news for the user:
    /// one is a bad device or a truncated file, the other is an image
    /// whose own metadata contradicts itself. The flag is how a caller
    /// tells them apart without either walk growing a second return
    /// channel, so `map` and `measure` can report a malformed block
    /// table instead of the "I/O failure" or "unsupported format" their
    /// generic `None` paths render -- both of which send a user hunting
    /// a problem that is not there (issue #909). The VHDX reader
    /// carries the same flag for the same reason, and the two formats
    /// answer alike.
    ///
    /// Only the two whole-BAT walks set it. [`Self::block_lookup`] and
    /// [`Self::differencing_block_lookup`] refuse the same condition,
    /// but their callers compose a chain read and report a read failure
    /// with its own diagnosis, so nothing downstream of them would read
    /// this.
    pub block_table_malformed: bool,
    // Sector cache for BAT reads
    pub bat_cached_sector: u64,
    pub bat_cache_buf: *mut u8,
    // Sector cache for data reads, also used by the differencing
    // sector-bitmap reader
    pub data_cached_sector: u64,
    pub data_cache_buf: *mut u8,
}

impl VhdState {
    /// Initialize VHD state by reading footer and dynamic header.
    ///
    /// For dynamic VHDs: reads the footer (first sector), then the
    /// dynamic header, validates, and sets up state.
    ///
    /// For fixed VHDs: reads the footer from the last sector,
    /// validates, and sets up minimal state (no BAT needed).
    ///
    /// Returns `None` if the footer/header is invalid or I/O fails.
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
        // Read first sector (contains footer copy for dynamic VHDs,
        // or raw data for fixed VHDs).
        let mut first_sector = [0u8; MAX_SECTOR_SIZE];
        if !(call_table.read_input_sector)(device_idx, 0, first_sector.as_mut_ptr(), sector_size) {
            return None;
        }
        *bytes_read += sector_size as u64;

        // Try parsing footer from first sector. The checksum is
        // verified, so the fields this reader is about to act on are
        // constrained by something (issue #583).
        let footer = VhdFooter::parse_verified(&first_sector);

        // A footer cookie at offset 0 is a claim that this is a dynamic
        // or differencing VHD whose authoritative footer is *here*, and
        // qemu's vpc driver refuses the file outright when the copy at 0
        // does not verify. Refuse it here too rather than reading on to
        // the tail: the fallback below exists for a fixed VHD, which has
        // no footer copy at 0 at all, and letting a bad copy fall through
        // to a sound trailing footer opens an image qemu will not touch,
        // with the two footers disagreeing about the disk's own geometry.
        //
        // The refusal is raised by name as well as returned, because
        // `None` from here is indistinguishable from an unreadable or
        // unrecognised image and every caller rendered it as one: `map`
        // said "source format unrecognised" and `measure` "source image
        // is unsupported format" for an image whose format was
        // recognised and refused (issue #909). With the marker sent, the
        // host says what qemu says. `info` raises the same marker from
        // its own detection, which runs before this.
        if footer.is_none() && VhdFooter::has_cookie(&first_sector) {
            (call_table.send_error)(
                shared::VhdFooterChecksumRefusal::OPERATION_C.as_ptr(),
                c"input".to_bytes_with_nul().as_ptr(),
                0,
                0,
            );
            return None;
        }

        if footer.is_none() {
            // No footer at start — try the last sector (fixed VHD
            // only has footer at end).
            let last_sector_idx = input_capacity.checked_sub(1)?;
            let mut last_sector = [0u8; MAX_SECTOR_SIZE];
            if !(call_table.read_input_sector)(
                device_idx,
                last_sector_idx,
                last_sector.as_mut_ptr(),
                sector_size,
            ) {
                return None;
            }
            *bytes_read += sector_size as u64;

            // The footer is the file's last 512 bytes, which the
            // zero-padded final sector holds anywhere within it (#1162).
            let footer = VhdFooter::parse_last_sector_verified(last_sector.get(..sector_size)?)?;
            return Self::init_fixed(
                footer,
                device_idx,
                input_capacity,
                sector_size,
                bat_cache_buf,
                data_cache_buf,
            );
        }

        // Provably Some here (the None arm returned above); `?`
        // keeps that invariant without a panic path.
        let footer = footer?;

        if footer.disk_type == DISK_TYPE_FIXED {
            return Self::init_fixed(
                footer,
                device_idx,
                input_capacity,
                sector_size,
                bat_cache_buf,
                data_cache_buf,
            );
        }

        if footer.disk_type != DISK_TYPE_DYNAMIC && footer.disk_type != DISK_TYPE_DIFFERENCING {
            return None;
        }

        // Read dynamic header at footer.data_offset
        let dyn_byte_offset = footer.data_offset;
        let actual_size = input_capacity.checked_mul(sector_size as u64)?;
        if dyn_byte_offset >= actual_size {
            return None;
        }
        // Dynamic header is 1024 bytes. We need to read enough
        // sectors to cover it.
        let dyn_sector = dyn_byte_offset / sector_size as u64;
        let dyn_off_in_sector = (dyn_byte_offset % sector_size as u64) as usize;

        // Read up to 2 sectors to ensure we get the full 1024-byte header
        let mut dyn_buf = [0u8; MAX_SECTOR_SIZE];
        if !(call_table.read_input_sector)(
            device_idx,
            dyn_sector,
            dyn_buf.as_mut_ptr(),
            sector_size,
        ) {
            return None;
        }
        *bytes_read += sector_size as u64;

        // If the dynamic header doesn't fit in the first sector,
        // read the next one too. For typical VHDs the footer is at
        // offset 0 and the dynamic header at offset 512, so with
        // 512-byte sectors we need to read sector 1 + sector 2.
        // With larger sectors, it fits in one.
        let dyn_available = sector_size - dyn_off_in_sector;
        let mut dyn_header_bytes = [0u8; DYNAMIC_HEADER_SIZE];
        if dyn_available >= DYNAMIC_HEADER_SIZE {
            dyn_header_bytes.copy_from_slice(
                &dyn_buf[dyn_off_in_sector..dyn_off_in_sector + DYNAMIC_HEADER_SIZE],
            );
        } else {
            // First part from this sector
            dyn_header_bytes[..dyn_available]
                .copy_from_slice(&dyn_buf[dyn_off_in_sector..sector_size]);
            // Read next sector
            let next_sector = dyn_sector + 1;
            if next_sector >= input_capacity {
                return None;
            }
            if !(call_table.read_input_sector)(
                device_idx,
                next_sector,
                dyn_buf.as_mut_ptr(),
                sector_size,
            ) {
                return None;
            }
            *bytes_read += sector_size as u64;
            let remaining = DYNAMIC_HEADER_SIZE - dyn_available;
            dyn_header_bytes[dyn_available..DYNAMIC_HEADER_SIZE]
                .copy_from_slice(&dyn_buf[..remaining]);
        }

        let dyn_header = VhdDynamicHeader::parse(&dyn_header_bytes)?;

        // Validate
        if dyn_header.block_size == 0 {
            return None;
        }
        // Block size must be a power of 2
        if (dyn_header.block_size & (dyn_header.block_size - 1)) != 0 {
            return None;
        }
        // Only a zero-size disk may have an empty BAT (qemu: "Page table too small").
        if dyn_header.max_table_entries == 0 && footer.current_size != 0 {
            return None;
        }

        // Validate BAT offset
        let bat_byte_offset = dyn_header.table_offset;
        if bat_byte_offset >= actual_size {
            return None;
        }
        let bat_size_bytes = (dyn_header.max_table_entries as u64).checked_mul(4)?;
        let bat_end = bat_byte_offset.checked_add(bat_size_bytes)?;
        if bat_end > actual_size {
            return None;
        }

        // Sector bitmap size: ceil(block_size / 512 / 8) rounded up
        // to next 512-byte boundary.
        let sectors_per_block = dyn_header.block_size / 512;
        let bitmap_bytes = (sectors_per_block.div_ceil(8) + 511) & !511;

        let locator_regions = if footer.disk_type == DISK_TYPE_DIFFERENCING {
            let bounds = VhdImageBounds {
                image_len: actual_size,
                header_offset: footer.data_offset,
            };
            // `VhdDynamicHeader::parse` above has already accepted the
            // buffer's length and cookie, which is all this parse can
            // refuse, so the `?` is never taken.
            declared_locator_regions(&VhdParentInfo::parse(&dyn_header_bytes, &bounds)?.locators)
        } else {
            [None; PARENT_LOCATOR_COUNT]
        };

        Some(VhdState {
            device_idx,
            disk_type: footer.disk_type,
            block_size: dyn_header.block_size,
            block_data_offset: bitmap_bytes,
            max_table_entries: dyn_header.max_table_entries,
            table_offset: dyn_header.table_offset,
            header_offset: footer.data_offset,
            locator_regions,
            virtual_size: footer.resolved_virtual_size(),
            block_table_malformed: false,
            bat_cached_sector: u64::MAX,
            bat_cache_buf,
            data_cached_sector: u64::MAX,
            data_cache_buf,
        })
    }

    /// Initialize state for a fixed VHD.
    ///
    /// Fixed VHDs have raw data from offset 0 with a 512-byte footer
    /// appended at the end. No BAT or dynamic header exists.
    fn init_fixed(
        footer: VhdFooter,
        device_idx: u32,
        _input_capacity: u64,
        _sector_size: usize,
        bat_cache_buf: *mut u8,
        data_cache_buf: *mut u8,
    ) -> Option<Self> {
        Some(VhdState {
            device_idx,
            disk_type: DISK_TYPE_FIXED,
            block_size: 0,
            block_data_offset: 0,
            max_table_entries: 0,
            table_offset: 0,
            // A fixed VHD has no dynamic header, and no BAT to place a
            // block with, so it declares none of the regions the guard
            // protects.
            header_offset: 0,
            locator_regions: [None; PARENT_LOCATOR_COUNT],
            virtual_size: footer.resolved_virtual_size(),
            block_table_malformed: false,
            bat_cached_sector: u64::MAX,
            bat_cache_buf,
            data_cached_sector: u64::MAX,
            data_cache_buf,
        })
    }

    /// Check if this is a fixed VHD (raw data, no BAT).
    pub fn is_fixed(&self) -> bool {
        self.disk_type == DISK_TYPE_FIXED
    }

    /// Whether a block's byte range `[offset, offset + len)` overlaps a
    /// region this image declares for its own metadata: the footer copy
    /// at offset 0, the dynamic header the footer locates, the BAT the
    /// dynamic header locates, or -- for a differencing VHD -- the
    /// platform data of a parent locator the dynamic header declares.
    /// A block laid over a locator served the parent's path to the guest
    /// as payload (issue #910).
    ///
    /// Nothing checked a BAT entry's placement, so a dynamic VHD whose
    /// first BAT entry was 0 had its block's bitmap land on the footer
    /// copy and its payload on the dynamic header, and instar served the
    /// image's own structure to the guest as data (issue #662). Measured
    /// against qemu-img 10.0.13: qemu reads such a block out too, so
    /// this is deliberately stricter than qemu. It is the rule instar
    /// already applies on three of its own paths -- the VHDX reader
    /// refuses a payload block overlapping a declared region (#625,
    /// #634), and this crate's `locator_defect` refuses a *locator*
    /// whose data overlaps the footer or the dynamic header -- and a VHD
    /// block is the one of the three that reaches the guest as payload.
    ///
    /// All four BAT consumers go through here, for the reason #634
    /// records on the VHDX side: with the guard on the reader alone,
    /// `map` would report a block at an offset inside the dynamic header
    /// as data there and `measure` would count its bytes, while
    /// `convert` refused to read it -- three answers to one question
    /// about one image.
    ///
    /// The trailing footer is not among the regions. It is located by
    /// the file's length rather than declared by the image, and the
    /// guest knows the length only as a sector count rounded up past
    /// end-of-file, so a range computed from it would refuse legitimate
    /// blocks in an image whose sector size is above 512. Reads are
    /// bounded by `input_capacity` regardless.
    ///
    /// Arithmetic that overflows counts as overlap: an end this cannot
    /// compute is not one it can prove clear of a region.
    fn block_overlaps_a_declared_region(&self, offset: u64, len: u64) -> bool {
        if self.disk_type == DISK_TYPE_FIXED || len == 0 {
            return false;
        }
        let Some(end) = offset.checked_add(len) else {
            return true;
        };

        // The footer copy a dynamic or differencing VHD keeps at
        // offset 0.
        if ranges_overlap(offset, end, 0, FOOTER_SIZE as u64) {
            return true;
        }

        let Some(header_end) = self.header_offset.checked_add(DYNAMIC_HEADER_SIZE as u64) else {
            return true;
        };
        if ranges_overlap(offset, end, self.header_offset, header_end) {
            return true;
        }

        let Some(bat_bytes) = (self.max_table_entries as u64).checked_mul(4) else {
            return true;
        };
        let Some(bat_end) = self.table_offset.checked_add(bat_bytes) else {
            return true;
        };
        if ranges_overlap(offset, end, self.table_offset, bat_end) {
            return true;
        }

        self.locator_regions
            .iter()
            .flatten()
            .any(|&(start, region_end)| ranges_overlap(offset, end, start, region_end))
    }

    /// The byte range a block occupies: its 512-byte sector bitmap, if
    /// it has one, followed by its payload.
    ///
    /// The whole block is checked rather than the bytes one read wants,
    /// so that the answer for an entry does not depend on where in the
    /// block the read began.
    fn block_extent(&self, block_host_offset: u64) -> (u64, u64) {
        (
            block_host_offset,
            (self.block_data_offset as u64).saturating_add(self.block_size as u64),
        )
    }

    /// Look up the host location for a given virtual byte offset.
    ///
    /// For dynamic VHDs: reads the BAT entry for the containing block.
    /// If allocated, returns the host byte offset past the sector
    /// bitmap. If unallocated (0xFFFFFFFF), returns `Unallocated`.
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
    ) -> Option<BlockLookup> {
        if self.is_fixed() {
            // Fixed VHDs: data is at the same offset as virtual
            return Some(BlockLookup::Allocated {
                host_byte_offset: virtual_offset,
            });
        }

        // Calculate which block this virtual offset falls in
        let block_idx = virtual_offset / self.block_size as u64;

        if block_idx >= self.max_table_entries as u64 {
            return Some(BlockLookup::Unallocated);
        }

        // Read BAT entry (u32 BE at table_offset + block_idx * 4)
        let bat_byte_offset = self.table_offset.checked_add(block_idx.checked_mul(4)?)?;

        let bat_entry = read_u32_be_cached(
            call_table,
            self.device_idx,
            bat_byte_offset,
            sector_size,
            input_capacity,
            &mut self.bat_cached_sector,
            self.bat_cache_buf,
            bytes_read,
        )?;

        if bat_entry == BAT_UNALLOCATED {
            return Some(BlockLookup::Unallocated);
        }

        // BAT entry is the absolute sector number (512-byte sectors)
        // of the block's sector bitmap. Data follows the bitmap.
        let block_host_offset = (bat_entry as u64).checked_mul(512)?;
        let (extent_start, extent_len) = self.block_extent(block_host_offset);
        if self.block_overlaps_a_declared_region(extent_start, extent_len) {
            // Raised by name as well as returned. A chain read has no
            // result struct to carry a reason, so `None` alone reached
            // the user as a read failure at an offset with nothing said
            // about the rule that refused it (issue #909).
            (call_table.send_error)(
                shared::VhdBlockPlacementRefusal::OPERATION_C.as_ptr(),
                c"input".to_bytes_with_nul().as_ptr(),
                block_host_offset,
                0,
            );
            return None;
        }
        let data_start = block_host_offset.checked_add(self.block_data_offset as u64)?;

        // Offset within the block
        let intra_block_offset = virtual_offset % self.block_size as u64;

        Some(BlockLookup::Allocated {
            host_byte_offset: data_start + intra_block_offset,
        })
    }

    /// Number of 512-byte sectors in one block, which is the number of
    /// ownership bits a block's sector bitmap carries.
    ///
    /// VHD addresses BAT entries and sector bitmaps in 512-byte sectors,
    /// whatever the device's sector size is, so this is deliberately not
    /// a function of `sector_size`.
    pub fn sectors_per_block(&self) -> u32 {
        self.block_size / 512
    }

    /// Look up a virtual byte offset the way [`Self::block_lookup`]
    /// does, and additionally report where the containing block's sector
    /// bitmap lives.
    ///
    /// Only a differencing image needs this. In a plain dynamic VHD
    /// every sector of an allocated block belongs to that file, so the
    /// bitmap says nothing a reader must act on, and
    /// [`Self::block_lookup`] stays what the single-image readers use.
    ///
    /// Returns `None` for a fixed VHD (which has neither a BAT nor
    /// sector bitmaps), for a block whose bitmap is zero bytes long, and
    /// on I/O failure.
    ///
    /// # Safety
    ///
    /// `call_table` must be valid. Cache buffers must still be valid.
    pub unsafe fn differencing_block_lookup(
        &mut self,
        call_table: &CallTable,
        virtual_offset: u64,
        sector_size: usize,
        input_capacity: u64,
        bytes_read: &mut u64,
    ) -> Option<DifferencingBlockLookup> {
        if self.is_fixed() {
            return None;
        }
        // A zero-length sector bitmap cannot describe an owner.
        if self.block_data_offset == 0 {
            return None;
        }

        let block_size = self.block_size as u64;
        let block_idx = virtual_offset.checked_div(block_size)?;

        if block_idx >= self.max_table_entries as u64 {
            return Some(DifferencingBlockLookup::Unallocated);
        }

        // Read BAT entry (u32 BE at table_offset + block_idx * 4)
        let bat_byte_offset = self.table_offset.checked_add(block_idx.checked_mul(4)?)?;

        let bat_entry = read_u32_be_cached(
            call_table,
            self.device_idx,
            bat_byte_offset,
            sector_size,
            input_capacity,
            &mut self.bat_cached_sector,
            self.bat_cache_buf,
            bytes_read,
        )?;

        if bat_entry == BAT_UNALLOCATED {
            return Some(DifferencingBlockLookup::Unallocated);
        }

        // BAT entry is the absolute sector number (512-byte sectors) of
        // the block's sector bitmap. Data follows the bitmap.
        let bitmap_host_offset = (bat_entry as u64).checked_mul(512)?;
        let (extent_start, extent_len) = self.block_extent(bitmap_host_offset);
        if self.block_overlaps_a_declared_region(extent_start, extent_len) {
            // By name as well, as in `block_lookup` above.
            (call_table.send_error)(
                shared::VhdBlockPlacementRefusal::OPERATION_C.as_ptr(),
                c"input".to_bytes_with_nul().as_ptr(),
                bitmap_host_offset,
                0,
            );
            return None;
        }
        let data_start = bitmap_host_offset.checked_add(self.block_data_offset as u64)?;

        // Offset within the block, and the 512-byte sector it lands in.
        let intra_block_offset = virtual_offset.checked_rem(block_size)?;
        let host_byte_offset = data_start.checked_add(intra_block_offset)?;
        let sector_in_block = u32::try_from(intra_block_offset / 512).ok()?;

        Some(DifferencingBlockLookup::Allocated {
            host_byte_offset,
            bitmap_host_offset,
            sector_in_block,
        })
    }

    /// Report which of a block's 512-byte sectors this file owns.
    ///
    /// `bitmap_host_offset` is the offset
    /// [`Self::differencing_block_lookup`] reported for the block.
    /// `first_sector` and `sector_count` name a range of sector indices
    /// *within that block*. The answer covers `first_sector` and as many
    /// following sectors as share its owner, stopping at `sector_count`,
    /// at the end of the block, or where ownership changes -- so a
    /// caller placing a whole chunk loops, asking about the first sector
    /// it has not yet served.
    ///
    /// Bitmap bytes are read through the per-device data sector cache,
    /// which costs no memory this state does not already hold and leaves
    /// the BAT cache alone: the BAT and the bitmaps sit in different
    /// regions of the file and serving one chunk touches both.
    ///
    /// Returns `None` for a fixed VHD, for a block with no sector
    /// bitmap, for a `first_sector` at or past the end of the block, for
    /// a zero `sector_count`, and on I/O failure.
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
        if self.is_fixed() {
            return None;
        }

        let sectors_per_block = self.sectors_per_block();
        let bitmap_bytes = self.block_data_offset;
        let device_idx = self.device_idx;
        let cache_buf = self.data_cache_buf;
        let cached_sector = &mut self.data_cached_sector;

        coalesce_ownership_run(
            first_sector,
            sector_count,
            sectors_per_block,
            bitmap_bytes,
            |byte_index| {
                let byte_offset = bitmap_host_offset.checked_add(byte_index as u64)?;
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
    /// For Fixed VHDs (no BAT), `allocated_bytes == virtual_size`.
    /// For Dynamic VHDs, walks the BAT in `MAX_SECTOR_SIZE`-sized cached
    /// chunks and counts entries != `0xFFFF_FFFF`, multiplying by
    /// `block_size`.
    ///
    /// Returns `None` if any I/O call fails. The caller treats `None`
    /// as an unrecoverable format error.
    ///
    /// # Safety
    ///
    /// `call_table` must be valid. `bat_cache_buf` must still be valid
    /// and point to at least `MAX_SECTOR_SIZE` writable bytes.
    // NOTE: The sector-walking loop below (buf_start / buf_end /
    // meaningful_len / per-sector read) is duplicated near-verbatim in
    // `vhdx::VhdxState::scan_allocation`. The two formats walk single
    // contiguous BAT tables; the only differences are the entry
    // decoder (a placement-checked per-entry count here, the vhdx
    // chunk_ratio-aware `count_allocated_in_bat_chunk` there) and one cache-invalidation line. Extracting a shared
    // `walk_table_sectors(call_table, byte_offset, byte_len, ...,
    // FnMut(&[u8]))` helper into `shared` has been considered and
    // deferred: the FnMut + &mut self borrow interaction adds
    // non-trivial complexity for marginal line-count reduction, and
    // both loops are test-covered and fuzz-exercised as they stand.
    pub unsafe fn scan_allocation(
        &mut self,
        call_table: &CallTable,
        sector_size: usize,
        input_capacity: u64,
        bytes_read: &mut u64,
    ) -> Option<AllocationSummary> {
        // Fixed VHDs: every byte is allocated — no BAT to walk.
        if self.disk_type == DISK_TYPE_FIXED {
            return Some(AllocationSummary::clamp(
                self.virtual_size,
                self.virtual_size,
                // TODO(#286): populate from target_unit_size when this
                // scanner is converted to target-aware accounting.
                0,
            ));
        }

        // Dynamic (and Differencing) VHDs: walk the BAT.
        // The BAT is a contiguous u32-be array of `max_table_entries`
        // entries starting at `table_offset` (byte offset).
        let total_bat_bytes = (self.max_table_entries as u64).checked_mul(4)?;
        let bat_start_sector = self.table_offset / sector_size as u64;
        let bat_end_byte = self.table_offset.checked_add(total_bat_bytes)?;
        // Round up to the next sector boundary so we cover any partial
        // sector at the end of the BAT.
        let bat_end_sector = bat_end_byte.checked_add(sector_size as u64 - 1)? / sector_size as u64;

        let mut allocated_blocks: u64 = 0;
        // Bytes of BAT we have logically consumed so far (used to bound
        // the count so padding at the end of the last sector is ignored).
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
            *bytes_read += sector_size as u64;

            // Determine the byte range within this sector that belongs
            // to the BAT (accounting for the first sector's intra-sector
            // offset and clamping to `total_bat_bytes`).
            let sector_byte_start = sector * sector_size as u64;
            // Offset of the first BAT byte within this sector's buffer.
            let buf_start = if sector_byte_start < self.table_offset {
                (self.table_offset - sector_byte_start) as usize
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

            // Clamp to the meaningful BAT bytes (ignore sector padding).
            let meaningful_len =
                (total_bat_bytes - bat_bytes_consumed).min((buf_end - buf_start) as u64) as usize;
            let meaningful = &chunk[..meaningful_len];

            // Counted entry by entry, with each allocated entry's
            // placement checked as the reader checks it: measure
            // must not count the bytes of a block the reader refuses
            // to read (issue #662).
            for c in meaningful.as_chunks::<4>().0 {
                let entry = u32::from_be_bytes(*c);
                if entry == BAT_UNALLOCATED {
                    continue;
                }
                let block_host_offset = (entry as u64).saturating_mul(512);
                let (extent_start, extent_len) = self.block_extent(block_host_offset);
                if self.block_overlaps_a_declared_region(extent_start, extent_len) {
                    self.block_table_malformed = true;
                    return None;
                }
                allocated_blocks += 1;
            }
            bat_bytes_consumed += meaningful_len as u64;

            sector += 1;
        }

        // `block_size` (typically 2 MiB) frequently exceeds the
        // virtual_size of small images, so a single allocated block can
        // make `allocated_blocks * block_size` overshoot `virtual_size`.
        // AllocationSummary::clamp enforces allocated_bytes <=
        // virtual_size at construction; `measure_<fmt>` rejects
        // summaries that violate it, which would surface to the user
        // as "source image is unsupported format". Mirrors the qcow2
        // allocation scan, which parses but does not count clusters
        // mapped past virtual_size.
        let allocated_bytes = allocated_blocks.saturating_mul(self.block_size as u64);

        Some(AllocationSummary::clamp(
            self.virtual_size,
            allocated_bytes,
            // TODO(#286): populate from target_unit_size when this
            // scanner is converted to target-aware accounting.
            0,
        ))
    }

    /// Walk the dynamic-VHD BAT (or short-circuit for fixed VHDs)
    /// and emit a coalesced `MapExtent` stream covering
    /// `[0, virtual_size)`.
    ///
    /// For fixed VHDs: a single Data extent at file_offset 0
    /// covering the whole virtual size. No BAT walk.
    ///
    /// For dynamic / differencing VHDs: walks the BAT exactly like
    /// `scan_allocation`'s sector-walking shell, classifies each
    /// entry via [`classify_vhd_bat_entry`], and pushes the result
    /// through a `MapExtentCoalescer` that persists for the whole
    /// walk so consecutive Data blocks with contiguous payload
    /// offsets coalesce into one extent.
    ///
    /// A trailing `Hole` covers any virtual range past the last
    /// walked block up to `virtual_size` so emitted extents
    /// partition `[0, virtual_size)`.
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
        if self.virtual_size == 0 {
            return Some(());
        }

        if self.disk_type == DISK_TYPE_FIXED {
            let _ = emit(MapExtent {
                start: 0,
                length: self.virtual_size,
                state: MapExtentState::Data { file_offset: 0 },
            });
            return Some(());
        }

        let block_size = self.block_size as u64;
        let block_data_offset = self.block_data_offset as u64;
        let total_bat_bytes = (self.max_table_entries as u64).checked_mul(4)?;
        let bat_start_sector = self.table_offset / sector_size as u64;
        let bat_end_byte = self.table_offset.checked_add(total_bat_bytes)?;
        let bat_end_sector = bat_end_byte.checked_add(sector_size as u64 - 1)? / sector_size as u64;

        let mut coalescer = MapExtentCoalescer::new(emit);
        let mut next_unwalked: u64 = 0;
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
            *bytes_read += sector_size as u64;

            let sector_byte_start = sector * sector_size as u64;
            let buf_start = if sector_byte_start < self.table_offset {
                (self.table_offset - sector_byte_start) as usize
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

            let chunk_entry_count = (meaningful_len as u64) / 4;
            let base_entry_index = bat_bytes_consumed / 4;

            for k in 0..chunk_entry_count {
                let off = (k as usize) * 4;
                let entry = u32::from_be_bytes([
                    meaningful[off],
                    meaningful[off + 1],
                    meaningful[off + 2],
                    meaningful[off + 3],
                ]);
                let global_idx = base_entry_index + k;
                let block_virt = global_idx.saturating_mul(block_size);
                if block_virt >= self.virtual_size {
                    break 'walk;
                }
                let block_visible = block_size.min(self.virtual_size - block_virt);

                // An entry whose block lands on the image's own
                // metadata is refused here as the reader refuses it, so
                // map does not report a block inside the dynamic header
                // as data at that offset while convert declines to read
                // it (issue #662).
                if entry != BAT_UNALLOCATED {
                    let block_host_offset = (entry as u64).saturating_mul(512);
                    let (extent_start, extent_len) = self.block_extent(block_host_offset);
                    if self.block_overlaps_a_declared_region(extent_start, extent_len) {
                        self.block_table_malformed = true;
                        return None;
                    }
                }

                let mut ext =
                    classify_vhd_bat_entry(entry, block_virt, block_size, block_data_offset);
                if ext.length > block_visible {
                    ext.length = block_visible;
                }
                let cont = coalescer.push(ext);
                next_unwalked = block_virt.saturating_add(block_visible);
                if !cont {
                    break 'walk;
                }
            }

            bat_bytes_consumed += meaningful_len as u64;
            sector += 1;
        }

        if next_unwalked < self.virtual_size {
            let _ = coalescer.push(MapExtent {
                start: next_unwalked,
                length: self.virtual_size - next_unwalked,
                state: MapExtentState::Hole,
            });
        }
        let _ = coalescer.finish();
        Some(())
    }
}

// ============================================================================
// Cached sector read helper (big-endian u32)
// ============================================================================

shared::cached_read!(read_u32_be_cached, u32, be, 4);
shared::cached_read!(read_u8_cached, u8, be, 1);

// ============================================================================
// VHD footer/header builder helpers (for output)
// ============================================================================

/// Build a VHD footer into `buf`.
///
/// `buf` must be at least 512 bytes and should be pre-zeroed.
/// The checksum field is computed and written automatically.
pub fn build_footer(
    buf: &mut [u8],
    current_size: u64,
    disk_type: u32,
    data_offset: u64,
    uuid: &[u8; 16],
) {
    // Cookie: "conectix"
    write_be_u64(buf, FOOTER_COOKIE_OFFSET, VHD_COOKIE);
    // Features: reserved bit
    write_be_u32(buf, FOOTER_FEATURES_OFFSET, FEATURES_RESERVED);
    // Format version: 1.0
    write_be_u32(buf, FOOTER_FORMAT_VERSION_OFFSET, VHD_VERSION_1_0);
    // Data offset (to dynamic header, or 0xFFFFFFFFFFFFFFFF for fixed)
    write_be_u64(buf, FOOTER_DATA_OFFSET_OFFSET, data_offset);
    // Timestamp: 0 (we don't track creation time)
    write_be_u32(buf, FOOTER_TIMESTAMP_OFFSET, 0);
    // Creator application: "qem2".
    //
    // This is qemu's `force_size` marker, and it is load-bearing
    // rather than cosmetic. qemu's vpc_open derives the disk size
    // from the footer's CHS geometry unless the creator app is
    // "win " (Hyper-V) or "qem2", or the CHS is at its maximum.
    // instar keeps the requested size verbatim and writes the
    // VHD-spec FLOOR geometry for sizes qemu itself would never
    // produce (see `footer_geometry`), so its CHS product can
    // address less than the declared current_size — for a 2 MiB
    // image, 8192 bytes less. With any other creator app every
    // qemu before 10.0 therefore reads instar's VHDs short and
    // silently truncates the tail; qemu 10.0 changed the default,
    // which is why this stayed invisible on a 10.x dev host.
    //
    // "qem2" makes every version from 6.0.0 to 10.2.0 honour
    // current_size, which is exactly the "current_size is
    // authoritative" contract `footer_geometry` already documents.
    // Verified against instar-testdata's static per-version
    // qemu-img builds; see PLAN-distro-matrix-ci-phase-02b.
    buf[FOOTER_CREATOR_APP_OFFSET] = b'q';
    buf[FOOTER_CREATOR_APP_OFFSET + 1] = b'e';
    buf[FOOTER_CREATOR_APP_OFFSET + 2] = b'm';
    buf[FOOTER_CREATOR_APP_OFFSET + 3] = b'2';
    // Creator version: 1.0
    write_be_u32(buf, FOOTER_CREATOR_VERSION_OFFSET, 0x0001_0000);
    // Creator host OS: "Wi2k" (Windows) — standard value
    write_be_u32(buf, FOOTER_CREATOR_HOST_OFFSET, 0x5769_326B);
    // Original size = current size
    write_be_u64(buf, FOOTER_ORIGINAL_SIZE_OFFSET, current_size);
    // Current size
    write_be_u64(buf, FOOTER_CURRENT_SIZE_OFFSET, current_size);
    // Geometry: qemu's upward-search CHS for qemu-roundable sizes,
    // VHD-spec floor otherwise (see footer_geometry).
    let (cyl, heads, spt) = footer_geometry(current_size);
    write_be_u16(buf, FOOTER_GEOMETRY_OFFSET, cyl);
    buf[FOOTER_GEOMETRY_OFFSET + 2] = heads;
    buf[FOOTER_GEOMETRY_OFFSET + 3] = spt;
    // Disk type
    write_be_u32(buf, FOOTER_DISK_TYPE_OFFSET, disk_type);
    // UUID
    buf[FOOTER_UUID_OFFSET..FOOTER_UUID_OFFSET + 16].copy_from_slice(uuid);
    // Saved state: 0
    buf[FOOTER_SAVED_STATE_OFFSET] = 0;

    // Compute and write checksum (must be last)
    let checksum = compute_checksum(buf, FOOTER_CHECKSUM_OFFSET);
    write_be_u32(buf, FOOTER_CHECKSUM_OFFSET, checksum);
}

/// Build a VHD dynamic header into `buf`.
///
/// `buf` must be at least 1024 bytes and should be pre-zeroed.
/// The checksum field is computed and written automatically.
pub fn build_dynamic_header(
    buf: &mut [u8],
    table_offset: u64,
    max_table_entries: u32,
    block_size: u32,
) {
    // Cookie: "cxsparse"
    write_be_u64(buf, DYN_COOKIE_OFFSET, CXSPARSE_COOKIE);
    // Data offset: unused, should be 0xFFFFFFFFFFFFFFFF
    write_be_u64(buf, DYN_DATA_OFFSET_OFFSET, 0xFFFF_FFFF_FFFF_FFFF);
    // Table offset (BAT byte offset)
    write_be_u64(buf, DYN_TABLE_OFFSET_OFFSET, table_offset);
    // Header version: 1.0
    write_be_u32(buf, DYN_HEADER_VERSION_OFFSET, VHD_VERSION_1_0);
    // Max table entries
    write_be_u32(buf, DYN_MAX_TABLE_ENTRIES_OFFSET, max_table_entries);
    // Block size
    write_be_u32(buf, DYN_BLOCK_SIZE_OFFSET, block_size);

    // Compute and write checksum (must be last)
    let checksum = compute_checksum(buf, DYN_CHECKSUM_OFFSET);
    write_be_u32(buf, DYN_CHECKSUM_OFFSET, checksum);
}

// ============================================================================
// Differencing VHD (parent) emitter helpers
// ============================================================================
//
// Offset authority: every field written below is cited to the parsing
// constants at the top of this module, which were derived from an xxd
// of a Hyper-V-produced differencing image. Nothing outside instar
// reads most of what these functions write: libvhdi never parses the VHD
// parent locator table at all and resolves a parent from the unicode name
// field alone, and qemu's block/vpc.c does the same. A wrong offset or a
// swapped endianness here therefore round-trips through instar's own
// parser perfectly and fails only on a real Hyper-V, so the constants and
// the comments are the specification.

/// Why one of the parent-emitting builders refused.
///
/// The builders return a `Result` rather than writing what they can:
/// `crates/vhd` is `no_std` and panic-free, and a *truncated* parent path
/// names a different file, which is the failure mode this phase exists to
/// avoid. Every variant means "nothing usable was written", not "written
/// with a caveat".
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VhdBuildError {
    /// The destination buffer is shorter than the structure being written:
    /// less than [`DYNAMIC_HEADER_SIZE`] for a header, or too small to hold
    /// the encoded locator platform data.
    BufferTooSmall,
    /// The parent path does not fit the [`DYN_PARENT_NAME_SIZE`] parent
    /// unicode name field — more than **255** UTF-16 code units once
    /// encoded. Not 256: a 256-code-unit path fills all 512 bytes with no
    /// room for a terminating NUL, which is exactly the image that trips
    /// libvhdi defect C, so the parent filename reads back through the
    /// oracle with a stray character borrowed from the locator table
    /// below it. The parse-side bound is the full 256 — see
    /// [`DYN_PARENT_NAME_SIZE`]; the two numbers are opposite directions
    /// of the same field. Counted during encoding, never estimated from
    /// the UTF-8 length: a character outside the BMP costs two code
    /// units, and a BMP character can cost three UTF-8 bytes.
    ParentNameTooLong,
    /// The parent path is empty. An empty name encodes to zero bytes, so
    /// the locator entry that describes it would carry
    /// `platform_data_length == 0`, which [`VhdParentLocator::parse`]
    /// marks as [`VhdLocatorDefect::EmptyData`]. Refused at emit time
    /// for the same reason as [`Self::LocatorLengthExceedsSpace`]: this
    /// crate does not write an image its own parser calls defective.
    ParentNameEmpty,
    /// The locator slot is not in `0..`[`PARENT_LOCATOR_COUNT`].
    LocatorSlotOutOfRange,
    /// `platform_data_length > platform_data_space`, which
    /// [`VhdParentLocator::parse`] marks as
    /// [`VhdLocatorDefect::LengthExceedsSpace`]. Refused at emit time so
    /// this crate cannot write an image its own parser calls defective.
    LocatorLengthExceedsSpace,
}

/// Fill the parent fields of an already-built dynamic header, and
/// recompute its checksum.
///
/// `buf` is a dynamic header that [`build_dynamic_header`] has already
/// written; only the differencing-only fields are touched. This is a
/// *second* function rather than extra arguments on
/// [`build_dynamic_header`] so that the non-differencing path stays
/// byte-identical to what instar wrote before this phase.
///
/// Written, all inside the first [`DYNAMIC_HEADER_SIZE`] bytes:
///
/// * `parent_unique_id`: the 16 bytes at [`DYN_PARENT_UNIQUE_ID_OFFSET`]
///   (`+40`), copied **raw**. These are the parent footer's bytes
///   `68..84` verbatim: not byte-swapped, not a parsed or re-formatted
///   UUID. [`VhdParentInfo::parse`] reads them back the same way.
/// * `parent_timestamp`: big-endian `u32` at
///   [`DYN_PARENT_TIMESTAMP_OFFSET`] (`+56`), seconds since
///   2000-01-01 00:00:00 UTC — the parent footer's timestamp, not the
///   child's creation time.
/// * `parent_name`: UTF-16 **BIG** endian at [`DYN_PARENT_NAME_OFFSET`]
///   (`+64`), zero-padded to the full [`DYN_PARENT_NAME_SIZE`] (512-byte)
///   field. Big endian here and **little** endian in the locator platform
///   data written by [`build_parent_locator_data`]: that is not a typo in
///   either place, it is what the format does, and
///   [`VhdParentInfo::decode_name`] and [`VhdParentLocator::decode_path`]
///   are the matching halves on the read side.
///
/// Returns the number of bytes the name occupies before the zero padding
/// (twice the UTF-16 code unit count), which is what a caller sizing a
/// locator's `platform_data_length` wants.
///
/// # Where the length limit lives
///
/// Here, and only here. A path longer than the field is refused with
/// [`VhdBuildError::ParentNameTooLong`]; the name is encoded into a
/// scratch buffer first and copied into `buf` only on success, so a
/// refusal leaves the header exactly as it was and no partially encoded
/// path can ever reach an image. A caller that wants its own error code
/// maps this variant onto it, rather than pre-counting code units and
/// risking a second, disagreeing implementation of the same limit.
///
/// The bound enforced is **255** UTF-16 code units, not the 256 the
/// field could physically hold: the encoder is handed two bytes less
/// than [`DYN_PARENT_NAME_SIZE`], so the last code unit is always zero
/// and a terminating NUL stays inside the field. A 256-code-unit name
/// fills all 512 bytes with no terminator, which is the image that
/// trips libvhdi defect C -- the oracle reads past the field into the
/// locator table and reports a parent filename with a stray character
/// appended. This matches the emitter policy in
/// [`DYN_PARENT_NAME_SIZE`]'s own documentation; the 256 there is the
/// *parse*-side bound, and the two numbers are opposite directions of
/// the same field. **Callers must not re-check this** -- see the
/// section above.
///
/// # The checksum
///
/// Recomputed and rewritten before returning, over exactly the first
/// [`DYNAMIC_HEADER_SIZE`] bytes of `buf`, with
/// [`DYN_CHECKSUM_OFFSET`] treated as zero. This function owns the
/// checksum rather than leaving it to the caller because a header whose
/// checksum predates its parent fields is invisible to every reader
/// instar has: [`VhdDynamicHeader::parse`] validates the `cxsparse`
/// cookie and not the checksum, and qemu-img validates the footer
/// checksum only. Both this function and
/// [`build_parent_locator_entry`] leave the header checksum-correct on
/// return, so the two can be called in either order, any number of times.
///
/// Returns [`VhdBuildError::BufferTooSmall`] if `buf` is shorter than
/// [`DYNAMIC_HEADER_SIZE`]; nothing is written in that case.
pub fn build_dynamic_header_parent(
    buf: &mut [u8],
    parent_unique_id: &[u8; 16],
    parent_timestamp: u32,
    parent_name: &str,
) -> Result<usize, VhdBuildError> {
    if buf.len() < DYNAMIC_HEADER_SIZE {
        return Err(VhdBuildError::BufferTooSmall);
    }
    if parent_name.is_empty() {
        return Err(VhdBuildError::ParentNameEmpty);
    }

    // Encode into scratch first. `shared::utf8_to_utf16` leaves the bytes
    // of the characters it did encode behind when it runs out of room, so
    // encoding straight into the header would leave a truncated parent
    // name — a path to a different file — in a buffer the caller is about
    // to write to disk. The scratch starts zeroed, so the tail of the
    // field is the required zero padding for free.
    //
    // The encoder is given 2 bytes less than the field, which is what
    // caps the name at 255 code units rather than the 256 the field could
    // physically hold. A 256-code-unit name fills all 512 bytes with no
    // terminating NUL, and libvhdi then reads past the field into the
    // locator table and reports a parent filename with a stray character
    // appended. Leaving the last code unit zero costs one character of a
    // path nobody has and makes instar's output readable by the only
    // oracle that resolves VHD parents at all.
    let mut name = [0u8; DYN_PARENT_NAME_SIZE];
    let name_len = utf8_to_utf16(parent_name, true, &mut name[..DYN_PARENT_NAME_SIZE - 2])
        .ok_or(VhdBuildError::ParentNameTooLong)?;

    buf[DYN_PARENT_UNIQUE_ID_OFFSET..DYN_PARENT_UNIQUE_ID_OFFSET + 16]
        .copy_from_slice(parent_unique_id);
    write_be_u32(buf, DYN_PARENT_TIMESTAMP_OFFSET, parent_timestamp);
    buf[DYN_PARENT_NAME_OFFSET..DYN_PARENT_NAME_OFFSET + DYN_PARENT_NAME_SIZE]
        .copy_from_slice(&name);

    write_dynamic_header_checksum(buf);
    Ok(name_len)
}

/// Write one parent locator entry into a dynamic header, and recompute
/// the header checksum.
///
/// `slot` is a **zero-based** index into the eight-entry table at
/// [`DYN_PARENT_LOCATORS_OFFSET`] (`+576`); the entry occupies the
/// [`PARENT_LOCATOR_ENTRY_SIZE`] (24) bytes at
/// `DYN_PARENT_LOCATORS_OFFSET + slot * PARENT_LOCATOR_ENTRY_SIZE`, which
/// is exactly where [`VhdParentLocator::parse`] reads it from. Prose that
/// numbers the slots from one — "one entry, in slot 1" — means `slot = 0`
/// here.
///
/// Written, all big-endian except the platform code:
///
/// * `platform_code`: the four ASCII bytes at
///   [`LOC_PLATFORM_CODE_OFFSET`] (`+0`) in **file order**, copied
///   verbatim and **not** byte-swapped — pass `b"W2ru"` and the image
///   contains `57 32 72 75`. [`VhdPlatform::from_code`] matches on the
///   bytes in that same order.
/// * `platform_data_space`: `u32` at [`LOC_DATA_SPACE_OFFSET`] (`+4`).
///   **A byte count.** SPEC(VHD)'s wording implies a count of 512-byte
///   sectors; it is wrong, because the sector reading is arithmetically
///   impossible on both measured Hyper-V images — see
///   [`VhdParentLocator::platform_data_space`]. A one-sector region is
///   `512`, never `1`.
/// * `platform_data_length`: `u32` at [`LOC_DATA_LENGTH_OFFSET`] (`+8`),
///   the encoded byte count with no terminator, as returned by
///   [`build_parent_locator_data`].
/// * `reserved`: zero at [`LOC_RESERVED_OFFSET`] (`+12`), written
///   explicitly rather than relying on a pre-zeroed buffer.
/// * `platform_data_offset`: `u64` at [`LOC_DATA_OFFSET_OFFSET`] (`+16`),
///   an **absolute file offset**, not relative to the header and not a
///   sector number.
///
/// The caller is responsible for the offset satisfying `locator_defect`'s
/// placement rules (outside both footers, outside the dynamic header,
/// inside the image); this function cannot check them because it is given
/// no image bounds. It does check `platform_data_length <=
/// platform_data_space`, the one rule that is purely local, and refuses
/// with [`VhdBuildError::LocatorLengthExceedsSpace`].
///
/// Recomputes the dynamic header checksum before returning, for the
/// reason given on [`build_dynamic_header_parent`].
pub fn build_parent_locator_entry(
    buf: &mut [u8],
    slot: usize,
    platform_code: &[u8; 4],
    platform_data_space: u32,
    platform_data_length: u32,
    platform_data_offset: u64,
) -> Result<(), VhdBuildError> {
    if buf.len() < DYNAMIC_HEADER_SIZE {
        return Err(VhdBuildError::BufferTooSmall);
    }
    if slot >= PARENT_LOCATOR_COUNT {
        return Err(VhdBuildError::LocatorSlotOutOfRange);
    }
    if platform_data_length > platform_data_space {
        return Err(VhdBuildError::LocatorLengthExceedsSpace);
    }
    // A populated platform code with a zero data length is
    // `VhdLocatorDefect::EmptyData` to this crate's own parser, so it is
    // refused here rather than written. The two checks together are what
    // make "every entry this crate emits parses defect-free" an
    // invariant of the builder instead of a property of its callers.
    if platform_data_length == 0 {
        return Err(VhdBuildError::ParentNameEmpty);
    }

    // slot < 8, so off + 24 <= 576 + 192 = 768, inside the length checked
    // above. No arithmetic below can leave the buffer.
    let off = DYN_PARENT_LOCATORS_OFFSET + slot * PARENT_LOCATOR_ENTRY_SIZE;
    buf[off + LOC_PLATFORM_CODE_OFFSET..off + LOC_PLATFORM_CODE_OFFSET + 4]
        .copy_from_slice(platform_code);
    write_be_u32(buf, off + LOC_DATA_SPACE_OFFSET, platform_data_space);
    write_be_u32(buf, off + LOC_DATA_LENGTH_OFFSET, platform_data_length);
    write_be_u32(buf, off + LOC_RESERVED_OFFSET, 0);
    write_be_u64(buf, off + LOC_DATA_OFFSET_OFFSET, platform_data_offset);

    write_dynamic_header_checksum(buf);
    Ok(())
}

/// Encode a parent path as parent locator platform data, returning the
/// number of bytes written.
///
/// UTF-16 **LITTLE** endian, and with **no NUL terminator**: the length
/// is carried by the entry's `platform_data_length`, and
/// [`VhdParentLocator::raw_path_bytes`] trims at a `0x0000` code unit
/// only because Hyper-V sometimes writes one, not because a reader needs
/// it.
///
/// This is the opposite endianness to the parent unicode name field
/// written by [`build_dynamic_header_parent`], 512 bytes earlier in the
/// same header. The two are deliberately separate functions taking the
/// flag from nowhere but their own body, so the same path encodes to two
/// different byte strings and a future refactor that unifies them fails a
/// test rather than silently writing a locator no Windows reader can
/// resolve.
///
/// `dst` is not padded: only the encoded bytes are written, and a caller
/// filling a wider `platform_data_space` region zeroes the remainder
/// itself. On refusal `dst` is zeroed, so a partially encoded path —
/// which would name a different file — can never reach an image even if
/// the caller ignores the error.
pub fn build_parent_locator_data(path: &str, dst: &mut [u8]) -> Result<usize, VhdBuildError> {
    if path.is_empty() {
        return Err(VhdBuildError::ParentNameEmpty);
    }
    match utf8_to_utf16(path, false, dst) {
        Some(n) => Ok(n),
        None => {
            // `shared::utf8_to_utf16` already zeroed the prefix it
            // wrote, which is enough to guarantee no partially encoded
            // path survives. The whole buffer is zeroed anyway, because
            // this one is a locator sector and the caller writes all
            // 512 bytes of it: leaving the tail as whatever the caller
            // had there would put uninitialised scratch into an image.
            // Kept deliberately rather than deleted as redundant --
            // the two zeroings answer different questions.
            dst.fill(0);
            Err(VhdBuildError::BufferTooSmall)
        }
    }
}

/// Recompute and rewrite a dynamic header's checksum.
///
/// Over exactly the first [`DYNAMIC_HEADER_SIZE`] bytes — the structure
/// the checksum covers — which the callers have already proven are
/// present.
fn write_dynamic_header_checksum(buf: &mut [u8]) {
    let checksum = compute_checksum(&buf[..DYNAMIC_HEADER_SIZE], DYN_CHECKSUM_OFFSET);
    write_be_u32(buf, DYN_CHECKSUM_OFFSET, checksum);
}

// ============================================================================
// Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    // ====================================================================
    // Footer location within the final sector
    //
    // FIXTURES: the three 84-byte constants below are the real footers
    // qemu-img 10.0.13 wrote for
    //
    //   qemu-img create -f vpc -o subformat=dynamic dyn64m.vhd 64M
    //   qemu-img create -f vpc -o subformat=fixed   fixed8m.vhd 8M
    //   qemu-img create -f vpc -o subformat=dynamic dyn64g.vhd 64G
    //
    // copied out of those files at `len - 512`. Bytes 84..512 of each
    // real footer are zero (the saved-state byte plus reserved), so the
    // fixtures carry only the meaningful head and `sector_with_footer`
    // supplies the zero tail. The sector layouts asserted below are
    // those files' real layouts:
    // lengths 2560, 8391168 and 133632 against a capacity of
    // `div_ceil(len, sector_size)`.
    // ====================================================================

    const QEMU_DYNAMIC_FOOTER_HEAD: [u8; 84] = [
        0x63, 0x6f, 0x6e, 0x65, 0x63, 0x74, 0x69, 0x78, 0x00, 0x00, 0x00, 0x02, 0x00, 0x01, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x32, 0x41, 0x3b, 0xc2, 0x71, 0x65,
        0x6d, 0x75, 0x00, 0x05, 0x00, 0x03, 0x57, 0x69, 0x32, 0x6b, 0x00, 0x00, 0x00, 0x00, 0x04,
        0x00, 0x40, 0x00, 0x00, 0x00, 0x00, 0x00, 0x04, 0x00, 0x40, 0x00, 0x03, 0xc4, 0x08, 0x11,
        0x00, 0x00, 0x00, 0x03, 0xff, 0xff, 0xf0, 0xa3, 0xc0, 0x25, 0xd7, 0x83, 0x6f, 0x04, 0x45,
        0x3d, 0xbf, 0x0d, 0x8f, 0x41, 0x20, 0x0a, 0x09, 0xff,
    ];

    const QEMU_FIXED_FOOTER_HEAD: [u8; 84] = [
        0x63, 0x6f, 0x6e, 0x65, 0x63, 0x74, 0x69, 0x78, 0x00, 0x00, 0x00, 0x02, 0x00, 0x01, 0x00,
        0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x32, 0x41, 0x3b, 0xc2, 0x71, 0x65,
        0x6d, 0x75, 0x00, 0x05, 0x00, 0x03, 0x57, 0x69, 0x32, 0x6b, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x80, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x80, 0x08, 0x00, 0x00, 0xf1, 0x04, 0x11,
        0x00, 0x00, 0x00, 0x02, 0xff, 0xff, 0xe5, 0x0a, 0xeb, 0x3a, 0xba, 0xdd, 0xb3, 0xef, 0x42,
        0xe4, 0x90, 0x7b, 0xfe, 0x2c, 0x63, 0x05, 0x6b, 0x6c,
    ];

    const QEMU_DYN64G_FOOTER_HEAD: [u8; 84] = [
        0x63, 0x6f, 0x6e, 0x65, 0x63, 0x74, 0x69, 0x78, 0x00, 0x00, 0x00, 0x02, 0x00, 0x01, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x32, 0x41, 0x3b, 0xc2, 0x71, 0x65,
        0x6d, 0x75, 0x00, 0x05, 0x00, 0x03, 0x57, 0x69, 0x32, 0x6b, 0x00, 0x00, 0x00, 0x10, 0x00,
        0x0f, 0xe0, 0x00, 0x00, 0x00, 0x00, 0x10, 0x00, 0x0f, 0xe0, 0x00, 0x80, 0x81, 0x10, 0xff,
        0x00, 0x00, 0x00, 0x03, 0xff, 0xff, 0xeb, 0xae, 0xc7, 0xaa, 0x56, 0x6c, 0xe9, 0x2c, 0x4b,
        0xc9, 0xb9, 0x51, 0x98, 0xe7, 0x49, 0xd0, 0x3b, 0x18,
    ];

    /// qemu rounds a VHD up to its CHS geometry, so the 64M/8M/64G
    /// images above declare these `current_size` values rather than the
    /// round numbers on the command line.
    const QEMU_DYNAMIC_CURRENT_SIZE: u64 = 67_125_248;
    const QEMU_FIXED_CURRENT_SIZE: u64 = 8_390_656;
    const QEMU_DYN64G_CURRENT_SIZE: u64 = 68_720_517_120;

    /// A footer with the fields `resolved_virtual_size` reads, built
    /// by hand so the rule can be tested without a fixture per
    /// creator application.
    fn footer_with(creator: &[u8; 4], current_size: u64, chs: (u16, u8, u8)) -> VhdFooter {
        VhdFooter {
            cookie: VHD_COOKIE,
            features: 0,
            format_version: 0,
            data_offset: 0,
            timestamp: 0,
            original_size: current_size,
            current_size,
            cylinders: chs.0,
            heads: chs.1,
            sectors_per_track: chs.2,
            disk_type: DISK_TYPE_DYNAMIC,
            checksum: 0,
            uuid: [0u8; 16],
            creator_app: *creator,
        }
    }

    #[test]
    fn resolved_virtual_size_follows_the_creator_app() {
        // The real numbers from instar-testdata's virtualpc-dynamic.vhd,
        // which declares 136365211648 bytes and addresses 136363130880
        // with its geometry. qemu-img reports the smaller one, and so
        // does `instar info`.
        let vpc = footer_with(b"vpc ", 136_365_211_648, (65278, 16, 255));
        assert_eq!(vpc.resolved_virtual_size(), 136_363_130_880);
        // Original qemu wrote the same shape.
        let legacy = footer_with(b"qemu", 136_365_211_648, (65278, 16, 255));
        assert_eq!(legacy.resolved_virtual_size(), 136_363_130_880);
        // Every other creator means the field, including instar's own
        // `qem2`, which is what makes a declared size authoritative.
        for creator in [b"qem2", b"win ", b"d2v ", b"CTXS", b"\0\0\0\0"] {
            let f = footer_with(creator, 136_365_211_648, (65278, 16, 255));
            assert_eq!(
                f.resolved_virtual_size(),
                136_365_211_648,
                "creator {creator:?}"
            );
        }
        // At the maximum geometry the field wins whatever the creator,
        // so a disk above what CHS can address is not truncated.
        let big = footer_with(
            b"vpc ",
            1 << 40,
            (MAX_CHS_CYLINDERS, MAX_CHS_HEADS, MAX_CHS_SECTORS_PER_TRACK),
        );
        assert_eq!(big.resolved_virtual_size(), 1 << 40);
        // A geometry that agrees with the field resolves to it either
        // way, which is every image instar writes.
        let agreeing = footer_with(b"vpc ", 65278 * 16 * 255 * 512, (65278, 16, 255));
        assert_eq!(agreeing.resolved_virtual_size(), 65278 * 16 * 255 * 512);
    }

    /// Copy a footer fixture into `sector` at `offset`, zero-padding it
    /// out to the full 512 bytes the real footer occupies.
    fn place_footer(sector: &mut [u8], offset: usize, head: &[u8; 84]) {
        sector[offset..offset + head.len()].copy_from_slice(head);
        sector[offset + head.len()..offset + FOOTER_SIZE].fill(0);
    }

    #[test]
    fn a_real_qemu_footer_verifies() {
        // The fixture is the first 84 bytes of a footer qemu wrote, and
        // the rest of a VHD footer is zero, so its stored checksum is
        // the one this buffer computes to. If this ever fails, the
        // verification is wrong rather than the image.
        let mut sector = [0u8; 512];
        place_footer(&mut sector, 0, &QEMU_DYNAMIC_FOOTER_HEAD);
        assert!(VhdFooter::parse_verified(&sector).is_some());
        assert!(VhdFooter::parse_last_sector_verified(&sector).is_some());
    }

    #[test]
    fn a_footer_whose_checksum_disagrees_parses_but_does_not_verify() {
        // The two constructors differ on purpose: `check` decodes a
        // corrupt footer so it can report the mismatch, and every
        // reader that acts on the fields refuses it (issue #583).
        let mut sector = [0u8; 512];
        place_footer(&mut sector, 0, &QEMU_DYNAMIC_FOOTER_HEAD);
        write_be_u32(&mut sector, FOOTER_CHECKSUM_OFFSET, 0xdead_beef);

        let lenient = VhdFooter::parse(&sector).expect("the cookie and length still hold");
        assert_eq!(lenient.checksum, 0xdead_beef);
        assert!(VhdFooter::parse_verified(&sector).is_none());
        assert!(VhdFooter::parse_last_sector_verified(&sector).is_none());
    }

    #[test]
    fn a_planted_cookie_is_distinguishable_from_no_footer_at_all() {
        // `VhdState::init` falls back to the tail only when there is no
        // footer at offset 0. Telling "nothing here" from "a footer
        // here that does not hold up" is what stops a bad footer copy
        // being replaced by a sound trailing one.
        let mut sector = [0x41u8; 512];
        assert!(!VhdFooter::has_cookie(&sector));
        write_be_u64(&mut sector, FOOTER_COOKIE_OFFSET, VHD_COOKIE);
        assert!(VhdFooter::has_cookie(&sector));
        assert!(VhdFooter::parse_verified(&sector).is_none());
        assert!(VhdFooter::has_cookie(&sector[..8]));
        assert!(!VhdFooter::has_cookie(&sector[..7]));
    }

    #[test]
    fn footer_offset_dynamic_512_sector() {
        // dyn64m.vhd is 2560 bytes; at a 512-byte sector size the
        // capacity is 5 and the final sector is file[2048..2560], which
        // holds the footer and nothing else. This is the only case the
        // pre-fix offset-0 parse got right.
        let mut sector = [0u8; 512];
        place_footer(&mut sector, 0, &QEMU_DYNAMIC_FOOTER_HEAD);

        assert_eq!(find_footer_offset(&sector), Some(0));
        let footer = VhdFooter::parse_last_sector(&sector).expect("footer parses");
        assert_eq!(footer.disk_type, DISK_TYPE_DYNAMIC);
        assert_eq!(footer.current_size, QEMU_DYNAMIC_CURRENT_SIZE);
    }

    #[test]
    fn footer_offset_dynamic_4096_sector_skips_the_offset_zero_copy() {
        // At a 4096-byte sector size dyn64m.vhd has capacity 1, so the
        // single sector covers file[0..4096]: footer copy at 0, dynamic
        // header at 512, BAT at 1536, the real footer at 2048, and zero
        // padding past end-of-file from 2560 on. The pre-fix parse found
        // the copy at offset 0 — the right answer by luck, because a
        // dynamic VHD's copy is byte-identical to its footer.
        let mut sector = [0u8; 4096];
        place_footer(&mut sector, 0, &QEMU_DYNAMIC_FOOTER_HEAD);
        write_be_u64(&mut sector[512..], DYN_COOKIE_OFFSET, CXSPARSE_COOKIE);
        sector[1536..2048].fill(0xff); // BAT: every block unallocated.
        place_footer(&mut sector, 2048, &QEMU_DYNAMIC_FOOTER_HEAD);

        assert_eq!(find_footer_offset(&sector), Some(2048));
        let footer = VhdFooter::parse_last_sector(&sector).expect("footer parses");
        assert_eq!(footer.current_size, QEMU_DYNAMIC_CURRENT_SIZE);
    }

    #[test]
    fn footer_offset_dynamic_64g_4096_sector() {
        // dyn64g.vhd is 133632 bytes; at a 4096-byte sector size the
        // capacity is 33 and the final sector covers
        // file[131072..135168]. Its footer copy is far outside that
        // window: the sector opens with 2048 bytes of unallocated BAT
        // and the footer sits at 2048. Row 3 of the survey table, where
        // the pre-fix parse read `ffffffffffffffff`.
        let mut sector = [0xffu8; 4096];
        place_footer(&mut sector, 2048, &QEMU_DYN64G_FOOTER_HEAD);
        sector[2560..].fill(0); // Zero padding past end-of-file.

        assert!(
            VhdFooter::parse(&sector).is_none(),
            "fixture must reproduce the pre-fix failure at offset 0"
        );
        assert_eq!(find_footer_offset(&sector), Some(2048));
        let footer = VhdFooter::parse_last_sector(&sector).expect("footer parses");
        assert_eq!(footer.disk_type, DISK_TYPE_DYNAMIC);
        assert_eq!(footer.current_size, QEMU_DYN64G_CURRENT_SIZE);
    }

    #[test]
    fn footer_offset_fixed_512_sector() {
        // fixed8m.vhd is 8391168 bytes; at a 512-byte sector size the
        // capacity is 16389 and the final sector is the footer alone.
        let mut sector = [0u8; 512];
        place_footer(&mut sector, 0, &QEMU_FIXED_FOOTER_HEAD);

        assert_eq!(find_footer_offset(&sector), Some(0));
        let footer = VhdFooter::parse_last_sector(&sector).expect("footer parses");
        assert_eq!(footer.disk_type, DISK_TYPE_FIXED);
        assert_eq!(footer.current_size, QEMU_FIXED_CURRENT_SIZE);
    }

    #[test]
    fn footer_offset_fixed_4096_sector() {
        // fixed8m.vhd at a 4096-byte sector size: capacity 2049, final
        // sector covers file[8388608..8392704], guest data runs to 2048,
        // the footer sits at 2048, and 2560.. is padding past
        // end-of-file. A fixed VHD has no footer copy at offset 0, so
        // this is row 4 of the survey table — the case that fails before
        // this change and passes after.
        let mut sector = [0u8; 4096];
        for (i, byte) in sector[..2048].iter_mut().enumerate() {
            *byte = (i % 251) as u8; // Guest data, carrying no cookie.
        }
        place_footer(&mut sector, 2048, &QEMU_FIXED_FOOTER_HEAD);

        assert!(
            VhdFooter::parse(&sector).is_none(),
            "fixture must reproduce the pre-fix failure at offset 0"
        );
        assert_eq!(find_footer_offset(&sector), Some(2048));
        let footer = VhdFooter::parse_last_sector(&sector).expect("footer parses");
        assert_eq!(footer.disk_type, DISK_TYPE_FIXED);
        assert_eq!(footer.current_size, QEMU_FIXED_CURRENT_SIZE);
    }

    #[test]
    fn footer_offset_prefers_the_last_cookie_in_the_sector() {
        // A fixed VHD whose guest data happens to be another VHD: the
        // embedded image's footer sits at a 512-aligned offset inside
        // the final sector, ahead of the real one. Taking the first
        // match would resolve the wrong image entirely.
        let mut sector = [0u8; 4096];
        place_footer(&mut sector, 0, &QEMU_DYNAMIC_FOOTER_HEAD);
        place_footer(&mut sector, 1024, &QEMU_DYN64G_FOOTER_HEAD);
        place_footer(&mut sector, 2048, &QEMU_FIXED_FOOTER_HEAD);

        assert_eq!(find_footer_offset(&sector), Some(2048));
        let footer = VhdFooter::parse_last_sector(&sector).expect("footer parses");
        assert_eq!(footer.disk_type, DISK_TYPE_FIXED);
        assert_eq!(footer.current_size, QEMU_FIXED_CURRENT_SIZE);
    }

    #[test]
    fn footer_offset_at_the_end_of_the_sector() {
        // A file whose length is a multiple of the sector size puts the
        // footer in the sector's last 512 bytes.
        let mut sector = [0u8; 4096];
        place_footer(&mut sector, 3584, &QEMU_FIXED_FOOTER_HEAD);

        assert_eq!(find_footer_offset(&sector), Some(3584));
        assert!(VhdFooter::parse_last_sector(&sector).is_some());
    }

    #[test]
    fn footer_offset_none_without_a_cookie() {
        // Zero padding past end-of-file is not a cookie.
        let sector = [0u8; 4096];
        assert_eq!(find_footer_offset(&sector), None);
        assert!(VhdFooter::parse_last_sector(&sector).is_none());

        // Nor is a cookie at an offset no VHD footer can start at: a
        // VHD's length is always a multiple of 512.
        let mut misaligned = [0u8; 4096];
        place_footer(&mut misaligned, 2050, &QEMU_FIXED_FOOTER_HEAD);
        assert_eq!(find_footer_offset(&misaligned), None);
        assert!(VhdFooter::parse_last_sector(&misaligned).is_none());
    }

    #[test]
    fn footer_offset_needs_a_whole_512_byte_slot() {
        // A buffer shorter than one footer holds no candidate at all.
        let mut short = [0u8; 511];
        short[..8].copy_from_slice(&VHD_COOKIE.to_be_bytes());
        assert_eq!(find_footer_offset(&short), None);
        assert!(VhdFooter::parse_last_sector(&short).is_none());

        // The trailing partial slot of an odd-length buffer is not a
        // candidate either; the footer before it still is.
        let mut ragged = [0u8; 1000];
        place_footer(&mut ragged, 0, &QEMU_FIXED_FOOTER_HEAD);
        assert_eq!(find_footer_offset(&ragged), Some(0));
    }

    #[test]
    fn a_non_aligned_length_falls_back_to_the_offset_zero_copy() {
        // A dynamic VHD small enough that its offset-0 footer copy and
        // its real trailing footer share one 4096-byte sector, then
        // truncated by two bytes so the file length is no longer a
        // multiple of 512. The real footer now starts at 3582, which
        // is not one of the eight candidate slots, so the scan returns
        // the *copy* at offset 0 instead -- reporting the parent
        // identity and size from a copy rather than from the
        // authoritative footer, with nothing to say it did.
        //
        // Pinned rather than fixed: separating the two needs the
        // parent's exact byte size, which the call-table capacity
        // cannot supply, so the check belongs to a caller that has the
        // size by another route. Unreachable from `create` today,
        // which is 512-only and therefore has a single candidate. See
        // `find_footer_offset`'s doc comment.
        let mut truncated = [0u8; 4096];
        place_footer(&mut truncated, 0, &QEMU_FIXED_FOOTER_HEAD);
        place_footer(&mut truncated, 3582, &QEMU_FIXED_FOOTER_HEAD);
        assert_eq!(
            find_footer_offset(&truncated),
            Some(0),
            "a footer at a non-512-aligned offset is not a candidate, so \
             the scan falls through to the offset-0 copy"
        );

        // The same image untruncated -- the footer on its aligned slot
        // -- is found where it really is. This pair is what makes the
        // assertion above a statement about alignment rather than
        // about the scan direction.
        let mut aligned = [0u8; 4096];
        place_footer(&mut aligned, 0, &QEMU_FIXED_FOOTER_HEAD);
        place_footer(&mut aligned, 3584, &QEMU_FIXED_FOOTER_HEAD);
        assert_eq!(find_footer_offset(&aligned), Some(3584));
    }

    // ====================================================================
    // VhdFooter::parse tests
    // ====================================================================

    /// Build a minimal VHD footer buffer.
    fn make_footer(current_size: u64, disk_type: u32, data_offset: u64) -> [u8; 512] {
        let mut buf = [0u8; 512];
        write_be_u64(&mut buf, FOOTER_COOKIE_OFFSET, VHD_COOKIE);
        write_be_u32(&mut buf, FOOTER_FEATURES_OFFSET, FEATURES_RESERVED);
        write_be_u32(&mut buf, FOOTER_FORMAT_VERSION_OFFSET, VHD_VERSION_1_0);
        write_be_u64(&mut buf, FOOTER_DATA_OFFSET_OFFSET, data_offset);
        write_be_u64(&mut buf, FOOTER_ORIGINAL_SIZE_OFFSET, current_size);
        write_be_u64(&mut buf, FOOTER_CURRENT_SIZE_OFFSET, current_size);
        let (cyl, heads, spt) = compute_vhd_geometry(current_size);
        write_be_u16(&mut buf, FOOTER_GEOMETRY_OFFSET, cyl);
        buf[FOOTER_GEOMETRY_OFFSET + 2] = heads;
        buf[FOOTER_GEOMETRY_OFFSET + 3] = spt;
        write_be_u32(&mut buf, FOOTER_DISK_TYPE_OFFSET, disk_type);
        let checksum = compute_checksum(&buf, FOOTER_CHECKSUM_OFFSET);
        write_be_u32(&mut buf, FOOTER_CHECKSUM_OFFSET, checksum);
        buf
    }

    #[test]
    fn footer_parse_dynamic() {
        let size = 1024 * 1024 * 1024; // 1 GiB
        let buf = make_footer(size, DISK_TYPE_DYNAMIC, 512);
        let footer = VhdFooter::parse(&buf).unwrap();
        assert_eq!(footer.cookie, VHD_COOKIE);
        assert_eq!(footer.current_size, size);
        assert_eq!(footer.disk_type, DISK_TYPE_DYNAMIC);
        assert_eq!(footer.data_offset, 512);
    }

    #[test]
    fn footer_parse_fixed() {
        let size = 512 * 1024 * 1024; // 512 MiB
        let data_off = 0xFFFF_FFFF_FFFF_FFFF;
        let buf = make_footer(size, DISK_TYPE_FIXED, data_off);
        let footer = VhdFooter::parse(&buf).unwrap();
        assert_eq!(footer.disk_type, DISK_TYPE_FIXED);
        assert_eq!(footer.data_offset, data_off);
    }

    #[test]
    fn footer_parse_timestamp_offset_24() {
        // Build a footer where the timestamp, data_offset, original_size
        // and current_size are all distinct in every byte, so that
        // reading `timestamp` from the wrong offset (or the wrong
        // width) produces a value that does not match any of the
        // assertions below. A test that used equal or all-zero
        // neighbours would pass even if `timestamp` were wired to
        // FOOTER_ORIGINAL_SIZE_OFFSET or FOOTER_DATA_OFFSET_OFFSET by
        // mistake.
        let mut buf = make_footer(0x0000_0003_0000_0000, DISK_TYPE_DYNAMIC, 0);
        write_be_u64(&mut buf, FOOTER_DATA_OFFSET_OFFSET, 0xAAAA_AAAA_BBBB_BBBB);
        write_be_u32(&mut buf, FOOTER_TIMESTAMP_OFFSET, 0x1A2B_3C4D);
        write_be_u64(&mut buf, FOOTER_ORIGINAL_SIZE_OFFSET, 0x1111_1111_2222_2222);
        write_be_u64(&mut buf, FOOTER_CURRENT_SIZE_OFFSET, 0x3333_3333_4444_4444);

        let footer = VhdFooter::parse(&buf).unwrap();

        assert_eq!(footer.timestamp, 0x1A2B_3C4D);
        assert_eq!(footer.original_size, 0x1111_1111_2222_2222);
        assert_eq!(footer.current_size, 0x3333_3333_4444_4444);
        assert_eq!(footer.data_offset, 0xAAAA_AAAA_BBBB_BBBB);

        // No assert_ne! follows deliberately. Once the assert_eq!s above
        // have pinned each field to its own literal, comparing those
        // literals against each other is constant-true and checks
        // nothing. What makes this test load-bearing is the choice of
        // constants: no two of them share a 32-bit half, so a timestamp
        // read from FOOTER_DATA_OFFSET_OFFSET, FOOTER_ORIGINAL_SIZE_OFFSET
        // or FOOTER_CURRENT_SIZE_OFFSET -- or from the wrong half of any
        // of them -- fails the first assertion rather than passing by
        // coincidence.
    }

    #[test]
    fn footer_parse_short_buffer() {
        assert!(VhdFooter::parse(&[0u8; 511]).is_none());
        assert!(VhdFooter::parse(&[0u8; 0]).is_none());
    }

    #[test]
    fn footer_parse_bad_cookie() {
        let mut buf = make_footer(1024 * 1024, DISK_TYPE_DYNAMIC, 512);
        buf[0] = 0; // Corrupt cookie
        assert!(VhdFooter::parse(&buf).is_none());
    }

    // ====================================================================
    // VhdDynamicHeader::parse tests
    // ====================================================================

    /// Build a minimal VHD dynamic header buffer.
    fn make_dynamic_header(
        table_offset: u64,
        max_table_entries: u32,
        block_size: u32,
    ) -> [u8; 1024] {
        let mut buf = [0u8; 1024];
        write_be_u64(&mut buf, DYN_COOKIE_OFFSET, CXSPARSE_COOKIE);
        write_be_u64(&mut buf, DYN_DATA_OFFSET_OFFSET, 0xFFFF_FFFF_FFFF_FFFF);
        write_be_u64(&mut buf, DYN_TABLE_OFFSET_OFFSET, table_offset);
        write_be_u32(&mut buf, DYN_HEADER_VERSION_OFFSET, VHD_VERSION_1_0);
        write_be_u32(&mut buf, DYN_MAX_TABLE_ENTRIES_OFFSET, max_table_entries);
        write_be_u32(&mut buf, DYN_BLOCK_SIZE_OFFSET, block_size);
        let checksum = compute_checksum(&buf, DYN_CHECKSUM_OFFSET);
        write_be_u32(&mut buf, DYN_CHECKSUM_OFFSET, checksum);
        buf
    }

    #[test]
    fn dynamic_header_parse_valid() {
        let buf = make_dynamic_header(1536, 512, DEFAULT_BLOCK_SIZE);
        let hdr = VhdDynamicHeader::parse(&buf).unwrap();
        assert_eq!(hdr.cookie, CXSPARSE_COOKIE);
        assert_eq!(hdr.table_offset, 1536);
        assert_eq!(hdr.max_table_entries, 512);
        assert_eq!(hdr.block_size, DEFAULT_BLOCK_SIZE);
    }

    #[test]
    fn dynamic_header_parse_short_buffer() {
        assert!(VhdDynamicHeader::parse(&[0u8; 1023]).is_none());
        assert!(VhdDynamicHeader::parse(&[0u8; 0]).is_none());
    }

    #[test]
    fn dynamic_header_parse_bad_cookie() {
        let mut buf = make_dynamic_header(1536, 512, DEFAULT_BLOCK_SIZE);
        buf[0] = 0; // Corrupt cookie
        assert!(VhdDynamicHeader::parse(&buf).is_none());
    }

    // ====================================================================
    // Parent locator tests (differencing VHDs)
    //
    // In-memory only: the crate is no_std and must test without the
    // instar-testdata repository present. The real differencing fixtures
    // in instar-testdata are consumed by the Python integration tests;
    // the adversarial shapes below reconstruct them as byte buffers.
    // ====================================================================

    use shared::write_le_u16;

    /// Test image geometry: an 8192-byte image whose dynamic header sits
    /// at 512, leaving 2048..4096 free for locator platform data.
    const TEST_BOUNDS: VhdImageBounds = VhdImageBounds {
        image_len: 8192,
        header_offset: 512,
    };
    /// Absolute file offset of the locator-data window used by the tests.
    const WIN_BASE: u64 = 2048;
    /// Bytes of window reserved per locator slot.
    const SLOT_STRIDE: usize = 128;

    /// Encode `s` as UTF-16 into `dst`, returning the byte count.
    fn enc_utf16(s: &str, big_endian: bool, dst: &mut [u8]) -> usize {
        let mut n = 0usize;
        let mut units = [0u16; 2];
        for ch in s.chars() {
            for unit in ch.encode_utf16(&mut units).iter() {
                if big_endian {
                    write_be_u16(dst, n, *unit);
                } else {
                    write_le_u16(dst, n, *unit);
                }
                n += 2;
            }
        }
        n
    }

    /// A dynamic header carrying a parent unique id, a zero timestamp and
    /// `name` in the UTF-16BE parent unicode name field. Locator slots are
    /// left zero; `put_locator` populates them.
    fn make_diff_header(name: &str) -> [u8; 1024] {
        let mut buf = make_dynamic_header(1536, 512, DEFAULT_BLOCK_SIZE);
        // The parent unique id from an xxd of Hyper-V's fat-differential.vhd.
        buf[DYN_PARENT_UNIQUE_ID_OFFSET..DYN_PARENT_UNIQUE_ID_OFFSET + 16].copy_from_slice(&[
            0x5f, 0xa2, 0x1a, 0x55, 0xf3, 0x94, 0xaa, 0x4d, 0x99, 0x58, 0x19, 0x51, 0xa6, 0x7d,
            0x55, 0x40,
        ]);
        write_be_u32(&mut buf, DYN_PARENT_TIMESTAMP_OFFSET, 0);
        let mut tmp = [0u8; DYN_PARENT_NAME_SIZE];
        let n = enc_utf16(name, true, &mut tmp);
        assert!(n <= DYN_PARENT_NAME_SIZE);
        buf[DYN_PARENT_NAME_OFFSET..DYN_PARENT_NAME_OFFSET + n].copy_from_slice(&tmp[..n]);
        buf
    }

    /// Write one locator entry into `buf`.
    fn put_locator(
        buf: &mut [u8; 1024],
        slot: usize,
        code: &[u8; 4],
        space: u32,
        length: u32,
        offset: u64,
    ) {
        let off = DYN_PARENT_LOCATORS_OFFSET + slot * PARENT_LOCATOR_ENTRY_SIZE;
        buf[off + LOC_PLATFORM_CODE_OFFSET..off + LOC_PLATFORM_CODE_OFFSET + 4]
            .copy_from_slice(code);
        write_be_u32(buf, off + LOC_DATA_SPACE_OFFSET, space);
        write_be_u32(buf, off + LOC_DATA_LENGTH_OFFSET, length);
        write_be_u64(buf, off + LOC_DATA_OFFSET_OFFSET, offset);
    }

    /// Write `path` as UTF-16LE into slot `slot` of the window and point a
    /// locator entry at it.
    fn put_locator_path(
        buf: &mut [u8; 1024],
        win: &mut [u8; 2048],
        slot: usize,
        code: &[u8; 4],
        path: &str,
    ) {
        let rel = slot * SLOT_STRIDE;
        let n = enc_utf16(path, false, &mut win[rel..rel + SLOT_STRIDE]);
        put_locator(
            buf,
            slot,
            code,
            SLOT_STRIDE as u32,
            n as u32,
            WIN_BASE + rel as u64,
        );
    }

    fn window(win: &[u8]) -> VhdImageWindow<'_> {
        VhdImageWindow {
            file_offset: WIN_BASE,
            bytes: win,
        }
    }

    // -------- parent identity fields ------------------------------------

    #[test]
    fn parent_fields_parse() {
        let buf = make_diff_header(".\\fat-parent.vhd");
        let info = VhdParentInfo::parse(&buf, &TEST_BOUNDS).unwrap();
        assert_eq!(
            info.unique_id,
            [
                0x5f, 0xa2, 0x1a, 0x55, 0xf3, 0x94, 0xaa, 0x4d, 0x99, 0x58, 0x19, 0x51, 0xa6, 0x7d,
                0x55, 0x40
            ]
        );
        assert_eq!(info.timestamp, 0);
        assert_eq!(info.name_utf16_be.len(), DYN_PARENT_NAME_SIZE);
        let mut out = [0u8; MAX_PARENT_NAME_UTF8];
        let n = info.decode_name(&mut out).unwrap();
        assert_eq!(&out[..n], b".\\fat-parent.vhd");
    }

    #[test]
    fn parent_timestamp_is_big_endian() {
        let mut buf = make_diff_header("p.vhd");
        write_be_u32(&mut buf, DYN_PARENT_TIMESTAMP_OFFSET, 0x0102_0304);
        let info = VhdParentInfo::parse(&buf, &TEST_BOUNDS).unwrap();
        assert_eq!(info.timestamp, 0x0102_0304);
        // Proof it is not being read little endian.
        assert_eq!(
            &buf[DYN_PARENT_TIMESTAMP_OFFSET..DYN_PARENT_TIMESTAMP_OFFSET + 4],
            &[0x01, 0x02, 0x03, 0x04]
        );
    }

    #[test]
    fn parent_name_is_utf16_big_endian() {
        // The exact leading bytes of fat-differential.vhd at offset 576.
        let buf = make_diff_header("C:");
        assert_eq!(
            &buf[DYN_PARENT_NAME_OFFSET..DYN_PARENT_NAME_OFFSET + 4],
            &[0x00, 0x43, 0x00, 0x3a]
        );
        let info = VhdParentInfo::parse(&buf, &TEST_BOUNDS).unwrap();
        let mut out = [0u8; MAX_PARENT_NAME_UTF8];
        let n = info.decode_name(&mut out).unwrap();
        assert_eq!(&out[..n], b"C:");
        // Decoding the same bytes little endian must NOT produce "C:".
        // This is the swap the phase is most likely to make.
        let mut wrong = [0u8; MAX_PARENT_NAME_UTF8];
        let m = utf16_to_utf8(info.name_utf16_be, false, &mut wrong).unwrap();
        assert_ne!(&wrong[..m], b"C:");
    }

    #[test]
    fn parent_name_absolute_windows_path() {
        let buf = make_diff_header("C:\\Projects\\dfvfs\\test_data\\fat-parent.vhd");
        let info = VhdParentInfo::parse(&buf, &TEST_BOUNDS).unwrap();
        let mut out = [0u8; MAX_PARENT_NAME_UTF8];
        let n = info.decode_name(&mut out).unwrap();
        assert_eq!(&out[..n], b"C:\\Projects\\dfvfs\\test_data\\fat-parent.vhd");
    }

    #[test]
    fn parent_name_dotdot_traversal_is_parsed_not_resolved() {
        let buf = make_diff_header("../../../etc/passwd");
        let info = VhdParentInfo::parse(&buf, &TEST_BOUNDS).unwrap();
        let mut out = [0u8; MAX_PARENT_NAME_UTF8];
        let n = info.decode_name(&mut out).unwrap();
        // The parser reports the string faithfully and does nothing with
        // it. Refusing a traversal is the read policy's job, resolving it
        // is the host chain walk's, and neither belongs here.
        assert_eq!(&out[..n], b"../../../etc/passwd");
    }

    #[test]
    fn parent_name_absolute_posix_path_is_parsed_not_opened() {
        let buf = make_diff_header("/etc/passwd");
        let info = VhdParentInfo::parse(&buf, &TEST_BOUNDS).unwrap();
        let mut out = [0u8; MAX_PARENT_NAME_UTF8];
        let n = info.decode_name(&mut out).unwrap();
        assert_eq!(&out[..n], b"/etc/passwd");
    }

    #[test]
    fn parent_name_unc_path() {
        let buf = make_diff_header("\\\\attacker\\share\\probe");
        let info = VhdParentInfo::parse(&buf, &TEST_BOUNDS).unwrap();
        let mut out = [0u8; MAX_PARENT_NAME_UTF8];
        let n = info.decode_name(&mut out).unwrap();
        assert_eq!(&out[..n], b"\\\\attacker\\share\\probe");
    }

    #[test]
    fn parent_name_url() {
        let buf = make_diff_header("http://attacker.example/probe");
        let info = VhdParentInfo::parse(&buf, &TEST_BOUNDS).unwrap();
        let mut out = [0u8; MAX_PARENT_NAME_UTF8];
        let n = info.decode_name(&mut out).unwrap();
        assert_eq!(&out[..n], b"http://attacker.example/probe");
    }

    #[test]
    fn parent_name_256_code_units_with_no_terminator() {
        // vhd-diff-locator-overlong.vhd's shape: the field is full, there
        // is no NUL, and the bytes immediately after it are the locator
        // table. libvhdi defect C over-reads two bytes into that table and
        // reports a 257th character.
        let mut buf = make_dynamic_header(1536, 512, DEFAULT_BLOCK_SIZE);
        for i in 0..256 {
            write_be_u16(&mut buf, DYN_PARENT_NAME_OFFSET + i * 2, b'A' as u16);
        }
        // A populated locator immediately after the name field, whose
        // first bytes would decode as further characters if read.
        put_locator(&mut buf, 0, b"W2ru", 128, 32, WIN_BASE);

        let info = VhdParentInfo::parse(&buf, &TEST_BOUNDS).unwrap();
        let mut out = [0u8; MAX_PARENT_NAME_UTF8];
        let n = info.decode_name(&mut out).unwrap();
        assert_eq!(n, 256, "a full field is 256 code units, not 257");
        assert!(out[..n].iter().all(|&b| b == b'A'));
        // The borrowed field stops exactly at the locator table.
        assert_eq!(info.name_utf16_be.len(), DYN_PARENT_NAME_SIZE);
        assert_eq!(
            DYN_PARENT_NAME_OFFSET + DYN_PARENT_NAME_SIZE,
            DYN_PARENT_LOCATORS_OFFSET
        );
    }

    #[test]
    fn parent_name_dst_too_small_is_refused() {
        let buf = make_diff_header("abcdefgh");
        let info = VhdParentInfo::parse(&buf, &TEST_BOUNDS).unwrap();
        let mut out = [0u8; 7];
        assert_eq!(info.decode_name(&mut out), None);
    }

    #[test]
    fn parent_info_parse_short_buffer_or_bad_cookie() {
        assert!(VhdParentInfo::parse(&[0u8; 1023], &TEST_BOUNDS).is_none());
        let mut buf = make_diff_header("p.vhd");
        buf[0] = 0;
        assert!(VhdParentInfo::parse(&buf, &TEST_BOUNDS).is_none());
    }

    #[test]
    fn parent_info_parses_on_a_plain_dynamic_header() {
        // Caller-gated: disk_type lives in the footer, so the parser
        // cannot tell a dynamic header from a differencing one. On a
        // plain dynamic header every parent field reads as zero.
        let buf = make_dynamic_header(1536, 512, DEFAULT_BLOCK_SIZE);
        let info = VhdParentInfo::parse(&buf, &TEST_BOUNDS).unwrap();
        assert_eq!(info.unique_id, [0u8; 16]);
        assert_eq!(info.timestamp, 0);
        let mut out = [0u8; MAX_PARENT_NAME_UTF8];
        assert_eq!(info.decode_name(&mut out), Some(0));
        assert!(info.locators.entries.iter().all(|e| e.is_unused()));
        assert_eq!(
            info.locators.preferred_locator(None),
            PreferredLocator::NotFound
        );
    }

    // -------- locator table structure -----------------------------------

    #[test]
    fn locator_table_hyperv_shape() {
        // Two populated entries followed by six zero slots, as both
        // measured Hyper-V images have.
        let mut buf = make_diff_header("C:\\Projects\\fat-parent.vhd");
        let mut win = [0u8; 2048];
        put_locator_path(
            &mut buf,
            &mut win,
            0,
            b"W2ku",
            "C:\\Projects\\fat-parent.vhd",
        );
        put_locator_path(&mut buf, &mut win, 1, b"W2ru", ".\\fat-parent.vhd");

        let info = VhdParentInfo::parse(&buf, &TEST_BOUNDS).unwrap();
        let e = &info.locators.entries;
        assert_eq!(e[0].platform(), VhdPlatform::W2ku);
        assert_eq!(e[1].platform(), VhdPlatform::W2ru);
        assert!(e[0].defect.is_none() && e[1].defect.is_none());
        assert!(e[2..].iter().all(|x| x.is_unused() && x.defect.is_none()));
        // Platform code is ASCII in file order, not byte-swapped.
        assert_eq!(&e[0].platform_code, b"W2ku");
        // Platform data space is a byte count, not a sector count.
        assert_eq!(e[0].platform_data_space, SLOT_STRIDE as u32);
    }

    #[test]
    fn locator_zero_slot_after_populated_one_does_not_end_the_table() {
        // SPEC(VHD) defines no sentinel: a zero slot is skipped, not a
        // terminator and not a defect. This is the common Hyper-V shape.
        let mut buf = make_diff_header("p.vhd");
        let mut win = [0u8; 2048];
        put_locator_path(&mut buf, &mut win, 0, b"W2ku", "C:\\p.vhd");
        // slot 1 left zero
        put_locator_path(&mut buf, &mut win, 2, b"W2ru", ".\\p.vhd");

        let info = VhdParentInfo::parse(&buf, &TEST_BOUNDS).unwrap();
        assert!(info.locators.entries[1].is_unused());
        assert_eq!(info.locators.entries[1].defect, None);
        assert_eq!(info.locators.entries[2].platform(), VhdPlatform::W2ru);
        // The W2ru entry past the gap still wins.
        assert_eq!(
            info.locators.preferred_locator(Some(&window(&win))),
            PreferredLocator::Found {
                slot: 2,
                demoted_from: None
            }
        );
    }

    #[test]
    fn locator_data_offset_past_end_of_image() {
        let mut buf = make_diff_header("p.vhd");
        put_locator(&mut buf, 0, b"W2ru", 512, 32, TEST_BOUNDS.image_len - 8);
        let info = VhdParentInfo::parse(&buf, &TEST_BOUNDS).unwrap();
        assert_eq!(
            info.locators.entries[0].defect,
            Some(VhdLocatorDefect::DataOutsideImage)
        );
    }

    #[test]
    fn locator_data_overlapping_head_footer_copy() {
        let mut buf = make_diff_header("p.vhd");
        put_locator(&mut buf, 0, b"W2ru", 512, 32, 256);
        let info = VhdParentInfo::parse(&buf, &TEST_BOUNDS).unwrap();
        assert_eq!(
            info.locators.entries[0].defect,
            Some(VhdLocatorDefect::OverlapsFooter)
        );
    }

    #[test]
    fn locator_data_overlapping_tail_footer() {
        let mut buf = make_diff_header("p.vhd");
        // image_len 8192, tail footer 7680..8192.
        put_locator(&mut buf, 0, b"W2ru", 512, 32, 7680);
        let info = VhdParentInfo::parse(&buf, &TEST_BOUNDS).unwrap();
        assert_eq!(
            info.locators.entries[0].defect,
            Some(VhdLocatorDefect::OverlapsFooter)
        );
    }

    #[test]
    fn locator_data_overlapping_dynamic_header() {
        let mut buf = make_diff_header("p.vhd");
        // Header 512..1536; a locator claiming its own header bytes.
        put_locator(&mut buf, 0, b"W2ru", 512, 64, 1024);
        let info = VhdParentInfo::parse(&buf, &TEST_BOUNDS).unwrap();
        assert_eq!(
            info.locators.entries[0].defect,
            Some(VhdLocatorDefect::OverlapsHeader)
        );
    }

    #[test]
    fn locator_length_exceeds_space() {
        let mut buf = make_diff_header("p.vhd");
        put_locator(&mut buf, 0, b"W2ru", 32, 64, WIN_BASE);
        let info = VhdParentInfo::parse(&buf, &TEST_BOUNDS).unwrap();
        assert_eq!(
            info.locators.entries[0].defect,
            Some(VhdLocatorDefect::LengthExceedsSpace)
        );
    }

    #[test]
    fn locator_offset_overflow() {
        let mut buf = make_diff_header("p.vhd");
        put_locator(&mut buf, 0, b"W2ru", 512, 64, u64::MAX - 8);
        let info = VhdParentInfo::parse(&buf, &TEST_BOUNDS).unwrap();
        assert_eq!(
            info.locators.entries[0].defect,
            Some(VhdLocatorDefect::OffsetOverflow)
        );
    }

    #[test]
    fn locator_populated_code_with_zero_length() {
        let mut buf = make_diff_header("p.vhd");
        put_locator(&mut buf, 0, b"W2ru", 512, 0, WIN_BASE);
        let info = VhdParentInfo::parse(&buf, &TEST_BOUNDS).unwrap();
        assert_eq!(
            info.locators.entries[0].defect,
            Some(VhdLocatorDefect::EmptyData)
        );
    }

    #[test]
    fn locator_malformed_entry_preserves_raw_fields() {
        // Marked, not dropped, so the read policy can say why it refuses.
        let mut buf = make_diff_header("p.vhd");
        put_locator(&mut buf, 0, b"W2ru", 0x1234, 0x5678, 0xdead_beef);
        let info = VhdParentInfo::parse(&buf, &TEST_BOUNDS).unwrap();
        let e = &info.locators.entries[0];
        assert!(e.defect.is_some());
        assert_eq!(&e.platform_code, b"W2ru");
        assert_eq!(e.platform_data_space, 0x1234);
        assert_eq!(e.platform_data_length, 0x5678);
        assert_eq!(e.platform_data_offset, 0xdead_beef);
        assert!(!e.is_candidate());
    }

    #[test]
    fn locator_reserved_field_is_preserved() {
        let mut buf = make_diff_header("p.vhd");
        let mut win = [0u8; 2048];
        put_locator_path(&mut buf, &mut win, 0, b"W2ru", ".\\p.vhd");
        let off = DYN_PARENT_LOCATORS_OFFSET + LOC_RESERVED_OFFSET;
        write_be_u32(&mut buf, off, 0xabad_1dea);
        let info = VhdParentInfo::parse(&buf, &TEST_BOUNDS).unwrap();
        assert_eq!(info.locators.entries[0].reserved, 0xabad_1dea);
    }

    #[test]
    fn locator_table_parse_short_buffer() {
        assert!(VhdParentLocatorTable::parse(&[0u8; 191], &TEST_BOUNDS).is_none());
        assert!(VhdParentLocatorTable::parse(&[0u8; 192], &TEST_BOUNDS).is_some());
        assert!(VhdParentLocator::parse(&[0u8; 23], &TEST_BOUNDS).is_none());
    }

    // -------- decoding platform data ------------------------------------

    #[test]
    fn decode_path_is_utf16_little_endian() {
        let mut buf = make_diff_header("p.vhd");
        let mut win = [0u8; 2048];
        put_locator_path(
            &mut buf,
            &mut win,
            0,
            b"W2ku",
            "C:\\Projects\\fat-parent.vhd",
        );
        // The exact leading bytes of fat-differential.vhd at offset 4096.
        assert_eq!(&win[..4], &[0x43, 0x00, 0x3a, 0x00]);

        let info = VhdParentInfo::parse(&buf, &TEST_BOUNDS).unwrap();
        let mut out = [0u8; 1024];
        let n = info.locators.entries[0]
            .decode_path(&window(&win), &mut out)
            .unwrap();
        assert_eq!(&out[..n], b"C:\\Projects\\fat-parent.vhd");
    }

    #[test]
    fn decode_path_adversarial_shapes_are_reported_verbatim() {
        for (slot, path) in [
            (0usize, "/etc/passwd"),
            (1, "../../../etc/passwd"),
            (2, "\\\\attacker\\share\\probe"),
            (3, "http://attacker.example/probe"),
        ] {
            let mut buf = make_diff_header(path);
            let mut win = [0u8; 2048];
            put_locator_path(&mut buf, &mut win, slot, b"W2ru", path);
            let info = VhdParentInfo::parse(&buf, &TEST_BOUNDS).unwrap();
            let mut out = [0u8; 1024];
            let n = info.locators.entries[slot]
                .decode_path(&window(&win), &mut out)
                .unwrap();
            assert_eq!(&out[..n], path.as_bytes());
        }
    }

    #[test]
    fn decode_path_refuses_non_windows_platform_codes() {
        let mut buf = make_diff_header("p.vhd");
        let mut win = [0u8; 2048];
        put_locator_path(&mut buf, &mut win, 0, b"MacX", "file:///p.vhd");
        put_locator_path(&mut buf, &mut win, 1, b"Mac ", "opaque");
        put_locator_path(&mut buf, &mut win, 2, b"Xtra", "unknown");
        let info = VhdParentInfo::parse(&buf, &TEST_BOUNDS).unwrap();
        let mut out = [0u8; 1024];
        for slot in 0..3 {
            assert_eq!(
                info.locators.entries[slot].decode_path(&window(&win), &mut out),
                Err(VhdLocatorDefect::UnsupportedPlatformCode)
            );
        }
        assert_eq!(info.locators.entries[0].platform(), VhdPlatform::MacX);
        assert_eq!(info.locators.entries[1].platform(), VhdPlatform::Mac);
        assert_eq!(
            info.locators.entries[2].platform(),
            VhdPlatform::Other(*b"Xtra")
        );
    }

    #[test]
    fn decode_path_without_a_window_is_data_not_supplied() {
        let mut buf = make_diff_header("p.vhd");
        let mut win = [0u8; 2048];
        put_locator_path(&mut buf, &mut win, 0, b"W2ru", ".\\p.vhd");
        let info = VhdParentInfo::parse(&buf, &TEST_BOUNDS).unwrap();
        let mut out = [0u8; 1024];
        // A window that does not reach the entry's data: the caller can
        // widen it and retry, which is why this is not `Undecodable`.
        let narrow = VhdImageWindow {
            file_offset: WIN_BASE,
            bytes: &win[..4],
        };
        assert_eq!(
            info.locators.entries[0].decode_path(&narrow, &mut out),
            Err(VhdLocatorDefect::DataNotSupplied)
        );
        let elsewhere = VhdImageWindow {
            file_offset: 4096,
            bytes: &win[..],
        };
        assert_eq!(
            info.locators.entries[0].decode_path(&elsewhere, &mut out),
            Err(VhdLocatorDefect::DataNotSupplied)
        );
    }

    #[test]
    fn decode_path_refuses_an_unpaired_surrogate() {
        let mut buf = make_diff_header("p.vhd");
        let mut win = [0u8; 2048];
        // Lone high surrogate, little endian.
        win[0] = 0x3d;
        win[1] = 0xd8;
        win[2] = b'a';
        win[3] = 0x00;
        put_locator(&mut buf, 0, b"W2ru", SLOT_STRIDE as u32, 4, WIN_BASE);
        let info = VhdParentInfo::parse(&buf, &TEST_BOUNDS).unwrap();
        let mut out = [0u8; 1024];
        assert_eq!(
            info.locators.entries[0].decode_path(&window(&win), &mut out),
            Err(VhdLocatorDefect::Undecodable)
        );
    }

    #[test]
    fn decode_path_refuses_an_odd_length_blob() {
        let mut buf = make_diff_header("p.vhd");
        let mut win = [0u8; 2048];
        let n = enc_utf16(".\\p.vhd", false, &mut win);
        put_locator(
            &mut buf,
            0,
            b"W2ru",
            SLOT_STRIDE as u32,
            n as u32 - 1,
            WIN_BASE,
        );
        let info = VhdParentInfo::parse(&buf, &TEST_BOUNDS).unwrap();
        let mut out = [0u8; 1024];
        assert_eq!(
            info.locators.entries[0].decode_path(&window(&win), &mut out),
            Err(VhdLocatorDefect::Undecodable)
        );
    }

    #[test]
    fn decode_path_on_a_malformed_entry_reports_the_structural_defect() {
        let mut buf = make_diff_header("p.vhd");
        let win = [0u8; 2048];
        put_locator(&mut buf, 0, b"W2ru", 512, 32, TEST_BOUNDS.image_len - 8);
        let info = VhdParentInfo::parse(&buf, &TEST_BOUNDS).unwrap();
        let mut out = [0u8; 1024];
        assert_eq!(
            info.locators.entries[0].decode_path(&window(&win), &mut out),
            Err(VhdLocatorDefect::DataOutsideImage)
        );
    }

    // -------- preferred_locator -----------------------------------------

    #[test]
    fn preferred_locator_prefers_w2ru_over_w2ku() {
        let mut buf = make_diff_header("p.vhd");
        let mut win = [0u8; 2048];
        // W2ku first in slot order, as Hyper-V writes it.
        put_locator_path(&mut buf, &mut win, 0, b"W2ku", "C:\\p.vhd");
        put_locator_path(&mut buf, &mut win, 1, b"W2ru", ".\\p.vhd");
        let info = VhdParentInfo::parse(&buf, &TEST_BOUNDS).unwrap();
        assert_eq!(
            info.locators.preferred_locator(Some(&window(&win))),
            PreferredLocator::Found {
                slot: 1,
                demoted_from: None
            }
        );
    }

    #[test]
    fn preferred_locator_full_precedence_order() {
        let mut win = [0u8; 2048];
        let codes: [&[u8; 4]; 4] = [b"Wi2k", b"Wi2r", b"W2ku", b"W2ru"];
        // Add the codes one at a time, worst first; the newly added code
        // must always win because it outranks everything already there.
        let mut buf = make_diff_header("p.vhd");
        for (i, code) in codes.iter().enumerate() {
            put_locator_path(&mut buf, &mut win, i, code, "p.vhd");
            let info = VhdParentInfo::parse(&buf, &TEST_BOUNDS).unwrap();
            assert_eq!(
                info.locators.preferred_locator(Some(&window(&win))),
                PreferredLocator::Found {
                    slot: i,
                    demoted_from: None
                },
                "adding {:?} should win",
                core::str::from_utf8(*code).unwrap()
            );
        }
    }

    #[test]
    fn preferred_locator_never_selects_a_non_windows_code() {
        let mut buf = make_diff_header("p.vhd");
        let mut win = [0u8; 2048];
        put_locator_path(&mut buf, &mut win, 0, b"MacX", "file:///p.vhd");
        put_locator_path(&mut buf, &mut win, 1, b"Mac ", "opaque");
        put_locator_path(&mut buf, &mut win, 2, b"Xtra", "unknown");
        let info = VhdParentInfo::parse(&buf, &TEST_BOUNDS).unwrap();
        assert_eq!(
            info.locators.preferred_locator(Some(&window(&win))),
            PreferredLocator::NotFound
        );
    }

    #[test]
    fn preferred_locator_skips_malformed_entries() {
        let mut buf = make_diff_header("p.vhd");
        let mut win = [0u8; 2048];
        // A W2ru that points past the end of the image, and a sound W2ku.
        put_locator(&mut buf, 0, b"W2ru", 512, 32, TEST_BOUNDS.image_len - 8);
        put_locator_path(&mut buf, &mut win, 1, b"W2ku", "C:\\p.vhd");
        let info = VhdParentInfo::parse(&buf, &TEST_BOUNDS).unwrap();
        // The sound W2ku wins — but the result says so, rather than
        // looking like an image that never carried a relative locator.
        // Corrupting slot 0 is how an attacker steers a reader from the
        // relative path to the absolute one, so the demotion is
        // reported and the caller gets to have a policy about it.
        assert_eq!(
            info.locators.preferred_locator(Some(&window(&win))),
            PreferredLocator::Found {
                slot: 1,
                demoted_from: Some(0)
            }
        );
        // NotFound carries no reason: the caller reads the entries.
        let mut only_bad = make_diff_header("p.vhd");
        put_locator(
            &mut only_bad,
            0,
            b"W2ru",
            512,
            32,
            TEST_BOUNDS.image_len - 8,
        );
        let bad = VhdParentInfo::parse(&only_bad, &TEST_BOUNDS).unwrap();
        assert_eq!(
            bad.locators.preferred_locator(Some(&window(&win))),
            PreferredLocator::NotFound
        );
        assert_eq!(
            bad.locators.entries[0].defect,
            Some(VhdLocatorDefect::DataOutsideImage)
        );
    }

    #[test]
    fn preferred_locator_duplicate_code_that_agrees_is_not_ambiguous() {
        let mut buf = make_diff_header("p.vhd");
        let mut win = [0u8; 2048];
        put_locator_path(&mut buf, &mut win, 0, b"W2ru", ".\\p.vhd");
        put_locator_path(&mut buf, &mut win, 1, b"W2ru", ".\\p.vhd");
        let info = VhdParentInfo::parse(&buf, &TEST_BOUNDS).unwrap();
        assert_eq!(
            info.locators.preferred_locator(Some(&window(&win))),
            PreferredLocator::Found {
                slot: 0,
                demoted_from: None
            }
        );
    }

    #[test]
    fn preferred_locator_duplicate_code_that_agrees_modulo_a_terminator() {
        // One blob carries a trailing NUL code unit inside its declared
        // length and the other does not. Trimming makes them equal.
        let mut buf = make_diff_header("p.vhd");
        let mut win = [0u8; 2048];
        let n = enc_utf16(".\\p.vhd", false, &mut win[0..SLOT_STRIDE]);
        put_locator(&mut buf, 0, b"W2ru", SLOT_STRIDE as u32, n as u32, WIN_BASE);
        let m = enc_utf16(".\\p.vhd", false, &mut win[SLOT_STRIDE..2 * SLOT_STRIDE]);
        put_locator(
            &mut buf,
            1,
            b"W2ru",
            SLOT_STRIDE as u32,
            m as u32 + 2, // includes the NUL terminator
            WIN_BASE + SLOT_STRIDE as u64,
        );
        let info = VhdParentInfo::parse(&buf, &TEST_BOUNDS).unwrap();
        assert_eq!(
            info.locators.preferred_locator(Some(&window(&win))),
            PreferredLocator::Found {
                slot: 0,
                demoted_from: None
            }
        );
    }

    #[test]
    fn preferred_locator_duplicate_code_that_disagrees_is_ambiguous() {
        let mut buf = make_diff_header("p.vhd");
        let mut win = [0u8; 2048];
        put_locator_path(&mut buf, &mut win, 0, b"W2ru", ".\\p.vhd");
        put_locator_path(&mut buf, &mut win, 1, b"W2ru", ".\\other.vhd");
        let info = VhdParentInfo::parse(&buf, &TEST_BOUNDS).unwrap();
        assert_eq!(
            info.locators.preferred_locator(Some(&window(&win))),
            PreferredLocator::Ambiguous {
                first: 0,
                second: 1,
                reason: AmbiguityReason::ContentsDiffer,
            }
        );
    }

    #[test]
    fn preferred_locator_duplicate_code_without_data_is_ambiguous_unknown() {
        // "I could not check whether they agree" must not read as "they
        // agree": this is a security boundary.
        let mut buf = make_diff_header("p.vhd");
        let mut win = [0u8; 2048];
        put_locator_path(&mut buf, &mut win, 0, b"W2ru", ".\\p.vhd");
        put_locator_path(&mut buf, &mut win, 1, b"W2ru", ".\\p.vhd");
        let info = VhdParentInfo::parse(&buf, &TEST_BOUNDS).unwrap();
        assert_eq!(
            info.locators.preferred_locator(None),
            PreferredLocator::Ambiguous {
                first: 0,
                second: 1,
                reason: AmbiguityReason::ContentsUnknown,
            }
        );
        // A window too narrow to reach the second entry is the same
        // answer, not a decode failure.
        let narrow = VhdImageWindow {
            file_offset: WIN_BASE,
            bytes: &win[..SLOT_STRIDE],
        };
        assert_eq!(
            info.locators.preferred_locator(Some(&narrow)),
            PreferredLocator::Ambiguous {
                first: 0,
                second: 1,
                reason: AmbiguityReason::ContentsUnknown,
            }
        );
    }

    #[test]
    fn preferred_locator_eight_disagreeing_entries_with_a_duplicate() {
        // vhd-diff-locator-conflicting.vhd's shape: all eight slots
        // populated, mutually disagreeing, with two sharing a code and
        // each blob encoded as its own code requires.
        let mut buf = make_diff_header(".\\name-field.vhd");
        let mut win = [0u8; 2048];
        put_locator_path(&mut buf, &mut win, 0, b"W2ru", ".\\one.vhd");
        put_locator_path(&mut buf, &mut win, 1, b"W2ru", ".\\two.vhd");
        put_locator_path(&mut buf, &mut win, 2, b"W2ku", "C:\\three.vhd");
        put_locator_path(&mut buf, &mut win, 3, b"Wi2r", ".\\four.vhd");
        put_locator_path(&mut buf, &mut win, 4, b"Wi2k", "C:\\five.vhd");
        put_locator_path(&mut buf, &mut win, 5, b"MacX", "file:///six.vhd");
        put_locator_path(&mut buf, &mut win, 6, b"Mac ", "seven");
        put_locator_path(&mut buf, &mut win, 7, b"Xtra", "eight");

        let info = VhdParentInfo::parse(&buf, &TEST_BOUNDS).unwrap();
        assert!(info.locators.entries.iter().all(|e| e.defect.is_none()));
        assert_eq!(
            info.locators.preferred_locator(Some(&window(&win))),
            PreferredLocator::Ambiguous {
                first: 0,
                second: 1,
                reason: AmbiguityReason::ContentsDiffer,
            }
        );
    }

    #[test]
    fn preferred_locator_eight_disagreeing_entries_without_a_duplicate() {
        // Same table with the duplicate removed. Ambiguity means "two
        // entries sharing a code disagree", NOT "the entries disagree":
        // precedence between different codes is a fact about the format,
        // so W2ru legitimately beats six dissenting others and the answer
        // is confident. The parent unicode name naming a ninth candidate
        // is not ambiguity either, and is not checked in this phase.
        let mut buf = make_diff_header(".\\name-field.vhd");
        let mut win = [0u8; 2048];
        put_locator_path(&mut buf, &mut win, 0, b"W2ku", "C:\\one.vhd");
        put_locator_path(&mut buf, &mut win, 1, b"Wi2r", ".\\two.vhd");
        put_locator_path(&mut buf, &mut win, 2, b"Wi2k", "C:\\three.vhd");
        put_locator_path(&mut buf, &mut win, 3, b"MacX", "file:///four.vhd");
        put_locator_path(&mut buf, &mut win, 4, b"Mac ", "five");
        put_locator_path(&mut buf, &mut win, 5, b"Xtra", "six");
        put_locator_path(&mut buf, &mut win, 6, b"W2ru", ".\\seven.vhd");

        let info = VhdParentInfo::parse(&buf, &TEST_BOUNDS).unwrap();
        assert_eq!(
            info.locators.preferred_locator(Some(&window(&win))),
            PreferredLocator::Found {
                slot: 6,
                demoted_from: None
            }
        );
        let mut out = [0u8; 1024];
        let n = info.locators.entries[6]
            .decode_path(&window(&win), &mut out)
            .unwrap();
        assert_eq!(&out[..n], b".\\seven.vhd");
        // The name field disagrees with the winner and nothing complains.
        let mut name = [0u8; MAX_PARENT_NAME_UTF8];
        let m = info.decode_name(&mut name).unwrap();
        assert_eq!(&name[..m], b".\\name-field.vhd");
    }

    // -------- window bounds ---------------------------------------------

    #[test]
    fn window_slice_at_bounds() {
        let bytes = [1u8, 2, 3, 4, 5, 6, 7, 8];
        let w = VhdImageWindow {
            file_offset: 1000,
            bytes: &bytes,
        };
        assert_eq!(w.slice_at(1000, 8), Some(&bytes[..]));
        assert_eq!(w.slice_at(1004, 4), Some(&bytes[4..]));
        assert_eq!(w.slice_at(1008, 0), Some(&bytes[8..]));
        // Before the window.
        assert_eq!(w.slice_at(999, 1), None);
        // Past the end.
        assert_eq!(w.slice_at(1004, 5), None);
        assert_eq!(w.slice_at(1009, 0), None);
        // Arithmetic that would overflow or truncate.
        assert_eq!(w.slice_at(u64::MAX, 8), None);
        assert_eq!(w.slice_at(1000, u64::MAX), None);
    }

    // ====================================================================
    // Checksum tests
    // ====================================================================

    #[test]
    fn checksum_zeros() {
        let buf = [0u8; 512];
        // All zeros → sum = 0 → complement = 0xFFFFFFFF
        assert_eq!(compute_checksum(&buf, FOOTER_CHECKSUM_OFFSET), !0u32);
    }

    #[test]
    fn checksum_footer_round_trip() {
        let buf = make_footer(1024 * 1024 * 1024, DISK_TYPE_DYNAMIC, 512);
        let stored = be_u32(&buf, FOOTER_CHECKSUM_OFFSET);
        let computed = compute_checksum(&buf, FOOTER_CHECKSUM_OFFSET);
        assert_eq!(stored, computed);
    }

    #[test]
    fn checksum_dynamic_header_round_trip() {
        let buf = make_dynamic_header(1536, 512, DEFAULT_BLOCK_SIZE);
        let stored = be_u32(&buf, DYN_CHECKSUM_OFFSET);
        let computed = compute_checksum(&buf, DYN_CHECKSUM_OFFSET);
        assert_eq!(stored, computed);
    }

    // ====================================================================
    // CHS geometry tests
    // ====================================================================

    #[test]
    fn geometry_small_disk() {
        // 40 MiB disk
        let size = 40 * 1024 * 1024;
        let (cyl, heads, spt) = compute_vhd_geometry(size);
        assert!(cyl > 0);
        assert!(heads >= 4);
        assert!(spt >= 17);
        // Total addressable should cover the size
        let addressable = cyl as u64 * heads as u64 * spt as u64 * 512;
        assert!(addressable >= size || addressable >= cyl as u64 * heads as u64 * spt as u64 * 512);
    }

    #[test]
    fn geometry_1gib_disk() {
        // 1 GiB disk
        let size = 1024 * 1024 * 1024;
        let (cyl, heads, spt) = compute_vhd_geometry(size);
        assert!(cyl > 0);
        assert!(heads > 0);
        assert!(spt > 0);
    }

    #[test]
    fn geometry_large_disk() {
        // 2 TiB disk (max CHS)
        let size = 2u64 * 1024 * 1024 * 1024 * 1024;
        let (cyl, heads, spt) = compute_vhd_geometry(size);
        assert_eq!(cyl, 65535);
        assert_eq!(heads, 16);
        assert_eq!(spt, 255);
    }

    #[test]
    fn geometry_zero_disk() {
        let (_cyl, _heads, spt) = compute_vhd_geometry(0);
        // Zero size: total_sectors = 0, should still produce valid geometry
        assert_eq!(spt, 17); // Falls into small disk branch
    }

    // ====================================================================
    // build_footer / build_dynamic_header round-trip tests
    // ====================================================================

    #[test]
    fn build_footer_round_trip() {
        let size = 1024 * 1024 * 1024; // 1 GiB
        let uuid = [1u8; 16];
        let mut buf = [0u8; 512];
        build_footer(&mut buf, size, DISK_TYPE_DYNAMIC, 512, &uuid);

        let footer = VhdFooter::parse(&buf).unwrap();
        assert_eq!(footer.current_size, size);
        assert_eq!(footer.original_size, size);
        assert_eq!(footer.disk_type, DISK_TYPE_DYNAMIC);
        assert_eq!(footer.data_offset, 512);
        assert_eq!(footer.uuid, uuid);

        // Verify checksum
        let computed = compute_checksum(&buf, FOOTER_CHECKSUM_OFFSET);
        assert_eq!(footer.checksum, computed);
    }

    #[test]
    fn build_footer_creator_app_is_qem2() {
        // Do not "tidy" this to a friendlier identifier. qemu's
        // vpc_open uses the footer's CHS product as the disk size
        // unless the creator app is "win " or "qem2" (or the CHS is
        // maxed), and instar writes floor geometry that can address
        // less than current_size. Any other creator app makes every
        // qemu before 10.0 truncate instar's VHDs.
        let mut buf = [0u8; 512];
        build_footer(
            &mut buf,
            2 * 1024 * 1024,
            DISK_TYPE_DYNAMIC,
            512,
            &[0u8; 16],
        );
        assert_eq!(
            &buf[FOOTER_CREATOR_APP_OFFSET..FOOTER_CREATOR_APP_OFFSET + 4],
            b"qem2",
        );
    }

    #[test]
    fn build_footer_declares_a_size_old_readers_can_reach() {
        // The defect this guards: a footer whose CHS product is
        // smaller than current_size is only safe because "qem2"
        // tells the reader to ignore the geometry. Assert the pairing
        // holds for the sizes that exposed it -- 2 MiB floors to
        // 60/4/17 = 2088960, 8192 short of the declared 2097152.
        for size in [2 * 1024 * 1024u64, 100 * 1024 * 1024, 1024 * 1024 * 1024] {
            let mut buf = [0u8; 512];
            build_footer(&mut buf, size, DISK_TYPE_DYNAMIC, 512, &[0u8; 16]);
            let footer = VhdFooter::parse(&buf).unwrap();
            assert_eq!(footer.current_size, size);

            let (c, h, s) = footer_geometry(size);
            let chs_bytes = c as u64 * h as u64 * s as u64 * 512;
            if chs_bytes < size {
                assert_eq!(
                    &buf[FOOTER_CREATOR_APP_OFFSET..FOOTER_CREATOR_APP_OFFSET + 4],
                    b"qem2",
                    "size {size} has under-addressing CHS ({chs_bytes}) and so \
                     REQUIRES the qem2 creator app to be read correctly",
                );
            }
        }
    }

    #[test]
    fn build_dynamic_header_round_trip() {
        let mut buf = [0u8; 1024];
        build_dynamic_header(&mut buf, 1536, 512, DEFAULT_BLOCK_SIZE);

        let hdr = VhdDynamicHeader::parse(&buf).unwrap();
        assert_eq!(hdr.table_offset, 1536);
        assert_eq!(hdr.max_table_entries, 512);
        assert_eq!(hdr.block_size, DEFAULT_BLOCK_SIZE);

        // Verify checksum
        let computed = compute_checksum(&buf, DYN_CHECKSUM_OFFSET);
        assert_eq!(hdr.checksum, computed);
    }

    // ====================================================================
    // classify_vhd_bat_entry tests
    // ====================================================================

    #[test]
    fn classify_vhd_unallocated_is_hole() {
        let e = classify_vhd_bat_entry(BAT_UNALLOCATED, 0, 2 * 1024 * 1024, 512);
        assert_eq!(e.state, MapExtentState::Hole);
        assert_eq!(e.length, 2 * 1024 * 1024);
    }

    #[test]
    fn classify_vhd_allocated_is_data_with_bitmap_offset() {
        // Block starts at sector 10, bitmap is 512 bytes (1 sector),
        // so payload starts at byte 10*512 + 512 = 5632.
        let e = classify_vhd_bat_entry(10, 0, 2 * 1024 * 1024, 512);
        assert_eq!(e.state, MapExtentState::Data { file_offset: 5632 });
    }

    #[test]
    fn classify_vhd_allocated_zero_sector() {
        // BAT entry of 0 is a valid sector pointer (sector 0); payload
        // starts at block_data_offset bytes.
        let e = classify_vhd_bat_entry(0, 0, 2 * 1024 * 1024, 512);
        assert_eq!(e.state, MapExtentState::Data { file_offset: 512 });
    }

    #[test]
    fn classify_vhd_large_block_index() {
        // 2 MiB block at sector 1000.
        let e = classify_vhd_bat_entry(1000, 4 * 1024 * 1024, 2 * 1024 * 1024, 1024);
        assert_eq!(e.start, 4 * 1024 * 1024);
        assert_eq!(e.length, 2 * 1024 * 1024);
        assert_eq!(
            e.state,
            MapExtentState::Data {
                file_offset: 1000 * 512 + 1024
            }
        );
    }

    #[test]
    fn classify_vhd_max_sector_pointer_minus_one() {
        // 0xFFFFFFFE is allocated (only 0xFFFFFFFF is unallocated).
        let e = classify_vhd_bat_entry(0xFFFF_FFFE, 0, 2 * 1024 * 1024, 512);
        assert_eq!(
            e.state,
            MapExtentState::Data {
                file_offset: 0xFFFF_FFFEu64 * 512 + 512
            }
        );
    }

    #[test]
    fn classify_vhd_block_data_offset_zero() {
        // A theoretical zero-bitmap layout: payload starts exactly at
        // sector boundary.
        let e = classify_vhd_bat_entry(100, 0, 4096, 0);
        assert_eq!(
            e.state,
            MapExtentState::Data {
                file_offset: 100 * 512
            }
        );
    }

    // ====================================================================
    // chs_rounded_size tests
    // ====================================================================

    /// Verified against `qemu-img create -f vpc <size>` (virtual-size
    /// via `qemu-img info`, CHS + current_size read from the footer),
    /// qemu-img 10.0.8. The `(35651584, ...)` row is the differential-
    /// fuzz dd window from issue #382 (69632 sectors), where the old
    /// one-pass ceil approximation produced 35807232 with a footer CHS
    /// (822/5/17) that did not even match its own current_size; qemu's
    /// upward search lands on 820/5/17 = 69700 sectors. The >=1.6 GiB
    /// rows pin the removal of the non-qemu `65535*3*17` "medium-large"
    /// 255-sectors-per-track branch (qemu switches to 255 spt only at
    /// 65535*16*63 sectors). The `(53426191, ...)` row is issue #413:
    /// qemu's search lands on candidate 104465 whose geometry
    /// 877×7×17 = 104363 covers the 104349-sector request, but the
    /// FLOOR geometry of 104363 sectors is 1023×6×17 = 104346 (the
    /// candidate sits above a head-count boundary, ceil(6145/1024) = 7
    /// heads, while its product sits below one, ceil(6139/1024) = 6) —
    /// so the footer CHS must come from the search, not from
    /// re-flooring current_size. The final three rows pin the
    /// max-geometry window edges (footer CHS from the search; in the
    /// window current_size keeps the exact request while the ceiling
    /// CHS addresses slightly more).
    #[test]
    fn chs_rounded_size_matches_qemu() {
        let cases: &[(u64, u64, (u16, u8, u8))] = &[
            (512, 34816, (1, 4, 17)),
            (1000, 34816, (1, 4, 17)),
            (3000, 34816, (1, 4, 17)),
            (34816, 34816, (1, 4, 17)),
            (34817, 69632, (2, 4, 17)),
            (65536, 69632, (2, 4, 17)),
            (131072, 139264, (4, 4, 17)),
            (1048576, 1079296, (31, 4, 17)),
            (35553280, 35581952, (1022, 4, 17)),
            (35651584, 35686400, (820, 5, 17)),
            (35686400, 35686400, (820, 5, 17)),
            (53426191, 53433856, (877, 7, 17)),
            (53433856, 53433856, (877, 7, 17)),
            (1073741824, 1073995776, (2081, 16, 63)),
            (1610612736, 1610735616, (3121, 16, 63)),
            (1711249920, 1711374336, (3316, 16, 63)),
            (1711250432, 1711374336, (3316, 16, 63)),
            (2147483648, 2147991552, (4162, 16, 63)),
            (3221225472, 3221471232, (6242, 16, 63)),
            (10737418240, 10737893376, (20806, 16, 63)),
            (
                65534 * 16 * 255 * 512,
                65534 * 16 * 255 * 512,
                (65534, 16, 255),
            ),
            (
                (65534 * 16 * 255 + 1) * 512,
                (65534 * 16 * 255 + 1) * 512,
                (65535, 16, 255),
            ),
            (
                65535 * 16 * 255 * 512,
                65535 * 16 * 255 * 512,
                (65535, 16, 255),
            ),
        ];
        assert_eq!(chs_rounded_size(0), 0);
        assert_eq!(chs_rounded_geometry(0), (0, 0, 0));
        assert_eq!(footer_geometry(0), (0, 0, 0));
        for &(input, expected, chs) in cases {
            let r = chs_rounded_size(input);
            assert_eq!(
                r, expected,
                "chs_rounded_size({input}) should be {expected}"
            );
            assert_eq!(
                chs_rounded_geometry(input),
                chs,
                "search CHS for input {input}"
            );
            assert_eq!(
                footer_geometry(r),
                chs,
                "footer CHS recomputed from rounded size {r} (input {input})"
            );
        }
    }

    /// For each CHS-rounded size r, the footer geometry must address r
    /// exactly: c * h * spt * 512 == r. This holds for every input
    /// whose rounded size is a geometry product — i.e. everything
    /// below the max-geometry window (the top ~2 MiB below the
    /// 2040 GiB ceiling, where qemu keeps the exact sector-rounded
    /// request instead). Note this is the SEARCH geometry
    /// ([`footer_geometry`] / [`chs_rounded_geometry`]); the floor
    /// [`compute_vhd_geometry`] of r can address less (issue #413).
    ///
    /// Skips r == 0 (no CHS geometry for empty disks).
    #[test]
    fn chs_rounded_size_is_chs_consistent() {
        let inputs: &[u64] = &[
            512,
            1000,
            3000,
            34816,
            34817,
            65536,
            131072,
            1048576,
            1073741824,
            // Extras not in the qemu table, including the spt=255
            // branch (>= 65535*16*63 sectors) the old implementation
            // excluded:
            2_000_000,
            500_000_000,
            10_737_418_240,
            35_651_584,
            65535 * 16 * 63 * 512,
            100_000_000_000,
            // Issue #413: the fuzzer input whose rounded size is not a
            // floor-geometry fixed point.
            53_426_191,
        ];
        for &s in inputs {
            let r = chs_rounded_size(s);
            assert_ne!(
                r, 0,
                "chs_rounded_size({s}) must not be 0 for non-zero input"
            );
            let (c, h, spt) = footer_geometry(r);
            let reconstructed = c as u64 * h as u64 * spt as u64 * 512;
            assert_eq!(
                reconstructed, r,
                "geometry round-trip failed for input={s}: \
                 chs_rounded_size={r}, c={c} h={h} spt={spt}, \
                 c*h*spt*512={reconstructed}"
            );
        }
    }

    /// Issue #413 divergence pin: for a qemu-rounded size the footer
    /// CHS is the upward-search geometry, which can differ from the
    /// floor geometry of the same byte count; for a size qemu-img
    /// would never declare (not a fixed point of chs_rounded_size) the
    /// footer keeps the VHD-spec floor geometry.
    #[test]
    fn footer_geometry_search_vs_floor() {
        // 104363 sectors: search and floor geometries differ, and only
        // the search geometry addresses the whole disk.
        let rounded = 53433856u64;
        assert_eq!(footer_geometry(rounded), (877, 7, 17));
        assert_eq!(compute_vhd_geometry(rounded), (1023, 6, 17));

        // 1 GiB is not a qemu-roundable size (qemu-img would declare
        // 1073995776); verbatim-size writers keep the floor geometry.
        let gib = 1024u64 * 1024 * 1024;
        assert_ne!(chs_rounded_size(gib), gib);
        assert_eq!(footer_geometry(gib), (2080, 16, 63));
        assert_eq!(footer_geometry(gib), compute_vhd_geometry(gib));
    }

    /// build_footer must write the search geometry for qemu-rounded
    /// sizes (issue #413) and CHS (0,0,0) for a zero-size disk
    /// (empirically what qemu-img 10.0.8 writes for a count=0 dd).
    #[test]
    fn build_footer_writes_search_geometry() {
        let uuid = [0u8; 16];
        let mut buf = [0u8; 512];
        build_footer(&mut buf, 53433856, DISK_TYPE_DYNAMIC, 512, &uuid);
        assert_eq!(
            (
                u16::from_be_bytes([buf[FOOTER_GEOMETRY_OFFSET], buf[FOOTER_GEOMETRY_OFFSET + 1]]),
                buf[FOOTER_GEOMETRY_OFFSET + 2],
                buf[FOOTER_GEOMETRY_OFFSET + 3],
            ),
            (877u16, 7u8, 17u8),
            "footer CHS for 53433856 bytes must be qemu's search geometry"
        );

        let mut zbuf = [0u8; 512];
        build_footer(&mut zbuf, 0, DISK_TYPE_DYNAMIC, 512, &uuid);
        assert_eq!(
            &zbuf[FOOTER_GEOMETRY_OFFSET..FOOTER_GEOMETRY_OFFSET + 4],
            &[0u8; 4],
            "zero-size footer CHS must be (0,0,0) as qemu writes"
        );
    }

    /// The max-geometry window: requests the largest sub-ceiling
    /// geometry (65534×16×255) cannot cover round to the EXACT sector
    /// count (qemu keeps the request), and anything past the ceiling
    /// clamps to it (where qemu would refuse).
    #[test]
    fn chs_rounded_size_max_geometry_window() {
        let window_start = 65534u64 * 16 * 255; // largest sub-ceiling product
        assert_eq!(
            chs_rounded_size(window_start * 512),
            window_start * 512,
            "largest sub-ceiling product is a fixed point"
        );
        let in_window = window_start + 1;
        assert_eq!(
            chs_rounded_size(in_window * 512),
            in_window * 512,
            "window sizes keep their exact sector count"
        );
        assert_eq!(
            chs_rounded_size(in_window * 512 - 511),
            in_window * 512,
            "sub-sector window request rounds up to whole sectors"
        );
        assert_eq!(
            chs_rounded_size(VHD_MAX_SECTORS * 512),
            VHD_MAX_SECTORS * 512
        );
        assert_eq!(
            chs_rounded_size(VHD_MAX_SECTORS * 512 + 512),
            VHD_MAX_SECTORS * 512,
            "oversize requests clamp to the CHS ceiling"
        );
    }

    /// chs_rounded_size must never return a value smaller than its input
    /// (for non-zero inputs).
    #[test]
    fn chs_rounded_size_rounds_up() {
        let inputs: &[u64] = &[
            1,
            511,
            512,
            513,
            34815,
            34816,
            34817,
            69631,
            69632,
            130000,
            131072,
            131073,
            1_000_000,
            1_048_576,
            1_073_741_824,
            10_737_418_240,
        ];
        for &s in inputs {
            let r = chs_rounded_size(s);
            assert!(r >= s, "chs_rounded_size({s}) = {r} is less than the input");
        }
    }

    #[test]
    fn locator_in_an_image_shorter_than_a_footer_cannot_escape() {
        // `image_len.checked_sub(FOOTER_SIZE)` returns None when the
        // image is shorter than one footer, so the trailing-footer
        // overlap check is skipped outright. That branch is only safe
        // because of what covers for it, and the cover is worth
        // pinning: the leading footer copy spans [0, 512), which is the
        // whole of such an image, so every byte a locator could point
        // at is refused by one of the two checks that do run.
        let tiny = VhdImageBounds {
            image_len: 300,
            header_offset: 512,
        };

        // Inside the image: caught as a footer overlap, not waved
        // through by the skipped tail check.
        assert_eq!(
            locator_defect(*b"W2ru", 512, 32, 0, &tiny),
            Some(VhdLocatorDefect::OverlapsFooter)
        );
        assert_eq!(
            locator_defect(*b"W2ru", 512, 32, 260, &tiny),
            Some(VhdLocatorDefect::OverlapsFooter)
        );
        // Past the image: caught before either footer check.
        assert_eq!(
            locator_defect(*b"W2ru", 512, 32, 512, &tiny),
            Some(VhdLocatorDefect::DataOutsideImage)
        );
        // Exactly at the boundary the skip turns on: one byte more and
        // the tail check runs again, and the verdict does not change.
        let just_big_enough = VhdImageBounds {
            image_len: FOOTER_SIZE as u64,
            header_offset: 512,
        };
        assert_eq!(
            locator_defect(*b"W2ru", 512, 32, 0, &just_big_enough),
            Some(VhdLocatorDefect::OverlapsFooter)
        );
    }

    // ====================================================================
    // Differencing emitter tests
    //
    // Every assertion below reads raw bytes out of the emitted buffer.
    // Reading the fields back with VhdParentInfo::parse would share its
    // assumptions with the emitter -- a swapped endianness, or a field
    // written four bytes late, would round-trip perfectly -- so the
    // parser appears only once at the end of this section, as a
    // complement rather than as the check.
    // ====================================================================

    /// A parent unique id of sixteen distinct, non-palindromic bytes, so
    /// that a byte-swap, a 4-byte-group swap or a whole-field reversal
    /// all show up.
    const EMIT_PARENT_ID: [u8; 16] = [
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee,
        0xff,
    ];

    /// The path used by the emitter tests. Short, and with two distinct
    /// ASCII characters up front so the first four bytes of the name
    /// field pin the endianness on their own.
    const EMIT_PATH: &str = "./parent.vhd";

    /// A dynamic header with `build_dynamic_header`'s output in it and
    /// nothing else.
    fn emit_base_header() -> [u8; 1024] {
        let mut buf = [0u8; 1024];
        build_dynamic_header(&mut buf, 2048, 512, DEFAULT_BLOCK_SIZE);
        buf
    }

    /// The dynamic header checksum, worked out here rather than by
    /// calling `compute_checksum` -- the helper the emitter itself uses,
    /// which would agree with a broken emitter about a broken answer.
    /// Expressed the way the spec words it: zero the checksum field, sum
    /// every byte of the 1024-byte structure, take the one's complement.
    fn independent_dyn_checksum(buf: &[u8; 1024]) -> u32 {
        let mut zeroed = *buf;
        zeroed[DYN_CHECKSUM_OFFSET..DYN_CHECKSUM_OFFSET + 4].fill(0);
        let mut sum: u32 = 0;
        for &b in zeroed.iter() {
            sum = sum.wrapping_add(b as u32);
        }
        !sum
    }

    /// The checksum stored in a header buffer.
    fn stored_dyn_checksum(buf: &[u8; 1024]) -> u32 {
        be_u32(buf, DYN_CHECKSUM_OFFSET)
    }

    /// `n` ASCII characters as a `&str`, without allocating: the crate is
    /// `no_std` and its tests must stay that way.
    fn ascii_path(dst: &mut [u8]) -> &str {
        dst.fill(b'a');
        core::str::from_utf8(dst).unwrap()
    }

    /// `dst.len() / 4` copies of U+1F600 GRINNING FACE as a `&str`: four
    /// UTF-8 bytes and **two** UTF-16 code units each, which is how a
    /// non-BMP character spends the 256-code-unit budget twice as fast
    /// as its UTF-8 length suggests.
    fn non_bmp_path(dst: &mut [u8]) -> &str {
        for chunk in dst.chunks_exact_mut(4) {
            chunk.copy_from_slice(&[0xf0, 0x9f, 0x98, 0x80]);
        }
        core::str::from_utf8(dst).unwrap()
    }

    // -------- the parent half of the dynamic header ---------------------

    #[test]
    fn emit_parent_fields_land_at_documented_offsets() {
        let base = emit_base_header();
        let mut buf = base;
        let n =
            build_dynamic_header_parent(&mut buf, &EMIT_PARENT_ID, 0x1A2B_3C4D, EMIT_PATH).unwrap();

        // Twelve characters, all BMP: 24 bytes before the padding.
        assert_eq!(n, 24);

        // Parent unique id at +40: sixteen raw bytes, in the order given,
        // not byte-swapped and not reformatted as a UUID.
        assert_eq!(
            &buf[DYN_PARENT_UNIQUE_ID_OFFSET..DYN_PARENT_UNIQUE_ID_OFFSET + 16],
            &EMIT_PARENT_ID[..]
        );

        // Parent timestamp at +56: big-endian u32. Written out by hand so
        // the test does not depend on write_be_u32 being right either.
        assert_eq!(
            &buf[DYN_PARENT_TIMESTAMP_OFFSET..DYN_PARENT_TIMESTAMP_OFFSET + 4],
            &[0x1A, 0x2B, 0x3C, 0x4D]
        );

        // Parent unicode name at +64: UTF-16BE, so the high byte of each
        // ASCII code unit comes first. '.' is 0x2e, '/' is 0x2f.
        assert_eq!(
            &buf[DYN_PARENT_NAME_OFFSET..DYN_PARENT_NAME_OFFSET + 6],
            &[0x00, 0x2e, 0x00, 0x2f, 0x00, 0x70]
        );
        // ... and the whole 512-byte field is the encoding followed by
        // zero padding, with nothing left over from before.
        let mut expect = [0u8; DYN_PARENT_NAME_SIZE];
        assert_eq!(enc_utf16(EMIT_PATH, true, &mut expect), n);
        assert_eq!(
            &buf[DYN_PARENT_NAME_OFFSET..DYN_PARENT_NAME_OFFSET + DYN_PARENT_NAME_SIZE],
            &expect[..]
        );

        // Nothing outside the parent fields and the checksum moved. This
        // is what makes the second builder a second builder: the bytes
        // build_dynamic_header wrote are exactly as it left them.
        for i in 0..DYNAMIC_HEADER_SIZE {
            let is_parent_field = (DYN_PARENT_UNIQUE_ID_OFFSET..DYN_PARENT_UNIQUE_ID_OFFSET + 16)
                .contains(&i)
                || (DYN_PARENT_TIMESTAMP_OFFSET..DYN_PARENT_TIMESTAMP_OFFSET + 4).contains(&i)
                || (DYN_PARENT_NAME_OFFSET..DYN_PARENT_NAME_OFFSET + DYN_PARENT_NAME_SIZE)
                    .contains(&i)
                || (DYN_CHECKSUM_OFFSET..DYN_CHECKSUM_OFFSET + 4).contains(&i);
            if !is_parent_field {
                assert_eq!(
                    buf[i], base[i],
                    "byte {i} changed outside the parent fields"
                );
            }
        }
        // Including the locator table, which this builder never touches.
        assert!(buf
            [DYN_PARENT_LOCATORS_OFFSET..DYN_PARENT_LOCATORS_OFFSET + PARENT_LOCATOR_TABLE_SIZE]
            .iter()
            .all(|&b| b == 0));
    }

    #[test]
    fn emit_parent_name_is_big_endian_not_little() {
        let mut buf = emit_base_header();
        build_dynamic_header_parent(&mut buf, &EMIT_PARENT_ID, 0, EMIT_PATH).unwrap();

        let mut le = [0u8; 64];
        let n = enc_utf16(EMIT_PATH, false, &mut le);
        assert_ne!(
            &buf[DYN_PARENT_NAME_OFFSET..DYN_PARENT_NAME_OFFSET + n],
            &le[..n],
            "the parent unicode name must not be UTF-16 little endian"
        );
        // The two encodings of an all-ASCII path are a byte rotation of
        // each other, so the first byte alone decides it: BE leads with
        // the zero high byte, LE leads with the character.
        assert_eq!(buf[DYN_PARENT_NAME_OFFSET], 0x00);
        assert_eq!(le[0], b'.');
    }

    #[test]
    fn emit_name_and_locator_data_use_opposite_endiannesses() {
        // The same path encodes to two different byte strings: UTF-16
        // big endian for the header name field and little endian for the
        // locator platform data. If a later refactor unifies the two
        // encoders, this fails rather than silently writing a name no
        // Windows reader can resolve.
        let mut buf = emit_base_header();
        let name_len =
            build_dynamic_header_parent(&mut buf, &EMIT_PARENT_ID, 0, EMIT_PATH).unwrap();

        let mut data = [0u8; 64];
        let data_len = build_parent_locator_data(EMIT_PATH, &mut data).unwrap();

        assert_eq!(name_len, data_len);
        let name = &buf[DYN_PARENT_NAME_OFFSET..DYN_PARENT_NAME_OFFSET + name_len];
        assert_ne!(name, &data[..data_len]);

        // And each is the encoding it is supposed to be, checked against
        // the tests' own hand-rolled encoder.
        let mut expect_be = [0u8; 64];
        let mut expect_le = [0u8; 64];
        assert_eq!(enc_utf16(EMIT_PATH, true, &mut expect_be), name_len);
        assert_eq!(enc_utf16(EMIT_PATH, false, &mut expect_le), data_len);
        assert_eq!(name, &expect_be[..name_len]);
        assert_eq!(&data[..data_len], &expect_le[..data_len]);
    }

    #[test]
    fn emit_parent_fields_refuse_an_overlong_name_untouched() {
        // 255 UTF-16 code units is the most the emitter accepts: 510
        // bytes, leaving the last code unit of the 512-byte field zero so
        // a terminating NUL stays inside it.
        let mut fits = [0u8; 255];
        let mut buf = emit_base_header();
        let n = build_dynamic_header_parent(&mut buf, &EMIT_PARENT_ID, 0, ascii_path(&mut fits))
            .unwrap();
        assert_eq!(n, DYN_PARENT_NAME_SIZE - 2);
        // The terminator is really there, not merely assumed.
        assert_eq!(
            &buf[DYN_PARENT_NAME_OFFSET + DYN_PARENT_NAME_SIZE - 2
                ..DYN_PARENT_NAME_OFFSET + DYN_PARENT_NAME_SIZE],
            &[0u8, 0u8]
        );

        // 256 would fill all 512 bytes with no terminator -- the image
        // that trips libvhdi defect C -- so it is refused even though the
        // field could physically hold it, and the header is left exactly
        // as it was: no truncated name, which would be a path to a
        // different file.
        let mut over = [0u8; 256];
        let before = emit_base_header();
        let mut buf = before;
        assert_eq!(
            build_dynamic_header_parent(&mut buf, &EMIT_PARENT_ID, 0, ascii_path(&mut over)),
            Err(VhdBuildError::ParentNameTooLong)
        );
        assert_eq!(buf, before);
    }

    #[test]
    fn emit_parent_fields_count_non_bmp_characters_as_two_code_units() {
        // 127 non-BMP characters are 508 UTF-8 bytes and 254 code units,
        // which fits under the 255-code-unit cap. 255 is odd and non-BMP
        // characters cost two code units each, so 127 is the most that
        // can be used and one code unit of headroom is unavoidable.
        let mut fits = [0u8; 127 * 4];
        let mut buf = emit_base_header();
        let n = build_dynamic_header_parent(&mut buf, &EMIT_PARENT_ID, 0, non_bmp_path(&mut fits))
            .unwrap();
        assert_eq!(n, 254 * 2);

        // 128 of them is 512 UTF-8 bytes -- still under any byte-based
        // guess at the limit that used 768 -- but 256 code units, which
        // does not fit. A limit estimated from the UTF-8 length rather
        // than counted during encoding would get this wrong in one
        // direction or the other.
        let mut over = [0u8; 128 * 4];
        let mut buf = emit_base_header();
        assert_eq!(
            build_dynamic_header_parent(&mut buf, &EMIT_PARENT_ID, 0, non_bmp_path(&mut over)),
            Err(VhdBuildError::ParentNameTooLong)
        );
    }

    #[test]
    fn emit_parent_fields_refuse_a_short_buffer() {
        let mut buf = [0u8; DYNAMIC_HEADER_SIZE - 1];
        assert_eq!(
            build_dynamic_header_parent(&mut buf, &EMIT_PARENT_ID, 0, EMIT_PATH),
            Err(VhdBuildError::BufferTooSmall)
        );
        assert!(buf.iter().all(|&b| b == 0));
    }

    // -------- one locator entry -----------------------------------------

    #[test]
    fn emit_locator_entry_lands_at_documented_offsets() {
        let mut buf = emit_base_header();
        // Slot 2 (zero-based), so a builder that ignored `slot` or that
        // multiplied by the wrong stride writes somewhere visible.
        build_parent_locator_entry(&mut buf, 2, b"W2ru", 512, 24, 0x0000_0102_0304_0506).unwrap();

        let off = DYN_PARENT_LOCATORS_OFFSET + 2 * PARENT_LOCATOR_ENTRY_SIZE;
        assert_eq!(off, 576 + 48);
        assert_eq!(
            &buf[off..off + PARENT_LOCATOR_ENTRY_SIZE],
            &[
                // Platform code at +0: 'W' '2' 'r' 'u' in file order, NOT
                // byte-swapped. A u32 written big-endian from 0x57327275
                // would give these same four bytes; one written
                // little-endian would give 75 72 32 57.
                0x57, 0x32, 0x72, 0x75, //
                // platform_data_space at +4: 512, big-endian. A byte
                // count -- see emit_locator_data_space_is_bytes.
                0x00, 0x00, 0x02, 0x00, //
                // platform_data_length at +8: 24, big-endian.
                0x00, 0x00, 0x00, 0x18, //
                // reserved at +12: zero.
                0x00, 0x00, 0x00, 0x00, //
                // platform_data_offset at +16: an absolute file offset,
                // big-endian u64.
                0x00, 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06,
            ]
        );

        // Every other slot is untouched.
        for slot in 0..PARENT_LOCATOR_COUNT {
            if slot == 2 {
                continue;
            }
            let o = DYN_PARENT_LOCATORS_OFFSET + slot * PARENT_LOCATOR_ENTRY_SIZE;
            assert!(
                buf[o..o + PARENT_LOCATOR_ENTRY_SIZE]
                    .iter()
                    .all(|&b| b == 0),
                "slot {slot} was written"
            );
        }
        // And so is the parent name field, 512 bytes earlier.
        assert!(
            buf[DYN_PARENT_NAME_OFFSET..DYN_PARENT_NAME_OFFSET + DYN_PARENT_NAME_SIZE]
                .iter()
                .all(|&b| b == 0)
        );
    }

    #[test]
    fn emit_locator_data_space_is_bytes_not_sectors() {
        // SPEC(VHD)'s wording implies a count of 512-byte sectors and is
        // wrong; two measured Hyper-V images show the field is a byte
        // count. A one-sector region is 512 here, and writing 1 is the
        // single most plausible wrong value in the emitter -- it
        // round-trips through nothing else that would catch it.
        let mut buf = emit_base_header();
        build_parent_locator_entry(&mut buf, 0, b"W2ru", 512, 24, 2048).unwrap();

        let off = DYN_PARENT_LOCATORS_OFFSET + LOC_DATA_SPACE_OFFSET;
        assert_eq!(&buf[off..off + 4], &[0x00, 0x00, 0x02, 0x00]);
        assert_ne!(&buf[off..off + 4], &[0x00, 0x00, 0x00, 0x01]);
    }

    #[test]
    fn emit_locator_entry_refuses_bad_arguments() {
        let base = emit_base_header();

        // A slot past the end of the eight-entry table.
        let mut buf = base;
        assert_eq!(
            build_parent_locator_entry(&mut buf, PARENT_LOCATOR_COUNT, b"W2ru", 512, 24, 2048),
            Err(VhdBuildError::LocatorSlotOutOfRange)
        );
        assert_eq!(buf, base);

        // Data longer than the space reserved for it: the one
        // locator_defect rule that is decidable without image bounds.
        let mut buf = base;
        assert_eq!(
            build_parent_locator_entry(&mut buf, 0, b"W2ru", 512, 513, 2048),
            Err(VhdBuildError::LocatorLengthExceedsSpace)
        );
        assert_eq!(buf, base);

        // A buffer too short to be a dynamic header.
        let mut short = [0u8; DYNAMIC_HEADER_SIZE - 1];
        assert_eq!(
            build_parent_locator_entry(&mut short, 0, b"W2ru", 512, 24, 2048),
            Err(VhdBuildError::BufferTooSmall)
        );
        assert!(short.iter().all(|&b| b == 0));
    }

    // -------- locator platform data -------------------------------------

    #[test]
    fn emit_locator_data_is_little_endian_with_no_terminator() {
        // 0xAA fill, so anything the encoder does not write is visible:
        // the platform data carries no NUL terminator (its length comes
        // from platform_data_length) and this helper does not pad.
        let mut dst = [0xAAu8; 64];
        let n = build_parent_locator_data(EMIT_PATH, &mut dst).unwrap();
        assert_eq!(n, EMIT_PATH.len() * 2);

        // UTF-16LE: the character byte first, then the zero high byte.
        assert_eq!(&dst[..6], &[0x2e, 0x00, 0x2f, 0x00, 0x70, 0x00]);
        // The last code unit is the final 'd', and nothing follows it.
        assert_eq!(&dst[n - 2..n], &[b'd', 0x00]);
        assert!(dst[n..].iter().all(|&b| b == 0xAA));
    }

    #[test]
    fn emit_refuses_an_empty_parent_name_everywhere() {
        // Found in review. An empty name encodes to zero bytes, so the
        // locator describing it carries platform_data_length == 0, which
        // this crate's own parser calls EmptyData. The invariant worth
        // holding is that the builder never emits an entry its parser
        // rejects -- so all three entry points refuse, not just the one
        // a caller happens to use first.
        let mut buf = emit_base_header();
        let before = buf;
        assert_eq!(
            build_dynamic_header_parent(&mut buf, &EMIT_PARENT_ID, 0, ""),
            Err(VhdBuildError::ParentNameEmpty)
        );
        assert_eq!(buf, before, "a refusal must leave the header untouched");

        let mut dst = [0u8; 512];
        assert_eq!(
            build_parent_locator_data("", &mut dst),
            Err(VhdBuildError::ParentNameEmpty)
        );

        // And the entry builder refuses a zero length directly, so a
        // caller that computed one some other way cannot get past it.
        let mut buf = emit_base_header();
        assert_eq!(
            build_parent_locator_entry(&mut buf, 0, b"W2ru", 512, 0, 1536),
            Err(VhdBuildError::ParentNameEmpty)
        );
    }

    #[test]
    fn emit_locator_data_refuses_a_short_buffer_and_zeroes_it() {
        // One byte too small for the encoding.
        let mut dst = [0xAAu8; EMIT_PATH.len() * 2 - 1];
        assert_eq!(
            build_parent_locator_data(EMIT_PATH, &mut dst),
            Err(VhdBuildError::BufferTooSmall)
        );
        // Not a partially encoded path: that would name a different file
        // if the caller wrote it out anyway.
        assert!(dst.iter().all(|&b| b == 0));

        // Exactly big enough still succeeds.
        let mut exact = [0u8; EMIT_PATH.len() * 2];
        assert_eq!(
            build_parent_locator_data(EMIT_PATH, &mut exact),
            Ok(EMIT_PATH.len() * 2)
        );
    }

    // -------- the checksum ----------------------------------------------

    #[test]
    fn emit_parent_fields_recompute_the_header_checksum() {
        let base = emit_base_header();
        let mut buf = base;
        build_dynamic_header_parent(&mut buf, &EMIT_PARENT_ID, 0x1A2B_3C4D, EMIT_PATH).unwrap();

        // Valid, by a computation that does not call compute_checksum.
        assert_eq!(stored_dyn_checksum(&buf), independent_dyn_checksum(&buf));
        // And actually recomputed: the parent bytes changed the sum, so a
        // checksum left over from build_dynamic_header would differ.
        assert_ne!(stored_dyn_checksum(&buf), stored_dyn_checksum(&base));
    }

    #[test]
    fn emit_locator_entry_recomputes_the_header_checksum() {
        let base = emit_base_header();
        let mut buf = base;
        build_parent_locator_entry(&mut buf, 0, b"W2ru", 512, 24, 2048).unwrap();

        assert_eq!(stored_dyn_checksum(&buf), independent_dyn_checksum(&buf));
        assert_ne!(stored_dyn_checksum(&buf), stored_dyn_checksum(&base));
    }

    #[test]
    fn emit_header_checksum_is_valid_in_either_call_order() {
        // Both builders leave the header checksum-correct, so a caller
        // cannot produce a stale checksum by writing the locator entry
        // after the parent fields, or the other way round. A header with
        // a stale checksum reads back perfectly through instar --
        // VhdDynamicHeader::parse checks the cxsparse cookie and not the
        // checksum -- and is rejected only by Hyper-V.
        let mut first = emit_base_header();
        build_dynamic_header_parent(&mut first, &EMIT_PARENT_ID, 7, EMIT_PATH).unwrap();
        build_parent_locator_entry(&mut first, 0, b"W2ru", 512, 24, 2048).unwrap();

        let mut second = emit_base_header();
        build_parent_locator_entry(&mut second, 0, b"W2ru", 512, 24, 2048).unwrap();
        build_dynamic_header_parent(&mut second, &EMIT_PARENT_ID, 7, EMIT_PATH).unwrap();

        assert_eq!(first, second);
        assert_eq!(
            stored_dyn_checksum(&first),
            independent_dyn_checksum(&first)
        );
    }

    // -------- complement: what the parser makes of it --------------------

    #[test]
    fn emit_parent_header_reads_back_through_the_parser() {
        // Not the primary check -- the parser shares its offsets with the
        // emitter -- but it does exercise locator_defect's placement
        // rules, which the raw-byte assertions cannot. TEST_BOUNDS is an
        // 8192-byte image with its header at 512 and free space at 2048.
        let mut buf = emit_base_header();
        build_dynamic_header_parent(&mut buf, &EMIT_PARENT_ID, 0x1A2B_3C4D, EMIT_PATH).unwrap();

        let mut win = [0u8; 2048];
        let len = build_parent_locator_data(EMIT_PATH, &mut win[..512]).unwrap();
        build_parent_locator_entry(&mut buf, 0, b"W2ru", 512, len as u32, WIN_BASE).unwrap();

        let info = VhdParentInfo::parse(&buf, &TEST_BOUNDS).unwrap();
        assert_eq!(info.unique_id, EMIT_PARENT_ID);
        assert_eq!(info.timestamp, 0x1A2B_3C4D);

        let mut name = [0u8; MAX_PARENT_NAME_UTF8];
        let n = info.decode_name(&mut name).unwrap();
        assert_eq!(&name[..n], EMIT_PATH.as_bytes());

        let entry = &info.locators.entries[0];
        assert_eq!(entry.defect, None);
        assert_eq!(entry.platform(), VhdPlatform::W2ru);
        assert_eq!(entry.platform_data_space, 512);
        assert_eq!(entry.platform_data_length, len as u32);
        assert_eq!(entry.reserved, 0);
        assert_eq!(entry.platform_data_offset, WIN_BASE);

        let mut path = [0u8; 64];
        let n = entry.decode_path(&window(&win), &mut path).unwrap();
        assert_eq!(&path[..n], EMIT_PATH.as_bytes());
    }

    // ====================================================================
    // Differencing sector-bitmap ownership
    //
    // These cover the pure halves of the bitmap reader: the bit test and
    // the run coalescer. `differencing_block_lookup` and
    // `read_sector_bitmap_run` need a call table to reach a device, and
    // this crate's tests mock none; the chain-walking tests in the qcow2
    // crate drive those two through its mock call table.
    // ====================================================================

    /// Coalesce a run over an in-memory bitmap, also reporting how many
    /// bitmap bytes were fetched.
    fn run_over(
        bitmap: &[u8],
        first_sector: u32,
        sector_count: u32,
        sectors_per_block: u32,
    ) -> (Option<SectorOwnershipRun>, usize) {
        let mut fetches = 0usize;
        let run = coalesce_ownership_run(
            first_sector,
            sector_count,
            sectors_per_block,
            bitmap.len() as u32,
            |byte_index| {
                fetches += 1;
                bitmap.get(byte_index as usize).copied()
            },
        );
        (run, fetches)
    }

    /// A `VhdState` with no device behind it, for the arithmetic-only
    /// accessors. The cache pointers are never dereferenced because no
    /// I/O is performed.
    fn arithmetic_only_state(block_size: u32) -> VhdState {
        VhdState {
            device_idx: 0,
            disk_type: DISK_TYPE_DIFFERENCING,
            block_size,
            block_data_offset: 512,
            max_table_entries: 4,
            table_offset: 1536,
            // The layout every VHD writer uses: footer copy at 0,
            // dynamic header at 512, BAT at 1536.
            header_offset: 512,
            locator_regions: [None; PARENT_LOCATOR_COUNT],
            virtual_size: 4 * block_size as u64,
            block_table_malformed: false,
            bat_cached_sector: u64::MAX,
            bat_cache_buf: core::ptr::null_mut(),
            data_cached_sector: u64::MAX,
            data_cache_buf: core::ptr::null_mut(),
        }
    }

    #[test]
    fn a_block_on_the_images_own_metadata_overlaps_a_declared_region() {
        // The layout: footer copy [0, 512), dynamic header [512, 1536),
        // BAT [1536, 1552) for four entries. A block is its 512-byte
        // bitmap plus its payload.
        let state = arithmetic_only_state(4096);

        // BAT entry 0 -- the shape issue #662 names. The bitmap lands on
        // the footer copy and the payload on the dynamic header.
        assert!(state.block_overlaps_a_declared_region(0, 512 + 4096));
        // A block whose bitmap starts inside the dynamic header, and one
        // that starts on the BAT.
        assert!(state.block_overlaps_a_declared_region(512, 512 + 4096));
        assert!(state.block_overlaps_a_declared_region(1536, 512 + 4096));
        // A block below the BAT whose payload runs up into it.
        assert!(state.block_overlaps_a_declared_region(1024, 512 + 4096));

        // The footer copy has to be a region in its own right. With
        // the usual layout any block that reaches it also reaches the
        // dynamic header, so the case that needs it is a header the
        // footer puts far away: then a block at offset 0 overlaps the
        // footer copy and nothing else.
        let mut distant = arithmetic_only_state(4096);
        distant.header_offset = 0x10_0000;
        distant.table_offset = 0x10_1000;
        assert!(
            distant.block_overlaps_a_declared_region(0, 512 + 4096),
            "a block on the footer copy must be refused even when the \
             dynamic header and the BAT are elsewhere"
        );
        assert!(distant.block_overlaps_a_declared_region(0x10_0000, 512 + 4096));
        assert!(distant.block_overlaps_a_declared_region(0x10_1000, 512 + 4096));
        assert!(!distant.block_overlaps_a_declared_region(4 * 512, 512 + 4096));

        // The first placement clear of all three: sector 4, which is
        // where every writer in this tree puts the first block.
        assert!(!state.block_overlaps_a_declared_region(4 * 512, 512 + 4096));
        // Abutting the BAT's last byte is not overlapping it.
        assert!(!state.block_overlaps_a_declared_region(1552, 512 + 4096));
    }

    #[test]
    fn a_block_on_a_parent_locator_overlaps_a_declared_region() {
        // A block clear of the footer copy, the dynamic header and the
        // BAT, so a locator is the only region it can touch (#910).
        // The guard never reads `disk_type`; only parse gates regions.
        let mut state = arithmetic_only_state(4096);
        let (start, len) = (0x10_0000, 512 + 4096);
        assert!(!state.block_overlaps_a_declared_region(start, len));

        // A locator in the last slot, under the block's last byte.
        state.locator_regions[PARENT_LOCATOR_COUNT - 1] =
            Some((start + len - 1, start + len + 511));
        assert!(state.block_overlaps_a_declared_region(start, len));

        // Abutting the block's end is not overlapping it.
        state.locator_regions[PARENT_LOCATOR_COUNT - 1] = Some((start + len, start + len + 512));
        assert!(!state.block_overlaps_a_declared_region(start, len));
    }

    #[test]
    fn only_a_sound_populated_locator_declares_a_region() {
        let mut header = [0u8; DYNAMIC_HEADER_SIZE];
        build_parent_locator_entry(&mut header, 0, b"W2ru", 512, 24, WIN_BASE).unwrap();
        let mut table = VhdParentLocatorTable::parse(
            &header[DYN_PARENT_LOCATORS_OFFSET
                ..DYN_PARENT_LOCATORS_OFFSET + PARENT_LOCATOR_TABLE_SIZE],
            &TEST_BOUNDS,
        )
        .unwrap();
        // A defective entry is never read as a locator, so it guards
        // nothing; one whose space runs past `u64::MAX` covers
        // everything from its offset up.
        table.entries[1] = VhdParentLocator {
            defect: Some(VhdLocatorDefect::LengthExceedsSpace),
            ..table.entries[0]
        };
        table.entries[2] = VhdParentLocator {
            platform_data_offset: u64::MAX - 10,
            ..table.entries[0]
        };

        let regions = declared_locator_regions(&table);

        // The region is the entry's space, not its 24-byte length.
        assert_eq!(regions[0], Some((WIN_BASE, WIN_BASE + 512)));
        assert_eq!(regions[1], None);
        assert_eq!(regions[2], Some((u64::MAX - 10, u64::MAX)));
        assert!(regions[3..].iter().all(Option::is_none), "unused slots");
    }

    #[test]
    fn a_fixed_vhd_declares_no_regions_to_overlap() {
        // A fixed VHD has no footer copy at offset 0, no dynamic header
        // and no BAT: its data starts at byte 0 and the guard must not
        // refuse it.
        let mut state = arithmetic_only_state(4096);
        state.disk_type = DISK_TYPE_FIXED;
        assert!(!state.block_overlaps_a_declared_region(0, 512 + 4096));
    }

    #[test]
    fn placement_arithmetic_that_overflows_counts_as_overlap() {
        // Every input here is read out of the image. An end that cannot
        // be computed is not one that can be proved clear of a region,
        // so it is refused rather than waved through.
        let mut state = arithmetic_only_state(4096);
        assert!(state.block_overlaps_a_declared_region(u64::MAX - 8, 512));
        state.header_offset = u64::MAX;
        assert!(state.block_overlaps_a_declared_region(4 * 512, 512 + 4096));
        state.header_offset = 512;
        state.table_offset = u64::MAX;
        assert!(state.block_overlaps_a_declared_region(4 * 512, 512 + 4096));
    }

    #[test]
    fn sector_bitmap_is_most_significant_bit_first() {
        for sector in 0..8u32 {
            assert_eq!(sector_bit_is_child_owned(0x80, sector), sector == 0);
            assert_eq!(sector_bit_is_child_owned(0x01, sector), sector == 7);
        }
        // 0x0F describes the block's sectors 4..8, not 0..4.
        for sector in 0..8u32 {
            assert_eq!(sector_bit_is_child_owned(0x0F, sector), sector >= 4);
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
        // The byte is the caller's choice; the helper only picks the bit
        // within it, so sector 8 tests the same bit as sector 0.
        assert!(sector_bit_is_child_owned(0x80, 8));
        assert!(sector_bit_is_child_owned(0x80, 4096));
        assert!(!sector_bit_is_child_owned(0x80, 9));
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
        // One fetch per bitmap byte the run touches, not one per sector.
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
        bitmap[0] = 0xF0;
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
        bitmap[0] = 0xF0;
        bitmap[2] = 0xFF;
        // Sectors 4..8 are the parent's (low nibble of byte 0) and so is
        // all of byte 1, so the run is 12 sectors long and ends where
        // byte 2 hands ownership back to the child.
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
    fn ownership_run_may_start_part_way_through_a_byte() {
        let mut bitmap = [0x00u8; 512];
        bitmap[0] = 0x1F;
        bitmap[1] = 0xFF;
        // Sectors 3..8 are the child's, and byte 1 continues the run for
        // eight more.
        let (run, _) = run_over(&bitmap, 3, 128, 4096);
        assert_eq!(
            run,
            Some(SectorOwnershipRun {
                child_owned: true,
                sectors: 13,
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
    fn ownership_run_is_clamped_to_the_blocks_own_sectors() {
        let bitmap = [0xFFu8; 512];
        // A chunk can be larger than a block; the run must stop at the
        // block's last sector rather than describing the next block's.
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
    fn ownership_run_refuses_a_request_outside_the_block() {
        let bitmap = [0xFFu8; 512];
        assert_eq!(run_over(&bitmap, 4, 1, 4).0, None);
        assert_eq!(run_over(&bitmap, 0, 0, 4).0, None);
        assert_eq!(run_over(&bitmap, 0, 1, 0).0, None);
    }

    #[test]
    fn ownership_run_refuses_a_block_without_a_bitmap() {
        assert_eq!(run_over(&[], 0, 1, 4096).0, None);
    }

    #[test]
    fn ownership_run_refuses_to_read_past_a_short_bitmap() {
        // A one-byte bitmap describes only the block's first eight
        // sectors. Asking about a later sector is refused rather than
        // answered from the payload that follows the bitmap.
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
    fn sectors_per_block_counts_512_byte_sectors() {
        // Bitmap bits count 512-byte sectors whatever the device's
        // sector size is, so these do not vary with it.
        assert_eq!(
            arithmetic_only_state(2 * 1024 * 1024).sectors_per_block(),
            4096
        );
        assert_eq!(arithmetic_only_state(512 * 1024).sectors_per_block(), 1024);
        assert_eq!(arithmetic_only_state(65536).sectors_per_block(), 128);
        assert_eq!(arithmetic_only_state(512).sectors_per_block(), 1);
        // A crafted block smaller than a sector describes no sector, and
        // the coalescer refuses such a block rather than dividing by it.
        assert_eq!(arithmetic_only_state(256).sectors_per_block(), 0);
        assert_eq!(run_over(&[0xFFu8; 512], 0, 1, 0).0, None);
    }
}
