//! Shared QCOW2 format parsing for bare-metal guest operations.
//!
//! This crate provides the canonical implementation of QCOW2 header parsing,
//! L1/L2 cluster lookup, refcount table reading, and compressed cluster
//! decompression. All guest operations (info, check, compare, convert)
//! depend on this crate rather than maintaining their own copies.
//!
//! All code is `no_std` compatible for bare-metal KVM guest execution.

#![no_std]
// Guest crate I/O uses function pointers (no closures/trait objects in
// no_std), so cached-read helpers inherently need many parameters.
#![allow(clippy::too_many_arguments)]

#[cfg(feature = "decompress-zstd")]
extern crate alloc;

pub mod bitmap;

#[cfg(feature = "create")]
pub mod create;

#[cfg(any(
    feature = "decompress",
    feature = "decompress-zstd",
    feature = "vmdk-decompress"
))]
use shared::COMPRESSED_BUF_SIZE;
use shared::{
    be_u32, be_u64, l1_cache_addr, l2_cache_addr, AllocationSummary, BackingFormat, CallTable,
    ChainConfig, ChainExtent, ImageFormat, MapExtent, MapExtentCoalescer, MapExtentState,
    MAX_CHAIN_DEVICES, MAX_CLUSTER_SIZE, MAX_SECTOR_SIZE,
};
#[cfg(feature = "vhd-input")]
use vhd::{BlockLookup, VhdState};
#[cfg(feature = "vhdx-input")]
use vhdx::{VhdxBlockLookup, VhdxState};
#[cfg(feature = "vmdk-input")]
use vmdk::{GrainLookup, VmdkState};

// Re-export the DMG scratch-layout constants so the chain-discovery
// consumers (convert / compare / bench / rebase) can reserve the
// per-device DMG scratch in their own memory maps without depending on
// the `dmg` crate directly. See `init_chain_states` for how the region is
// carved.
#[cfg(feature = "dmg-input")]
pub use dmg::{DmgRefusal, DmgState, DMG_REQUIRED_SCRATCH, DMG_TABLE_REGION};

// ============================================================================
// QCOW2 Header Constants
// ============================================================================

// Header field offsets (all values are big-endian in the on-disk format)
pub const VERSION_OFFSET: usize = 4;
pub const BACKING_FILE_OFFSET_OFFSET: usize = 8;
pub const BACKING_FILE_SIZE_OFFSET: usize = 16;
pub const CLUSTER_BITS_OFFSET: usize = 20;
pub const SIZE_OFFSET: usize = 24;
pub const CRYPT_METHOD_OFFSET: usize = 32;
pub const L1_SIZE_OFFSET: usize = 36;
pub const L1_TABLE_OFFSET_OFFSET: usize = 40;
pub const REFCOUNT_TABLE_OFFSET_OFFSET: usize = 48;
pub const REFCOUNT_TABLE_CLUSTERS_OFFSET: usize = 56;
pub const INCOMPATIBLE_FEATURES_OFFSET: usize = 72;
pub const COMPATIBLE_FEATURES_OFFSET: usize = 80;
pub const REFCOUNT_ORDER_OFFSET: usize = 96;
pub const HEADER_LENGTH_OFFSET: usize = 100;
pub const COMPRESSION_TYPE_OFFSET: usize = 104;

// Header extension type IDs
pub const EXT_BACKING_FORMAT: u32 = 0xE2792ACA;
pub const EXT_EXTERNAL_DATA_FILE: u32 = 0x44415441; // "DATA"
pub const EXT_ENCRYPT_HEADER: u32 = 0x0537BE77; // Full disk encryption header pointer (crypt_method=2)
/// Persistent dirty bitmaps header extension (24-byte body).
/// Parsed by [`bitmap::parse_bitmaps_extension`].
pub const EXT_BITMAPS: u32 = 0x23852875;
pub const EXT_END: u32 = 0x00000000;
/// Start of header extensions in v2 (fixed 72-byte header)
pub const V2_HEADER_EXTENSION_OFFSET: usize = 72;

// Incompatible feature bits
pub const INCOMPAT_DIRTY: u64 = 1 << 0;
pub const INCOMPAT_CORRUPT: u64 = 1 << 1;
pub const INCOMPAT_EXTERNAL_DATA: u64 = 1 << 2;
pub const INCOMPAT_COMPRESSION: u64 = 1 << 3;
pub const INCOMPAT_EXTENDED_L2: u64 = 1 << 4;

// Compatible feature bits
pub const COMPAT_LAZY_REFCOUNTS: u64 = 1 << 0;

/// Bitmask of incompatible features that this implementation supports.
///
/// Operations should reject images with unsupported incompatible features
/// (per the QCOW2 spec, unknown incompatible bits MUST cause rejection).
///
/// - Bit 0 (dirty): handled (informational, data still readable)
/// - Bit 1 (corrupt): handled (informational, data still readable)
/// - Bit 2 (external_data): supported (data in separate device via
///   ChainDeviceInfo.data_device_idx; VMM validates and opens the
///   data file as a separate virtio-block device)
/// - Bit 3 (compression): conditionally supported (see below)
/// - Bit 4 (extended_l2): supported (16-byte L2 entries; each
///   subcluster is decided by `subcluster_type()` and
///   `subcluster_range()`, which follow qemu's classification, and an
///   entry qemu calls invalid is refused)
///
/// When the `decompress-zstd` feature is enabled, bit 3 is included
/// because ZSTD decompression is available. Otherwise only zlib
/// (compression_type=0) works, and bit 3 is not needed since zlib
/// images don't set it.
#[cfg(not(feature = "decompress-zstd"))]
pub const SUPPORTED_INCOMPAT_FEATURES: u64 =
    INCOMPAT_DIRTY | INCOMPAT_CORRUPT | INCOMPAT_EXTERNAL_DATA | INCOMPAT_EXTENDED_L2;

#[cfg(feature = "decompress-zstd")]
pub const SUPPORTED_INCOMPAT_FEATURES: u64 = INCOMPAT_DIRTY
    | INCOMPAT_CORRUPT
    | INCOMPAT_EXTERNAL_DATA
    | INCOMPAT_COMPRESSION
    | INCOMPAT_EXTENDED_L2;

// L1/L2 entry masks and flags
/// Bit 0 set on a standard (non-extended) L2 entry marks the cluster
/// as reading all zeroes, per the qcow2 spec's standard cluster
/// descriptor ("Bit 0: If set, the cluster reads as all zeros. The
/// host cluster offset ... may be used to describe a preallocated
/// zero cluster"). This holds regardless of the host-offset field:
/// `host_offset == 0` is `QCOW2_CLUSTER_ZERO_PLAIN`, `host_offset !=
/// 0` is `QCOW2_CLUSTER_ZERO_ALLOC`; both read as zeros. Only defined
/// for standard L2 entries — extended-L2 zero status lives in the
/// per-subcluster zero bitmap, not this bit.
pub const QCOW_OFLAG_ZERO: u64 = 1;
/// Bit 62 set indicates a compressed cluster in an L2 entry
pub const OFLAG_COMPRESSED: u64 = 1 << 62;
/// Bit 63 set indicates the cluster (L2 table for an L1 entry, or
/// data cluster for an L2 entry) has refcount == 1, so writes can
/// modify it in place rather than copy-on-write. Set by the
/// preallocation modes (`metadata` / `falloc` / `full`) during
/// create — every preallocated cluster starts with refcount=1.
pub const OFLAG_COPIED: u64 = 1 << 63;
/// Mask for extracting offset from L1/L2 entries (bits 9-55)
pub const L1_OFFSET_MASK: u64 = 0x00fffffffffffe00;
/// Mask for extracting offset from L2 entries (bits 9-55)
pub const L2_OFFSET_MASK: u64 = 0x00fffffffffffe00;

// ============================================================================
// QCOW2 construction constants (for writing new images)
// ============================================================================

/// QCOW2 magic number (big-endian on disk: 0x51 0x46 0x49 0xfb)
pub const QCOW2_MAGIC: u32 = 0x514649fb;
/// QCOW2 version 2 (`compat=0.10`)
pub const QCOW2_VERSION_2: u32 = 2;
/// QCOW2 version 3
pub const QCOW2_VERSION_3: u32 = 3;
/// V3 header length in bytes
pub const QCOW2_HEADER_LENGTH_V3: u32 = 104;
/// Default refcount order (4 = 16-bit refcounts)
pub const QCOW2_DEFAULT_REFCOUNT_ORDER: u32 = 4;

/// Maximum sane `l1_size` (in u64 entries). Matches qemu's
/// `QCOW_MAX_L1_SIZE = 32 MiB` (= 4 Mi × 8 bytes/entry). Any
/// header reporting more is either corrupt or hostile; reject
/// it in `QcowHeader::parse` so downstream `scan_allocation`
/// loops are bounded by construction.
pub const QCOW2_MAX_L1_SIZE_ENTRIES: u32 = 4 * 1024 * 1024;

/// Offset of nb_snapshots field in the header
pub const NB_SNAPSHOTS_OFFSET: usize = 60;
/// Offset of snapshots_offset field in the header
pub const SNAPSHOTS_OFFSET_OFFSET: usize = 64;
/// Offset of autoclear_features field in the v3 header
pub const AUTOCLEAR_FEATURES_OFFSET: usize = 88;

// ============================================================================
// Compression support (writing compressed QCOW2 clusters)
// ============================================================================

/// Encode a compressed L2 entry for a compressed cluster.
///
/// The entry encodes the byte offset and the number of 512-byte
/// sectors occupied by the compressed data, using the QCOW2
/// compressed cluster format:
///   - Bit 62: OFLAG_COMPRESSED
///   - Bits (62-(cluster_bits-8)) to 61: nb_sectors - 1
///   - Bits 0 to (62-(cluster_bits-8)-1): host byte offset
pub fn encode_compressed_l2_entry(
    host_offset: u64,
    compressed_bytes: u64,
    cluster_bits: u32,
) -> u64 {
    let csize_shift = 62 - (cluster_bits as u64 - 8);
    let offset_mask = (1u64 << csize_shift) - 1;
    let nb_sectors = compressed_bytes.div_ceil(512);
    OFLAG_COMPRESSED | ((nb_sectors - 1) << csize_shift) | (host_offset & offset_mask)
}

/// Size in bytes of the compressor state (CompressorOxide).
///
/// Callers must provide at least this many bytes of scratch memory
/// to [`compress_cluster_zlib`]. The compressor is too large for the
/// guest stack (~200KB), so it must be placed in scratch memory.
#[cfg(feature = "compress")]
pub const COMPRESSOR_STATE_SIZE: usize = {
    // CompressorOxide contains large hash tables and buffers.
    // We compute the size at compile time.
    core::mem::size_of::<miniz_oxide::deflate::core::CompressorOxide>()
};

/// Compress a cluster using zlib (deflate with zlib header).
///
/// Compresses `input_len` bytes from `input` into `output`, which
/// must have capacity for at least `output_capacity` bytes.
///
/// `compressor_mem` must point to at least [`COMPRESSOR_STATE_SIZE`]
/// bytes of writable memory (scratch memory, NOT the stack).
///
/// Returns the number of compressed bytes produced, or 0 on failure
/// or if the compressed output would not be smaller than the input.
///
/// # Safety
///
/// `input` must point to at least `input_len` readable bytes.
/// `output` must point to at least `output_capacity` writable bytes.
/// `compressor_mem` must point to at least `COMPRESSOR_STATE_SIZE`
/// writable bytes aligned to 8.
#[cfg(feature = "compress")]
pub unsafe fn compress_cluster_zlib(
    compressor_mem: *mut u8,
    input: *const u8,
    input_len: usize,
    output: *mut u8,
    output_capacity: usize,
) -> usize {
    use miniz_oxide::deflate::core::{
        compress, create_comp_flags_from_zip_params, CompressorOxide, TDEFLFlush, TDEFLStatus,
    };

    let in_slice = core::slice::from_raw_parts(input, input_len);
    let out_slice = core::slice::from_raw_parts_mut(output, output_capacity);

    // Compression level 6 (default, same as qemu-img), raw deflate.
    // QCOW2 compression type 0 ("zlib") is actually raw deflate
    // without a zlib wrapper header. qemu uses inflateInit2(-12)
    // for decompression, so we must NOT write the zlib header.
    // window_bits <= 0 omits the header.
    let flags = create_comp_flags_from_zip_params(6, -15, 0);

    // Initialize CompressorOxide at the provided scratch address.
    // This avoids placing it on the stack (it's ~200KB, guest
    // stack is only 64KB). With LTO the compiler should construct
    // directly at the target address via return-value optimization.
    let compressor = compressor_mem as *mut CompressorOxide;
    core::ptr::write(compressor, CompressorOxide::new(flags));

    let (status, _in_consumed, out_produced) =
        compress(&mut *compressor, in_slice, out_slice, TDEFLFlush::Finish);

    if status != TDEFLStatus::Done {
        return 0;
    }

    // Don't use compressed form if it's not smaller
    if out_produced >= input_len {
        return 0;
    }

    out_produced
}

/// Compress data with raw DEFLATE, always returning the compressed
/// size. Unlike `compress_cluster_zlib`, this returns the compressed
/// output even if it is larger than the input. Returns 0 only on
/// actual compression error.
///
/// Used by VMDK streamOptimized output where all non-zero grains
/// must be stored as compressed data with a grain marker.
///
/// # Safety
/// Same requirements as `compress_cluster_zlib`.
#[cfg(feature = "compress")]
pub unsafe fn compress_deflate_raw(
    compressor_mem: *mut u8,
    input: *const u8,
    input_len: usize,
    output: *mut u8,
    output_capacity: usize,
) -> usize {
    use miniz_oxide::deflate::core::{
        compress, create_comp_flags_from_zip_params, CompressorOxide, TDEFLFlush, TDEFLStatus,
    };

    let in_slice = core::slice::from_raw_parts(input, input_len);
    let out_slice = core::slice::from_raw_parts_mut(output, output_capacity);

    let flags = create_comp_flags_from_zip_params(6, -15, 0);
    let compressor = compressor_mem as *mut CompressorOxide;
    core::ptr::write(compressor, CompressorOxide::new(flags));

    let (status, _in_consumed, out_produced) =
        compress(&mut *compressor, in_slice, out_slice, TDEFLFlush::Finish);

    if status != TDEFLStatus::Done {
        return 0;
    }

    out_produced
}

// ============================================================================
// Parsed QCOW2 Header
// ============================================================================

/// Parsed QCOW2 header fields.
///
/// Created by [`QcowHeader::parse()`] from the raw bytes of the first sector.
/// Contains all header fields that any operation might need. Individual
/// operations pick the fields they require.
pub struct QcowHeader {
    pub version: u32,
    /// Length of the fixed header, i.e. the offset at which header
    /// extensions begin. For v3 this is the raw `header_length` field
    /// at offset 100 (qemu 5.1+ writes 112, not the 104 minimum,
    /// because `compression_type` at offset 104 is followed by
    /// padding). v2 has no such field and its header is always
    /// [`V2_HEADER_EXTENSION_OFFSET`] bytes long. Untrusted: a v3
    /// image can declare any value, so callers using this as a bound
    /// must clamp it themselves.
    pub header_length: u32,
    pub cluster_bits: u32,
    pub cluster_size: u64,
    pub virtual_size: u64,
    pub l1_size: u32,
    pub l1_table_offset: u64,
    pub backing_file_offset: u64,
    pub backing_file_size: u32,
    pub crypt_method: u32,
    pub refcount_table_offset: u64,
    pub refcount_table_clusters: u32,
    /// Derived from `refcount_order`: `1 << refcount_order` for valid values
    /// (0..=6), or 16 as a fallback for invalid values (>6). For v2 headers,
    /// this is always 16. Note: invalid `refcount_order` values silently fall
    /// back to 16-bit refcounts. Callers that need to detect invalid
    /// `refcount_order` should re-check the raw header bytes.
    pub refcount_bits: u32,
    pub incompatible_features: u64,
    pub compatible_features: u64,
    pub compression_type: u8,
    /// Number of snapshots in the snapshot table
    pub nb_snapshots: u32,
    /// Byte offset of the snapshot table in the file
    pub snapshots_offset: u64,
    // Derived flags
    pub dirty: bool,
    pub corrupt: bool,
    pub has_external_data: bool,
    pub extended_l2: bool,
    pub lazy_refcounts: bool,
}

impl QcowHeader {
    /// Parse a QCOW2 header from raw bytes.
    ///
    /// `header` must contain at least the first sector of the image
    /// (minimum 512 bytes). Returns `None` if the buffer is too small
    /// or the version/cluster_bits are out of range.
    ///
    /// This function performs no I/O - it only reads from the provided
    /// byte slice. Multi-sector operations like backing file path
    /// extraction and header extension parsing are separate functions.
    pub fn parse(header: &[u8]) -> Option<Self> {
        // Minimum header size: need at least through compression_type (offset 104+1)
        if header.len() < 105 {
            return None;
        }

        let version = be_u32(header, VERSION_OFFSET);
        if version != 2 && version != 3 {
            return None;
        }

        // v2 headers stop at V2_HEADER_EXTENSION_OFFSET and carry no
        // header_length field; only v3 declares its own length.
        let header_length = if version >= 3 {
            be_u32(header, HEADER_LENGTH_OFFSET)
        } else {
            V2_HEADER_EXTENSION_OFFSET as u32
        };

        let cluster_bits = be_u32(header, CLUSTER_BITS_OFFSET);
        if !(9..=21).contains(&cluster_bits) {
            return None;
        }
        let cluster_size = 1u64 << cluster_bits;

        let virtual_size = be_u64(header, SIZE_OFFSET);
        let l1_size = be_u32(header, L1_SIZE_OFFSET);
        // Reject grossly oversized L1 tables. Matches qemu's
        // QCOW_MAX_L1_SIZE absolute cap. An untrusted image cannot
        // force the scan_allocation / cluster_lookup loops to walk
        // an unbounded L1 region.
        if l1_size > QCOW2_MAX_L1_SIZE_ENTRIES {
            return None;
        }
        let l1_table_offset = be_u64(header, L1_TABLE_OFFSET_OFFSET);
        let backing_file_offset = be_u64(header, BACKING_FILE_OFFSET_OFFSET);
        let backing_file_size = be_u32(header, BACKING_FILE_SIZE_OFFSET);
        let crypt_method = be_u32(header, CRYPT_METHOD_OFFSET);
        let refcount_table_offset = be_u64(header, REFCOUNT_TABLE_OFFSET_OFFSET);
        let refcount_table_clusters = be_u32(header, REFCOUNT_TABLE_CLUSTERS_OFFSET);
        let nb_snapshots = be_u32(header, NB_SNAPSHOTS_OFFSET);
        let snapshots_offset = be_u64(header, SNAPSHOTS_OFFSET_OFFSET);

        // v3 specific fields
        let (refcount_bits, incompatible_features, compatible_features, compression_type) =
            if version >= 3 {
                let refcount_order = be_u32(header, REFCOUNT_ORDER_OFFSET);
                let rb = if refcount_order <= 6 {
                    1u32 << refcount_order
                } else {
                    16 // Fallback for invalid order
                };
                let incompat = be_u64(header, INCOMPATIBLE_FEATURES_OFFSET);
                let compat = be_u64(header, COMPATIBLE_FEATURES_OFFSET);
                let ct = header[COMPRESSION_TYPE_OFFSET];
                (rb, incompat, compat, ct)
            } else {
                (16, 0, 0, 0)
            };

        // Reject images whose virtual size cannot be addressed by a
        // legal L1 table. qemu's qcow2 open computes
        // `size_to_l1(virtual_size)` — the number of L1 entries needed
        // to map the whole image — and refuses to open when it exceeds
        // the addressable maximum ("Image is too large"). Each L1 entry
        // maps one L2 table, which covers `cluster_size * entries_per_l2`
        // bytes (8-byte L2 entries, or 16-byte with the extended-L2
        // feature). A virtual size demanding more than
        // QCOW2_MAX_L1_SIZE_ENTRIES L1 entries is unrepresentable: no
        // valid `l1_size` could reference it, and downstream consumers
        // re-expanding `cluster_count * cluster_size` would overflow u64
        // (issue #438 — a rebase overlay with virtual_size ≈ u64::MAX).
        // An extended-L2 image divides each cluster into 32 subclusters,
        // and qemu refuses to open one whose subclusters would be under
        // 512 bytes: "Unsupported subcluster size: N", which is any
        // cluster size below 16 KiB. Its own `qemu-img create` refuses
        // the same shape ("Extended L2 entries are only supported with
        // cluster sizes of at least 16384 bytes"), so only a crafted
        // image has it.
        //
        // Beyond parity, the reader's encrypted paths rest on it. In a
        // mixed extended-L2 cluster a `Normal` run starts on a
        // subcluster boundary, and AES-CBC and XTS decryption need
        // 512-byte-aligned runs; that holds only while a subcluster is
        // at least 512 bytes (issue #805).
        if incompatible_features & INCOMPAT_EXTENDED_L2 != 0
            && cluster_bits < MIN_EXTENDED_L2_CLUSTER_BITS
        {
            return None;
        }

        let l2_entry_size = if incompatible_features & INCOMPAT_EXTENDED_L2 != 0 {
            16u64
        } else {
            8u64
        };
        let l2_coverage = cluster_size * (cluster_size / l2_entry_size);
        if virtual_size.div_ceil(l2_coverage) > QCOW2_MAX_L1_SIZE_ENTRIES as u64 {
            return None;
        }

        Some(QcowHeader {
            version,
            header_length,
            cluster_bits,
            cluster_size,
            virtual_size,
            l1_size,
            l1_table_offset,
            backing_file_offset,
            backing_file_size,
            crypt_method,
            refcount_table_offset,
            refcount_table_clusters,
            refcount_bits,
            incompatible_features,
            compatible_features,
            compression_type,
            nb_snapshots,
            snapshots_offset,
            dirty: (incompatible_features & INCOMPAT_DIRTY) != 0,
            corrupt: (incompatible_features & INCOMPAT_CORRUPT) != 0,
            has_external_data: (incompatible_features & INCOMPAT_EXTERNAL_DATA) != 0,
            extended_l2: (incompatible_features & INCOMPAT_EXTENDED_L2) != 0,
            lazy_refcounts: (compatible_features & COMPAT_LAZY_REFCOUNTS) != 0,
        })
    }

    /// Calculate qemu-style actual disk size (highest metadata offset
    /// rounded up to 512-byte sector boundary).
    ///
    /// Uses saturating arithmetic because both `l1_table_offset` and
    /// `l1_size` come from the untrusted on-disk header.
    pub fn qemu_disk_size(&self) -> u64 {
        let l1_table_end = self
            .l1_table_offset
            .saturating_add((self.l1_size as u64).saturating_mul(8));
        ((l1_table_end.saturating_add(511)) / 512).saturating_mul(512)
    }

    /// Get compat string: "0.10" for v2, "1.1" for v3+.
    pub fn compat_str(&self) -> &'static str {
        if self.version >= 3 {
            "1.1"
        } else {
            "0.10"
        }
    }

    /// Get compat numeric value: 0 for v2, 1 for v3+.
    pub fn compat_value(&self) -> u8 {
        if self.version >= 3 {
            1
        } else {
            0
        }
    }
}

/// Results from parsing QCOW2 v3 header extensions.
#[derive(Debug, PartialEq)]
pub struct HeaderExtensionResults {
    /// Backing format from EXT_BACKING_FORMAT extension.
    pub backing_format: BackingFormat,
    /// Byte offset of the backing-format name within the header
    /// buffer (0 if no EXT_BACKING_FORMAT extension found). A
    /// caller rewriting the recorded format patches here; the
    /// extension's own length word is the four bytes before it.
    pub backing_format_offset: usize,
    /// Length of the backing-format name in bytes (0 if absent).
    /// The bytes the record occupies are this rounded up to the
    /// 8-byte boundary the next extension starts on, which is the
    /// room a rewrite has without relaying out the header.
    pub backing_format_len: usize,
    /// Byte offset of the data file name within the header buffer
    /// (0 if no DATA extension found).
    pub data_file_name_offset: usize,
    /// Length of the data file name in bytes (0 if absent).
    pub data_file_name_len: usize,
    /// Byte offset of the LUKS header data within the QCOW2 file
    /// (0 if no encryption header pointer extension found). Present when
    /// crypt_method=2. The extension 0x0537BE77 contains a pointer
    /// (offset + length) to the actual LUKS header stored elsewhere in the file.
    pub luks_header_offset: u64,
    /// Length of the LUKS header data in bytes (0 if absent).
    pub luks_header_len: u64,
    /// True when a usable persistent-dirty-bitmaps extension is present:
    /// the `EXT_BITMAPS` (`0x23852875`) extension parsed successfully AND
    /// the header's autoclear bitmaps bit (bit 0) is set.
    pub bitmaps_present: bool,
    /// True when the bitmaps extension parsed but the header's autoclear
    /// bitmaps bit is clear — the header advertises bitmaps that the
    /// autoclear bit marks as stale/inconsistent. Callers must treat such
    /// bitmaps as absent (only `--remove` is permitted by qemu).
    pub bitmaps_inconsistent: bool,
    /// `nb_bitmaps` from the bitmaps extension (0 if absent/unparsed).
    pub bitmap_nb_bitmaps: u32,
    /// `bitmap_directory_size` from the bitmaps extension (0 if absent).
    pub bitmap_directory_size: u64,
    /// `bitmap_directory_offset` from the bitmaps extension (0 if absent).
    pub bitmap_directory_offset: u64,
}

/// The image's `autoclear_features` word, or 0 for a v2 header,
/// which does not have one.
///
/// Every gate built on an autoclear bit must ask through here rather
/// than reading [`AUTOCLEAR_FEATURES_OFFSET`] itself. A v2 header
/// ends at [`V2_HEADER_EXTENSION_OFFSET`] (72) and its extension
/// chain starts there, so offset 88 is *inside* the chain: reading
/// those eight bytes as a feature word reads whichever record
/// happens to lie across them, and a v2 image whose chain puts a 1
/// in the low bit at offset 95 is then refused for a feature the
/// version cannot express. qemu reaches the same answer from the
/// other side — the autoclear bits exist only from v3, so for a v2
/// image every autoclear feature is simply absent.
///
/// `header` is the same buffer passed to [`QcowHeader::parse`], which
/// refuses one shorter than 105 bytes, so the length guard is only
/// reached by a caller that breaks that contract -- and it answers
/// 0, "absent", which is the permissive direction for every gate.
pub fn autoclear_features(header: &[u8], parsed: &QcowHeader) -> u64 {
    if parsed.version < 3 || header.len() < AUTOCLEAR_FEATURES_OFFSET + 8 {
        return 0;
    }
    be_u64(header, AUTOCLEAR_FEATURES_OFFSET)
}

/// Parse QCOW2 header extensions from a header buffer.
///
/// Walks the extension chain of either version and returns the
/// backing format, external data file name location, LUKS header
/// pointer and bitmaps summary found there. The walk starts at
/// [`QcowHeader::header_length`], which `parse` sets to
/// [`V2_HEADER_EXTENSION_OFFSET`] for a v2 header: qemu's
/// `qcow2_read_extensions` is not version-gated either, and
/// `qemu-img create -o compat=0.10 -F qcow2` records the backing
/// format at offset 72.
///
/// Three records behave differently in a v2 header, each matching
/// what qemu-img 10.0.13 was measured to do:
///
/// * **Bitmaps.** v2 has no autoclear word (offset 88 is inside a
///   v2 header's extension area), so a bitmaps extension can never
///   be consistent. qemu warns "This qcow2 v2 image contains
///   bitmaps, but they may have been modified by a program without
///   persistent bitmap support; so now they must all be considered
///   inconsistent", and refuses to create them at all ("Cannot
///   store dirty bitmaps in qcow2 v2 files"). Reported as
///   `bitmaps_inconsistent`, without reading offset 88.
/// * **External data file.** Honouring one needs the
///   `INCOMPAT_EXTERNAL_DATA` bit, which lives in a word a v2
///   header does not have, so qemu refuses to create such an image
///   ("External data files are only supported with compatibility
///   level 1.1 and above") and reports no data file for a crafted
///   one. Not reported for v2.
/// * **LUKS header pointer.** Parsed for v2 as for v3: `crypt_method`
///   is at offset 32 in both, and `qemu-img create -o
///   compat=0.10,encrypt.format=luks` writes the pointer extension
///   at offset 72.
///
/// A caller that must find and *rewrite* one specific record uses
/// [`find_header_extension`] instead.
///
/// `header` is the same buffer passed to `QcowHeader::parse()`.
/// `parsed` is the parsed header (its version and header length
/// select the walk).
pub fn parse_header_extensions(header: &[u8], parsed: &QcowHeader) -> HeaderExtensionResults {
    let mut result = HeaderExtensionResults {
        backing_format: BackingFormat::None,
        backing_format_offset: 0,
        backing_format_len: 0,
        data_file_name_offset: 0,
        data_file_name_len: 0,
        luks_header_offset: 0,
        luks_header_len: 0,
        bitmaps_present: false,
        bitmaps_inconsistent: false,
        bitmap_nb_bitmaps: 0,
        bitmap_directory_size: 0,
        bitmap_directory_offset: 0,
    };

    // `parse` reads this from the header for v3 and sets it to
    // V2_HEADER_EXTENSION_OFFSET for v2, so one source serves both.
    let mut ext_offset = parsed.header_length as usize;

    // The chain ends where the backing file name begins, as qemu's
    // `qcow2_read_extensions` bounds it: a writer that puts the name
    // straight after the fixed header, with no EXT_END, leaves path
    // bytes that would otherwise decode as records and could forge a
    // backing format or a LUKS header pointer.
    let end = match usize::try_from(parsed.backing_file_offset) {
        Ok(offset) if offset != 0 => offset.min(header.len()),
        _ => header.len(),
    };

    while ext_offset + 8 <= end {
        let ext_type = be_u32(header, ext_offset);
        let ext_len = be_u32(header, ext_offset + 4) as usize;

        if ext_type == EXT_END {
            break;
        }

        if ext_offset + 8 + ext_len > end {
            break;
        }

        if ext_type == EXT_BACKING_FORMAT && ext_len > 0 {
            let format_bytes = &header[ext_offset + 8..ext_offset + 8 + ext_len];
            result.backing_format = BackingFormat::from_bytes(format_bytes);
            result.backing_format_offset = ext_offset + 8;
            result.backing_format_len = ext_len;
        } else if ext_type == EXT_EXTERNAL_DATA_FILE && ext_len > 0 && parsed.version >= 3 {
            // v3 only: see this function's doc comment. A v2 header
            // has no incompatible-features word to carry
            // INCOMPAT_EXTERNAL_DATA, so qemu never honours or
            // reports a data file for one.
            result.data_file_name_offset = ext_offset + 8;
            result.data_file_name_len = ext_len;
        } else if ext_type == EXT_ENCRYPT_HEADER && ext_len >= 16 {
            // Extension data is a pointer: offset (u64 BE) + length (u64 BE)
            let data_start = ext_offset + 8;
            result.luks_header_offset = be_u64(header, data_start);
            result.luks_header_len = be_u64(header, data_start + 8);
        } else if ext_type == EXT_BITMAPS {
            // Parse the 24-byte bitmaps extension body. The loop has already
            // bounds-checked `ext_offset + 8 + ext_len <= header.len()`.
            let body = &header[ext_offset + 8..ext_offset + 8 + ext_len];
            if let Some(ext) = bitmap::parse_bitmaps_extension(body) {
                result.bitmap_nb_bitmaps = ext.nb_bitmaps;
                result.bitmap_directory_size = ext.bitmap_directory_size;
                result.bitmap_directory_offset = ext.bitmap_directory_offset;
                // The bitmaps extension is consistency-guarded by autoclear
                // bit 0: it is usable only if that bit is set. A v2 header
                // has no autoclear word — offset 88 is inside its extension
                // area — so the bit is never set and the bitmaps are always
                // inconsistent, which is what qemu reports. `autoclear_features`
                // owns both that version gate and the length guard, so a v2
                // header's extension bytes are never read as a feature word.
                let bit_set =
                    autoclear_features(header, parsed) & bitmap::AUTOCLEAR_BITMAPS_BIT != 0;
                if bit_set {
                    result.bitmaps_present = true;
                    result.bitmaps_inconsistent = false;
                } else {
                    // Header advertises bitmaps but the autoclear bit is
                    // clear: treat as inconsistent/absent.
                    result.bitmaps_present = false;
                    result.bitmaps_inconsistent = true;
                }
            }
            // parse_bitmaps_extension returning None ⇒ leave defaults
            // (no usable bitmaps).
        }

        // Move to next extension (data padded to 8-byte boundary)
        let padded_len = (ext_len + 7) & !7;
        ext_offset += 8 + padded_len;
    }

    result
}

/// Walk the header-extension chain and return the offset just past
/// the terminating `EXT_END` record.
///
/// Like [`parse_header_extensions`], the walk itself is version-agnostic:
/// it walks `(type:u32 BE, len:u32 BE)` records from `start`,
/// advancing by `8 + align8(len)` per record, and stops *after* the
/// `EXT_END` (type == 0) record, returning the offset just past its
/// 8-byte header. It reports a *position* rather than the records'
/// contents, and applies none of the per-record version gating
/// [`parse_header_extensions`] does. The amend planner uses this to size the
/// "meaningful tail" (extension chain + backing string) that a
/// version change must relocate, for either a v2 source (extensions
/// at offset 72) or a v3 source (extensions at `header_length`).
///
/// Returns `None` if any record header or body would read out of
/// bounds, or if no `EXT_END` is found within the cluster.
pub fn header_extension_area_end(cluster: &[u8], start: usize) -> Option<usize> {
    let mut off = start;
    loop {
        // Need the 8-byte (type, len) record header.
        if off.checked_add(8)? > cluster.len() {
            return None;
        }
        let ext_type = be_u32(cluster, off);
        let ext_len = be_u32(cluster, off + 4) as usize;

        if ext_type == EXT_END {
            // Stop after the EXT_END record (its body is ignored).
            return Some(off + 8);
        }

        // Validate the (padded) body stays in bounds before advancing.
        let padded_len = (ext_len + 7) & !7;
        let next = off.checked_add(8)?.checked_add(padded_len)?;
        if next > cluster.len() {
            return None;
        }
        off = next;
    }
}

/// Find one header extension record by type, walking from `start`.
///
/// Version-agnostic, like [`header_extension_area_end`]: pass
/// [`QcowHeader::header_length`], which `parse` sets to
/// [`V2_HEADER_EXTENSION_OFFSET`] for v2. qemu writes extensions
/// into v2 headers too -- `qemu-img create -o compat=0.10 -F` records
/// the backing format at offset 72.
///
/// [`parse_header_extensions`] walks the same chain in either
/// version; the reasons to use this instead are that it reports the
/// record's *position*, so a caller that must **rewrite** a record
/// can find it, and that it applies no per-record version gating, so
/// it finds a record that function deliberately does not report.
///
/// Returns `(data_offset, data_len)` for the first record of type
/// `wanted` whose body lies inside `header`. Returns `None` when
/// the chain ends first, and equally when the walk runs off the end
/// of `header` before finding it: a record past the buffer is
/// indistinguishable from an absent one, so a caller holding less
/// than the first cluster is only told about the part it holds.
pub fn find_header_extension(header: &[u8], start: usize, wanted: u32) -> Option<(usize, usize)> {
    let mut off = start;
    loop {
        let body = off.checked_add(8)?;
        if body > header.len() {
            return None;
        }
        let ext_type = be_u32(header, off);
        let ext_len = be_u32(header, off + 4) as usize;
        if ext_type == EXT_END {
            return None;
        }
        if body.checked_add(ext_len)? > header.len() {
            return None;
        }
        if ext_type == wanted {
            return Some((body, ext_len));
        }
        off = body.checked_add((ext_len + 7) & !7)?;
    }
}

/// Read the backing file path from a QCOW2 image.
///
/// Uses the `backing_file_offset` and `backing_file_size` from the
/// parsed header to read the path string from the image. Handles
/// multi-sector spanning.
///
/// # Safety
///
/// `call_table` must point to a valid initialized call table.
/// `out_buf` must be at least `max_len + 1` bytes.
pub unsafe fn read_backing_file(
    call_table: &CallTable,
    device_idx: u32,
    header: &QcowHeader,
    out_buf: &mut [u8],
    sector_size: usize,
    input_capacity: u64,
) -> usize {
    if header.backing_file_offset == 0 || header.backing_file_size == 0 {
        return 0;
    }

    let max_len = out_buf.len().saturating_sub(1); // Reserve space for null
    let read_size = core::cmp::min(header.backing_file_size as usize, max_len);

    let backing_sector = header.backing_file_offset / sector_size as u64;
    let offset_in_sector = (header.backing_file_offset % sector_size as u64) as usize;

    // Validate backing sector is within device bounds
    if backing_sector >= input_capacity {
        return 0;
    }

    let mut sector_buf = [0u8; MAX_SECTOR_SIZE];

    if !(call_table.read_input_sector)(
        device_idx,
        backing_sector,
        sector_buf.as_mut_ptr(),
        sector_size,
    ) {
        return 0;
    }

    let bytes_in_first_sector = core::cmp::min(read_size, sector_size - offset_in_sector);
    out_buf[..bytes_in_first_sector]
        .copy_from_slice(&sector_buf[offset_in_sector..offset_in_sector + bytes_in_first_sector]);

    let mut bytes_read = bytes_in_first_sector;
    let mut current_sector = backing_sector + 1;

    while bytes_read < read_size {
        if current_sector >= input_capacity {
            break;
        }
        if !(call_table.read_input_sector)(
            device_idx,
            current_sector,
            sector_buf.as_mut_ptr(),
            sector_size,
        ) {
            break;
        }
        let bytes_to_copy = core::cmp::min(read_size - bytes_read, sector_size);
        out_buf[bytes_read..bytes_read + bytes_to_copy]
            .copy_from_slice(&sector_buf[..bytes_to_copy]);
        bytes_read += bytes_to_copy;
        current_sector += 1;
    }

    // Null terminate
    out_buf[bytes_read] = 0;
    bytes_read
}

// ============================================================================
// Snapshot table parsing
// ============================================================================

/// Maximum number of snapshots we will parse via the bounded
/// `parse_snapshot_table` path (memory constraint).
///
/// The streaming `for_each_snapshot_entry` API has no in-memory cap
/// and is bounded only by the qcow2 header's `nb_snapshots` field.
pub const MAX_SNAPSHOTS: usize = 16;

/// Maximum size of a single snapshot's extra-data section, in bytes.
///
/// Mirrors qemu's `QCOW_MAX_SNAPSHOT_EXTRA_DATA` cap from
/// `block/qcow2-snapshot.c`. Entries whose `extra_data_size` exceeds
/// this value are rejected by the per-entry parser.
pub const QCOW_MAX_SNAPSHOT_EXTRA_DATA: u32 = 1024;

/// Parsed snapshot table entry.
///
/// The first set of fields mirrors what `qemu-img snapshot -l`
/// surfaces from the on-disk 40-byte header. The trailing fields
/// (after `vm_state_size`) carry the v3 extra-data progressive-
/// reveal values; see `parse_snapshot_extra_data` for the fallback
/// rules.
#[derive(Clone, Copy)]
pub struct SnapshotEntry {
    /// Byte offset of this snapshot's L1 table
    pub l1_table_offset: u64,
    /// Number of entries in this snapshot's L1 table
    pub l1_size: u32,
    /// Snapshot ID string length
    pub id_len: u16,
    /// Snapshot name string length
    pub name_len: u16,
    /// Snapshot ID (null-terminated, max 63 chars)
    pub id: [u8; 64],
    /// Snapshot name (null-terminated, max 255 chars).
    ///
    /// Widened from 64 to 256 bytes so the parser can hold any name
    /// that qemu-img can create (qemu caps creation at 255 bytes).
    /// The wire record's `name` field is also 256 bytes, so no
    /// truncation occurs on the list path for any qemu-reachable name.
    pub name: [u8; 256],
    /// Creation timestamp (seconds since epoch)
    pub date_sec: u32,
    /// VM state size in bytes (legacy 32-bit field).
    pub vm_state_size: u32,
    /// Subsecond component of the snapshot creation date
    /// (nanoseconds).
    pub date_nsec: u32,
    /// VM clock at snapshot creation (nanoseconds).
    pub vm_clock_nsec: u64,
    /// 64-bit VM state size from qcow2 v3 extra-data (offset 0).
    ///
    /// Equals `vm_state_size as u64` when the v3 extra-data is not
    /// present (`extra_data_size < 8`).
    pub vm_state_size_large: u64,
    /// Virtual disk size at snapshot creation, from qcow2 v3 extra-
    /// data (offset 8).
    ///
    /// `0` is a sentinel meaning "not present in extra-data"; the
    /// planner converter `snapshot_entry_to_record` substitutes the
    /// active image's virtual size from the qcow2 header.
    pub disk_size: u64,
    /// qemu record/replay icount, from qcow2 v3 extra-data
    /// (offset 16).
    ///
    /// [`ICOUNT_ABSENT`](Self::ICOUNT_ABSENT) (`u64::MAX`) is the
    /// sentinel for "not present" — matches qemu's
    /// `qcow2_snapshot.icount = -1`.
    pub icount: u64,
    /// Length of the source extra-data section, reported for
    /// forward-compat diagnostics.
    pub extra_data_size: u32,
}

impl SnapshotEntry {
    /// Sentinel indicating no qemu record/replay icount is present
    /// on the source snapshot. Mirrors qemu's
    /// `qcow2_snapshot.icount = -1` and matches
    /// `shared::SnapshotEntryRecord::ICOUNT_ABSENT`.
    pub const ICOUNT_ABSENT: u64 = u64::MAX;

    const fn zeroed() -> Self {
        Self {
            l1_table_offset: 0,
            l1_size: 0,
            id_len: 0,
            name_len: 0,
            id: [0; 64],
            name: [0; 256],
            date_sec: 0,
            vm_state_size: 0,
            date_nsec: 0,
            vm_clock_nsec: 0,
            vm_state_size_large: 0,
            disk_size: 0,
            icount: Self::ICOUNT_ABSENT,
            extra_data_size: 0,
        }
    }
}

/// Result of parsing the snapshot table.
pub struct SnapshotTable {
    /// Number of valid entries
    pub count: usize,
    /// Parsed entries (up to MAX_SNAPSHOTS)
    pub entries: [SnapshotEntry; MAX_SNAPSHOTS],
}

impl SnapshotTable {
    const fn empty() -> Self {
        Self {
            count: 0,
            entries: [
                SnapshotEntry::zeroed(),
                SnapshotEntry::zeroed(),
                SnapshotEntry::zeroed(),
                SnapshotEntry::zeroed(),
                SnapshotEntry::zeroed(),
                SnapshotEntry::zeroed(),
                SnapshotEntry::zeroed(),
                SnapshotEntry::zeroed(),
                SnapshotEntry::zeroed(),
                SnapshotEntry::zeroed(),
                SnapshotEntry::zeroed(),
                SnapshotEntry::zeroed(),
                SnapshotEntry::zeroed(),
                SnapshotEntry::zeroed(),
                SnapshotEntry::zeroed(),
                SnapshotEntry::zeroed(),
            ],
        }
    }
}

/// Raw on-disk snapshot header fields, decoded from a 40-byte
/// in-memory slice.
///
/// Private intermediate; not exposed in the public surface. The
/// streaming parser uses this together with `SnapshotExtraData` to
/// assemble a `SnapshotEntry`.
struct SnapshotHeaderRaw {
    l1_table_offset: u64,
    l1_size: u32,
    id_str_size: u16,
    name_size: u16,
    date_sec: u32,
    date_nsec: u32,
    vm_clock_nsec: u64,
    vm_state_size: u32,
    extra_data_size: u32,
}

/// Decoded snapshot v3 extra-data fields, with qemu's progressive-
/// reveal fallback rules applied.
///
/// Private intermediate; not exposed in the public surface.
struct SnapshotExtraData {
    /// 64-bit VM state size (extra-data offset 0). Equals
    /// `vm_state_size as u64` when `extra_data_size < 8`.
    vm_state_size_large: u64,
    /// Virtual disk size at snapshot creation (extra-data offset 8).
    /// `0` sentinel when `extra_data_size < 16`.
    disk_size: u64,
    /// qemu record/replay icount (extra-data offset 16). `u64::MAX`
    /// sentinel when `extra_data_size < 24`.
    icount: u64,
}

/// Parse the fixed 40-byte snapshot header from an in-memory slice.
///
/// Returns `None` if the buffer is shorter than 40 bytes. All fields
/// are big-endian on disk; see the qcow2 spec §4.2 "Snapshots" and
/// `block/qcow2-snapshot.c::qcow2_read_snapshots` in qemu.
fn parse_snapshot_header_bytes(buf: &[u8]) -> Option<SnapshotHeaderRaw> {
    if buf.len() < 40 {
        return None;
    }
    // Offsets per the qcow2 snapshot header layout:
    //   0-7:   l1_table_offset (u64 BE)
    //   8-11:  l1_size (u32 BE)
    //   12-13: id_str_size (u16 BE)
    //   14-15: name_size (u16 BE)
    //   16-19: date_sec (u32 BE)
    //   20-23: date_nsec (u32 BE)
    //   24-31: vm_clock_nsec (u64 BE)
    //   32-35: vm_state_size (u32 BE)
    //   36-39: extra_data_size (u32 BE)
    let l1_table_offset = u64::from_be_bytes(buf[0..8].try_into().ok()?);
    let l1_size = u32::from_be_bytes(buf[8..12].try_into().ok()?);
    let id_str_size = u16::from_be_bytes(buf[12..14].try_into().ok()?);
    let name_size = u16::from_be_bytes(buf[14..16].try_into().ok()?);
    let date_sec = u32::from_be_bytes(buf[16..20].try_into().ok()?);
    let date_nsec = u32::from_be_bytes(buf[20..24].try_into().ok()?);
    let vm_clock_nsec = u64::from_be_bytes(buf[24..32].try_into().ok()?);
    let vm_state_size = u32::from_be_bytes(buf[32..36].try_into().ok()?);
    let extra_data_size = u32::from_be_bytes(buf[36..40].try_into().ok()?);
    Some(SnapshotHeaderRaw {
        l1_table_offset,
        l1_size,
        id_str_size,
        name_size,
        date_sec,
        date_nsec,
        vm_clock_nsec,
        vm_state_size,
        extra_data_size,
    })
}

/// Apply qemu's progressive-reveal extra-data rules to the in-memory
/// extra-data slice.
///
/// Per `block/qcow2-snapshot.c::qcow2_read_snapshots`:
/// - `extra_data_size >= 8`: read 64-bit `vm_state_size_large`.
/// - `extra_data_size >= 16`: read `disk_size`. Otherwise `0`
///   sentinel meaning "fall back to the active header's virtual
///   size" — resolved by the planner converter.
/// - `extra_data_size >= 24`: read `icount`. Otherwise
///   `u64::MAX` (matches qemu's `sn->icount = -1`).
///
/// Truncated buffers (slice shorter than the field offset would
/// require) fall back to the same sentinels, so a partial read
/// still produces a consistent result.
fn parse_snapshot_extra_data(buf: &[u8], extra_data_size: u32) -> SnapshotExtraData {
    let mut out = SnapshotExtraData {
        vm_state_size_large: 0,
        disk_size: 0,
        icount: u64::MAX,
    };
    // Refuse oversized extra-data per qemu's `QCOW_MAX_SNAPSHOT_EXTRA_DATA`.
    if extra_data_size > QCOW_MAX_SNAPSHOT_EXTRA_DATA {
        return out;
    }
    if extra_data_size >= 8 {
        if let Some(slice) = buf.get(0..8) {
            if let Ok(arr) = slice.try_into() {
                out.vm_state_size_large = u64::from_be_bytes(arr);
            }
        }
    }
    if extra_data_size >= 16 {
        if let Some(slice) = buf.get(8..16) {
            if let Ok(arr) = slice.try_into() {
                out.disk_size = u64::from_be_bytes(arr);
            }
        }
    }
    if extra_data_size >= 24 {
        if let Some(slice) = buf.get(16..24) {
            if let Ok(arr) = slice.try_into() {
                out.icount = u64::from_be_bytes(arr);
            }
        }
    }
    out
}

/// Read `len` consecutive bytes from `offset` into `out`, using
/// the sector-cache helper byte-by-byte. Stops on the first read
/// failure and returns `false`; otherwise returns `true`.
///
/// # Safety
///
/// Same contract as the cached-read helpers: `call_table` must be
/// valid, `cache_buf` must point to at least `sector_size`
/// writable bytes.
#[allow(clippy::too_many_arguments)]
pub(crate) unsafe fn read_bytes_cached(
    call_table: &CallTable,
    device_idx: u32,
    offset: u64,
    len: usize,
    sector_size: usize,
    input_capacity: u64,
    cached_sector: &mut u64,
    cache_buf: *mut u8,
    bytes_read: &mut u64,
    out: &mut [u8],
) -> bool {
    let n = len.min(out.len());
    for (j, slot) in out.iter_mut().take(n).enumerate() {
        match read_u8_cached(
            call_table,
            device_idx,
            offset + j as u64,
            sector_size,
            input_capacity,
            cached_sector,
            cache_buf,
            bytes_read,
        ) {
            Some(b) => *slot = b,
            None => return false,
        }
    }
    true
}

/// Stream snapshot entries one at a time through a caller-supplied
/// callback.
///
/// Bounded only by `nb_snapshots` from the qcow2 header (which the
/// spec caps at 65536). No in-memory snapshot array: the single
/// in-flight `SnapshotEntry` lives on this function's stack frame.
///
/// The callback returns `true` to continue iterating or `false` to
/// stop early. This function returns `true` if the full table was
/// visited and `false` if the callback stopped early or a read
/// error / oversized-extra-data condition aborted the loop.
///
/// `bytes_read` is updated cumulatively across all sector reads.
///
/// # Safety
///
/// `call_table` must be valid. `cache_buf` must point to at least
/// `MAX_SECTOR_SIZE` writable bytes.
#[allow(clippy::too_many_arguments)]
pub unsafe fn for_each_snapshot_entry(
    call_table: &CallTable,
    device_idx: u32,
    nb_snapshots: u32,
    snapshots_offset: u64,
    sector_size: usize,
    input_capacity: u64,
    cache_buf: *mut u8,
    bytes_read: &mut u64,
    mut callback: impl FnMut(&SnapshotEntry) -> bool,
) -> bool {
    let mut offset = snapshots_offset;
    let mut cached_sector = u64::MAX;
    // Scratch buffer for the 40-byte header + a clamped extra-data
    // section. We only need to inspect the first 24 bytes of extra-
    // data (icount lives at offset 16); anything beyond is ignored.
    let mut header_buf = [0u8; 40];
    let mut extra_buf = [0u8; 24];

    for _ in 0..nb_snapshots {
        // Read the fixed 40-byte snapshot header.
        if !read_bytes_cached(
            call_table,
            device_idx,
            offset,
            40,
            sector_size,
            input_capacity,
            &mut cached_sector,
            cache_buf,
            bytes_read,
            &mut header_buf,
        ) {
            return false;
        }
        let raw = match parse_snapshot_header_bytes(&header_buf) {
            Some(r) => r,
            None => return false,
        };
        // Reject oversized extra-data per qemu's cap.
        if raw.extra_data_size > QCOW_MAX_SNAPSHOT_EXTRA_DATA {
            return false;
        }

        // Read up to 24 bytes of extra-data (anything beyond is
        // ignored for parsing — we still skip the full
        // `extra_data_size` when advancing).
        let extra_read = (raw.extra_data_size as usize).min(extra_buf.len());
        // Zero the buffer first so a short extra_data_size leaves
        // tail bytes as zero rather than carrying stale data.
        for b in extra_buf.iter_mut() {
            *b = 0;
        }
        if extra_read > 0
            && !read_bytes_cached(
                call_table,
                device_idx,
                offset + 40,
                extra_read,
                sector_size,
                input_capacity,
                &mut cached_sector,
                cache_buf,
                bytes_read,
                &mut extra_buf[..extra_read],
            )
        {
            return false;
        }
        let extra = parse_snapshot_extra_data(&extra_buf[..extra_read], raw.extra_data_size);

        // Build the entry. Id/name strings are read directly into
        // the entry buffers, truncated at 63 bytes (the historical
        // limit; longer names are silently dropped — see
        // `snapshot_entry_to_record` for the wire-record path).
        let mut entry = SnapshotEntry::zeroed();
        entry.l1_table_offset = raw.l1_table_offset;
        entry.l1_size = raw.l1_size;
        entry.id_len = raw.id_str_size;
        entry.name_len = raw.name_size;
        entry.date_sec = raw.date_sec;
        entry.date_nsec = raw.date_nsec;
        entry.vm_clock_nsec = raw.vm_clock_nsec;
        entry.vm_state_size = raw.vm_state_size;
        entry.extra_data_size = raw.extra_data_size;
        entry.vm_state_size_large = if raw.extra_data_size >= 8 {
            extra.vm_state_size_large
        } else {
            raw.vm_state_size as u64
        };
        entry.disk_size = extra.disk_size;
        entry.icount = extra.icount;

        let id_start = offset + 40 + raw.extra_data_size as u64;
        let id_copy_len = (raw.id_str_size as usize).min(63);
        if id_copy_len > 0
            && !read_bytes_cached(
                call_table,
                device_idx,
                id_start,
                id_copy_len,
                sector_size,
                input_capacity,
                &mut cached_sector,
                cache_buf,
                bytes_read,
                &mut entry.id[..id_copy_len],
            )
        {
            return false;
        }
        // entry.id[id_copy_len] is already zero from `zeroed()`.

        let name_start = id_start + raw.id_str_size as u64;
        // Cap at 255: the name buffer is [u8; 256] with the last byte
        // reserved as null sentinel, matching the wire record's 256-byte
        // name field.  qemu-img caps creation at 255 bytes, so this is
        // lossless for every name qemu-img can produce.
        let name_copy_len = (raw.name_size as usize).min(255);
        if name_copy_len > 0
            && !read_bytes_cached(
                call_table,
                device_idx,
                name_start,
                name_copy_len,
                sector_size,
                input_capacity,
                &mut cached_sector,
                cache_buf,
                bytes_read,
                &mut entry.name[..name_copy_len],
            )
        {
            return false;
        }

        if !callback(&entry) {
            return false;
        }

        // Advance to the next entry: 40-byte header + extra_data +
        // id + name, rounded up to the 8-byte boundary.
        let entry_size =
            40 + raw.extra_data_size as u64 + raw.id_str_size as u64 + raw.name_size as u64;
        offset += (entry_size + 7) & !7;
    }
    true
}

/// Parse the QCOW2 snapshot table from disk.
///
/// Reads variable-length snapshot entries starting at
/// `snapshots_offset`. Bounded at [`MAX_SNAPSHOTS`] (16) entries —
/// use [`for_each_snapshot_entry`] for the streaming, uncapped
/// variant.
///
/// This is a thin wrapper over [`for_each_snapshot_entry`] that
/// stops once the bounded array is full; the public signature and
/// behaviour are unchanged.
///
/// # Safety
///
/// `call_table` must be valid. `cache_buf` must point to at least
/// `MAX_SECTOR_SIZE` writable bytes.
pub unsafe fn parse_snapshot_table(
    call_table: &CallTable,
    device_idx: u32,
    nb_snapshots: u32,
    snapshots_offset: u64,
    sector_size: usize,
    input_capacity: u64,
    cache_buf: *mut u8,
    bytes_read: &mut u64,
) -> SnapshotTable {
    let mut table = SnapshotTable::empty();
    let bounded = nb_snapshots.min(MAX_SNAPSHOTS as u32);
    for_each_snapshot_entry(
        call_table,
        device_idx,
        bounded,
        snapshots_offset,
        sector_size,
        input_capacity,
        cache_buf,
        bytes_read,
        |entry| {
            if table.count >= MAX_SNAPSHOTS {
                return false;
            }
            table.entries[table.count] = *entry;
            table.count += 1;
            true
        },
    );
    table
}

/// Find a snapshot by ID or name string.
///
/// Two full passes over the table, matching qemu's
/// `find_snapshot_by_id_or_name` (the resolver behind both
/// `qemu-img snapshot -a` and `qemu-img convert -l`): the first
/// pass compares every entry's **ID**; only if no ID matched does
/// the second pass compare every entry's **name**. A *later*
/// entry matching by ID therefore beats an *earlier* entry
/// matching by name — on a table with `id=1 name="2"` and
/// `id=2 name="x"`, the needle `2` resolves to ID 2, not to the
/// snapshot named "2". (The earlier per-entry id-or-name walk
/// returned the first hit of either kind, which diverged from
/// qemu on exactly such collision tables.)
///
/// Returns the index into `SnapshotTable::entries` if found.
pub fn find_snapshot(table: &SnapshotTable, needle: &[u8]) -> Option<usize> {
    // Pass 1: IDs only, over the whole table.
    for i in 0..table.count {
        let entry = &table.entries[i];
        let id_len = entry.id_len as usize;
        if id_len == needle.len() && entry.id[..id_len] == *needle {
            return Some(i);
        }
    }
    // Pass 2: names only, over the whole table.
    for i in 0..table.count {
        let entry = &table.entries[i];
        let name_len = entry.name_len as usize;
        if name_len == needle.len() && entry.name[..name_len] == *needle {
            return Some(i);
        }
    }
    None
}

/// Convert a parsed [`SnapshotEntry`] into the wire-FFI
/// [`shared::SnapshotEntryRecord`] representation.
///
/// `header_virtual_size` is the active image's virtual size from
/// the qcow2 header; it is substituted for `entry.disk_size` when
/// the source extra-data did not carry a `disk_size` (qcow2 v2 or
/// short v3, the parser stored `0` as the sentinel).
///
/// `date_sec` is split into `date_sec_hi` / `date_sec_lo` to match
/// the on-disk and wire layout. The parser stores the assembled
/// u32 in `entry.date_sec`; the converter places it in
/// `date_sec_lo` with `date_sec_hi = 0` (Unix time fits in u32
/// until 2106; the wire layout reserves the upper half for the
/// post-2106 future).
///
/// id/name are silently truncated to the wire-record buffer sizes
/// (32 bytes for id, 256 for name) and the `_len` fields reflect the
/// truncated length. In practice `SnapshotEntry::name` is 256 bytes
/// (parser cap 255), so no truncation occurs for any name qemu-img
/// can produce (qemu caps creation at 255 bytes). The clamp is
/// retained as a depth-defence against pathological callers.
pub fn snapshot_entry_to_record(
    entry: &SnapshotEntry,
    header_virtual_size: u64,
) -> shared::SnapshotEntryRecord {
    // Clamp len against both the parser's source buffer and the wire
    // record's destination buffer (32 bytes for id, 256 for name).
    // The parser caps id at 63 bytes ([u8;64]) and name at 255 bytes
    // ([u8;256]), so in practice id_len <= 63 and name_len <= 255 —
    // but defend in depth against any future caller that bypasses the
    // parser.
    let id_len = (entry.id_len as usize).min(entry.id.len()).min(32);
    let name_len = (entry.name_len as usize).min(entry.name.len()).min(256);
    let mut id = [0u8; 32];
    let mut name = [0u8; 256];
    id[..id_len].copy_from_slice(&entry.id[..id_len]);
    name[..name_len].copy_from_slice(&entry.name[..name_len]);

    let disk_size = if entry.disk_size == 0 {
        header_virtual_size
    } else {
        entry.disk_size
    };

    shared::SnapshotEntryRecord {
        magic: shared::SnapshotEntryRecord::MAGIC,
        date_sec_hi: 0,
        date_sec_lo: entry.date_sec,
        date_nsec: entry.date_nsec,
        vm_clock_nsec: entry.vm_clock_nsec,
        vm_state_size_large: entry.vm_state_size_large,
        disk_size,
        icount: entry.icount,
        l1_table_offset: entry.l1_table_offset,
        l1_size: entry.l1_size,
        extra_data_size: entry.extra_data_size,
        id_len: id_len as u32,
        name_len: name_len as u32,
        id,
        name,
        _reserved: [0; 32],
    }
}

// ============================================================================
// Sector-cached I/O helpers (generated by shared::cached_read! macro)
// ============================================================================

shared::cached_read!(read_u64_be_cached, u64, be, 8);
shared::cached_read!(read_u32_be_cached, u32, be, 4);
shared::cached_read!(read_u16_be_cached, u16, be, 2);
shared::cached_read!(read_u8_cached, u8, be, 1);

// ============================================================================
// L1/L2 Cluster Lookup
// ============================================================================

/// Result of looking up a virtual offset in QCOW2 L1/L2 tables.
///
/// The verdict is derived from [`subcluster_type`], so a variant that
/// names the whole cluster (`Unallocated`, `Zero`, `Standard`) means
/// every subcluster of an extended-L2 entry has that type, and only a
/// genuinely mixed entry is `StandardSubclusters`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClusterLookup {
    /// Every subcluster is `UnallocatedPlain` or `UnallocatedAlloc`:
    /// the cluster reads from the backing layer, or as zeros at the
    /// bottom of the chain. Any host offset the entry carries is not
    /// read.
    Unallocated,
    /// Every subcluster is `ZeroPlain` or `ZeroAlloc`: the cluster
    /// reads as all zeros regardless of the host-offset field. For a
    /// classic entry this is the qcow2 v3 all-zeroes flag
    /// (`QCOW_OFLAG_ZERO`, bit 0); for an extended entry it is a zero
    /// bitmap covering all 32 subclusters. The chain reader must
    /// zero-fill it and must NOT fall through to a backing layer
    /// (unlike `Unallocated`) nor read the host offset (unlike
    /// `Standard`).
    Zero,
    /// Every subcluster is `Normal`: the whole cluster is at the given
    /// host byte offset. A host offset of 0 is possible only in an
    /// image with an external data file, where it is a real offset
    /// into that file (`block/qcow2.h:724-733` at qemu v10.0.0).
    Standard(u64),
    /// Extended-L2 entry whose subclusters are of more than one type.
    /// (raw L2 word, subcluster bitmap)
    /// Bitmap bits 0-31 = allocation, bits 32-63 = zero. The L2 word
    /// is carried whole rather than as a host offset because the
    /// classifier needs its flags too: at host offset 0, `COPIED`
    /// decides between a data-file cluster and an unallocated one.
    /// Classify each subcluster with [`subcluster_range`], passing
    /// [`Qcow2State::has_data_file`].
    StandardSubclusters(u64, u64),
    /// Compressed cluster: raw L2 entry for offset/size parsing
    Compressed(u64),
    /// The entry is what qemu calls `QCOW2_SUBCLUSTER_INVALID`: alloc
    /// bits with no host cluster behind them (#650, #653), or a
    /// subcluster marked both allocated and zero. qemu fails the read
    /// with `EIO` ("Invalid cluster entry found",
    /// `block/qcow2-cluster.c:712-718` at v10.0.0); callers must refuse
    /// it too, not zero-fill it or read the host offset.
    Invalid,
    /// The entry classifies as valid, but the image has an external
    /// data file and the entry breaks one of qemu's rules for those: it
    /// is compressed, or its host cluster offset is not the guest
    /// cluster offset (#803). qemu fails the read with `EIO`
    /// (`block/qcow2-cluster.c:668-675` and `:696-704` at v10.0.0);
    /// callers must refuse it too, not inflate it from the image or read
    /// the data file at the entry's offset.
    DataFileRefused(DataFileEntryViolation),
    /// The entry breaks one of qemu's two host-offset corruption rules:
    /// an unaligned host cluster offset, or the all-zeroes flag in a
    /// pre-v3 image. qemu fails the read with `EIO`
    /// (`block/qcow2-cluster.c:657-694` at v10.0.0); callers must
    /// refuse it too, rather than reading the offset or zero-filling
    /// the cluster (#812).
    Malformed(MalformedEntryViolation),
}

// ============================================================================
// Subcluster classification (qemu's qcow2_get_subcluster_type)
// ============================================================================

/// Smallest `cluster_bits` an extended-L2 image may declare: 14, a
/// 16 KiB cluster, which is the smallest that divides into 32
/// subclusters of at least 512 bytes.
///
/// qemu enforces the subcluster size rather than the cluster size
/// (`Unsupported subcluster size: N` at open, and a matching refusal in
/// `qemu-img create`), but with `QCOW_EXTL2_SUBCLUSTERS_PER_CLUSTER`
/// fixed at 32 the two are the same rule. Expressed in bits because
/// that is the field an image actually carries.
pub const MIN_EXTENDED_L2_CLUSTER_BITS: u32 = 14;

/// Subclusters per cluster in an extended-L2 image
/// (`QCOW_EXTL2_SUBCLUSTERS_PER_CLUSTER`, `block/qcow2.h:81` at qemu
/// v10.0.0). A classic image has one subcluster per cluster.
pub const QCOW_EXTL2_SUBCLUSTERS_PER_CLUSTER: u32 = 32;

/// The type of one subcluster of a qcow2 L2 entry, as qemu's
/// `QCow2SubclusterType` (`block/qcow2.h:540-548` at v10.0.0) defines
/// it. This is the one place instar decides what an L2 entry means;
/// see [`subcluster_type`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SubclusterType {
    /// Data is at the entry's host offset (in the external data file,
    /// if the image has one).
    Normal,
    /// Reads as zeros; the entry also names a host cluster.
    ZeroAlloc,
    /// Reads as zeros; no host cluster.
    ZeroPlain,
    /// Reads from the backing layer (zeros without one); the entry
    /// names a host cluster that this subcluster does not use.
    UnallocatedAlloc,
    /// Reads from the backing layer (zeros without one); no host
    /// cluster.
    UnallocatedPlain,
    /// The whole cluster is compressed; the bitmap is not consulted.
    Compressed,
    /// The entry is corrupt and the read must fail. This is a property
    /// of the whole entry and bitmap, not of one subcluster's bits.
    Invalid,
}

/// qemu's `QCow2ClusterType` (`block/qcow2.h:532-538` at v10.0.0),
/// the whole-entry classification the subcluster type is built on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ClusterType {
    Unallocated,
    ZeroPlain,
    ZeroAlloc,
    Normal,
    Compressed,
}

/// Transcription of `qcow2_get_cluster_type` (`block/qcow2.h:713-737`
/// at qemu v10.0.0).
///
/// The zero flag (bit 0) only means "reads as zeros" without extended
/// L2; with extended L2 that is the bitmap's job. A host offset of 0
/// generally means unallocated, but with an external data file 0 is a
/// valid offset: every data-file cluster has refcount 1, so
/// `QCOW_OFLAG_COPIED` disambiguates (`:724-733`).
fn cluster_type(l2_entry: u64, extended_l2: bool, has_data_file: bool) -> ClusterType {
    if l2_entry & OFLAG_COMPRESSED != 0 {
        ClusterType::Compressed
    } else if l2_entry & QCOW_OFLAG_ZERO != 0 && !extended_l2 {
        if l2_entry & L2_OFFSET_MASK != 0 {
            ClusterType::ZeroAlloc
        } else {
            ClusterType::ZeroPlain
        }
    } else if l2_entry & L2_OFFSET_MASK == 0 {
        if has_data_file && l2_entry & OFLAG_COPIED != 0 {
            ClusterType::Normal
        } else {
            ClusterType::Unallocated
        }
    } else {
        ClusterType::Normal
    }
}

/// Whether an uncompressed L2 entry names a host cluster, as qemu's
/// cluster type decides it: true for `Normal` and `ZeroAlloc`, which
/// with an external data file includes `QCOW_OFLAG_COPIED` at host
/// offset 0, where qemu puts virtual cluster 0. A compressed entry is
/// false; its offset is a byte address with a sector count, not a
/// cluster.
pub fn l2_entry_names_host_cluster(l2_entry: u64, extended_l2: bool, has_data_file: bool) -> bool {
    matches!(
        cluster_type(l2_entry, extended_l2, has_data_file),
        ClusterType::Normal | ClusterType::ZeroAlloc
    )
}

/// Whether an L2 entry is a compressed cluster, as qemu's cluster type
/// decides it. Its offset field is a byte address with a sector count
/// packed above it, and the range it names can share host clusters
/// with other compressed clusters, so a caller that frees clusters has
/// to treat it separately rather than as "names no cluster".
pub fn l2_entry_is_compressed(l2_entry: u64, extended_l2: bool, has_data_file: bool) -> bool {
    cluster_type(l2_entry, extended_l2, has_data_file) == ClusterType::Compressed
}

/// Subclusters in one cluster: 32 with extended L2, else 1.
fn subclusters_per_cluster(extended_l2: bool) -> u32 {
    if extended_l2 {
        QCOW_EXTL2_SUBCLUSTERS_PER_CLUSTER
    } else {
        1
    }
}

/// Bitmap alloc bits for subclusters `[from, to)`
/// (`QCOW_OFLAG_SUB_ALLOC_RANGE`, `block/qcow2.h:88-89`). `to <= 32`.
fn sub_alloc_range(from: u32, to: u32) -> u32 {
    ((1u64 << to) - (1u64 << from)) as u32
}

/// Classify subcluster `sc_index` of an L2 entry.
///
/// Transcribes `qcow2_get_subcluster_type` (`block/qcow2.h:747-796` at
/// qemu v10.0.0) on top of `qcow2_get_cluster_type` (`:713-737`):
///
/// * `l2_entry` is the 64-bit L2 word and `bitmap` the extended-L2
///   subcluster bitmap (bits 0-31 allocated, bits 32-63 reads-as-zero),
///   ignored without extended L2.
/// * `has_data_file` is the header's `INCOMPAT_EXTERNAL_DATA` bit. With
///   it, `QCOW_OFLAG_COPIED` at host offset 0 is `Normal`.
/// * `Invalid` checks the *whole* entry and bitmap, not only the bits
///   for `sc_index` (`:739-745`): an alloc bit on an unallocated entry
///   (`:771-772`), or any subcluster both allocated and zero on a
///   normal entry (`:761-762`), makes every subcluster `Invalid`.
/// * A compressed entry is `Compressed` whatever its bitmap holds
///   (`:758-759`); `check` is where a non-zero bitmap there is flagged.
///
/// `sc_index` must be below 32 with extended L2 and 0 without it, as
/// qemu asserts (`:754`). An index outside the cluster is a caller bug;
/// it classifies as `Invalid` so the read fails closed rather than
/// consulting the wrong bits.
pub fn subcluster_type(
    l2_entry: u64,
    bitmap: u64,
    sc_index: u32,
    extended_l2: bool,
    has_data_file: bool,
) -> SubclusterType {
    if sc_index >= subclusters_per_cluster(extended_l2) {
        return SubclusterType::Invalid;
    }
    let ctype = cluster_type(l2_entry, extended_l2, has_data_file);
    if !extended_l2 {
        // block/qcow2.h:781-796.
        return match ctype {
            ClusterType::Compressed => SubclusterType::Compressed,
            ClusterType::ZeroPlain => SubclusterType::ZeroPlain,
            ClusterType::ZeroAlloc => SubclusterType::ZeroAlloc,
            ClusterType::Normal => SubclusterType::Normal,
            ClusterType::Unallocated => SubclusterType::UnallocatedPlain,
        };
    }

    let alloc_bits = bitmap as u32;
    let zero_bits = (bitmap >> 32) as u32;
    let sc_bit = 1u32 << sc_index;
    match ctype {
        ClusterType::Compressed => SubclusterType::Compressed,
        ClusterType::Normal => {
            if zero_bits & alloc_bits != 0 {
                SubclusterType::Invalid
            } else if zero_bits & sc_bit != 0 {
                SubclusterType::ZeroAlloc
            } else if alloc_bits & sc_bit != 0 {
                SubclusterType::Normal
            } else {
                SubclusterType::UnallocatedAlloc
            }
        }
        ClusterType::Unallocated => {
            if alloc_bits != 0 {
                SubclusterType::Invalid
            } else if zero_bits & sc_bit != 0 {
                SubclusterType::ZeroPlain
            } else {
                SubclusterType::UnallocatedPlain
            }
        }
        // cluster_type() yields ZeroPlain/ZeroAlloc only without
        // extended L2, which returned above (qemu: g_assert_not_reached,
        // :778-779). Fail closed rather than panic in the guest.
        ClusterType::ZeroPlain | ClusterType::ZeroAlloc => SubclusterType::Invalid,
    }
}

/// Classify subcluster `sc_from` and count how many contiguous
/// subclusters from it share its type.
///
/// Transcribes `qcow2_get_subcluster_range_type`
/// (`block/qcow2-cluster.c:395-429` at qemu v10.0.0). Returns the type
/// and the run length in subclusters, which is at least 1 and runs to
/// the end of the cluster at most. A compressed entry, and every entry
/// without extended L2, is one run to the end of the cluster (`:406-407`).
/// For `Invalid` the run length is 0, as qemu returns `-EINVAL`
/// (`:404-405`): there is nothing to read.
///
/// Like qemu's, a run of `UnallocatedAlloc` or `UnallocatedPlain` ends
/// at the next subcluster with either bitmap bit set (`:420-424`), and
/// a run of a zero type at the next subcluster without its zero bit
/// (`:415-418`).
pub fn subcluster_range(
    l2_entry: u64,
    bitmap: u64,
    sc_from: u32,
    extended_l2: bool,
    has_data_file: bool,
) -> (SubclusterType, u32) {
    let ty = subcluster_type(l2_entry, bitmap, sc_from, extended_l2, has_data_file);
    let per_cluster = subclusters_per_cluster(extended_l2);
    if ty == SubclusterType::Invalid {
        return (ty, 0);
    }
    if !extended_l2 || ty == SubclusterType::Compressed {
        return (ty, per_cluster - sc_from);
    }

    // sc_from < 32 here: subcluster_type() returned Invalid otherwise.
    let alloc_bits = bitmap as u32;
    let zero_bits = (bitmap >> 32) as u32;
    let below = sub_alloc_range(0, sc_from);
    let run = match ty {
        SubclusterType::Normal => (alloc_bits | below).trailing_ones() - sc_from,
        SubclusterType::ZeroPlain | SubclusterType::ZeroAlloc => {
            (zero_bits | below).trailing_ones() - sc_from
        }
        SubclusterType::UnallocatedPlain | SubclusterType::UnallocatedAlloc => {
            ((zero_bits | alloc_bits) & !below).trailing_zeros() - sc_from
        }
        // Handled above.
        SubclusterType::Compressed | SubclusterType::Invalid => 0,
    };
    (ty, run)
}

// ============================================================================
// Extended L2 subcluster bitmap validation (check)
// ============================================================================

/// What `qemu-img check` would say about an extended-L2 entry's
/// subcluster bitmap. `Ok` means it says nothing; each other variant is
/// one of its `ERROR` lines in `check_refcounts_l2`
/// (`block/qcow2-refcount.c` at qemu v10.0.0).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SubclusterBitmapStatus {
    /// Nothing to report.
    Ok,
    /// A compressed entry with a non-zero bitmap: "compressed cluster
    /// with non-zero subcluster allocation bitmap" (`:1717-1722`). See
    /// [`compressed_entry_has_bitmap`].
    CompressedNonZero,
    /// An allocated cluster (a host offset, or `QCOW_OFLAG_COPIED` at
    /// offset 0 with an external data file) with a subcluster both
    /// allocated and zero: "Allocated cluster has corrupted subcluster
    /// allocation bitmap" (`:1756-1761`).
    AllocAndZeroOverlap,
    /// An unallocated cluster with an allocation bit set: "Unallocated
    /// cluster has non-zero subcluster allocation map" (`:1838-1843`).
    /// This is #650's and #653's shape.
    UnallocatedWithAllocBits,
}

/// Whether a compressed extended-L2 entry carries a non-zero subcluster
/// bitmap, which `qemu-img check` reports (`block/qcow2-refcount.c:1717-1722`
/// at qemu v10.0.0) for any non-zero value, including
/// `0x0000_0000_ffff_ffff` (measured on qemu-img 10.0.13).
///
/// This is a check-only rule and deliberately not part of
/// [`subcluster_type`]: qemu's read path returns `COMPRESSED` without
/// looking at the bitmap (`block/qcow2.h:758-759`) and reads such an
/// entry, and so does instar, so a classifier that refused it would
/// diverge from qemu on read.
pub fn compressed_entry_has_bitmap(l2_entry: u64, sc_bitmap: u64) -> bool {
    l2_entry & OFLAG_COMPRESSED != 0 && sc_bitmap != 0
}

/// Classify an extended-L2 entry's bitmap the way `qemu-img check`
/// reports it.
///
/// Validity is [`subcluster_type`]'s: an entry is reported if and only
/// if the classifier calls it `Invalid`, or it is a compressed entry
/// with a bitmap ([`compressed_entry_has_bitmap`]). Which message an
/// invalid entry gets follows qemu's check, which tests the bitmap after
/// deciding whether the cluster is allocated: the classifier decides
/// that too, since with an empty bitmap a host cluster classifies as
/// `UnallocatedAlloc` and no host cluster as `UnallocatedPlain`.
///
/// A host cluster whose bitmap is empty is not reported: qemu reads it
/// as 32 `UnallocatedAlloc` subclusters and `qemu-img check` 10.0.13
/// accepts it.
pub fn validate_subcluster_bitmap(
    l2_entry: u64,
    sc_bitmap: u64,
    has_data_file: bool,
) -> SubclusterBitmapStatus {
    if compressed_entry_has_bitmap(l2_entry, sc_bitmap) {
        return SubclusterBitmapStatus::CompressedNonZero;
    }
    if subcluster_type(l2_entry, sc_bitmap, 0, true, has_data_file) != SubclusterType::Invalid {
        return SubclusterBitmapStatus::Ok;
    }
    match subcluster_type(l2_entry, 0, 0, true, has_data_file) {
        SubclusterType::UnallocatedAlloc => SubclusterBitmapStatus::AllocAndZeroOverlap,
        _ => SubclusterBitmapStatus::UnallocatedWithAllocBits,
    }
}

/// State for reading QCOW2 virtual content from a device.
///
/// Bundles the parsed header fields needed for L1/L2 lookup together
/// with per-device sector caches. Create with [`Qcow2State::init()`].
pub struct Qcow2State {
    pub device_idx: u32,
    /// The image's qcow2 version, from the header.
    ///
    /// Kept because one of qemu's corruption rules depends on it: the
    /// all-zeroes flag does not exist before v3, and an entry carrying
    /// it in a v2 image is corrupt rather than a zero cluster
    /// (issue #812).
    pub version: u32,
    pub cluster_size: u64,
    pub cluster_bits: u32,
    pub l1_size: u32,
    pub l1_table_offset: u64,
    /// Raw incompatible_features from the v3 header (0 for v2).
    pub incompatible_features: u64,
    /// Compression type from the v3 header (0=zlib, 1=zstd).
    pub compression_type: u8,
    /// Encryption method from the header (0=none, 1=AES-128-CBC, 2=LUKS).
    pub crypt_method: u32,
    /// Byte offset of the LUKS header extension data within the QCOW2 file.
    /// Only valid when crypt_method=2. The extension contains the full LUKS
    /// binary header and key material areas.
    pub luks_ext_offset: u64,
    /// Length of the LUKS header extension in bytes.
    pub luks_ext_len: u64,
    /// True when INCOMPAT_EXTENDED_L2 (bit 4) is set.
    pub extended_l2: bool,
    // Sector cache tracking for L1 table reads
    pub l1_cached_sector: u64,
    pub l1_cache_buf: *mut u8,
    // Sector cache tracking for L2 table reads
    pub l2_cached_sector: u64,
    pub l2_cache_buf: *mut u8,
}

// ============================================================================
// Pure allocation-counting helpers (no I/O, no_std)
// ============================================================================

/// Count allocated source bytes in a standard (non-extended-L2) L2 table
/// byte slice. Each entry is an 8-byte big-endian u64.
///
/// Counting rules (mirroring `Qcow2State::cluster_lookup` for the
/// non-extended-L2 case):
/// - `entry == 0` → unallocated (counts as 0).
/// - `entry != 0` → allocated (counts as `cluster_size`, whether the
///   entry is a standard or compressed cluster; the measure semantics
///   are "is there data here", not "how many host bytes does it cost").
///
/// `l2_bytes` may have a trailing partial entry; incomplete 8-byte
/// entries at the tail are ignored. `cluster_size == 0` defensively
/// returns 0 (the parser rejects such images in `Qcow2State::init`).
pub fn count_allocated_in_l2_standard(l2_bytes: &[u8], cluster_size: u64) -> u64 {
    if cluster_size == 0 {
        return 0;
    }
    let allocated = l2_bytes
        .chunks_exact(8)
        .filter(|c| u64::from_be_bytes([c[0], c[1], c[2], c[3], c[4], c[5], c[6], c[7]]) != 0)
        .count() as u64;
    allocated.saturating_mul(cluster_size)
}

/// Per-scan tracker for "number of target-aligned units touched by
/// allocated source data". Walk the source in virtual-offset order
/// and call [`TargetUnitTracker::observe_allocated`] once per
/// allocated source extent; the running count is in
/// [`TargetUnitTracker::target_units_with_data`].
///
/// `target_unit_size == 0` disables tracking — every method is a
/// no-op and the count stays at zero (the legacy
/// `ceil(allocated_bytes / target_unit_size)` fallback in
/// `measure_qcow2` etc. is used in that case). See bug #286.
pub struct TargetUnitTracker {
    pub target_unit_size: u64,
    /// Index of the last target unit seen, or `u64::MAX` if none yet.
    pub last_unit_idx: u64,
    pub target_units_with_data: u64,
}

impl TargetUnitTracker {
    pub fn new(target_unit_size: u64) -> Self {
        Self {
            target_unit_size,
            last_unit_idx: u64::MAX,
            target_units_with_data: 0,
        }
    }

    /// Note that the byte range `[virtual_offset, virtual_offset+len)`
    /// contains allocated source data. Adds the count of target units
    /// that range covers but which haven't been seen before. Caller
    /// must walk the source in non-decreasing virtual-offset order.
    pub fn observe_allocated(&mut self, virtual_offset: u64, len: u64) {
        if self.target_unit_size == 0 || len == 0 {
            return;
        }
        let unit = self.target_unit_size;
        let first = virtual_offset / unit;
        let last = virtual_offset.saturating_add(len - 1) / unit;
        let new_units = if self.last_unit_idx == u64::MAX || first > self.last_unit_idx {
            last - first + 1
        } else {
            last.saturating_sub(self.last_unit_idx)
        };
        self.target_units_with_data = self.target_units_with_data.saturating_add(new_units);
        if last > self.last_unit_idx || self.last_unit_idx == u64::MAX {
            self.last_unit_idx = last;
        }
    }
}

/// Count the source bytes `qemu-img measure` counts in a standard
/// (non-extended-L2) L2 table byte slice, feeding each counted entry's
/// virtual range into `tracker` so the scan can count target units
/// touched without a second pass.
///
/// An entry counts when [`subcluster_type`] makes it `Normal` or
/// `Compressed`: qemu's measure counts block-status `DATA` and skips
/// `ZERO` (`block/qcow2.c:5193-5202` at qemu v10.0.0), and
/// `qcow2_co_block_status` sets `DATA` for exactly those two types
/// (`:2178-2184`). So a zero-flagged entry does not count, and with
/// `has_data_file` an entry of `QCOW_OFLAG_COPIED` at host offset 0 (a
/// data-file image's virtual cluster 0) does.
///
/// `base_virtual_offset` is the virtual address covered by the first
/// entry in `l2_bytes`. `virtual_size` is the image's declared
/// virtual size; entries whose covered virtual range starts at or
/// past `virtual_size` are parsed but not counted (see "out-of-bounds
/// L2 entries" below).
///
/// # Out-of-bounds L2 entries
///
/// The qcow2 spec lets the L1 table cover more virtual address space
/// than the image's declared `size` (an L1 entry's coverage is
/// `cluster_size * entries_per_l2`, which is rarely an exact
/// divisor of `size`). On-disk L2 entries past `size` are legal —
/// they parse cleanly — but they describe clusters with no
/// guest-visible meaning. Counting them inflates `allocated_bytes`
/// past `virtual_size`, which breaks the invariant
/// `allocated_bytes <= virtual_size` that the measure path and
/// `fuzz_measure_scan` both depend on.
///
/// Per `docs/qcow2/qcow2-l1l2-tables.md`: allocated_bytes never exceeds
/// virtual_size; entries beyond virtual_size are parsed but not
/// counted. Last-cluster contributions are capped at
/// `virtual_size - cluster_start` so a cluster that straddles
/// `virtual_size` still contributes its in-bounds portion.
///
/// An entry inside `virtual_size` that breaks a data-file rule
/// ([`data_file_entry_violation`]) fails the count with its virtual
/// offset, since qemu's measure fails there too (#803).
pub fn walk_l2_standard(
    l2_bytes: &[u8],
    cluster_size: u64,
    // The image's qcow2 version, for the pre-v3 zero-flag rule.
    version: u32,
    base_virtual_offset: u64,
    virtual_size: u64,
    has_data_file: bool,
    tracker: &mut TargetUnitTracker,
) -> Result<u64, RefusedL2Entry> {
    if cluster_size == 0 {
        return Ok(0);
    }
    let mut allocated_bytes: u64 = 0;
    for (i, chunk) in l2_bytes.chunks_exact(8).enumerate() {
        let entry = u64::from_be_bytes([
            chunk[0], chunk[1], chunk[2], chunk[3], chunk[4], chunk[5], chunk[6], chunk[7],
        ]);
        let v = base_virtual_offset.saturating_add((i as u64).saturating_mul(cluster_size));
        if v >= virtual_size {
            // OOB: cluster starts at or past virtual_size; no
            // guest-visible bytes here. See doc comment.
            continue;
        }
        RefusedL2Entry::check_malformed(entry, 0, false, version, cluster_size, has_data_file, v)?;
        RefusedL2Entry::check_data_file(entry, 0, false, has_data_file, v)?;
        // A classic entry is never `Invalid` (block/qcow2.h:781-796).
        if !matches!(
            subcluster_type(entry, 0, 0, false, has_data_file),
            SubclusterType::Normal | SubclusterType::Compressed
        ) {
            continue;
        }
        let cluster_contrib = cluster_size.min(virtual_size - v);
        allocated_bytes = allocated_bytes.saturating_add(cluster_contrib);
        tracker.observe_allocated(v, cluster_contrib);
    }
    Ok(allocated_bytes)
}

/// Which of qemu's two rules for the L2 entries of an image with an
/// external data file an entry breaks (#803). Both are in
/// `qcow2_get_host_offset` (`block/qcow2-cluster.c:666-705` at qemu
/// v10.0.0), which applies them to an entry that has already classified
/// as valid; see [`data_file_entry_violation`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DataFileEntryViolation {
    /// A compressed entry: "Compressed cluster entry found in image with
    /// external data file" (`:668-675`).
    Compressed,
    /// A host cluster offset that is not the guest cluster offset:
    /// "External data file host cluster offset ... does not match guest
    /// cluster offset" (`:696-704`).
    HostOffsetMismatch,
}

impl DataFileEntryViolation {
    /// The [`shared::DataFileEntryRefusal`] status code that names this
    /// rule to the host.
    pub fn status(self) -> u32 {
        match self {
            Self::Compressed => shared::DataFileEntryRefusal::STATUS_COMPRESSED,
            Self::HostOffsetMismatch => shared::DataFileEntryRefusal::STATUS_HOST_OFFSET_MISMATCH,
        }
    }
}

/// Whether the L2 entry of the cluster at `guest_cluster_offset` breaks
/// one of qemu's data-file rules, and which.
///
/// Transcribes the checks in `qcow2_get_host_offset`
/// (`block/qcow2-cluster.c:665-705` at qemu v10.0.0). Without
/// `has_data_file` nothing is a violation. With it:
///
/// * a `Compressed` entry is refused (`:668-675`): a data-file image has
///   no compressed clusters, and its compressed bytes would have to come
///   from the metadata file;
/// * an entry that names a host cluster, which is every `Normal`,
///   `ZeroAlloc` or `UnallocatedAlloc` subcluster type (`:682-705`), is
///   refused when its host cluster offset is not `guest_cluster_offset`:
///   qemu maps a data file one to one. This includes `QCOW_OFLAG_COPIED`
///   at host offset 0, which is valid only for the cluster at guest
///   offset 0. The rule covers the zero and unallocated types too,
///   because qemu applies it before it decides whether to read.
///
/// An `Invalid` entry is not a violation here: qemu reaches its own
/// refusal for that first (`:666-667`, then `:712-718`), and so does
/// instar, through [`subcluster_type`]. The plain types carry no host
/// cluster and break neither rule.
///
/// qemu refuses an unaligned host cluster offset before it compares
/// offsets (`:687-695`), and so does instar, in
/// [`malformed_entry_violation`]. In a data-file image an unaligned
/// offset breaks both rules; the callers check the alignment first, so
/// it is reported as what it is rather than as a mismatch.
pub fn data_file_entry_violation(
    l2_entry: u64,
    bitmap: u64,
    extended_l2: bool,
    has_data_file: bool,
    guest_cluster_offset: u64,
) -> Option<DataFileEntryViolation> {
    if !has_data_file {
        return None;
    }
    match subcluster_type(l2_entry, bitmap, 0, extended_l2, true) {
        SubclusterType::Invalid => None,
        SubclusterType::Compressed => Some(DataFileEntryViolation::Compressed),
        _ if l2_entry_names_host_cluster(l2_entry, extended_l2, true)
            && l2_entry & L2_OFFSET_MASK != guest_cluster_offset =>
        {
            Some(DataFileEntryViolation::HostOffsetMismatch)
        }
        _ => None,
    }
}

/// Which of qemu's two host-offset corruption rules an L2 entry breaks.
///
/// Both live in `qcow2_get_host_offset` (`block/qcow2-cluster.c` at
/// qemu v10.0.0) rather than in `qcow2_get_subcluster_type`, which is
/// why transcribing the classifier did not pick them up, and both apply
/// to every qcow2 image rather than only to one with a data file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MalformedEntryViolation {
    /// The entry names a host cluster whose offset is not a multiple of
    /// the cluster size: "Cluster allocation offset %#llx unaligned"
    /// (`:686-694`).
    UnalignedHostOffset,
    /// The all-zeroes flag is set in an image whose version predates
    /// it: "Zero cluster entry found in pre-v3 image" (`:657-664`).
    ZeroFlagPreV3,
}

impl MalformedEntryViolation {
    /// The [`shared::MalformedL2EntryRefusal`] status code that names
    /// this rule to the host.
    pub fn status(self) -> u32 {
        match self {
            Self::UnalignedHostOffset => {
                shared::MalformedL2EntryRefusal::STATUS_UNALIGNED_HOST_OFFSET
            }
            Self::ZeroFlagPreV3 => shared::MalformedL2EntryRefusal::STATUS_ZERO_FLAG_PRE_V3,
        }
    }
}

/// Whether an L2 entry breaks one of qemu's two host-offset corruption
/// rules, and which.
///
/// `version` is the image's qcow2 version and `cluster_size` its
/// cluster size, both from the header. Checked in qemu's order: the
/// zero flag first (`:657-664`), then the alignment (`:686-694`).
///
/// * **The zero flag in a pre-v3 image.** Bit 0 of an L2 entry is the
///   all-zeroes flag from qcow2 v3 onward; in a v2 image it is not
///   defined, so qemu treats an entry carrying it as corrupt rather
///   than as a zero cluster. Without the rule instar served the
///   cluster as zeros, where the cluster's own host offset holds data:
///   measured as `instar convert -O raw` returning zeros for a cluster
///   `qemu-io` had written `0x55` into, while qemu-img refused the
///   image. The flag has no meaning under extended L2 either
///   ([`cluster_type`] ignores it there), and extended L2 requires v3,
///   so the rule is written against the classic entry.
/// * **An unaligned host cluster offset.** Every entry that names a
///   host cluster -- `Normal`, `ZeroAlloc` or `UnallocatedAlloc`, as
///   [`l2_entry_names_host_cluster`] has it -- must name a
///   cluster-aligned one. A compressed entry is exempt: its offset is
///   byte-granular with a length field beside it, and qemu applies the
///   check only on the path that reads a whole host cluster. Measured:
///   with the second L2 entry of a 64 KiB-cluster image patched to
///   `0x8000000000050200`, `qemu-img map`, `measure` and `convert` all
///   fail with `EIO`, while instar's `map` reported `"offset": 328192`
///   and its `measure` counted the cluster.
///
/// An `Invalid` entry is not reported here: the classifier's own
/// refusal reaches it first, as it does for the data-file rules.
pub fn malformed_entry_violation(
    l2_entry: u64,
    bitmap: u64,
    extended_l2: bool,
    version: u32,
    cluster_size: u64,
    has_data_file: bool,
) -> Option<MalformedEntryViolation> {
    let ty = subcluster_type(l2_entry, bitmap, 0, extended_l2, has_data_file);
    if matches!(ty, SubclusterType::Invalid) {
        return None;
    }
    // qemu reaches the version check inside the arm for a zero cluster,
    // so the entry has to classify as one first. Gating on the
    // classification rather than on bit 0 alone is what keeps a
    // *compressed* entry out of it: in a compressed entry the low bits
    // are part of the compressed size, not the all-zeroes flag, and a
    // real v2 image is full of them. `debian_etch_sparc_small.qcow2`,
    // a 2007 Debian image in the test suite, carries
    // `0x40800000000505e7` -- compressed, with bit 0 set -- and
    // refusing it would be refusing an image qemu-img converts.
    if version < 3
        && l2_entry & QCOW_OFLAG_ZERO != 0
        && matches!(ty, SubclusterType::ZeroPlain | SubclusterType::ZeroAlloc)
    {
        return Some(MalformedEntryViolation::ZeroFlagPreV3);
    }
    if cluster_size != 0
        && l2_entry_names_host_cluster(l2_entry, extended_l2, has_data_file)
        && !(l2_entry & L2_OFFSET_MASK).is_multiple_of(cluster_size)
    {
        return Some(MalformedEntryViolation::UnalignedHostOffset);
    }
    None
}

/// An L2 entry a metadata walk (measure, map) or the chain reader
/// refuses, and the virtual offset of the cluster it describes. qemu
/// fails the same walk or read with `EIO`, so the walkers stop and the
/// caller refuses the image rather than measuring or mapping it, and
/// the reader fails the read. Every refusal is raised through
/// `send_refused_l2_entry`, so all of them name the same offset for the
/// same entry, wherever in the cluster the read began.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RefusedL2Entry {
    /// [`subcluster_type`] classifies the entry `Invalid`: qemu's
    /// "Invalid cluster entry found". Raised as
    /// [`shared::InvalidL2EntryRefusal`].
    Invalid {
        /// Virtual byte offset of the cluster the entry describes.
        virtual_offset: u64,
    },
    /// The entry breaks a data-file rule (#803); see
    /// [`data_file_entry_violation`]. Raised as
    /// [`shared::DataFileEntryRefusal`].
    DataFile {
        /// Virtual byte offset of the cluster the entry describes.
        virtual_offset: u64,
        violation: DataFileEntryViolation,
    },
    /// The entry breaks one of qemu's two host-offset corruption rules
    /// (#812); see [`malformed_entry_violation`]. Raised as
    /// [`shared::MalformedL2EntryRefusal`].
    Malformed {
        /// Virtual byte offset of the cluster the entry describes.
        virtual_offset: u64,
        violation: MalformedEntryViolation,
    },
}

impl RefusedL2Entry {
    /// `Err` with the data-file refusal of the cluster at
    /// `guest_cluster_offset` if its entry breaks a data-file rule.
    fn check_data_file(
        l2_entry: u64,
        bitmap: u64,
        extended_l2: bool,
        has_data_file: bool,
        guest_cluster_offset: u64,
    ) -> Result<(), RefusedL2Entry> {
        match data_file_entry_violation(
            l2_entry,
            bitmap,
            extended_l2,
            has_data_file,
            guest_cluster_offset,
        ) {
            Some(violation) => Err(RefusedL2Entry::DataFile {
                virtual_offset: guest_cluster_offset,
                violation,
            }),
            None => Ok(()),
        }
    }

    /// `Err` with the malformed-entry refusal of the cluster at
    /// `guest_cluster_offset` if its entry breaks one of qemu's two
    /// host-offset rules.
    ///
    /// Checked before [`Self::check_data_file`] at every call site, so
    /// an unaligned offset in a data-file image -- which breaks both
    /// rules -- is reported as the alignment failure it is rather than
    /// as a host-offset mismatch.
    fn check_malformed(
        l2_entry: u64,
        bitmap: u64,
        extended_l2: bool,
        version: u32,
        cluster_size: u64,
        has_data_file: bool,
        guest_cluster_offset: u64,
    ) -> Result<(), RefusedL2Entry> {
        match malformed_entry_violation(
            l2_entry,
            bitmap,
            extended_l2,
            version,
            cluster_size,
            has_data_file,
        ) {
            Some(violation) => Err(RefusedL2Entry::Malformed {
                virtual_offset: guest_cluster_offset,
                violation,
            }),
            None => Ok(()),
        }
    }
}

/// Count the source bytes `qemu-img measure` counts in an extended-L2
/// (16-byte entry) L2 table byte slice. Each entry is two big-endian
/// u64s: `l2_entry` followed by `sc_bitmap`.
///
/// Every subcluster is classified by [`subcluster_range`]. As in
/// [`walk_l2_standard`], `Normal` subclusters count (`cluster_size / 32`
/// each) and a `Compressed` entry counts as one whole cluster; zero and
/// unallocated subclusters do not. With `has_data_file`, an entry of
/// `QCOW_OFLAG_COPIED` at host offset 0 is a data-file cluster and its
/// allocated subclusters count.
///
/// Each counted run's virtual range is fed into `tracker`, as
/// [`walk_l2_standard`] does, so measure counts the target clusters
/// that qemu's measure rounds every data run up to (`:5197-5201`).
///
/// An `Invalid` entry inside `virtual_size`, or one that breaks a
/// data-file rule ([`data_file_entry_violation`], #803), fails the count
/// with its virtual offset, since qemu's measure fails there too.
///
/// `l2_bytes` may have a trailing partial entry; incomplete 16-byte
/// pairs at the tail are ignored. `cluster_size == 0` defensively
/// returns 0 (the parser rejects such images in `Qcow2State::init`).
///
/// `base_virtual_offset` is the virtual address covered by the first
/// pair in `l2_bytes`; entries with `cluster_start >= virtual_size`
/// are skipped. See [`walk_l2_standard`] for the rationale on
/// out-of-bounds L2 entries.
pub fn count_allocated_in_l2_extended(
    l2_bytes: &[u8],
    cluster_size: u64,
    // The image's qcow2 version, for the pre-v3 zero-flag rule.
    version: u32,
    base_virtual_offset: u64,
    virtual_size: u64,
    has_data_file: bool,
    tracker: &mut TargetUnitTracker,
) -> Result<u64, RefusedL2Entry> {
    if cluster_size == 0 {
        return Ok(0);
    }
    let subcluster_size = cluster_size / QCOW_EXTL2_SUBCLUSTERS_PER_CLUSTER as u64;
    let mut total: u64 = 0;
    for (i, chunk) in l2_bytes.chunks_exact(16).enumerate() {
        let l2_entry = u64::from_be_bytes([
            chunk[0], chunk[1], chunk[2], chunk[3], chunk[4], chunk[5], chunk[6], chunk[7],
        ]);
        let sc_bitmap = u64::from_be_bytes([
            chunk[8], chunk[9], chunk[10], chunk[11], chunk[12], chunk[13], chunk[14], chunk[15],
        ]);

        let cluster_start =
            base_virtual_offset.saturating_add((i as u64).saturating_mul(cluster_size));
        if cluster_start >= virtual_size {
            // OOB: cluster starts at or past virtual_size; no
            // guest-visible bytes here. See `walk_l2_standard`.
            continue;
        }
        let cluster_cap = cluster_size.min(virtual_size - cluster_start);
        RefusedL2Entry::check_malformed(
            l2_entry,
            sc_bitmap,
            true,
            version,
            cluster_size,
            has_data_file,
            cluster_start,
        )?;
        RefusedL2Entry::check_data_file(l2_entry, sc_bitmap, true, has_data_file, cluster_start)?;

        let mut sc: u32 = 0;
        while sc < QCOW_EXTL2_SUBCLUSTERS_PER_CLUSTER {
            let (ty, run) = subcluster_range(l2_entry, sc_bitmap, sc, true, has_data_file);
            let counted_run = match ty {
                SubclusterType::Invalid => {
                    return Err(RefusedL2Entry::Invalid {
                        virtual_offset: cluster_start,
                    });
                }
                SubclusterType::Normal | SubclusterType::Compressed => {
                    // A compressed run is the whole cluster: one full
                    // cluster's worth of decompressed data.
                    let run_start = (sc as u64).saturating_mul(subcluster_size);
                    let run_len = (run as u64)
                        .saturating_mul(subcluster_size)
                        .min(cluster_cap.saturating_sub(run_start));
                    if run_len > 0 {
                        tracker.observe_allocated(cluster_start + run_start, run_len);
                    }
                    run_len
                }
                // Every arm is named, so that a new subcluster type is a
                // compile error here rather than silently not counted.
                SubclusterType::ZeroPlain
                | SubclusterType::ZeroAlloc
                | SubclusterType::UnallocatedPlain
                | SubclusterType::UnallocatedAlloc => 0,
            };
            total = total.saturating_add(counted_run);
            sc += run;
        }
    }
    Ok(total)
}

/// The map state of a run of subclusters of type `ty` whose first byte
/// is at `host_offset` (the entry's host offset plus the run's offset
/// into the cluster), or `None` for `Invalid`.
///
/// This is `qcow2_co_block_status` (`block/qcow2.c:2171-2192` at qemu
/// v10.0.0): `NORMAL`, `ZERO_ALLOC` and `UNALLOCATED_ALLOC` report the
/// host offset, so `qemu-img map` prints an `offset` for all three;
/// the zero types are `zero` and present, and the unallocated types are
/// neither present nor data. With an external data file the offset is
/// into the data file, as qemu's is. A compressed cluster stays `Data`
/// at its masked L2 offset, which is instar's existing (divergent)
/// report for it (see `docs/map.md`).
fn map_state_for(ty: SubclusterType, host_offset: u64) -> Option<MapExtentState> {
    Some(match ty {
        SubclusterType::Normal | SubclusterType::Compressed => MapExtentState::Data {
            file_offset: host_offset,
        },
        SubclusterType::ZeroAlloc => MapExtentState::ZeroAllocatedAt {
            file_offset: host_offset,
        },
        SubclusterType::ZeroPlain => MapExtentState::ZeroAllocated,
        SubclusterType::UnallocatedAlloc => MapExtentState::HoleAt {
            file_offset: host_offset,
        },
        SubclusterType::UnallocatedPlain => MapExtentState::Hole,
        SubclusterType::Invalid => return None,
    })
}

/// Classify one standard-L2 entry into a single `MapExtent`.
///
/// The entry's type comes from [`subcluster_type`], and its state from
/// what `qemu-img map` reports for that type (see `map_state_for`):
///
/// - `Normal` → `Data` at the host offset. With `has_data_file`, an
///   entry of `QCOW_OFLAG_COPIED` at host offset 0 is `Normal`: a
///   data-file image's virtual cluster 0 is data at offset 0.
/// - `Compressed` → `Data` at `entry & L2_OFFSET_MASK`. For map's
///   purposes the compressed cluster occupies one cluster's worth of
///   virtual space at the masked file offset; the embedded
///   length-in-sectors field is not extracted.
/// - `ZeroAlloc` (the zero flag with a host offset) →
///   `ZeroAllocatedAt` the host offset; `ZeroPlain` → `ZeroAllocated`.
/// - `UnallocatedPlain` (host offset 0 otherwise) → `Hole`.
///
/// `cluster_size` is the extent's length. `virtual_offset` is the
/// virtual address of the cluster's first byte; the caller is
/// responsible for clamping `length` against virtual_size if the
/// cluster straddles end-of-image.
///
/// `Err` if the entry breaks a data-file rule
/// ([`data_file_entry_violation`]), which `qemu-img map` fails on with
/// `EIO` (#803).
pub fn classify_qcow2_l2_standard(
    entry: u64,
    virtual_offset: u64,
    cluster_size: u64,
    version: u32,
    has_data_file: bool,
) -> Result<MapExtent, RefusedL2Entry> {
    RefusedL2Entry::check_malformed(
        entry,
        0,
        false,
        version,
        cluster_size,
        has_data_file,
        virtual_offset,
    )?;
    RefusedL2Entry::check_data_file(entry, 0, false, has_data_file, virtual_offset)?;
    let ty = subcluster_type(entry, 0, 0, false, has_data_file);
    Ok(MapExtent {
        start: virtual_offset,
        length: cluster_size,
        // A classic entry is never `Invalid` (block/qcow2.h:781-796).
        state: map_state_for(ty, entry & L2_OFFSET_MASK).unwrap_or(MapExtentState::Hole),
    })
}

/// Classify one extended-L2 entry by pushing one `MapExtent` per run of
/// same-typed subclusters through the supplied coalescer.
///
/// Each cluster has 32 subclusters of size `cluster_size / 32`, and the
/// runs come from [`subcluster_range`], so the types are qemu's (see
/// [`classify_qcow2_l2_standard`] for how a type becomes a state). A
/// `Normal`, `ZeroAlloc` or `UnallocatedAlloc` run reports
/// `host_offset + first_subcluster * subcluster_size`; with
/// `has_data_file` that is an offset into the data file, and host
/// offset 0 is a real one. A compressed entry is one `Data` run at its
/// masked L2 offset (qemu does not consult its bitmap).
///
/// The caller is responsible for clamping `cluster_length` to
/// virtual_size if the cluster straddles end-of-image. Returns
/// `Ok(false)` if the coalescer signalled abort, and `Err` if the entry
/// is `Invalid` or breaks a data-file rule ([`data_file_entry_violation`],
/// #803), both of which `qemu-img map` fails on with `EIO`; nothing is
/// pushed for a refused entry.
pub fn classify_qcow2_l2_extended<F: FnMut(MapExtent) -> bool>(
    l2_entry: u64,
    sc_bitmap: u64,
    virtual_offset: u64,
    cluster_size: u64,
    cluster_length: u64,
    version: u32,
    has_data_file: bool,
    sink: &mut MapExtentCoalescer<'_, F>,
) -> Result<bool, RefusedL2Entry> {
    if cluster_size == 0 || cluster_length == 0 {
        return Ok(true);
    }
    let subcluster_size = cluster_size / QCOW_EXTL2_SUBCLUSTERS_PER_CLUSTER as u64;
    if subcluster_size == 0 {
        return Ok(true);
    }
    RefusedL2Entry::check_malformed(
        l2_entry,
        sc_bitmap,
        true,
        version,
        cluster_size,
        has_data_file,
        virtual_offset,
    )?;
    RefusedL2Entry::check_data_file(l2_entry, sc_bitmap, true, has_data_file, virtual_offset)?;
    let host_offset = l2_entry & L2_OFFSET_MASK;

    let mut sc: u32 = 0;
    while sc < QCOW_EXTL2_SUBCLUSTERS_PER_CLUSTER {
        let (ty, run) = subcluster_range(l2_entry, sc_bitmap, sc, true, has_data_file);
        let run_start = (sc as u64).saturating_mul(subcluster_size);
        let Some(state) = map_state_for(ty, host_offset.saturating_add(run_start)) else {
            return Err(RefusedL2Entry::Invalid { virtual_offset });
        };
        // Clamp the run against the cluster's remaining length so it
        // never exceeds the cluster's effective span (caller-supplied
        // `cluster_length` accounts for end-of-image clamping).
        if run_start >= cluster_length {
            break;
        }
        let run_len = (run as u64)
            .saturating_mul(subcluster_size)
            .min(cluster_length - run_start);
        let cont = sink.push(MapExtent {
            start: virtual_offset.saturating_add(run_start),
            length: run_len,
            state,
        });
        if !cont {
            return Ok(false);
        }
        sc += run;
    }
    Ok(true)
}

impl Qcow2State {
    /// Return the bitmask of incompatible features that are set but
    /// not in `supported_mask`. Returns 0 if all set features are
    /// supported.
    pub fn unsupported_incompat_features(&self, supported_mask: u64) -> u64 {
        self.incompatible_features & !supported_mask
    }

    /// Initialize QCOW2 state by reading the header from a device.
    ///
    /// Reads version, cluster_bits, L1 table size/offset, and v3
    /// feature fields from the device header and validates them.
    /// Returns `None` if the header is invalid or I/O fails.
    ///
    /// Rejects clusters larger than `MAX_CLUSTER_SIZE` (2 MiB). Large
    /// clusters are read in `MAX_SECTOR_SIZE`-sized chunks by callers.
    ///
    /// # Safety
    ///
    /// `l1_cache_buf` and `l2_cache_buf` must each point to at least
    /// `MAX_SECTOR_SIZE` writable bytes. `call_table` must be valid.
    pub unsafe fn init(
        call_table: &CallTable,
        device_idx: u32,
        sector_size: usize,
        input_capacity: u64,
        l1_cache_buf: *mut u8,
        l2_cache_buf: *mut u8,
        bytes_read: &mut u64,
    ) -> Option<Qcow2State> {
        let mut state = Qcow2State {
            device_idx,
            // Overwritten from the header below; a state that has not
            // read its version yet must not read like a v3 image.
            version: 0,
            cluster_size: 0,
            cluster_bits: 0,
            l1_size: 0,
            l1_table_offset: 0,
            incompatible_features: 0,
            compression_type: 0,
            crypt_method: 0,
            luks_ext_offset: 0,
            luks_ext_len: 0,
            extended_l2: false,
            l1_cached_sector: u64::MAX,
            l1_cache_buf,
            l2_cached_sector: u64::MAX,
            l2_cache_buf,
        };

        // Read version (must be 2 or 3)
        let version = read_u32_be_cached(
            call_table,
            device_idx,
            VERSION_OFFSET as u64,
            sector_size,
            input_capacity,
            &mut state.l1_cached_sector,
            state.l1_cache_buf,
            bytes_read,
        )?;
        if version != 2 && version != 3 {
            return None;
        }
        state.version = version;

        // Read cluster_bits
        let cluster_bits = read_u32_be_cached(
            call_table,
            device_idx,
            CLUSTER_BITS_OFFSET as u64,
            sector_size,
            input_capacity,
            &mut state.l1_cached_sector,
            state.l1_cache_buf,
            bytes_read,
        )?;
        if !(9..=21).contains(&cluster_bits) {
            return None;
        }
        let cluster_size = 1u64 << cluster_bits;
        // Reject clusters larger than our maximum supported size
        if cluster_size > MAX_CLUSTER_SIZE as u64 {
            return None;
        }
        state.cluster_bits = cluster_bits;
        state.cluster_size = cluster_size;

        // Read virtual size (validates header readability)
        let _virtual_size = read_u64_be_cached(
            call_table,
            device_idx,
            SIZE_OFFSET as u64,
            sector_size,
            input_capacity,
            &mut state.l1_cached_sector,
            state.l1_cache_buf,
            bytes_read,
        )?;

        // Read crypt_method (offset 32, 4 bytes)
        state.crypt_method = read_u32_be_cached(
            call_table,
            device_idx,
            CRYPT_METHOD_OFFSET as u64,
            sector_size,
            input_capacity,
            &mut state.l1_cached_sector,
            state.l1_cache_buf,
            bytes_read,
        )?;

        // Read v3 feature fields (incompatible_features at offset 72,
        // compression_type at offset 104). For v2, these default to 0.
        if version >= 3 {
            state.incompatible_features = read_u64_be_cached(
                call_table,
                device_idx,
                INCOMPATIBLE_FEATURES_OFFSET as u64,
                sector_size,
                input_capacity,
                &mut state.l1_cached_sector,
                state.l1_cache_buf,
                bytes_read,
            )?;
            state.extended_l2 = (state.incompatible_features & INCOMPAT_EXTENDED_L2) != 0;
            // An extended-L2 image needs subclusters of at least 512
            // bytes, so clusters of at least 16 KiB, which is what
            // qemu enforces at open ("Unsupported subcluster size")
            // and what `QcowHeader::parse` refuses (issue #805). The
            // host refuses such an image before the guest runs, but
            // the guest is told the format rather than probing for
            // it, so the reader checks for itself.
            if state.extended_l2 && cluster_bits < MIN_EXTENDED_L2_CLUSTER_BITS {
                return None;
            }

            // compression_type is a single byte at offset 104.
            // Read the containing u32 at offset 104 and take the
            // high byte (big-endian: byte at offset 104 is bits
            // 31-24 of the u32 at 104).
            let ct_word = read_u32_be_cached(
                call_table,
                device_idx,
                COMPRESSION_TYPE_OFFSET as u64,
                sector_size,
                input_capacity,
                &mut state.l1_cached_sector,
                state.l1_cache_buf,
                bytes_read,
            )?;
            state.compression_type = (ct_word >> 24) as u8;

            // If crypt_method=2, scan header extensions to find the LUKS
            // header extension offset. Extensions start at header_length.
            if state.crypt_method == 2 {
                let header_length = read_u32_be_cached(
                    call_table,
                    device_idx,
                    HEADER_LENGTH_OFFSET as u64,
                    sector_size,
                    input_capacity,
                    &mut state.l1_cached_sector,
                    state.l1_cache_buf,
                    bytes_read,
                )? as u64;

                let mut ext_off = header_length;
                // Scan up to 1MB of extensions (generous upper bound)
                while ext_off + 8 < 1024 * 1024 {
                    let ext_type = read_u32_be_cached(
                        call_table,
                        device_idx,
                        ext_off,
                        sector_size,
                        input_capacity,
                        &mut state.l1_cached_sector,
                        state.l1_cache_buf,
                        bytes_read,
                    );
                    let ext_type = match ext_type {
                        Some(v) => v,
                        None => break,
                    };
                    let ext_len = read_u32_be_cached(
                        call_table,
                        device_idx,
                        ext_off + 4,
                        sector_size,
                        input_capacity,
                        &mut state.l1_cached_sector,
                        state.l1_cache_buf,
                        bytes_read,
                    );
                    let ext_len = match ext_len {
                        Some(v) => v as u64,
                        None => break,
                    };

                    if ext_type == EXT_END {
                        break;
                    }
                    if ext_type == EXT_ENCRYPT_HEADER && ext_len >= 16 {
                        // Extension data is a pointer: offset (u64 BE) + length (u64 BE)
                        // pointing to the actual LUKS header elsewhere in the file.
                        let ptr_off = ext_off + 8;
                        let hi = read_u32_be_cached(
                            call_table,
                            device_idx,
                            ptr_off,
                            sector_size,
                            input_capacity,
                            &mut state.l1_cached_sector,
                            state.l1_cache_buf,
                            bytes_read,
                        );
                        let lo = read_u32_be_cached(
                            call_table,
                            device_idx,
                            ptr_off + 4,
                            sector_size,
                            input_capacity,
                            &mut state.l1_cached_sector,
                            state.l1_cache_buf,
                            bytes_read,
                        );
                        if let (Some(h), Some(l)) = (hi, lo) {
                            state.luks_ext_offset = ((h as u64) << 32) | (l as u64);
                        }
                        let hi2 = read_u32_be_cached(
                            call_table,
                            device_idx,
                            ptr_off + 8,
                            sector_size,
                            input_capacity,
                            &mut state.l1_cached_sector,
                            state.l1_cache_buf,
                            bytes_read,
                        );
                        let lo2 = read_u32_be_cached(
                            call_table,
                            device_idx,
                            ptr_off + 12,
                            sector_size,
                            input_capacity,
                            &mut state.l1_cached_sector,
                            state.l1_cache_buf,
                            bytes_read,
                        );
                        if let (Some(h), Some(l)) = (hi2, lo2) {
                            state.luks_ext_len = ((h as u64) << 32) | (l as u64);
                        }
                        break;
                    }
                    // Move to next (8-byte aligned)
                    ext_off += 8 + ((ext_len + 7) & !7);
                }
            }
        }

        // Read L1 table size
        let l1_size = read_u32_be_cached(
            call_table,
            device_idx,
            L1_SIZE_OFFSET as u64,
            sector_size,
            input_capacity,
            &mut state.l1_cached_sector,
            state.l1_cache_buf,
            bytes_read,
        )?;
        state.l1_size = l1_size;

        // Read L1 table offset
        let l1_table_offset = read_u64_be_cached(
            call_table,
            device_idx,
            L1_TABLE_OFFSET_OFFSET as u64,
            sector_size,
            input_capacity,
            &mut state.l1_cached_sector,
            state.l1_cache_buf,
            bytes_read,
        )?;

        // Validate L1 table bounds
        let actual_size = input_capacity.saturating_mul(sector_size as u64);
        if l1_table_offset == 0 || l1_table_offset >= actual_size {
            return None;
        }
        let l1_table_end = l1_table_offset.checked_add((l1_size as u64).saturating_mul(8))?;
        if l1_table_end > actual_size {
            return None;
        }

        state.l1_table_offset = l1_table_offset;

        // Invalidate cache for subsequent L1/L2 reads
        state.l1_cached_sector = u64::MAX;
        state.l2_cached_sector = u64::MAX;

        Some(state)
    }

    /// Look up the host cluster for a given virtual offset.
    ///
    /// Returns the cluster's [`ClusterLookup`] verdict, classified by
    /// [`subcluster_type`] with the image's external-data-file flag and
    /// checked against the data-file rules ([`data_file_entry_violation`]),
    /// or `None` on I/O error (including a failed subcluster bitmap read).
    ///
    /// # Safety
    ///
    /// `call_table` must be valid. Cache buffers must still be valid.
    pub unsafe fn cluster_lookup(
        &mut self,
        call_table: &CallTable,
        virtual_offset: u64,
        sector_size: usize,
        input_capacity: u64,
        bytes_read: &mut u64,
    ) -> Option<ClusterLookup> {
        let cluster_size = self.cluster_size;
        let entry_size: u64 = if self.extended_l2 { 16 } else { 8 };
        let entries_per_l2 = cluster_size / entry_size;

        // Calculate L1 and L2 indices
        let l2_coverage = cluster_size * entries_per_l2;
        let l1_index = virtual_offset / l2_coverage;
        let l2_index = (virtual_offset / cluster_size) % entries_per_l2;

        // Bounds check L1 index
        if l1_index >= self.l1_size as u64 {
            return Some(ClusterLookup::Unallocated);
        }

        // Read L1 entry
        let l1_byte_offset = self.l1_table_offset.checked_add(l1_index.checked_mul(8)?)?;
        let l1_entry = read_u64_be_cached(
            call_table,
            self.device_idx,
            l1_byte_offset,
            sector_size,
            input_capacity,
            &mut self.l1_cached_sector,
            self.l1_cache_buf,
            bytes_read,
        )?;

        // L1 entry of 0 means unallocated
        let l2_table_offset = l1_entry & L2_OFFSET_MASK;
        if l2_table_offset == 0 {
            return Some(ClusterLookup::Unallocated);
        }

        // Validate L2 table offset against device capacity
        let actual_size = input_capacity.checked_mul(sector_size as u64)?;
        if l2_table_offset >= actual_size {
            return None;
        }

        // Read L2 entry (first 8 bytes of each 8- or 16-byte entry)
        let l2_byte_offset = l2_table_offset.checked_add(l2_index.checked_mul(entry_size)?)?;
        let l2_entry = read_u64_be_cached(
            call_table,
            self.device_idx,
            l2_byte_offset,
            sector_size,
            input_capacity,
            &mut self.l2_cached_sector,
            self.l2_cache_buf,
            bytes_read,
        )?;

        // For extended L2, read the subcluster bitmap (second 8 bytes).
        // A failed read fails the lookup: treating it as an empty bitmap
        // would turn an I/O error into "nothing allocated" and read the
        // backing file or zeros in place of the data.
        let bitmap = if self.extended_l2 {
            read_u64_be_cached(
                call_table,
                self.device_idx,
                l2_byte_offset + 8,
                sector_size,
                input_capacity,
                &mut self.l2_cached_sector,
                self.l2_cache_buf,
                bytes_read,
            )?
        } else {
            0
        };

        Some(self.classify_l2_entry(
            l2_entry,
            bitmap,
            virtual_offset - virtual_offset % cluster_size,
        ))
    }

    /// Whether the header sets `INCOMPAT_EXTERNAL_DATA`, which makes
    /// host offset 0 a real data-file offset (`block/qcow2.h:724-733`
    /// at qemu v10.0.0).
    pub fn has_data_file(&self) -> bool {
        self.incompatible_features & INCOMPAT_EXTERNAL_DATA != 0
    }

    /// Reduce an L2 entry to a whole-cluster verdict through
    /// [`subcluster_range`]. The cluster has one type when the run that
    /// starts at subcluster 0 covers it; otherwise it is mixed and the
    /// caller classifies each subcluster itself.
    ///
    /// `guest_cluster_offset` is the virtual offset of the cluster the
    /// entry describes. A valid entry that breaks a data-file rule is
    /// `DataFileRefused` whatever its subcluster types, because qemu
    /// checks the rules before it decides how to read any of them.
    fn classify_l2_entry(
        &self,
        l2_entry: u64,
        bitmap: u64,
        guest_cluster_offset: u64,
    ) -> ClusterLookup {
        let extended_l2 = self.extended_l2;
        let has_data_file = self.has_data_file();
        let (ty, run) = subcluster_range(l2_entry, bitmap, 0, extended_l2, has_data_file);
        if let Some(violation) = malformed_entry_violation(
            l2_entry,
            bitmap,
            extended_l2,
            self.version,
            self.cluster_size,
            has_data_file,
        ) {
            return ClusterLookup::Malformed(violation);
        }
        if let Some(violation) = data_file_entry_violation(
            l2_entry,
            bitmap,
            extended_l2,
            has_data_file,
            guest_cluster_offset,
        ) {
            return ClusterLookup::DataFileRefused(violation);
        }
        match ty {
            SubclusterType::Invalid => ClusterLookup::Invalid,
            SubclusterType::Compressed => ClusterLookup::Compressed(l2_entry),
            _ if run < subclusters_per_cluster(extended_l2) => {
                ClusterLookup::StandardSubclusters(l2_entry, bitmap)
            }
            SubclusterType::Normal => ClusterLookup::Standard(l2_entry & L2_OFFSET_MASK),
            SubclusterType::ZeroPlain | SubclusterType::ZeroAlloc => ClusterLookup::Zero,
            SubclusterType::UnallocatedPlain | SubclusterType::UnallocatedAlloc => {
                ClusterLookup::Unallocated
            }
        }
    }

    /// Walk the L1 / L2 tables and produce an `AllocationSummary` for
    /// the active image.
    ///
    /// Reports allocations in the top layer only; backing-chain
    /// composition (shadowing across layers) is the caller's
    /// responsibility. The measure host does not do it yet, so
    /// `instar measure` reports top-layer allocations only (#642).
    ///
    /// `virtual_size` must be supplied by the caller because
    /// `Qcow2State` does not store it.
    ///
    /// For each non-zero L1 entry, the L2 table at the masked host
    /// offset is read in `MAX_SECTOR_SIZE`-aligned chunks and counted
    /// via [`walk_l2_standard`] or [`count_allocated_in_l2_extended`]
    /// depending on `self.extended_l2`. The per-chunk byte slice is
    /// always an entry-aligned multiple (8 divides every sector size we
    /// support, and 16 divides `MAX_SECTOR_SIZE = 65536`), so the
    /// pure helpers always see whole entries.
    ///
    /// Returns `None` on an I/O failure or adversarial L2 offset, and on
    /// an L2 entry the classifier calls `Invalid` or that breaks a
    /// data-file rule, after raising [`shared::InvalidL2EntryRefusal`] or
    /// [`shared::DataFileEntryRefusal`] for it (qemu-img measure fails
    /// there with `EIO`).
    ///
    /// # Safety
    ///
    /// `call_table` must be valid. `l1_cache_buf` and `l2_cache_buf`
    /// must still be valid and each point to at least
    /// `MAX_SECTOR_SIZE` writable bytes.
    pub unsafe fn scan_allocation(
        &mut self,
        call_table: &CallTable,
        sector_size: usize,
        input_capacity: u64,
        virtual_size: u64,
        target_unit_size: u64,
        bytes_read: &mut u64,
    ) -> Option<AllocationSummary> {
        let cluster_size = self.cluster_size;
        let extended_l2 = self.extended_l2;
        let has_data_file = self.has_data_file();
        let version = self.version;
        let l1_size = self.l1_size as u64;
        let l1_table_offset = self.l1_table_offset;

        let mut allocated_bytes: u64 = 0;
        // Target-unit tracker: counts the target clusters that hold
        // source data, which qemu's measure rounds each data run up
        // to. See bug #286. A scan with no data leaves it at 0, which
        // makes `measure_*` fall back to the legacy approximation.
        let mut tracker = TargetUnitTracker::new(target_unit_size);
        // Virtual address covered by one L2 table (entries_per_l2 *
        // cluster_size). Bytes 0..l2_coverage of the source virtual
        // address space map to L1 entry 0, l2_coverage..2*l2_coverage
        // to L1 entry 1, and so on.
        let entries_per_l2: u64 = cluster_size / if extended_l2 { 16 } else { 8 };
        let l2_coverage = cluster_size.checked_mul(entries_per_l2)?;

        for l1_index in 0..l1_size {
            let l1_byte_offset = l1_table_offset.checked_add(l1_index.checked_mul(8)?)?;
            let l1_entry = read_u64_be_cached(
                call_table,
                self.device_idx,
                l1_byte_offset,
                sector_size,
                input_capacity,
                &mut self.l1_cached_sector,
                self.l1_cache_buf,
                bytes_read,
            )?;

            let l2_table_offset = l1_entry & L2_OFFSET_MASK;
            if l2_table_offset == 0 {
                // L2 table not allocated; all clusters in its
                // coverage range are unallocated.
                continue;
            }

            // Walk the L2 table (cluster_size bytes) in sector-sized
            // chunks. The L2 cache is per-sector, so invalidate it
            // before each new L2 so the cached_sector tracker doesn't
            // serve a stale sector from a previous L2.
            self.l2_cached_sector = u64::MAX;

            // Reject obviously-invalid L2 offsets up front: an L2
            // table that starts past the end of the device cannot
            // possibly hold valid entries. The sector-level capacity
            // check inside the read loop also catches OOB reads,
            // but short-circuiting here avoids computing very large
            // sector counts for adversarial L1 entries (mirrors the
            // pattern in `cluster_lookup`).
            let device_byte_capacity = input_capacity.checked_mul(sector_size as u64)?;
            if l2_table_offset >= device_byte_capacity {
                return None;
            }
            let l2_end_byte = l2_table_offset.checked_add(cluster_size)?;
            let l2_start_sector = l2_table_offset / sector_size as u64;
            let l2_end_sector =
                l2_end_byte.checked_add(sector_size as u64 - 1)? / sector_size as u64;

            let mut l2_bytes_consumed: u64 = 0;

            let mut sector = l2_start_sector;
            while sector < l2_end_sector {
                if sector >= input_capacity {
                    return None;
                }
                if !(call_table.read_input_sector)(
                    self.device_idx,
                    sector,
                    self.l2_cache_buf,
                    sector_size,
                ) {
                    return None;
                }
                *bytes_read += sector_size as u64;
                self.l2_cached_sector = sector;

                let sector_byte_start = sector * sector_size as u64;
                let buf_start = if sector_byte_start < l2_table_offset {
                    (l2_table_offset - sector_byte_start) as usize
                } else {
                    0
                };
                let buf_end =
                    sector_size.min((l2_end_byte.saturating_sub(sector_byte_start)) as usize);
                if buf_end <= buf_start {
                    sector += 1;
                    continue;
                }

                let chunk = core::slice::from_raw_parts(
                    self.l2_cache_buf.add(buf_start),
                    buf_end - buf_start,
                );

                // Clamp to the L2 table's remaining meaningful bytes
                // (ignore any sector-padding tail at the end).
                let meaningful_len =
                    (cluster_size - l2_bytes_consumed).min((buf_end - buf_start) as u64) as usize;
                let meaningful = &chunk[..meaningful_len];

                // Virtual offset covered by the first entry of `meaningful`:
                // each L1 entry maps a contiguous `l2_coverage` range, and
                // within that range, the n-th 8-byte L2 entry covers
                // `n * cluster_size` of virtual space. `l2_bytes_consumed`
                // counts the L2-table bytes we've already walked, so its
                // entry-stride equivalent times `cluster_size` is the
                // offset of the first entry in this chunk.
                let entry_size_bytes: u64 = if extended_l2 { 16 } else { 8 };
                let base_virtual_offset = l1_index.saturating_mul(l2_coverage).saturating_add(
                    (l2_bytes_consumed / entry_size_bytes).saturating_mul(cluster_size),
                );

                let counted = if extended_l2 {
                    count_allocated_in_l2_extended(
                        meaningful,
                        cluster_size,
                        version,
                        base_virtual_offset,
                        virtual_size,
                        has_data_file,
                        &mut tracker,
                    )
                } else {
                    walk_l2_standard(
                        meaningful,
                        cluster_size,
                        version,
                        base_virtual_offset,
                        virtual_size,
                        has_data_file,
                        &mut tracker,
                    )
                };
                let counted = match counted {
                    Ok(n) => n,
                    Err(refused) => {
                        send_refused_l2_entry(call_table, self.device_idx, refused);
                        return None;
                    }
                };
                allocated_bytes = allocated_bytes.saturating_add(counted);

                l2_bytes_consumed += meaningful_len as u64;
                sector += 1;
            }
        }

        // walk_l2_standard / count_allocated_in_l2_extended already skip
        // out-of-bounds L2 entries, so `allocated_bytes` is naturally
        // bounded — `clamp` here is defensive and reasserts the
        // AllocationSummary invariant at the scanner's return site.
        // Capping rather than refusing is deliberate: a run of
        // coverage-fuzz panics on this invariant could have been
        // answered either way, and qemu-img caps for the same image,
        // so capping keeps differential fuzz agreeing with it rather
        // than trading a panic for a divergence.
        Some(AllocationSummary::clamp(
            virtual_size,
            allocated_bytes,
            tracker.target_units_with_data,
        ))
    }

    /// Walk the L1 / L2 tables and emit a coalesced `MapExtent`
    /// stream covering `[0, virtual_size)`.
    ///
    /// Reports the active layer only; backing-chain composition is
    /// the caller's responsibility (deferred — see docs/map.md).
    ///
    /// The walker mirrors `Qcow2State::scan_allocation` for sector
    /// reading and L1/L2 traversal but classifies each L2 entry via
    /// [`classify_qcow2_l2_standard`] or
    /// [`classify_qcow2_l2_extended`] and pushes the result through a
    /// `MapExtentCoalescer` wrapping the caller's `emit` callback.
    /// The coalescer persists across L2-table boundaries so a Data
    /// run spanning two L2 tables with contiguous file offsets
    /// collapses into one extent.
    ///
    /// L1 entries that are zero or whose L2 table offset is zero
    /// emit one `Hole` for the entire L2-coverage range (clamped
    /// against virtual_size). A trailing `Hole` is pushed for any
    /// virtual range past the last walked L1 entry up to
    /// `virtual_size`, so the emitted extents partition
    /// `[0, virtual_size)`.
    ///
    /// Returns `Some(())` on a successful walk (including early
    /// termination via `emit` returning `false`). Returns `None` on
    /// an I/O failure or adversarial L2 offset, matching
    /// `scan_allocation`'s convention, and on an L2 entry the
    /// classifier calls `Invalid` or that breaks a data-file rule, after
    /// raising [`shared::InvalidL2EntryRefusal`] or
    /// [`shared::DataFileEntryRefusal`] for it (qemu-img map fails there
    /// with `EIO`).
    ///
    /// # Safety
    ///
    /// `call_table` must be valid. `l1_cache_buf` and `l2_cache_buf`
    /// must still point to at least `MAX_SECTOR_SIZE` writable bytes.
    pub unsafe fn map_extents<F: FnMut(MapExtent) -> bool>(
        &mut self,
        call_table: &CallTable,
        sector_size: usize,
        input_capacity: u64,
        virtual_size: u64,
        bytes_read: &mut u64,
        emit: &mut F,
    ) -> Option<()> {
        if virtual_size == 0 {
            return Some(());
        }

        let cluster_size = self.cluster_size;
        let extended_l2 = self.extended_l2;
        let has_data_file = self.has_data_file();
        let version = self.version;
        let l1_size = self.l1_size as u64;
        let l1_table_offset = self.l1_table_offset;

        let entry_size_bytes: u64 = if extended_l2 { 16 } else { 8 };
        let entries_per_l2: u64 = cluster_size / entry_size_bytes;
        let l2_coverage = cluster_size.checked_mul(entries_per_l2)?;

        let mut coalescer = MapExtentCoalescer::new(emit);
        // Virtual offset of the next byte we still need to cover.
        // Used to emit Hole records for unwalked L2 tables and to
        // detect the trailing hole at end-of-image.
        let mut next_unwalked: u64 = 0;

        'l1_loop: for l1_index in 0..l1_size {
            let l1_byte_offset = l1_table_offset.checked_add(l1_index.checked_mul(8)?)?;
            let l1_entry = read_u64_be_cached(
                call_table,
                self.device_idx,
                l1_byte_offset,
                sector_size,
                input_capacity,
                &mut self.l1_cached_sector,
                self.l1_cache_buf,
                bytes_read,
            )?;

            let l1_virtual_start = (l1_index).saturating_mul(l2_coverage);
            if l1_virtual_start >= virtual_size {
                // L1 entries past virtual_size cover no
                // guest-visible bytes; nothing to emit.
                continue;
            }
            let l1_remaining = virtual_size - l1_virtual_start;
            let l1_visible_span = l2_coverage.min(l1_remaining);

            let l2_table_offset = l1_entry & L2_OFFSET_MASK;
            if l2_table_offset == 0 {
                // Entire L2 coverage range is unallocated. Push one
                // Hole for the visible portion; the coalescer merges
                // it with adjacent same-state extents.
                let cont = coalescer.push(MapExtent {
                    start: l1_virtual_start,
                    length: l1_visible_span,
                    state: MapExtentState::Hole,
                });
                next_unwalked = l1_virtual_start.saturating_add(l1_visible_span);
                if !cont {
                    break 'l1_loop;
                }
                continue;
            }

            // Invalidate L2 cache before each new L2 (matches the
            // pattern in scan_allocation).
            self.l2_cached_sector = u64::MAX;

            // Reject obviously-invalid L2 offsets up front (mirrors
            // scan_allocation's defence).
            let device_byte_capacity = input_capacity.checked_mul(sector_size as u64)?;
            if l2_table_offset >= device_byte_capacity {
                return None;
            }
            let l2_end_byte = l2_table_offset.checked_add(cluster_size)?;
            let l2_start_sector = l2_table_offset / sector_size as u64;
            let l2_end_sector =
                l2_end_byte.checked_add(sector_size as u64 - 1)? / sector_size as u64;

            let mut l2_bytes_consumed: u64 = 0;

            let mut sector = l2_start_sector;
            while sector < l2_end_sector {
                if sector >= input_capacity {
                    return None;
                }
                if !(call_table.read_input_sector)(
                    self.device_idx,
                    sector,
                    self.l2_cache_buf,
                    sector_size,
                ) {
                    return None;
                }
                *bytes_read += sector_size as u64;
                self.l2_cached_sector = sector;

                let sector_byte_start = sector * sector_size as u64;
                let buf_start = if sector_byte_start < l2_table_offset {
                    (l2_table_offset - sector_byte_start) as usize
                } else {
                    0
                };
                let buf_end =
                    sector_size.min((l2_end_byte.saturating_sub(sector_byte_start)) as usize);
                if buf_end <= buf_start {
                    sector += 1;
                    continue;
                }

                let chunk = core::slice::from_raw_parts(
                    self.l2_cache_buf.add(buf_start),
                    buf_end - buf_start,
                );

                let meaningful_len =
                    (cluster_size - l2_bytes_consumed).min((buf_end - buf_start) as u64) as usize;
                let meaningful = &chunk[..meaningful_len];

                // Walk the entries in this chunk in virtual-offset
                // order. Each entry covers `cluster_size` of virtual
                // space; for extended L2 it occupies 16 bytes of L2
                // table, for standard L2 8 bytes.
                let chunk_entry_count = (meaningful_len as u64) / entry_size_bytes;
                let base_entry_index = l2_bytes_consumed / entry_size_bytes;

                for k in 0..chunk_entry_count {
                    let entry_byte_offset = (k as usize) * (entry_size_bytes as usize);
                    let l2_entry = u64::from_be_bytes([
                        meaningful[entry_byte_offset],
                        meaningful[entry_byte_offset + 1],
                        meaningful[entry_byte_offset + 2],
                        meaningful[entry_byte_offset + 3],
                        meaningful[entry_byte_offset + 4],
                        meaningful[entry_byte_offset + 5],
                        meaningful[entry_byte_offset + 6],
                        meaningful[entry_byte_offset + 7],
                    ]);
                    let global_entry_idx = base_entry_index + k;
                    let cluster_virt = l1_virtual_start
                        .saturating_add(global_entry_idx.saturating_mul(cluster_size));
                    if cluster_virt >= virtual_size {
                        // OOB cluster: don't emit; subsequent
                        // entries are also OOB so we can break.
                        break;
                    }
                    let cluster_visible = cluster_size.min(virtual_size - cluster_virt);

                    let cont = if extended_l2 {
                        let sc_bitmap = u64::from_be_bytes([
                            meaningful[entry_byte_offset + 8],
                            meaningful[entry_byte_offset + 9],
                            meaningful[entry_byte_offset + 10],
                            meaningful[entry_byte_offset + 11],
                            meaningful[entry_byte_offset + 12],
                            meaningful[entry_byte_offset + 13],
                            meaningful[entry_byte_offset + 14],
                            meaningful[entry_byte_offset + 15],
                        ]);
                        classify_qcow2_l2_extended(
                            l2_entry,
                            sc_bitmap,
                            cluster_virt,
                            cluster_size,
                            cluster_visible,
                            version,
                            has_data_file,
                            &mut coalescer,
                        )
                    } else {
                        classify_qcow2_l2_standard(
                            l2_entry,
                            cluster_virt,
                            cluster_size,
                            version,
                            has_data_file,
                        )
                        .map(|mut ext| {
                            // Clamp to virtual_size for end-of-image
                            // clusters.
                            if ext.length > cluster_visible {
                                ext.length = cluster_visible;
                            }
                            coalescer.push(ext)
                        })
                    };
                    let cont = match cont {
                        Ok(cont) => cont,
                        Err(refused) => {
                            send_refused_l2_entry(call_table, self.device_idx, refused);
                            return None;
                        }
                    };

                    next_unwalked = cluster_virt.saturating_add(cluster_visible);

                    if !cont {
                        // Abort the entire walk; the coalescer has
                        // already noted the abort and any further
                        // push/finish call will short-circuit.
                        break 'l1_loop;
                    }
                }

                l2_bytes_consumed += meaningful_len as u64;
                sector += 1;
            }
        }

        // Trailing hole: any virtual range past the last walked
        // cluster up to virtual_size must be emitted so the output
        // partitions [0, virtual_size).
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
// Cluster data reading
// ============================================================================

/// Read `cluster_size` bytes starting at the byte offset `host_offset`,
/// byte-accurately.
///
/// Neither `host_offset` nor `cluster_size` need be a multiple of
/// `sector_size`: the covering boundary sectors are read through a stack
/// scratch and only the requested byte run is copied into `buf`, while full
/// interior sectors are read straight in. This lets callers request an
/// arbitrary sub-sector window (as a non-cluster-aligned `dd` window does).
///
/// When `host_offset` is sector-aligned and `cluster_size` is a multiple of
/// `sector_size`, the original whole-sector-into-`buf` fast path runs and is
/// byte-identical to before, so whole-image convert is unaffected.
///
/// # Safety
///
/// `buf` must point to at least `cluster_size` writable bytes.
/// `call_table` must be valid.
pub unsafe fn read_cluster_sectors(
    call_table: &CallTable,
    device_idx: u32,
    host_offset: u64,
    buf: *mut u8,
    cluster_size: u64,
    sector_size: usize,
    bytes_read: &mut u64,
) -> bool {
    let ssz = sector_size as u64;
    let first_sector = host_offset / ssz;
    let offset_in_sector = (host_offset % ssz) as usize;

    // Fast path: sector-aligned start and a whole number of sectors. This is
    // the whole-image convert path and must stay byte-identical.
    if offset_in_sector == 0 && cluster_size >= ssz && cluster_size.is_multiple_of(ssz) {
        let sectors_per_cluster = cluster_size / ssz;
        for i in 0..sectors_per_cluster {
            let sector = first_sector + i;
            let buf_offset = (i as usize) * sector_size;
            if !(call_table.read_input_sector)(device_idx, sector, buf.add(buf_offset), sector_size)
            {
                return false;
            }
            *bytes_read += ssz;
        }
        return true;
    }

    // Byte-accurate path. Walk the covering sectors, reading boundary
    // (partial) sectors through a scratch and copying only the requested
    // bytes; full interior sectors read straight into `buf`.
    let mut sector = first_sector;
    let mut produced: u64 = 0;
    let mut sector_off = offset_in_sector as u64;
    let mut scratch = [0u8; MAX_SECTOR_SIZE];

    while produced < cluster_size {
        let avail = ssz - sector_off;
        let want = core::cmp::min(avail, cluster_size - produced);

        if sector_off == 0 && want == ssz {
            if !(call_table.read_input_sector)(
                device_idx,
                sector,
                buf.add(produced as usize),
                sector_size,
            ) {
                return false;
            }
        } else {
            if !(call_table.read_input_sector)(
                device_idx,
                sector,
                scratch.as_mut_ptr(),
                sector_size,
            ) {
                return false;
            }
            core::ptr::copy_nonoverlapping(
                scratch.as_ptr().add(sector_off as usize),
                buf.add(produced as usize),
                want as usize,
            );
        }

        *bytes_read += ssz;
        produced += want;
        sector += 1;
        sector_off = 0;
    }
    true
}

/// Read data starting at an arbitrary byte offset that may not be
/// sector-aligned.
///
/// VHD data blocks are addressed in 512-byte sectors, but the device
/// sector size may be larger (e.g. 65536 bytes). When the data start
/// offset falls inside a sector, this function reads the first sector
/// into `scratch` and copies the relevant tail, then reads the
/// remaining sectors directly into `buf`.
///
/// `scratch` is a caller-provided buffer used for partial-sector reads
/// so that `buf` is not overwritten beyond `chunk_size` bytes.
///
/// # Safety
///
/// `buf` must point to at least `chunk_size` writable bytes: partial
/// sectors at either end go through `scratch`, so nothing past
/// `chunk_size` is written. `scratch` must point to at least
/// `sector_size` writable bytes.
/// `call_table` must be valid.
#[cfg(any(
    feature = "vhd-input",
    feature = "vhdx-input",
    feature = "vdi-input",
    feature = "parallels-input",
    feature = "qcow1-input",
    feature = "dmg-input"
))]
unsafe fn read_offset_sectors(
    call_table: &CallTable,
    device_idx: u32,
    host_offset: u64,
    buf: *mut u8,
    chunk_size: u64,
    sector_size: usize,
    scratch: *mut u8,
    bytes_read: &mut u64,
) -> bool {
    let first_sector = host_offset / sector_size as u64;
    let off_in_sector = (host_offset % sector_size as u64) as usize;
    let first_useful = sector_size - off_in_sector;
    if !(call_table.read_input_sector)(device_idx, first_sector, scratch, sector_size) {
        return false;
    }
    *bytes_read += sector_size as u64;
    let first_copy = if (chunk_size as usize) < first_useful {
        chunk_size as usize
    } else {
        first_useful
    };
    core::ptr::copy_nonoverlapping(scratch.add(off_in_sector), buf, first_copy);

    if chunk_size as usize <= first_useful {
        return true;
    }

    // Read remaining full sectors directly into buf
    let mut buf_pos = first_copy;
    let mut sector = first_sector + 1;
    let mut remaining = chunk_size as usize - first_copy;

    while remaining > 0 {
        let copy_len = if remaining < sector_size {
            // Last partial sector: read into scratch, copy
            if !(call_table.read_input_sector)(device_idx, sector, scratch, sector_size) {
                return false;
            }
            core::ptr::copy_nonoverlapping(scratch, buf.add(buf_pos), remaining);
            *bytes_read += sector_size as u64;
            break;
        } else {
            sector_size
        };
        if !(call_table.read_input_sector)(device_idx, sector, buf.add(buf_pos), sector_size) {
            return false;
        }
        *bytes_read += sector_size as u64;
        buf_pos += copy_len;
        sector += 1;
        remaining -= copy_len;
    }
    true
}

/// Parse a compressed L2 entry and return the host byte offset and
/// compressed byte size without performing any I/O.
///
/// Returns `Some((host_offset, compressed_bytes))` on success, or
/// `None` if the entry fields are inconsistent.
pub fn parse_compressed_l2_entry(l2_entry: u64, cluster_bits: u32) -> Option<(u64, u64)> {
    let csize_shift = 62 - (cluster_bits as u64 - 8);
    let csize_mask = (1u64 << (cluster_bits as u64 - 8)) - 1;
    let offset_mask = (1u64 << csize_shift) - 1;

    let compressed_offset = l2_entry & offset_mask;
    let nb_sectors = ((l2_entry >> csize_shift) & csize_mask) + 1;
    let nb_sectors_bytes = nb_sectors.checked_mul(512)?;
    let offset_remainder = compressed_offset & 511;
    if nb_sectors_bytes < offset_remainder {
        return None;
    }
    let compressed_size = nb_sectors_bytes - offset_remainder;
    if compressed_size == 0 {
        return None;
    }

    Some((compressed_offset, compressed_size))
}

/// This is the common prefix shared by both zlib and ZSTD decompression
/// paths: L2 entry parsing, bounds validation, and sector-by-sector I/O.
///
/// # Safety
///
/// `compressed_buf` must point to at least `COMPRESSED_BUF_SIZE` writable bytes.
/// `call_table` must be valid.
#[cfg(any(feature = "decompress", feature = "decompress-zstd"))]
unsafe fn read_compressed_data(
    call_table: &CallTable,
    device_idx: u32,
    l2_entry: u64,
    cluster_bits: u32,
    sector_size: usize,
    compressed_buf: *mut u8,
    input_capacity: u64,
    bytes_read: &mut u64,
) -> Option<(*const u8, usize)> {
    // Parse compressed L2 entry format
    let csize_shift = 62 - (cluster_bits as u64 - 8);
    let csize_mask = (1u64 << (cluster_bits as u64 - 8)) - 1;
    let offset_mask = (1u64 << csize_shift) - 1;

    let compressed_offset = l2_entry & offset_mask;
    let nb_sectors = ((l2_entry >> csize_shift) & csize_mask) + 1;
    let nb_sectors_bytes = nb_sectors.checked_mul(512)?;
    let offset_remainder = compressed_offset & 511;
    if nb_sectors_bytes < offset_remainder {
        return None;
    }
    let compressed_size = nb_sectors_bytes - offset_remainder;

    if compressed_size == 0 || compressed_size > COMPRESSED_BUF_SIZE as u64 {
        return None;
    }

    // Validate compressed data range against device capacity
    let data_end = compressed_offset.checked_add(compressed_size)?;
    let device_size = input_capacity.saturating_mul(sector_size as u64);
    if data_end > device_size {
        return None;
    }

    // Read compressed data sector by sector
    let first_sector = compressed_offset / sector_size as u64;
    let last_sector = data_end.div_ceil(sector_size as u64);
    let sectors_to_read = last_sector - first_sector;

    if sectors_to_read * sector_size as u64 > COMPRESSED_BUF_SIZE as u64 {
        return None;
    }

    let read_buf = compressed_buf;
    for i in 0..sectors_to_read {
        let sector = first_sector + i;
        let buf_offset = (i as usize) * sector_size;
        if !(call_table.read_input_sector)(
            device_idx,
            sector,
            read_buf.add(buf_offset),
            sector_size,
        ) {
            return None;
        }
        *bytes_read += sector_size as u64;
    }

    // Extract compressed data from within the read buffer
    let start_within_buf = (compressed_offset % sector_size as u64) as usize;
    let total_read = (sectors_to_read as usize) * sector_size;
    if start_within_buf + compressed_size as usize > total_read {
        return None;
    }

    Some((
        read_buf.add(start_within_buf) as *const u8,
        compressed_size as usize,
    ))
}

/// Read and decompress a zlib-compressed QCOW2 cluster.
///
/// Parses the compressed L2 entry to extract offset and size,
/// reads the compressed data, and inflates using miniz_oxide.
///
/// # Safety
///
/// `out_buf` must point to at least `cluster_size` writable bytes.
/// `compressed_buf` must point to at least `COMPRESSED_BUF_SIZE` writable bytes
/// (used as scratch for decompressing compressed clusters).
/// `call_table` must be valid.
#[cfg(feature = "decompress")]
pub unsafe fn read_compressed_cluster(
    call_table: &CallTable,
    device_idx: u32,
    l2_entry: u64,
    cluster_bits: u32,
    out_buf: *mut u8,
    cluster_size: u64,
    sector_size: usize,
    compressed_buf: *mut u8,
    input_capacity: u64,
    bytes_read: &mut u64,
) -> bool {
    let (compressed_data, compressed_len) = match read_compressed_data(
        call_table,
        device_idx,
        l2_entry,
        cluster_bits,
        sector_size,
        compressed_buf,
        input_capacity,
        bytes_read,
    ) {
        Some(v) => v,
        None => return false,
    };

    let compressed_slice = core::slice::from_raw_parts(compressed_data, compressed_len);
    let out_slice = core::slice::from_raw_parts_mut(out_buf, cluster_size as usize);

    // Decompress using miniz_oxide
    use miniz_oxide::inflate::core::inflate_flags;
    use miniz_oxide::inflate::TINFLStatus;

    let mut decomp = miniz_oxide::inflate::core::DecompressorOxide::new();
    let (status, _in_consumed, out_produced) = miniz_oxide::inflate::core::decompress(
        &mut decomp,
        compressed_slice,
        out_slice,
        0,
        inflate_flags::TINFL_FLAG_PARSE_ZLIB_HEADER
            | inflate_flags::TINFL_FLAG_USING_NON_WRAPPING_OUTPUT_BUF,
    );

    if status != TINFLStatus::Done || out_produced != cluster_size as usize {
        // Try raw deflate (without zlib header)
        let mut decomp2 = miniz_oxide::inflate::core::DecompressorOxide::new();
        let (status2, _in2, out2) = miniz_oxide::inflate::core::decompress(
            &mut decomp2,
            compressed_slice,
            out_slice,
            0,
            inflate_flags::TINFL_FLAG_USING_NON_WRAPPING_OUTPUT_BUF,
        );
        if status2 != TINFLStatus::Done || out2 != cluster_size as usize {
            return false;
        }
    }

    true
}

/// Read and decompress a ZSTD-compressed QCOW2 cluster.
///
/// Same interface as [`read_compressed_cluster`] but uses ruzstd
/// for decompression instead of miniz_oxide. Used for QCOW2 v3
/// images with `compression_type=1` (ZSTD).
///
/// The caller MUST reset the bump allocator before calling this
/// function, as ruzstd allocates internally via `alloc`.
///
/// # Safety
///
/// Same requirements as [`read_compressed_cluster`].
#[cfg(feature = "decompress-zstd")]
pub unsafe fn read_compressed_cluster_zstd(
    call_table: &CallTable,
    device_idx: u32,
    l2_entry: u64,
    cluster_bits: u32,
    out_buf: *mut u8,
    cluster_size: u64,
    sector_size: usize,
    compressed_buf: *mut u8,
    input_capacity: u64,
    bytes_read: &mut u64,
) -> bool {
    let (compressed_data, compressed_len) = match read_compressed_data(
        call_table,
        device_idx,
        l2_entry,
        cluster_bits,
        sector_size,
        compressed_buf,
        input_capacity,
        bytes_read,
    ) {
        Some(v) => v,
        None => return false,
    };

    let compressed_slice = core::slice::from_raw_parts(compressed_data, compressed_len);
    let out_slice = core::slice::from_raw_parts_mut(out_buf, cluster_size as usize);

    // Decompress using ruzstd (ZSTD)
    let mut decoder = match ruzstd::decoding::StreamingDecoder::new(compressed_slice) {
        Ok(d) => d,
        Err(_) => return false,
    };

    match ruzstd::io::Read::read_exact(&mut decoder, out_slice) {
        Ok(()) => true,
        Err(_) => false,
    }
}

// ============================================================================
// Refcount table lookup
// ============================================================================

// ============================================================================
// Unit Tests
// ============================================================================

#[cfg(test)]
extern crate std;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ext_area_end_empty_region() {
        // EXT_END immediately at `start`: a zeroed cluster reads
        // (type=0, len=0) and stops right after the 8-byte header.
        let cluster = [0u8; 256];
        assert_eq!(header_extension_area_end(&cluster, 72), Some(80));
    }

    #[test]
    fn ext_area_end_one_backing_format_ext() {
        // One backing-format extension (type 0xE2792ACA, len 5 =
        // "qcow2"), then EXT_END.
        let mut cluster = [0u8; 256];
        let start = 72usize;
        // ext header: type + len
        cluster[start..start + 4].copy_from_slice(&EXT_BACKING_FORMAT.to_be_bytes());
        cluster[start + 4..start + 8].copy_from_slice(&5u32.to_be_bytes());
        cluster[start + 8..start + 13].copy_from_slice(b"qcow2");
        // padded body len = 8, so EXT_END at start + 8 + 8 = 88.
        // EXT_END is already zeros; its header is at 88, end = 96.
        assert_eq!(
            header_extension_area_end(&cluster, start),
            Some(start + 16 + 8)
        );
    }

    #[test]
    fn ext_area_end_truncated_chain_is_none() {
        // A non-EXT_END record whose body runs past the buffer end,
        // and no EXT_END terminator -> None.
        let mut cluster = [0u8; 24];
        cluster[0..4].copy_from_slice(&EXT_BACKING_FORMAT.to_be_bytes());
        // len = 100 (way past the 24-byte buffer).
        cluster[4..8].copy_from_slice(&100u32.to_be_bytes());
        assert_eq!(header_extension_area_end(&cluster, 0), None);
    }

    /// Build a minimal QCOW2 header buffer (≥105 bytes).
    /// Fields default to valid v3, cluster_bits=16, virtual_size=1GiB.
    fn make_qcow2_header() -> [u8; 512] {
        let mut buf = [0u8; 512];
        // version = 3
        buf[VERSION_OFFSET..VERSION_OFFSET + 4].copy_from_slice(&3u32.to_be_bytes());
        // cluster_bits = 16 (64 KiB clusters)
        buf[CLUSTER_BITS_OFFSET..CLUSTER_BITS_OFFSET + 4].copy_from_slice(&16u32.to_be_bytes());
        // virtual_size = 1 GiB
        let vsize: u64 = 1 << 30;
        buf[SIZE_OFFSET..SIZE_OFFSET + 8].copy_from_slice(&vsize.to_be_bytes());
        // l1_size = 256
        buf[L1_SIZE_OFFSET..L1_SIZE_OFFSET + 4].copy_from_slice(&256u32.to_be_bytes());
        // l1_table_offset = 0x30000
        buf[L1_TABLE_OFFSET_OFFSET..L1_TABLE_OFFSET_OFFSET + 8]
            .copy_from_slice(&0x30000u64.to_be_bytes());
        // refcount_table_offset = 0x10000
        buf[REFCOUNT_TABLE_OFFSET_OFFSET..REFCOUNT_TABLE_OFFSET_OFFSET + 8]
            .copy_from_slice(&0x10000u64.to_be_bytes());
        // refcount_table_clusters = 1
        buf[REFCOUNT_TABLE_CLUSTERS_OFFSET..REFCOUNT_TABLE_CLUSTERS_OFFSET + 4]
            .copy_from_slice(&1u32.to_be_bytes());
        // refcount_order = 4 (16-bit refcounts)
        buf[REFCOUNT_ORDER_OFFSET..REFCOUNT_ORDER_OFFSET + 4].copy_from_slice(&4u32.to_be_bytes());
        // header_length = 112
        buf[HEADER_LENGTH_OFFSET..HEADER_LENGTH_OFFSET + 4].copy_from_slice(&112u32.to_be_bytes());
        buf
    }

    // ---- QcowHeader::parse ----

    #[test]
    fn parse_valid_v3_header() {
        let buf = make_qcow2_header();
        let hdr = QcowHeader::parse(&buf).unwrap();
        assert_eq!(hdr.version, 3);
        assert_eq!(hdr.cluster_bits, 16);
        assert_eq!(hdr.cluster_size, 1 << 16);
        assert_eq!(hdr.virtual_size, 1 << 30);
        assert_eq!(hdr.l1_size, 256);
        assert_eq!(hdr.l1_table_offset, 0x30000);
        assert_eq!(hdr.refcount_bits, 16);
    }

    #[test]
    fn parse_rejects_extended_l2_with_subclusters_under_512_bytes() {
        // qemu refuses to open such an image ("Unsupported subcluster
        // size: 128" for a 4 KiB cluster) and refuses to create one.
        // instar opened and read them, and the reader's AES-CBC and XTS
        // paths assume a `Normal` subcluster run is 512-byte aligned,
        // which only holds above this floor (issue #805).
        for bits in 9..MIN_EXTENDED_L2_CLUSTER_BITS {
            let mut buf = make_qcow2_header();
            buf[CLUSTER_BITS_OFFSET..CLUSTER_BITS_OFFSET + 4].copy_from_slice(&bits.to_be_bytes());
            buf[INCOMPATIBLE_FEATURES_OFFSET..INCOMPATIBLE_FEATURES_OFFSET + 8]
                .copy_from_slice(&INCOMPAT_EXTENDED_L2.to_be_bytes());
            assert!(
                QcowHeader::parse(&buf).is_none(),
                "cluster_bits {bits} gives {}-byte subclusters and must be refused",
                (1u32 << bits) / QCOW_EXTL2_SUBCLUSTERS_PER_CLUSTER
            );

            // Without the extended-L2 feature the same cluster size is
            // perfectly ordinary, so the floor must not leak into it.
            buf[INCOMPATIBLE_FEATURES_OFFSET..INCOMPATIBLE_FEATURES_OFFSET + 8]
                .copy_from_slice(&0u64.to_be_bytes());
            let hdr = QcowHeader::parse(&buf)
                .unwrap_or_else(|| panic!("cluster_bits {bits} is legal without extended L2"));
            assert!(!hdr.extended_l2);
        }
    }

    #[test]
    fn parse_accepts_extended_l2_at_the_subcluster_floor() {
        // 16 KiB clusters are exactly 512-byte subclusters, which is
        // the smallest qemu accepts; measured against qemu-img 10.0.13.
        let mut buf = make_qcow2_header();
        buf[CLUSTER_BITS_OFFSET..CLUSTER_BITS_OFFSET + 4]
            .copy_from_slice(&MIN_EXTENDED_L2_CLUSTER_BITS.to_be_bytes());
        buf[INCOMPATIBLE_FEATURES_OFFSET..INCOMPATIBLE_FEATURES_OFFSET + 8]
            .copy_from_slice(&INCOMPAT_EXTENDED_L2.to_be_bytes());
        let hdr = QcowHeader::parse(&buf).expect("512-byte subclusters are legal");
        assert!(hdr.extended_l2);
        assert_eq!(
            hdr.cluster_size / u64::from(QCOW_EXTL2_SUBCLUSTERS_PER_CLUSTER),
            512
        );
    }

    #[test]
    fn parse_rejects_oversized_l1() {
        // Header claims l1_size = 4 * 1024 * 1024 + 1 entries, exceeding
        // the absolute QCOW2_MAX_L1_SIZE_ENTRIES cap.
        let mut buf = make_qcow2_header();
        let bad_l1 = QCOW2_MAX_L1_SIZE_ENTRIES + 1;
        buf[L1_SIZE_OFFSET..L1_SIZE_OFFSET + 4].copy_from_slice(&bad_l1.to_be_bytes());
        assert!(QcowHeader::parse(&buf).is_none());
    }

    #[test]
    fn parse_rejects_unaddressable_virtual_size() {
        // A near-u64::MAX virtual size cannot be mapped by any legal L1
        // table (qemu refuses such an image as "too large"). Regression
        // for issue #438: a safe-mode rebase overlay with this header
        // drove `cluster_count * cluster_size` past u64::MAX. Uses the
        // exact geometry from the fuzz reproducer (1 KiB clusters).
        let mut buf = make_qcow2_header();
        buf[CLUSTER_BITS_OFFSET..CLUSTER_BITS_OFFSET + 4].copy_from_slice(&10u32.to_be_bytes());
        buf[SIZE_OFFSET..SIZE_OFFSET + 8].copy_from_slice(&0xffff_ffff_ffff_ff35u64.to_be_bytes());
        assert!(QcowHeader::parse(&buf).is_none());
    }

    #[test]
    fn parse_accepts_max_addressable_virtual_size() {
        // Boundary: the largest virtual size whose L1 requirement is
        // exactly QCOW2_MAX_L1_SIZE_ENTRIES is accepted, and its cluster
        // extent stays within u64.
        let mut buf = make_qcow2_header();
        let cluster_size = 1u64 << 16; // matches make_qcow2_header cluster_bits
        let l2_coverage = cluster_size * (cluster_size / 8);
        let vsize = QCOW2_MAX_L1_SIZE_ENTRIES as u64 * l2_coverage;
        buf[SIZE_OFFSET..SIZE_OFFSET + 8].copy_from_slice(&vsize.to_be_bytes());
        let hdr = QcowHeader::parse(&buf).unwrap();
        assert_eq!(hdr.virtual_size, vsize);
        assert!(hdr
            .virtual_size
            .div_ceil(hdr.cluster_size)
            .checked_mul(hdr.cluster_size)
            .is_some());
    }

    #[test]
    fn parse_accepts_l1_at_cap() {
        // Boundary: exactly QCOW2_MAX_L1_SIZE_ENTRIES is accepted.
        let mut buf = make_qcow2_header();
        buf[L1_SIZE_OFFSET..L1_SIZE_OFFSET + 4]
            .copy_from_slice(&QCOW2_MAX_L1_SIZE_ENTRIES.to_be_bytes());
        let hdr = QcowHeader::parse(&buf).unwrap();
        assert_eq!(hdr.l1_size, QCOW2_MAX_L1_SIZE_ENTRIES);
    }

    #[test]
    fn parse_valid_v2_header() {
        let mut buf = make_qcow2_header();
        buf[VERSION_OFFSET..VERSION_OFFSET + 4].copy_from_slice(&2u32.to_be_bytes());
        let hdr = QcowHeader::parse(&buf).unwrap();
        assert_eq!(hdr.version, 2);
        // v2 defaults
        assert_eq!(hdr.refcount_bits, 16);
        assert_eq!(hdr.incompatible_features, 0);
        assert_eq!(hdr.compatible_features, 0);
        assert_eq!(hdr.compression_type, 0);
    }

    #[test]
    fn parse_invalid_version() {
        let mut buf = make_qcow2_header();
        buf[VERSION_OFFSET..VERSION_OFFSET + 4].copy_from_slice(&1u32.to_be_bytes());
        assert!(QcowHeader::parse(&buf).is_none());

        buf[VERSION_OFFSET..VERSION_OFFSET + 4].copy_from_slice(&4u32.to_be_bytes());
        assert!(QcowHeader::parse(&buf).is_none());
    }

    #[test]
    fn parse_cluster_bits_out_of_range() {
        let mut buf = make_qcow2_header();
        // Too small
        buf[CLUSTER_BITS_OFFSET..CLUSTER_BITS_OFFSET + 4].copy_from_slice(&8u32.to_be_bytes());
        assert!(QcowHeader::parse(&buf).is_none());

        // Too large
        buf[CLUSTER_BITS_OFFSET..CLUSTER_BITS_OFFSET + 4].copy_from_slice(&22u32.to_be_bytes());
        assert!(QcowHeader::parse(&buf).is_none());
    }

    #[test]
    fn parse_cluster_bits_boundary() {
        let mut buf = make_qcow2_header();
        // Minimum valid: 9
        buf[CLUSTER_BITS_OFFSET..CLUSTER_BITS_OFFSET + 4].copy_from_slice(&9u32.to_be_bytes());
        let hdr = QcowHeader::parse(&buf).unwrap();
        assert_eq!(hdr.cluster_size, 512);

        // Maximum valid: 21
        buf[CLUSTER_BITS_OFFSET..CLUSTER_BITS_OFFSET + 4].copy_from_slice(&21u32.to_be_bytes());
        let hdr = QcowHeader::parse(&buf).unwrap();
        assert_eq!(hdr.cluster_size, 1 << 21);
    }

    #[test]
    fn parse_buffer_too_short() {
        // 104 bytes = one less than minimum
        let buf = [0u8; 104];
        assert!(QcowHeader::parse(&buf).is_none());
    }

    #[test]
    fn parse_exactly_minimum_size() {
        let full = make_qcow2_header();
        let buf = &full[..105];
        let hdr = QcowHeader::parse(buf).unwrap();
        assert_eq!(hdr.version, 3);
    }

    // ---- Feature flags ----

    #[test]
    fn parse_feature_flags() {
        let mut buf = make_qcow2_header();
        let incompat = INCOMPAT_DIRTY | INCOMPAT_CORRUPT | INCOMPAT_EXTENDED_L2;
        buf[INCOMPATIBLE_FEATURES_OFFSET..INCOMPATIBLE_FEATURES_OFFSET + 8]
            .copy_from_slice(&incompat.to_be_bytes());
        let compat = COMPAT_LAZY_REFCOUNTS;
        buf[COMPATIBLE_FEATURES_OFFSET..COMPATIBLE_FEATURES_OFFSET + 8]
            .copy_from_slice(&compat.to_be_bytes());

        let hdr = QcowHeader::parse(&buf).unwrap();
        assert!(hdr.dirty);
        assert!(hdr.corrupt);
        assert!(hdr.extended_l2);
        assert!(!hdr.has_external_data);
        assert!(hdr.lazy_refcounts);
    }

    // ---- qemu_disk_size ----

    #[test]
    fn qemu_disk_size_normal() {
        let buf = make_qcow2_header();
        let hdr = QcowHeader::parse(&buf).unwrap();
        // l1_table_offset=0x30000, l1_size=256 → end = 0x30000 + 256*8 = 0x30800
        // rounded up to 512: 0x30800 (already aligned)
        assert_eq!(hdr.qemu_disk_size(), 0x30800);
    }

    #[test]
    fn qemu_disk_size_saturates_on_overflow() {
        let mut buf = make_qcow2_header();
        // Set l1_table_offset to near u64::MAX
        buf[L1_TABLE_OFFSET_OFFSET..L1_TABLE_OFFSET_OFFSET + 8]
            .copy_from_slice(&(u64::MAX - 100).to_be_bytes());
        buf[L1_SIZE_OFFSET..L1_SIZE_OFFSET + 4].copy_from_slice(&1000u32.to_be_bytes());

        let hdr = QcowHeader::parse(&buf).unwrap();
        // Should saturate, not panic
        let size = hdr.qemu_disk_size();
        assert!(size <= u64::MAX);
    }

    // ---- compat helpers ----

    #[test]
    fn compat_str_and_value() {
        let buf = make_qcow2_header();
        let hdr = QcowHeader::parse(&buf).unwrap();
        assert_eq!(hdr.compat_str(), "1.1");
        assert_eq!(hdr.compat_value(), 1);

        let mut v2buf = make_qcow2_header();
        v2buf[VERSION_OFFSET..VERSION_OFFSET + 4].copy_from_slice(&2u32.to_be_bytes());
        let hdr2 = QcowHeader::parse(&v2buf).unwrap();
        assert_eq!(hdr2.compat_str(), "0.10");
        assert_eq!(hdr2.compat_value(), 0);
    }

    // ---- parse_header_extensions ----

    #[test]
    fn header_extensions_v2_with_no_records_reports_nothing() {
        // The None here is an empty chain, not a version gate: a bare
        // v2 header reads EXT_END at offset 72, where `parse` puts the
        // chain's start, so there is no backing-format record to find.
        // `parse_header_extensions_reads_a_v2_backing_format` below is
        // the same function on a v2 header that has one.
        let mut buf = make_qcow2_header();
        buf[VERSION_OFFSET..VERSION_OFFSET + 4].copy_from_slice(&2u32.to_be_bytes());
        let hdr = QcowHeader::parse(&buf).unwrap();
        assert_eq!(
            parse_header_extensions(&buf, &hdr).backing_format,
            BackingFormat::None,
        );
    }

    #[test]
    fn header_extensions_with_backing_format() {
        let mut buf = make_qcow2_header();
        let hdr = QcowHeader::parse(&buf).unwrap();
        // header_length=112, so extensions start at offset 112
        let ext_off = 112;
        // Extension type = EXT_BACKING_FORMAT
        buf[ext_off..ext_off + 4].copy_from_slice(&EXT_BACKING_FORMAT.to_be_bytes());
        // Extension length = 5 ("qcow2")
        buf[ext_off + 4..ext_off + 8].copy_from_slice(&5u32.to_be_bytes());
        // Extension data
        buf[ext_off + 8..ext_off + 13].copy_from_slice(b"qcow2");
        // End extension after padding (5 padded to 8)
        let next = ext_off + 8 + 8;
        buf[next..next + 4].copy_from_slice(&EXT_END.to_be_bytes());

        let result = parse_header_extensions(&buf, &hdr);
        assert_eq!(result.backing_format, BackingFormat::Qcow2);
        assert_eq!(result.data_file_name_len, 0);
    }

    #[test]
    fn header_extensions_empty_returns_none() {
        let mut buf = make_qcow2_header();
        let hdr = QcowHeader::parse(&buf).unwrap();
        // Place end-of-extensions immediately
        let ext_off = 112;
        buf[ext_off..ext_off + 4].copy_from_slice(&EXT_END.to_be_bytes());

        assert_eq!(
            parse_header_extensions(&buf, &hdr).backing_format,
            BackingFormat::None,
        );
    }

    // ---- find_header_extension ----

    /// Lay `(type, data)` records down from `off`, each padded to 8,
    /// and close the chain with `EXT_END`.
    fn put_extensions(buf: &mut [u8], mut off: usize, records: &[(u32, &[u8])]) {
        for (ext_type, data) in records {
            buf[off..off + 4].copy_from_slice(&ext_type.to_be_bytes());
            buf[off + 4..off + 8].copy_from_slice(&(data.len() as u32).to_be_bytes());
            buf[off + 8..off + 8 + data.len()].copy_from_slice(data);
            off += 8 + ((data.len() + 7) & !7);
        }
        buf[off..off + 8].fill(0);
    }

    /// A v2 header carrying `records` at offset 72, as qemu writes
    /// them (`qemu-img create -o compat=0.10 ...`).
    fn make_v2_header_with(records: &[(u32, &[u8])]) -> [u8; 512] {
        let mut buf = make_qcow2_header();
        buf[VERSION_OFFSET..VERSION_OFFSET + 4].copy_from_slice(&2u32.to_be_bytes());
        put_extensions(&mut buf, V2_HEADER_EXTENSION_OFFSET, records);
        buf
    }

    #[test]
    fn find_header_extension_reads_a_v2_header() {
        // What `qemu-img create -o compat=0.10 -F qcow2` writes: the
        // record at offset 72, where `parse` puts a v2 header's end.
        let buf = make_v2_header_with(&[(EXT_BACKING_FORMAT, b"qcow2")]);
        let hdr = QcowHeader::parse(&buf).unwrap();
        assert_eq!(hdr.header_length as usize, V2_HEADER_EXTENSION_OFFSET);
        assert_eq!(
            find_header_extension(&buf, hdr.header_length as usize, EXT_BACKING_FORMAT),
            Some((V2_HEADER_EXTENSION_OFFSET + 8, 5))
        );
    }

    #[test]
    fn parse_header_extensions_reads_a_v2_backing_format() {
        // The same bytes `find_header_extension` finds above. #987:
        // this returned BackingFormat::None, so `instar info` on a
        // `compat=0.10` overlay omitted the backing file format line
        // that `qemu-img info` prints for it.
        let buf = make_v2_header_with(&[(EXT_BACKING_FORMAT, b"qcow2")]);
        let hdr = QcowHeader::parse(&buf).unwrap();
        let exts = parse_header_extensions(&buf, &hdr);
        assert_eq!(exts.backing_format, BackingFormat::Qcow2);
        assert_eq!(exts.backing_format_offset, V2_HEADER_EXTENSION_OFFSET + 8);
        assert_eq!(exts.backing_format_len, 5);
    }

    fn set_backing_name(buf: &mut [u8], offset: u64, len: u32) {
        buf[BACKING_FILE_OFFSET_OFFSET..BACKING_FILE_OFFSET_OFFSET + 8]
            .copy_from_slice(&offset.to_be_bytes());
        buf[BACKING_FILE_SIZE_OFFSET..BACKING_FILE_SIZE_OFFSET + 4]
            .copy_from_slice(&len.to_be_bytes());
    }

    #[test]
    fn parse_header_extensions_does_not_read_a_backing_name_as_records() {
        // A writer that puts the backing name straight after the fixed
        // header, with no extension chain: the name's bytes here spell
        // a backing-format record, and qemu never reads them as one
        // because its walk stops at backing_file_offset.
        let mut buf = make_v2_header_with(&[(EXT_BACKING_FORMAT, b"qcow2")]);
        set_backing_name(&mut buf, V2_HEADER_EXTENSION_OFFSET as u64, 16);
        let hdr = QcowHeader::parse(&buf).unwrap();
        let exts = parse_header_extensions(&buf, &hdr);
        assert_eq!(exts.backing_format, BackingFormat::None);
        assert_eq!(exts.backing_format_offset, 0);
    }

    #[test]
    fn parse_header_extensions_reads_a_chain_ending_before_the_backing_name() {
        // What qemu writes: the chain, its EXT_END, then the name.
        let mut buf = make_v2_header_with(&[(EXT_BACKING_FORMAT, b"qcow2")]);
        set_backing_name(&mut buf, (V2_HEADER_EXTENSION_OFFSET + 24) as u64, 8);
        let hdr = QcowHeader::parse(&buf).unwrap();
        let exts = parse_header_extensions(&buf, &hdr);
        assert_eq!(exts.backing_format, BackingFormat::Qcow2);
    }

    #[test]
    fn parse_header_extensions_walks_past_a_v2_record_it_does_not_know() {
        // Padding and step arithmetic are the same in a v2 chain: a
        // 5-byte unknown record pads to 8, so a walk that forgot the
        // padding would land mid-record and miss what follows.
        let buf = make_v2_header_with(&[(0x1234_5678, b"odd!!"), (EXT_BACKING_FORMAT, b"raw")]);
        let hdr = QcowHeader::parse(&buf).unwrap();
        let exts = parse_header_extensions(&buf, &hdr);
        assert_eq!(exts.backing_format, BackingFormat::Raw);
        assert_eq!(
            exts.backing_format_offset,
            V2_HEADER_EXTENSION_OFFSET + (8 + 8) + 8
        );
    }

    #[test]
    fn parse_header_extensions_reads_a_v2_luks_pointer() {
        // qemu-img 10.0.13 creates a v2 LUKS image
        // (`-o compat=0.10,encrypt.format=luks`) and writes the
        // pointer extension at offset 72; crypt_method is at offset
        // 32 in both versions.
        let mut body = [0u8; 16];
        body[..8].copy_from_slice(&0x4_0000u64.to_be_bytes());
        body[8..].copy_from_slice(&0x1f_9000u64.to_be_bytes());
        let buf = make_v2_header_with(&[(EXT_ENCRYPT_HEADER, &body)]);
        let hdr = QcowHeader::parse(&buf).unwrap();
        let exts = parse_header_extensions(&buf, &hdr);
        assert_eq!(exts.luks_header_offset, 0x4_0000);
        assert_eq!(exts.luks_header_len, 0x1f_9000);
    }

    #[test]
    fn parse_header_extensions_calls_v2_bitmaps_inconsistent() {
        // A v2 header has no autoclear word — offset 88 is inside its
        // extension area — so a bitmaps extension can never be
        // consistent. qemu-img 10.0.13 refuses to create one ("Cannot
        // store dirty bitmaps in qcow2 v2 files") and warns for a
        // crafted one that the bitmaps "must all be considered
        // inconsistent".
        let mut body = [0u8; 24];
        body[..4].copy_from_slice(&1u32.to_be_bytes()); // nb_bitmaps
        body[8..16].copy_from_slice(&64u64.to_be_bytes()); // directory size
        body[16..].copy_from_slice(&0x1_0000u64.to_be_bytes()); // directory offset
        let buf = make_v2_header_with(&[(EXT_BITMAPS, &body)]);
        let hdr = QcowHeader::parse(&buf).unwrap();
        let exts = parse_header_extensions(&buf, &hdr);
        assert!(!exts.bitmaps_present);
        assert!(exts.bitmaps_inconsistent);
        assert_eq!(exts.bitmap_nb_bitmaps, 1);
    }

    #[test]
    fn parse_header_extensions_bitmaps_ignore_a_v2_extension_area_word() {
        // Offset 88 falls inside a v2 header's extension area, so the
        // autoclear read must be version-gated and not satisfied by
        // extension bytes that happen to have bit 0 set. The record
        // below is 40 bytes of body, which spans offset 88 (72 + 8 +
        // 40 = 120), with 0x…01 landing there.
        let mut filler = [0u8; 40];
        filler[8..16].copy_from_slice(&1u64.to_be_bytes()); // offset 88
        let mut body = [0u8; 24];
        body[..4].copy_from_slice(&1u32.to_be_bytes()); // nb_bitmaps
        body[8..16].copy_from_slice(&64u64.to_be_bytes()); // directory size
        body[16..].copy_from_slice(&0x1_0000u64.to_be_bytes()); // directory offset
        let buf = make_v2_header_with(&[(0x1234_5678, &filler), (EXT_BITMAPS, &body)]);
        let hdr = QcowHeader::parse(&buf).unwrap();
        assert_eq!(u64::from_be_bytes(buf[88..96].try_into().unwrap()) & 1, 1);
        let exts = parse_header_extensions(&buf, &hdr);
        assert!(!exts.bitmaps_present);
        assert!(exts.bitmaps_inconsistent);
    }

    #[test]
    fn autoclear_features_reads_a_v3_word() {
        let mut buf = make_qcow2_header();
        buf[AUTOCLEAR_FEATURES_OFFSET..AUTOCLEAR_FEATURES_OFFSET + 8]
            .copy_from_slice(&0x8000_0000_0000_0001u64.to_be_bytes());
        let hdr = QcowHeader::parse(&buf).unwrap();
        assert_eq!(autoclear_features(&buf, &hdr), 0x8000_0000_0000_0001);
    }

    #[test]
    fn autoclear_features_is_zero_for_a_v2_header() {
        // The same 40-byte filler record
        // `parse_header_extensions_bitmaps_ignore_a_v2_extension_area_word`
        // uses: extension-chain bytes with bit 0 set at offset 88. Every
        // gate built on an autoclear bit asks through this function, so
        // a v2 image is never refused for a feature its version cannot
        // express.
        let mut filler = [0u8; 40];
        filler[8..16].copy_from_slice(&1u64.to_be_bytes()); // offset 88
        let buf = make_v2_header_with(&[(0x1234_5678, &filler)]);
        let hdr = QcowHeader::parse(&buf).unwrap();
        assert_eq!(u64::from_be_bytes(buf[88..96].try_into().unwrap()) & 1, 1);
        assert_eq!(autoclear_features(&buf, &hdr), 0);
    }

    #[test]
    fn autoclear_features_is_zero_for_a_short_buffer() {
        let mut buf = make_qcow2_header();
        buf[AUTOCLEAR_FEATURES_OFFSET..AUTOCLEAR_FEATURES_OFFSET + 8]
            .copy_from_slice(&1u64.to_be_bytes());
        let hdr = QcowHeader::parse(&buf).unwrap();
        assert_eq!(autoclear_features(&buf[..95], &hdr), 0);
        assert_eq!(autoclear_features(&buf[..96], &hdr), 1);
    }

    #[test]
    fn parse_header_extensions_ignores_a_v2_data_file() {
        // qemu-img 10.0.13 refuses to create one ("External data
        // files are only supported with compatibility level 1.1 and
        // above") and reports no data file for a crafted v2 image,
        // because honouring one needs an incompatible-features bit a
        // v2 header has nowhere to carry.
        let buf = make_v2_header_with(&[(EXT_EXTERNAL_DATA_FILE, b"df.raw")]);
        let hdr = QcowHeader::parse(&buf).unwrap();
        let exts = parse_header_extensions(&buf, &hdr);
        assert_eq!(exts.data_file_name_len, 0);
        assert_eq!(exts.data_file_name_offset, 0);
        // The same record in a v3 header is reported.
        let mut v3 = make_qcow2_header();
        put_extensions(&mut v3, 112, &[(EXT_EXTERNAL_DATA_FILE, b"df.raw")]);
        let v3_hdr = QcowHeader::parse(&v3).unwrap();
        assert_eq!(parse_header_extensions(&v3, &v3_hdr).data_file_name_len, 6);
    }

    #[test]
    fn find_header_extension_matches_the_v3_walk() {
        // Behind two other records, so the walk has to step over
        // them: the feature name table, which qemu writes into every
        // v3 header and this crate has no constant for, and an
        // unknown record whose 5 bytes pad to 8, so a walk that
        // forgot the padding would land mid-record.
        const EXT_FEATURE_NAME_TABLE: u32 = 0x6803_f857;
        let mut buf = make_qcow2_header();
        put_extensions(
            &mut buf,
            112,
            &[
                (EXT_FEATURE_NAME_TABLE, &[0u8; 48]),
                (0x1234_5678, b"odd!!"),
                (EXT_BACKING_FORMAT, b"raw"),
            ],
        );
        let hdr = QcowHeader::parse(&buf).unwrap();
        let exts = parse_header_extensions(&buf, &hdr);
        assert_eq!(
            find_header_extension(&buf, hdr.header_length as usize, EXT_BACKING_FORMAT),
            Some((exts.backing_format_offset, exts.backing_format_len))
        );
        assert_eq!(exts.backing_format_offset, 112 + (8 + 48) + (8 + 8) + 8);
    }

    #[test]
    fn find_header_extension_stops_at_the_chain_end() {
        // A record after EXT_END is not part of the chain.
        let mut buf = make_qcow2_header();
        put_extensions(&mut buf, 112, &[]);
        put_extensions(&mut buf, 120, &[(EXT_BACKING_FORMAT, b"raw")]);
        assert_eq!(find_header_extension(&buf, 112, EXT_BACKING_FORMAT), None);
    }

    #[test]
    fn find_header_extension_does_not_read_past_the_buffer() {
        let mut buf = make_qcow2_header();
        put_extensions(&mut buf, 112, &[(EXT_BACKING_FORMAT, b"qcow2")]);
        // Body cut short, then record header cut short: both absent.
        assert_eq!(
            find_header_extension(&buf[..124], 112, EXT_BACKING_FORMAT),
            None
        );
        assert_eq!(
            find_header_extension(&buf[..119], 112, EXT_BACKING_FORMAT),
            None
        );
        assert_eq!(
            find_header_extension(&buf[..125], 112, EXT_BACKING_FORMAT),
            Some((120, 5))
        );
        // A declared length that would wrap is refused, not followed.
        buf[116..120].copy_from_slice(&u32::MAX.to_be_bytes());
        assert_eq!(find_header_extension(&buf, 112, EXT_BACKING_FORMAT), None);
        assert_eq!(
            find_header_extension(&buf, usize::MAX - 4, EXT_BACKING_FORMAT),
            None
        );
    }

    // ---- parse_header_extensions: bitmaps ----

    /// Write a 24-byte EXT_BITMAPS body at `off` and an EXT_END terminator
    /// after its (already-8-byte-aligned) padding. Returns nothing; mutates
    /// `buf` in place.
    fn poke_bitmaps_extension(
        buf: &mut [u8; 512],
        off: usize,
        nb_bitmaps: u32,
        dir_size: u64,
        dir_offset: u64,
    ) {
        buf[off..off + 4].copy_from_slice(&EXT_BITMAPS.to_be_bytes());
        buf[off + 4..off + 8].copy_from_slice(&24u32.to_be_bytes());
        let body = off + 8;
        buf[body..body + 4].copy_from_slice(&nb_bitmaps.to_be_bytes());
        // reserved @body+4 left zero
        buf[body + 8..body + 16].copy_from_slice(&dir_size.to_be_bytes());
        buf[body + 16..body + 24].copy_from_slice(&dir_offset.to_be_bytes());
        // 24 is already a multiple of 8: EXT_END follows immediately.
        let next = body + 24;
        buf[next..next + 4].copy_from_slice(&EXT_END.to_be_bytes());
    }

    #[test]
    fn header_extensions_bitmaps_present_when_autoclear_set() {
        let mut buf = make_qcow2_header();
        // Autoclear bit 0 set ⇒ bitmaps are consistent/usable.
        buf[AUTOCLEAR_FEATURES_OFFSET..AUTOCLEAR_FEATURES_OFFSET + 8]
            .copy_from_slice(&1u64.to_be_bytes());
        // header_length=112, so extensions start at offset 112.
        poke_bitmaps_extension(&mut buf, 112, 3, 2048, 0x50000);

        let hdr = QcowHeader::parse(&buf).unwrap();
        let result = parse_header_extensions(&buf, &hdr);
        assert!(result.bitmaps_present);
        assert!(!result.bitmaps_inconsistent);
        assert_eq!(result.bitmap_nb_bitmaps, 3);
        assert_eq!(result.bitmap_directory_size, 2048);
        assert_eq!(result.bitmap_directory_offset, 0x50000);
    }

    #[test]
    fn header_extensions_bitmaps_inconsistent_when_autoclear_clear() {
        let mut buf = make_qcow2_header();
        // Autoclear bit 0 left clear ⇒ extension present but stale.
        poke_bitmaps_extension(&mut buf, 112, 3, 2048, 0x50000);

        let hdr = QcowHeader::parse(&buf).unwrap();
        let result = parse_header_extensions(&buf, &hdr);
        assert!(!result.bitmaps_present);
        assert!(result.bitmaps_inconsistent);
        // The parsed offsets are still recorded for diagnostics.
        assert_eq!(result.bitmap_nb_bitmaps, 3);
        assert_eq!(result.bitmap_directory_size, 2048);
        assert_eq!(result.bitmap_directory_offset, 0x50000);
    }

    #[test]
    fn header_extensions_no_bitmaps_extension() {
        let mut buf = make_qcow2_header();
        // Set the autoclear bit, but provide no bitmaps extension.
        buf[AUTOCLEAR_FEATURES_OFFSET..AUTOCLEAR_FEATURES_OFFSET + 8]
            .copy_from_slice(&1u64.to_be_bytes());
        let ext_off = 112;
        buf[ext_off..ext_off + 4].copy_from_slice(&EXT_END.to_be_bytes());

        let hdr = QcowHeader::parse(&buf).unwrap();
        let result = parse_header_extensions(&buf, &hdr);
        assert!(!result.bitmaps_present);
        assert!(!result.bitmaps_inconsistent);
        assert_eq!(result.bitmap_nb_bitmaps, 0);
        assert_eq!(result.bitmap_directory_size, 0);
        assert_eq!(result.bitmap_directory_offset, 0);
    }

    // ---- subcluster_type / subcluster_range ----
    //
    // The expectations are qemu's: each case cites the line of
    // qcow2_get_cluster_type / qcow2_get_subcluster_type
    // (block/qcow2.h:713-796 at v10.0.0) or
    // qcow2_get_subcluster_range_type (block/qcow2-cluster.c:395-429)
    // that decides it.

    type St = SubclusterType;

    // A host cluster, and the same cluster compressed.
    const SC_HOST: u64 = OFLAG_COPIED | 0x50000;
    const SC_COMP: u64 = OFLAG_COMPRESSED | 0x50000;
    const SC_ALL_ALLOC: u64 = 0x0000_0000_FFFF_FFFF;
    const SC_ALL_ZERO: u64 = 0xFFFF_FFFF_0000_0000;

    /// Every subcluster's type, in order.
    fn sc_types(entry: u64, bitmap: u64, ext: bool, df: bool) -> std::vec::Vec<St> {
        (0..subclusters_per_cluster(ext))
            .map(|i| subcluster_type(entry, bitmap, i, ext, df))
            .collect()
    }

    /// The runs `subcluster_range` yields walking the cluster from
    /// subcluster 0. An invalid entry is the single run `(Invalid, 0)`.
    fn sc_runs(entry: u64, bitmap: u64, ext: bool, df: bool) -> std::vec::Vec<(St, u32)> {
        let mut out = std::vec::Vec::new();
        let mut sc = 0;
        while sc < subclusters_per_cluster(ext) {
            let (ty, run) = subcluster_range(entry, bitmap, sc, ext, df);
            out.push((ty, run));
            if run == 0 {
                break;
            }
            sc += run;
        }
        out
    }

    /// The whole-cluster verdict `cluster_lookup` gives an entry, without
    /// the table walk. The cache pointers are never dereferenced.
    fn sc_verdict(entry: u64, bitmap: u64, ext: bool, df: bool) -> ClusterLookup {
        let mut features = if ext { INCOMPAT_EXTENDED_L2 } else { 0 };
        if df {
            features |= INCOMPAT_EXTERNAL_DATA;
        }
        let state = Qcow2State {
            device_idx: 0,
            version: 3,
            cluster_size: 65536,
            cluster_bits: 16,
            l1_size: 1,
            l1_table_offset: 0,
            incompatible_features: features,
            compression_type: 0,
            crypt_method: 0,
            luks_ext_offset: 0,
            luks_ext_len: 0,
            extended_l2: ext,
            l1_cached_sector: u64::MAX,
            l1_cache_buf: core::ptr::null_mut(),
            l2_cached_sector: u64::MAX,
            l2_cache_buf: core::ptr::null_mut(),
        };
        state.classify_l2_entry(entry, bitmap, 0)
    }

    /// `sc_verdict` with the image's version, for the pre-v3 rule.
    fn sc_verdict_at_version(entry: u64, bitmap: u64, ext: bool, version: u32) -> ClusterLookup {
        let state = Qcow2State {
            device_idx: 0,
            version,
            cluster_size: 65536,
            cluster_bits: 16,
            l1_size: 1,
            l1_table_offset: 0,
            incompatible_features: if ext { INCOMPAT_EXTENDED_L2 } else { 0 },
            compression_type: 0,
            crypt_method: 0,
            luks_ext_offset: 0,
            luks_ext_len: 0,
            extended_l2: ext,
            l1_cached_sector: u64::MAX,
            l1_cache_buf: core::ptr::null_mut(),
            l2_cached_sector: u64::MAX,
            l2_cache_buf: core::ptr::null_mut(),
        };
        state.classify_l2_entry(entry, bitmap, 0)
    }

    #[test]
    fn the_read_path_refuses_a_malformed_entry_rather_than_reading_it() {
        // The chain reader's verdict, not just the predicate: before
        // the fix `convert` served the bytes at an unaligned offset and
        // zero-filled a pre-v3 zero-flag cluster whose host offset
        // holds data (#812).
        assert_eq!(
            sc_verdict_at_version(OFLAG_COPIED | 0x5_0200, 0, false, 3),
            ClusterLookup::Malformed(MalformedEntryViolation::UnalignedHostOffset)
        );
        assert_eq!(
            sc_verdict_at_version(QCOW_OFLAG_ZERO | 0x5_0000, 0, false, 2),
            ClusterLookup::Malformed(MalformedEntryViolation::ZeroFlagPreV3)
        );

        // The sound forms of both still read.
        assert_eq!(
            sc_verdict_at_version(OFLAG_COPIED | 0x5_0000, 0, false, 3),
            ClusterLookup::Standard(0x5_0000)
        );
        assert_eq!(
            sc_verdict_at_version(QCOW_OFLAG_ZERO | 0x5_0000, 0, false, 3),
            ClusterLookup::Zero
        );
    }

    #[test]
    fn the_metadata_walks_refuse_a_malformed_entry() {
        // map and measure must refuse what the reader refuses, or one
        // image gets three answers (the #634 trap, here for #812):
        // `map` reported "offset": 328192 for the measured
        // 0x8000000000050200 entry and `measure` counted its cluster,
        // while `convert` failed.
        let mut t = TargetUnitTracker::new(0);
        let mut buf = [0u8; 8];
        buf.copy_from_slice(&(OFLAG_COPIED | 0x5_0200u64).to_be_bytes());
        assert_eq!(
            walk_l2_standard(&buf, 65536, 3, 0, u64::MAX, false, &mut t),
            Err(RefusedL2Entry::Malformed {
                virtual_offset: 0,
                violation: MalformedEntryViolation::UnalignedHostOffset,
            })
        );
        assert_eq!(
            classify_qcow2_l2_standard(OFLAG_COPIED | 0x5_0200, 0, 65536, 3, false),
            Err(RefusedL2Entry::Malformed {
                virtual_offset: 0,
                violation: MalformedEntryViolation::UnalignedHostOffset,
            })
        );

        // And the pre-v3 zero flag, which reads as a zero cluster at
        // v3 and is corruption at v2.
        let mut zero_buf = [0u8; 8];
        zero_buf.copy_from_slice(&(QCOW_OFLAG_ZERO | 0x5_0000u64).to_be_bytes());
        assert_eq!(
            walk_l2_standard(&zero_buf, 65536, 2, 0, u64::MAX, false, &mut t),
            Err(RefusedL2Entry::Malformed {
                virtual_offset: 0,
                violation: MalformedEntryViolation::ZeroFlagPreV3,
            })
        );
        assert!(walk_l2_standard(&zero_buf, 65536, 3, 0, u64::MAX, false, &mut t).is_ok());
        assert_eq!(
            classify_qcow2_l2_standard(QCOW_OFLAG_ZERO | 0x5_0000, 0, 65536, 2, false),
            Err(RefusedL2Entry::Malformed {
                virtual_offset: 0,
                violation: MalformedEntryViolation::ZeroFlagPreV3,
            })
        );
        assert!(classify_qcow2_l2_standard(QCOW_OFLAG_ZERO | 0x5_0000, 0, 65536, 3, false).is_ok());
    }

    #[test]
    fn sc_type_classic_table() {
        // (entry, has_data_file, expected, qemu line)
        let cases: &[(u64, bool, St, &str)] = &[
            // Compressed wins over the zero flag.
            (SC_COMP, false, St::Compressed, ":717-718"),
            (SC_COMP | QCOW_OFLAG_ZERO, false, St::Compressed, ":717-718"),
            (QCOW_OFLAG_ZERO, false, St::ZeroPlain, ":723"),
            (QCOW_OFLAG_ZERO, true, St::ZeroPlain, ":723"),
            (SC_HOST | QCOW_OFLAG_ZERO, false, St::ZeroAlloc, ":720-721"),
            // Host 0 is unallocated without a data file, COPIED or not.
            (0, false, St::UnallocatedPlain, ":731-732"),
            (OFLAG_COPIED, false, St::UnallocatedPlain, ":731-732"),
            // With a data file, COPIED | 0 is a real cluster, and host 0
            // without COPIED is still unallocated.
            (OFLAG_COPIED, true, St::Normal, ":729-730"),
            (0, true, St::UnallocatedPlain, ":731-732"),
            (SC_HOST, false, St::Normal, ":734-735"),
            (0x50000, true, St::Normal, ":734-735"),
        ];
        for &(entry, df, want, line) in cases {
            let msg = std::format!("classic entry {entry:#x} df={df} (qcow2.h{line}, :781-796)");
            assert_eq!(subcluster_type(entry, 0, 0, false, df), want, "{msg}");
            // Without extended L2 the bitmap is ignored (:740-741), and
            // one subcluster is the whole cluster.
            assert_eq!(
                subcluster_type(entry, u64::MAX, 0, false, df),
                want,
                "{msg}"
            );
            assert_eq!(
                subcluster_range(entry, u64::MAX, 0, false, df),
                (want, 1),
                "{msg}"
            );
        }
    }

    #[test]
    fn sc_type_extended_table() {
        let ext = |entry, bitmap, sc, df| subcluster_type(entry, bitmap, sc, true, df);
        let overlap = (1 << 35) | SC_ALL_ALLOC;

        // :758-759: compressed regardless of the bitmap.
        assert_eq!(ext(SC_COMP, 0, 0, false), St::Compressed);
        assert_eq!(ext(SC_COMP, SC_ALL_ALLOC, 7, false), St::Compressed);
        assert_eq!(ext(SC_COMP, 0x3_0000_0005, 0, false), St::Compressed);

        // :761-762: alloc and zero both set for any subcluster makes
        // every subcluster invalid, including ones with neither bit.
        assert_eq!(ext(SC_HOST, overlap, 3, false), St::Invalid);
        assert_eq!(ext(SC_HOST, (1 << 32) | 1, 31, false), St::Invalid);
        assert_eq!(ext(OFLAG_COPIED, overlap, 0, true), St::Invalid);

        // :763-768.
        assert_eq!(ext(SC_HOST, 1 << 36, 4, false), St::ZeroAlloc);
        assert_eq!(ext(SC_HOST, 1 << 4, 4, false), St::Normal);
        assert_eq!(ext(SC_HOST, 1 << 4, 5, false), St::UnallocatedAlloc);
        assert_eq!(ext(SC_HOST, 0, 0, false), St::UnallocatedAlloc);

        // :771-772: any alloc bit on an unallocated entry is invalid,
        // whichever subcluster is asked about.
        assert_eq!(ext(0, 1 << 3, 0, false), St::Invalid);
        assert_eq!(ext(OFLAG_COPIED, SC_ALL_ALLOC, 0, false), St::Invalid);
        assert_eq!(ext(0, 0x3, 0, true), St::Invalid);

        // :773-776.
        assert_eq!(ext(0, 1 << 32, 0, false), St::ZeroPlain);
        assert_eq!(ext(0, 1 << 32, 1, false), St::UnallocatedPlain);
        assert_eq!(ext(0, 0, 31, false), St::UnallocatedPlain);

        // :719: bit 0 is not the zero flag with extended L2, so it
        // neither zeroes the cluster nor makes host 0 allocated.
        assert_eq!(ext(QCOW_OFLAG_ZERO, 0, 0, false), St::UnallocatedPlain);
        assert_eq!(ext(SC_HOST | QCOW_OFLAG_ZERO, 1, 0, false), St::Normal);

        // :729-730: COPIED | 0 is normal only with a data file.
        assert_eq!(ext(OFLAG_COPIED, 1, 0, true), St::Normal);
        assert_eq!(ext(OFLAG_COPIED, 0, 0, true), St::UnallocatedAlloc);
        assert_eq!(ext(OFLAG_COPIED, 0, 0, false), St::UnallocatedPlain);
    }

    #[test]
    fn sc_type_index_outside_the_cluster_fails_closed() {
        // qemu asserts sc_index < subclusters_per_cluster (qcow2.h:754).
        assert_eq!(subcluster_type(SC_HOST, 0, 1, false, false), St::Invalid);
        assert_eq!(
            subcluster_type(SC_HOST, SC_ALL_ALLOC, 32, true, false),
            St::Invalid
        );
        assert_eq!(
            subcluster_range(SC_HOST, SC_ALL_ALLOC, 32, true, false),
            (St::Invalid, 0)
        );
    }

    #[test]
    fn sc_range_shapes() {
        let range = |entry, bitmap, sc| subcluster_range(entry, bitmap, sc, true, false);
        // qcow2-cluster.c:404-405: invalid has no run.
        assert_eq!(range(0, 1 << 3, 0), (St::Invalid, 0));
        // :406-407: compressed runs to the end of the cluster.
        assert_eq!(range(SC_COMP, 0x5, 5), (St::Compressed, 27));
        // :411-413: a Normal run counts alloc bits from sc_from.
        assert_eq!(range(SC_HOST, 0b0111_0110, 1), (St::Normal, 2));
        assert_eq!(range(SC_HOST, 0b0111_0110, 4), (St::Normal, 3));
        assert_eq!(range(SC_HOST, SC_ALL_ALLOC, 0), (St::Normal, 32));
        // :415-418: a zero run counts zero bits from sc_from.
        assert_eq!(range(SC_HOST, SC_ALL_ZERO, 0), (St::ZeroAlloc, 32));
        assert_eq!(range(0, 0x6 << 32, 1), (St::ZeroPlain, 2));
        // :420-424: an unallocated run ends at the next subcluster with
        // either bit set, and runs to the end when there is none.
        assert_eq!(range(SC_HOST, 0x3, 2), (St::UnallocatedAlloc, 30));
        assert_eq!(range(0, 1 << 40, 0), (St::UnallocatedPlain, 8));
        assert_eq!(range(0, 0, 0), (St::UnallocatedPlain, 32));
    }

    #[test]
    fn sc_range_agrees_with_per_subcluster_types() {
        // For any entry, the runs subcluster_range reports must be the
        // maximal runs of equal subcluster_type values. Deterministic
        // LCG so a failure replays.
        let mut seed: u64 = 0x654_653_650;
        let mut next = || {
            seed = seed
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            seed
        };
        let entries = [0, OFLAG_COPIED, SC_HOST, 0x50000, SC_COMP];
        for _ in 0..4000 {
            let r = next();
            let entry = entries[(r % entries.len() as u64) as usize];
            let df = (r >> 8) & 1 == 1;
            let alloc = next() as u32 & next() as u32;
            let mut zero = next() as u32 & next() as u32;
            // Mostly valid bitmaps, so the runs are exercised.
            if (r >> 9) % 8 != 0 {
                zero &= !alloc;
            }
            let bitmap = ((zero as u64) << 32) | alloc as u64;
            let types = sc_types(entry, bitmap, true, df);
            for sc in 0..32u32 {
                let (ty, run) = subcluster_range(entry, bitmap, sc, true, df);
                assert_eq!(ty, types[sc as usize]);
                if ty == St::Invalid {
                    assert_eq!(run, 0);
                    assert!(
                        types.iter().all(|&t| t == St::Invalid),
                        "invalid is whole-entry"
                    );
                    continue;
                }
                let want = types[sc as usize..]
                    .iter()
                    .take_while(|&&t| t == ty)
                    .count();
                assert_eq!(
                    run as usize, want,
                    "entry {entry:#x} bitmap {bitmap:#x} df={df} sc {sc}: types {types:?}"
                );
            }
        }
    }

    #[test]
    fn malformed_entry_violation_follows_qcow2_get_host_offset() {
        // qemu's two host-offset corruption rules,
        // block/qcow2-cluster.c:657-664 and :686-694 at v10.0.0 (#812).
        use MalformedEntryViolation::{UnalignedHostOffset as U, ZeroFlagPreV3 as Z};
        const CS: u64 = 0x1_0000;

        let v = |entry: u64, bitmap: u64, ext: bool, version: u32, df: bool| {
            malformed_entry_violation(entry, bitmap, ext, version, CS, df)
        };

        // A cluster-aligned Normal entry is sound at either version.
        assert_eq!(v(OFLAG_COPIED | 0x5_0000, 0, false, 3, false), None);
        assert_eq!(v(OFLAG_COPIED | 0x5_0000, 0, false, 2, false), None);

        // The same entry one sector along is not: this is the measured
        // 0x8000000000050200 shape, which qemu-img map, measure and
        // convert all refuse with EIO.
        assert_eq!(
            v(OFLAG_COPIED | 0x5_0200, 0, false, 3, false),
            Some(U),
            "an unaligned host cluster offset must be refused"
        );
        // It is not a data-file-only rule.
        assert_eq!(v(OFLAG_COPIED | 0x5_0200, 0, false, 3, true), Some(U));

        // The zero flag is a v3 feature. In a v2 image an entry
        // carrying it is corrupt, not a zero cluster -- instar read it
        // as zeros, where the host offset holds data.
        assert_eq!(v(QCOW_OFLAG_ZERO | 0x5_0000, 0, false, 2, false), Some(Z));
        assert_eq!(v(QCOW_OFLAG_ZERO, 0, false, 2, false), Some(Z));
        assert_eq!(v(QCOW_OFLAG_ZERO | 0x5_0000, 0, false, 3, false), None);

        // Under extended L2 bit 0 is not the zero flag at all, and
        // extended L2 requires v3, so the rule does not reach there.
        assert_eq!(v(QCOW_OFLAG_ZERO | 0x5_0000, 1, true, 3, false), None);

        // A compressed entry's offset is byte-granular with a length
        // beside it, so the alignment rule does not apply to it.
        assert_eq!(v(OFLAG_COMPRESSED | 0x5_0200, 0, false, 3, false), None);

        // Nor does the zero-flag rule, at any version: in a compressed
        // entry the low bits are the compressed size, not the
        // all-zeroes flag. These three are the first L2 entries of
        // `downloaded/aurel32/debian_etch_sparc_small.qcow2`, a real
        // v2 image whose compressed clusters all carry bit 0; qemu-img
        // converts it, and a rule that read bit 0 before the cluster
        // type refused it.
        for entry in [
            0x4080_0000_0005_05e7u64,
            0x4040_0000_0005_086bu64,
            0x4040_0000_0005_0aefu64,
        ] {
            assert_eq!(entry & QCOW_OFLAG_ZERO, 1, "the fixture's bit 0 is set");
            assert_eq!(
                v(entry, 0, false, 2, false),
                None,
                "a compressed v2 entry is not a zero cluster"
            );
        }

        // An unallocated entry names no host cluster.
        assert_eq!(v(0, 0, false, 3, false), None);

        // Order matters: qemu checks the zero flag before the
        // alignment, so a v2 entry that breaks both is reported as the
        // zero-flag failure.
        assert_eq!(v(QCOW_OFLAG_ZERO | 0x5_0200, 0, false, 2, false), Some(Z));

        // A cluster size of zero cannot divide; the parser refuses such
        // an image, and this must not divide by zero on the way there.
        assert_eq!(
            malformed_entry_violation(OFLAG_COPIED | 0x5_0200, 0, false, 3, 0, false),
            None
        );
    }

    #[test]
    fn malformed_entry_statuses_round_trip_to_the_host_codes() {
        // The host renders by code, so a swap here would relabel every
        // refusal.
        assert_eq!(
            MalformedEntryViolation::UnalignedHostOffset.status(),
            shared::MalformedL2EntryRefusal::STATUS_UNALIGNED_HOST_OFFSET
        );
        assert_eq!(
            MalformedEntryViolation::ZeroFlagPreV3.status(),
            shared::MalformedL2EntryRefusal::STATUS_ZERO_FLAG_PRE_V3
        );
    }

    #[test]
    fn data_file_entry_violation_follows_qcow2_get_host_offset() {
        // qemu's two data-file rules, block/qcow2-cluster.c:668-675 and
        // :696-704 at v10.0.0 (#803), for the cluster at guest offset G.
        use DataFileEntryViolation::{Compressed as C, HostOffsetMismatch as M};
        const G: u64 = 0x50000;
        const MOVED: u64 = OFLAG_COPIED | 0x60000;
        // (entry, bitmap, extended_l2, has_data_file, verdict, what)
        let cases: &[(u64, u64, bool, bool, Option<DataFileEntryViolation>, &str)] = &[
            // Without a data file neither rule applies.
            (SC_COMP, 0, false, false, None, "compressed, no data file"),
            (MOVED, 0, false, false, None, "moved host, no data file"),
            (
                MOVED,
                SC_ALL_ALLOC,
                true,
                false,
                None,
                "moved host, extended, no data file",
            ),
            // A compressed entry, whatever its bitmap.
            (SC_COMP, 0, false, true, Some(C), "classic compressed"),
            (
                SC_COMP,
                SC_ALL_ALLOC,
                true,
                true,
                Some(C),
                "extended compressed",
            ),
            // A host cluster at the guest offset is the one-to-one map.
            (SC_HOST, 0, false, true, None, "classic normal in place"),
            (
                SC_HOST | QCOW_OFLAG_ZERO,
                0,
                false,
                true,
                None,
                "classic zero-alloc in place",
            ),
            (
                SC_HOST,
                SC_ALL_ALLOC,
                true,
                true,
                None,
                "extended normal in place",
            ),
            (SC_HOST, 0x3, true, true, None, "extended mixed in place"),
            // Moved: every type that names a host cluster (:682-684).
            (MOVED, 0, false, true, Some(M), "classic normal moved"),
            (
                MOVED | QCOW_OFLAG_ZERO,
                0,
                false,
                true,
                Some(M),
                "classic zero-alloc moved",
            ),
            (
                MOVED,
                SC_ALL_ALLOC,
                true,
                true,
                Some(M),
                "extended normal moved",
            ),
            (MOVED, 0x3, true, true, Some(M), "extended mixed moved"),
            (
                MOVED,
                SC_ALL_ZERO,
                true,
                true,
                Some(M),
                "extended zero-alloc moved",
            ),
            (
                MOVED,
                0,
                true,
                true,
                Some(M),
                "extended unallocated-alloc moved",
            ),
            // A non-zero host offset names a host cluster with or
            // without COPIED.
            (
                0x60000,
                0,
                false,
                true,
                Some(M),
                "classic moved without COPIED",
            ),
            // COPIED | 0 is host offset 0, which is in place only at
            // guest offset 0 (checked below).
            (
                OFLAG_COPIED,
                0,
                false,
                true,
                Some(M),
                "classic COPIED|0 off cluster 0",
            ),
            (
                OFLAG_COPIED,
                0x3,
                true,
                true,
                Some(M),
                "extended COPIED|0 off cluster 0",
            ),
            // No host cluster: the plain types break neither rule.
            (0, 0, false, true, None, "classic unallocated"),
            (QCOW_OFLAG_ZERO, 0, false, true, None, "classic zero-plain"),
            (0, SC_ALL_ZERO, true, true, None, "extended zero-plain"),
            // Invalid entries are the classifier's refusal, which qemu
            // reaches first (:666-667).
            (
                MOVED,
                (1 << 35) | SC_ALL_ALLOC,
                true,
                true,
                None,
                "moved alloc-zero overlap",
            ),
            (0, 0x1, true, true, None, "alloc bit without a host cluster"),
        ];
        for &(entry, bitmap, ext, df, want, what) in cases {
            assert_eq!(
                data_file_entry_violation(entry, bitmap, ext, df, G),
                want,
                "{what}: entry {entry:#x} bitmap {bitmap:#x}"
            );
        }
        for ext in [false, true] {
            assert_eq!(
                data_file_entry_violation(OFLAG_COPIED, SC_ALL_ALLOC, ext, true, 0),
                None,
                "COPIED|0 is virtual cluster 0's own offset (extended {ext})"
            );
        }
        assert_eq!(C.status(), shared::DataFileEntryRefusal::STATUS_COMPRESSED);
        assert_eq!(
            M.status(),
            shared::DataFileEntryRefusal::STATUS_HOST_OFFSET_MISMATCH
        );
    }

    #[test]
    fn sc_verdict_refuses_data_file_entries_after_invalid_ones() {
        // `sc_verdict` looks up virtual cluster 0, so SC_HOST is moved.
        use DataFileEntryViolation::{Compressed as C, HostOffsetMismatch as M};
        let cases: &[(u64, u64, bool, ClusterLookup)] = &[
            (SC_COMP, 0, false, ClusterLookup::DataFileRefused(C)),
            (
                SC_COMP,
                SC_ALL_ALLOC,
                true,
                ClusterLookup::DataFileRefused(C),
            ),
            (SC_HOST, 0, false, ClusterLookup::DataFileRefused(M)),
            (
                SC_HOST,
                SC_ALL_ALLOC,
                true,
                ClusterLookup::DataFileRefused(M),
            ),
            // Not Zero or Unallocated: qemu applies the rule first.
            (
                SC_HOST | QCOW_OFLAG_ZERO,
                0,
                false,
                ClusterLookup::DataFileRefused(M),
            ),
            (SC_HOST, 0, true, ClusterLookup::DataFileRefused(M)),
            (
                SC_HOST,
                (1 << 35) | SC_ALL_ALLOC,
                true,
                ClusterLookup::Invalid,
            ),
            (OFLAG_COPIED, SC_ALL_ALLOC, true, ClusterLookup::Standard(0)),
        ];
        for &(entry, bitmap, ext, want) in cases {
            assert_eq!(
                sc_verdict(entry, bitmap, ext, true),
                want,
                "entry {entry:#x} bitmap {bitmap:#x} extended {ext}"
            );
        }
        // Without a data file the same entries are read as before.
        assert_eq!(
            sc_verdict(SC_COMP, 0, false, false),
            ClusterLookup::Compressed(SC_COMP)
        );
        assert_eq!(
            sc_verdict(SC_HOST, 0, false, false),
            ClusterLookup::Standard(0x50000)
        );
    }

    #[test]
    fn sc_issue_653_entry() {
        // COPIED | 0 with every alloc bit set. Without a data file qemu
        // calls it invalid (qcow2.h:771-772) and fails the read; before
        // the classifier instar returned Standard(0) and served the
        // image header as guest data.
        let entry = OFLAG_COPIED;
        let types = sc_types(entry, SC_ALL_ALLOC, true, false);
        assert!(types.iter().all(|&t| t == St::Invalid));
        assert_eq!(
            sc_verdict(entry, SC_ALL_ALLOC, true, false),
            ClusterLookup::Invalid
        );
        // With a data file the same entry is a whole normal cluster at
        // data-file offset 0 (qcow2.h:729-730).
        let types = sc_types(entry, SC_ALL_ALLOC, true, true);
        assert!(types.iter().all(|&t| t == St::Normal));
        assert_eq!(
            sc_verdict(entry, SC_ALL_ALLOC, true, true),
            ClusterLookup::Standard(0)
        );
    }

    #[test]
    fn sc_data_file_partial_write_entry() {
        // What qemu writes for `write -P 0xab 0 4k` on a 64K-cluster
        // extended-L2 data-file image: entry COPIED | 0, bitmap 0x3.
        let (entry, bitmap) = (OFLAG_COPIED, 0x3);
        let want = std::vec![(St::Normal, 2), (St::UnallocatedAlloc, 30)];
        assert_eq!(sc_runs(entry, bitmap, true, true), want);
        let mixed = ClusterLookup::StandardSubclusters(entry, 0x3);
        assert_eq!(sc_verdict(entry, bitmap, true, true), mixed);
        // The same words without a data file are invalid.
        assert_eq!(
            sc_runs(entry, bitmap, true, false),
            std::vec![(St::Invalid, 0)]
        );
        assert_eq!(
            sc_verdict(entry, bitmap, true, false),
            ClusterLookup::Invalid
        );
    }

    #[test]
    fn sc_verdicts_name_the_whole_cluster_only_when_uniform() {
        use ClusterLookup as L;
        // (entry, bitmap, extended_l2, has_data_file, verdict)
        let cases: &[(u64, u64, bool, bool, ClusterLookup)] = &[
            // Classic.
            (0, 0, false, false, L::Unallocated),
            (OFLAG_COPIED, 0, false, false, L::Unallocated),
            (OFLAG_COPIED, 0, false, true, L::Standard(0)),
            (0, 0, false, true, L::Unallocated),
            (QCOW_OFLAG_ZERO, 0, false, false, L::Zero),
            (SC_HOST | QCOW_OFLAG_ZERO, 0, false, false, L::Zero),
            (SC_HOST, 0, false, false, L::Standard(0x50000)),
            (SC_COMP, 0, false, false, L::Compressed(SC_COMP)),
            // Extended, uniform.
            (SC_HOST, SC_ALL_ALLOC, true, false, L::Standard(0x50000)),
            (0, SC_ALL_ZERO, true, false, L::Zero),
            (SC_HOST, SC_ALL_ZERO, true, false, L::Zero),
            (0, 0, true, false, L::Unallocated),
            // A host cluster no subcluster uses is 32 x UnallocatedAlloc,
            // which reads the backing file, as qemu does.
            (SC_HOST, 0, true, false, L::Unallocated),
            // COPIED | 0 with an empty bitmap and no data file is
            // unallocated, not a zero-filled StandardSubclusters(0, 0).
            (OFLAG_COPIED, 0, true, false, L::Unallocated),
            (SC_COMP, SC_ALL_ALLOC, true, false, L::Compressed(SC_COMP)),
            // Extended, mixed: the verdict carries the L2 word whole.
            (0, 1 << 32, true, false, L::StandardSubclusters(0, 1 << 32)),
            (
                SC_HOST,
                0x3,
                true,
                false,
                L::StandardSubclusters(SC_HOST, 0x3),
            ),
            (
                SC_HOST,
                0x1_FFFF_FFFE,
                true,
                false,
                L::StandardSubclusters(SC_HOST, 0x1_FFFF_FFFE),
            ),
            (
                OFLAG_COPIED,
                0x3,
                true,
                true,
                L::StandardSubclusters(OFLAG_COPIED, 0x3),
            ),
            // Invalid.
            (0, 1 << 3, true, false, L::Invalid),
            (SC_HOST, (1 << 35) | SC_ALL_ALLOC, true, true, L::Invalid),
        ];
        for &(entry, bitmap, ext, df, want) in cases {
            assert_eq!(
                sc_verdict(entry, bitmap, ext, df),
                want,
                "entry {entry:#x} bitmap {bitmap:#x} ext={ext} df={df}"
            );
        }
    }

    /// L2 words and bitmaps read back out of the images that
    /// tests/helpers/qcow2_subclusters.py builds with qemu-img and
    /// qemu-io 10.0.13 (or patches, for the invalid shapes), with the
    /// types qemu-img convert's results confirm for them, in the
    /// notation of that helper's measurement table: `N` normal, `Za`
    /// zero-alloc, `Zp` zero-plain, `Ua` unallocated-alloc, `Up`
    /// unallocated-plain, `C` compressed, `I` invalid, `xN` a run of N.
    /// Columns: fixture and cluster, shape (`ext`/`classic`, `+df` for
    /// a data file), L2 word, bitmap, runs.
    const SC_QEMU_FIXTURES: &str = "
  mixed_ext_nobacking_nodatafile/c0     ext        8000000000050000 0000000000000003 Nx2 Uax30
  mixed_ext_nobacking_nodatafile/c1     ext        8000000000060000 0000000c00000003 Nx2 Zax2 Uax28
  mixed_ext_nobacking_nodatafile/c2     ext        0000000000000000 0000000200000000 Up Zp Upx30
  mixed_ext_nobacking_nodatafile/c3     ext        0000000000000000 0000000000000000 Upx32
  mixed_ext_nobacking_nodatafile/c4     ext        8000000000070000 ffffffff00000000 Zax32
  mixed_ext_nobacking_nodatafile/c5     ext        8000000000080000 00000000ffffffff Nx32
  mixed_ext_nobacking_nodatafile/c6     ext        4000000000090000 0000000000000000 Cx32
  mixed_ext_nobacking_nodatafile/c7     ext        0000000000000000 ffffffff00000000 Zpx32
  mixed_ext_nobacking_datafile/c4       ext+df     8000000000040000 ffffffff00000000 Zax32
  mixed_classic_nobacking_nodatafile/c4 classic    8000000000070001 0000000000000000 Za
  mixed_classic_nobacking_nodatafile/c7 classic    0000000000000001 0000000000000000 Zp
  mixed_classic_nobacking_datafile/c4   classic+df 8000000000040001 0000000000000000 Za
  issue_654/c0                          ext        0000000000000000 0000000100000000 Zp Upx31
  issue_653/c0                          ext        8000000000000000 00000000ffffffff I
  issue_650/c0                          ext        0000000000000000 0000000100000002 I
  data_file_partial/c0                  ext+df     8000000000000000 0000000000000003 Nx2 Uax30
  data_file_partial_32k/c0              ext+df     8000000000000000 0000000000000001 N Uax31
  data_file_classic/c0                  classic+df 8000000000000000 0000000000000000 N
  data_file_full_cluster/c0             ext+df     8000000000000000 00000000ffffffff Nx32
  data_file_ext_no_copied/c0            ext+df     0000000000000000 0000000000000003 I
  data_file_classic_no_copied/c0        classic+df 0000000000000000 0000000000000000 Up
  alloc_zero_overlap/c0                 ext        8000000000050000 00000008ffffffff I
  alloc_zero_overlap_data_file/c0       ext+df     8000000000000000 00000008ffffffff I
  host_without_ref/c0                   ext        8000000000050000 0000000000000000 Uax32
  compressed_bitmap_all_alloc/c0        ext        4000000000050000 00000000ffffffff Cx32
  compressed_bitmap_arbitrary/c0        ext        4000000000050000 0000000300000005 Cx32
    ";

    #[test]
    fn sc_types_of_qemu_written_fixtures() {
        let mut rows = 0;
        for line in SC_QEMU_FIXTURES.lines().filter(|l| !l.trim().is_empty()) {
            let cols: std::vec::Vec<&str> = line.split_whitespace().collect();
            let (name, shape) = (cols[0], cols[1]);
            let ext = shape.starts_with("ext");
            let df = shape.ends_with("+df");
            let entry = u64::from_str_radix(cols[2], 16).unwrap();
            let bitmap = u64::from_str_radix(cols[3], 16).unwrap();
            let want: std::vec::Vec<(St, u32)> = cols[4..]
                .iter()
                .map(|tok| {
                    let (ty, n) = tok.split_once('x').unwrap_or((tok, "1"));
                    let ty = match ty {
                        "N" => St::Normal,
                        "Za" => St::ZeroAlloc,
                        "Zp" => St::ZeroPlain,
                        "Ua" => St::UnallocatedAlloc,
                        "Up" => St::UnallocatedPlain,
                        "C" => St::Compressed,
                        "I" => return (St::Invalid, 0),
                        other => panic!("{name}: unknown type {other}"),
                    };
                    (ty, n.parse().unwrap())
                })
                .collect();
            assert_eq!(sc_runs(entry, bitmap, ext, df), want, "{name}");
            rows += 1;
        }
        assert_eq!(rows, 26, "every fixture row was parsed and checked");
    }

    // ---- validate_subcluster_bitmap ----
    //
    // Expected statuses are what qemu-img check 10.0.13 reports for the
    // same entry (block/qcow2-refcount.c:1662-1849 at v10.0.0).

    /// A standard entry with a host cluster.
    const VSB_HOST: u64 = OFLAG_COPIED | 0x10000;
    /// A compressed entry.
    const VSB_COMPRESSED: u64 = OFLAG_COMPRESSED | 0x50000;

    #[test]
    fn sc_bitmap_ok_all_allocated() {
        // All 32 subclusters allocated, none zeroed, host != 0
        let bitmap: u64 = 0x00000000_FFFFFFFF;
        assert_eq!(
            validate_subcluster_bitmap(VSB_HOST, bitmap, false),
            SubclusterBitmapStatus::Ok
        );
    }

    #[test]
    fn sc_bitmap_ok_all_zero_plain() {
        // All 32 subclusters zero-plain (l2e == 0, host == 0)
        let bitmap: u64 = 0xFFFFFFFF_00000000;
        assert_eq!(
            validate_subcluster_bitmap(0, bitmap, false),
            SubclusterBitmapStatus::Ok
        );
    }

    #[test]
    fn sc_bitmap_ok_mixed_alloc_zero() {
        // First 16 subclusters allocated, next 8 zero, last 8 unallocated
        // alloc_bits = 0x0000FFFF, zero_bits = 0x00FF0000
        let alloc_bits: u64 = 0x0000FFFF;
        let zero_bits: u64 = 0x00FF0000;
        let bitmap = (zero_bits << 32) | alloc_bits;
        assert_eq!(
            validate_subcluster_bitmap(VSB_HOST, bitmap, false),
            SubclusterBitmapStatus::Ok
        );
    }

    #[test]
    fn sc_bitmap_ok_all_unallocated() {
        assert_eq!(
            validate_subcluster_bitmap(0, 0, false),
            SubclusterBitmapStatus::Ok
        );
    }

    #[test]
    fn sc_bitmap_ok_host_with_zero_only() {
        // Host cluster present, all subclusters are zero-alloc
        // (data was written then zeroed; host not yet freed)
        let bitmap: u64 = 0xFFFFFFFF_00000000;
        assert_eq!(
            validate_subcluster_bitmap(VSB_HOST, bitmap, false),
            SubclusterBitmapStatus::Ok
        );
    }

    #[test]
    fn sc_bitmap_ok_host_with_empty_bitmap() {
        // A host cluster with an empty bitmap is 32 UNALLOCATED_ALLOC
        // subclusters, which qemu-img check accepts (measured on
        // 10.0.13: exit 0, no errors).
        assert_eq!(
            validate_subcluster_bitmap(VSB_HOST, 0, false),
            SubclusterBitmapStatus::Ok
        );
    }

    #[test]
    fn sc_bitmap_ok_data_file_copied_at_offset_zero() {
        // A data-file image's virtual cluster 0 with two subclusters
        // written: COPIED at host offset 0 is NORMAL (block/qcow2.h:724-733)
        // and qemu-img check is clean.
        assert_eq!(
            validate_subcluster_bitmap(OFLAG_COPIED, 0x3, true),
            SubclusterBitmapStatus::Ok
        );
        // Without a data file the same entry is unallocated with alloc bits.
        assert_eq!(
            validate_subcluster_bitmap(OFLAG_COPIED, 0x3, false),
            SubclusterBitmapStatus::UnallocatedWithAllocBits,
        );
    }

    #[test]
    fn sc_bitmap_ok_compressed_zero() {
        // Compressed entry with bitmap == 0 (spec-compliant)
        assert_eq!(
            validate_subcluster_bitmap(VSB_COMPRESSED, 0, false),
            SubclusterBitmapStatus::Ok
        );
    }

    #[test]
    fn sc_bitmap_err_compressed_all_alloc() {
        // qemu-img check 10.0.13 reports any non-zero bitmap on a
        // compressed entry, including alloc_bits == 0xFFFF_FFFF.
        let bitmap: u64 = 0x00000000_FFFFFFFF;
        assert_eq!(
            validate_subcluster_bitmap(VSB_COMPRESSED, bitmap, false),
            SubclusterBitmapStatus::CompressedNonZero,
        );
        // Reading it is still allowed: the classifier ignores the bitmap.
        assert_eq!(
            subcluster_type(VSB_COMPRESSED, bitmap, 0, true, false),
            SubclusterType::Compressed
        );
    }

    #[test]
    fn sc_bitmap_err_alloc_and_zero_overlap() {
        // Subcluster 0 is both allocated and zero on a host cluster
        let bitmap: u64 = (1u64 << 32) | 1;
        assert_eq!(
            validate_subcluster_bitmap(VSB_HOST, bitmap, false),
            SubclusterBitmapStatus::AllocAndZeroOverlap,
        );
        // With a data file, COPIED at offset 0 is an allocated cluster too.
        assert_eq!(
            validate_subcluster_bitmap(OFLAG_COPIED, bitmap, true),
            SubclusterBitmapStatus::AllocAndZeroOverlap,
        );
    }

    #[test]
    fn sc_bitmap_err_alloc_and_zero_overlap_no_host() {
        // Without a host cluster qemu tests the alloc bits first, so the
        // overlap is reported as an unallocated cluster with alloc bits.
        let bitmap: u64 = (1u64 << 32) | 1;
        assert_eq!(
            validate_subcluster_bitmap(0, bitmap, false),
            SubclusterBitmapStatus::UnallocatedWithAllocBits,
        );
    }

    #[test]
    fn sc_bitmap_err_alloc_without_host() {
        // Alloc bits set but host_offset == 0 (#650, #653)
        let bitmap: u64 = 0x0000FFFF;
        assert_eq!(
            validate_subcluster_bitmap(0, bitmap, false),
            SubclusterBitmapStatus::UnallocatedWithAllocBits,
        );
        assert_eq!(
            validate_subcluster_bitmap(OFLAG_COPIED, 0xFFFF_FFFF, false),
            SubclusterBitmapStatus::UnallocatedWithAllocBits,
        );
        // A data-file entry without COPIED is unallocated as well.
        assert_eq!(
            validate_subcluster_bitmap(0, bitmap, true),
            SubclusterBitmapStatus::UnallocatedWithAllocBits,
        );
    }

    #[test]
    fn sc_bitmap_err_compressed_nonzero() {
        // Compressed entry with a partial alloc bitmap
        let bitmap: u64 = 0x0000000F;
        assert_eq!(
            validate_subcluster_bitmap(VSB_COMPRESSED, bitmap, false),
            SubclusterBitmapStatus::CompressedNonZero,
        );
    }

    #[test]
    fn sc_bitmap_err_compressed_zero_bits_set() {
        // Compressed entry with zero_bits set (even though alloc_bits == 0)
        let bitmap: u64 = 0x00010000_00000000;
        assert_eq!(
            validate_subcluster_bitmap(VSB_COMPRESSED, bitmap, false),
            SubclusterBitmapStatus::CompressedNonZero,
        );
        assert!(compressed_entry_has_bitmap(VSB_COMPRESSED, bitmap));
        assert!(!compressed_entry_has_bitmap(VSB_HOST, bitmap));
    }

    // ---- count_allocated_in_l2_standard ----

    /// Write a u64-be entry into `buf` at entry index `i`.
    fn put_std_entry(buf: &mut [u8], i: usize, entry: u64) {
        buf[i * 8..i * 8 + 8].copy_from_slice(&entry.to_be_bytes());
    }

    /// Write an extended-L2 pair (l2_entry, sc_bitmap) at index `i`.
    fn put_ext_entry(buf: &mut [u8], i: usize, l2_entry: u64, sc_bitmap: u64) {
        buf[i * 16..i * 16 + 8].copy_from_slice(&l2_entry.to_be_bytes());
        buf[i * 16 + 8..i * 16 + 16].copy_from_slice(&sc_bitmap.to_be_bytes());
    }

    #[test]
    fn count_l2_standard_empty_slice() {
        assert_eq!(count_allocated_in_l2_standard(&[], 65536), 0);
    }

    #[test]
    fn count_l2_standard_all_zero_entries() {
        let buf = [0u8; 64]; // 8 entries, all zero
        assert_eq!(count_allocated_in_l2_standard(&buf, 65536), 0);
    }

    #[test]
    fn count_l2_standard_three_of_four_allocated() {
        // cluster_size = 64 KiB; 3 of 4 entries allocated → 3 * 65536.
        let mut buf = [0u8; 32];
        put_std_entry(&mut buf, 0, 0x50000);
        put_std_entry(&mut buf, 1, 0);
        put_std_entry(&mut buf, 2, 0x60000);
        put_std_entry(&mut buf, 3, 0x70000);
        assert_eq!(count_allocated_in_l2_standard(&buf, 65536), 3 * 65536);
    }

    #[test]
    fn count_l2_standard_compressed_entry_counts_as_allocated() {
        // OFLAG_COMPRESSED set; the standard helper treats any non-zero
        // entry as allocated (mirrors `cluster_lookup`'s Compressed
        // branch, which is also "data here").
        let mut buf = [0u8; 8];
        put_std_entry(&mut buf, 0, OFLAG_COMPRESSED | 0xDEAD);
        assert_eq!(count_allocated_in_l2_standard(&buf, 65536), 65536);
    }

    #[test]
    fn count_l2_standard_cluster_size_512() {
        // Boundary: small but legal cluster_size. 1 entry × 512.
        let mut buf = [0u8; 8];
        put_std_entry(&mut buf, 0, 0x1000);
        assert_eq!(count_allocated_in_l2_standard(&buf, 512), 512);
    }

    #[test]
    fn count_l2_standard_cluster_size_2mib() {
        // Boundary: maximum cluster_size, single allocated entry.
        let mut buf = [0u8; 8];
        put_std_entry(&mut buf, 0, 0x80000);
        assert_eq!(
            count_allocated_in_l2_standard(&buf, 2 * 1024 * 1024),
            2 * 1024 * 1024,
        );
    }

    #[test]
    fn count_l2_standard_trailing_partial_entry_ignored() {
        // 1 complete 8-byte entry (allocated) + 1 zero entry +
        // 1 byte tail — the tail must be ignored.
        let mut buf = [0u8; 17];
        put_std_entry(&mut buf, 0, 0x1234);
        // entry 1 stays zero
        buf[16] = 0xAB; // partial tail — must be dropped
        assert_eq!(count_allocated_in_l2_standard(&buf, 65536), 65536);
    }

    #[test]
    fn count_l2_standard_zero_cluster_size_defensive() {
        let mut buf = [0u8; 16];
        put_std_entry(&mut buf, 0, 0x1234);
        put_std_entry(&mut buf, 1, 0x5678);
        assert_eq!(count_allocated_in_l2_standard(&buf, 0), 0);
    }

    // ---- count_allocated_in_l2_extended ----

    #[test]
    fn count_l2_extended_empty_slice() {
        assert_eq!(
            count_allocated_in_l2_extended(
                &[],
                65536,
                3,
                0,
                u64::MAX,
                false,
                &mut TargetUnitTracker::new(0)
            )
            .unwrap(),
            0
        );
    }

    #[test]
    fn count_l2_extended_all_zero_entries() {
        // 3 pairs, all l2_entry=0, sc_bitmap=0 → unallocated.
        let buf = [0u8; 48];
        assert_eq!(
            count_allocated_in_l2_extended(
                &buf,
                65536,
                3,
                0,
                u64::MAX,
                false,
                &mut TargetUnitTracker::new(0)
            )
            .unwrap(),
            0
        );
    }

    #[test]
    fn count_l2_extended_zero_entry_with_all_zero_subclusters() {
        // l2_entry=0, alloc_bits=0, zero_bits=0xFFFF_FFFF → all
        // explicit zero subclusters. Source-byte count is 0 (logically
        // zero, no host bytes).
        let bitmap: u64 = (0xFFFF_FFFFu64) << 32;
        let mut buf = [0u8; 16];
        put_ext_entry(&mut buf, 0, 0, bitmap);
        assert_eq!(
            count_allocated_in_l2_extended(
                &buf,
                65536,
                3,
                0,
                u64::MAX,
                false,
                &mut TargetUnitTracker::new(0)
            )
            .unwrap(),
            0
        );
    }

    #[test]
    fn count_l2_extended_full_subcluster_alloc_counts_as_cluster() {
        // alloc_bits = 0xFFFF_FFFF, zero_bits = 0 → whole cluster.
        let bitmap: u64 = 0x0000_0000_FFFF_FFFF;
        let mut buf = [0u8; 16];
        put_ext_entry(&mut buf, 0, 0x50000, bitmap);
        assert_eq!(
            count_allocated_in_l2_extended(
                &buf,
                65536,
                3,
                0,
                u64::MAX,
                false,
                &mut TargetUnitTracker::new(0)
            )
            .unwrap(),
            65536
        );
    }

    #[test]
    fn count_l2_extended_partial_subcluster_alloc() {
        // alloc_bits = 0x0000_00FF (8 subclusters set) with
        // cluster_size = 65536 → subcluster_size = 2048. Expected:
        // 8 * 2048 = 16384.
        let bitmap: u64 = 0x0000_0000_0000_00FF;
        let mut buf = [0u8; 16];
        put_ext_entry(&mut buf, 0, 0x50000, bitmap);
        assert_eq!(
            count_allocated_in_l2_extended(
                &buf,
                65536,
                3,
                0,
                u64::MAX,
                false,
                &mut TargetUnitTracker::new(0)
            )
            .unwrap(),
            8 * 2048
        );
    }

    #[test]
    fn count_l2_extended_compressed_entry_counts_as_cluster() {
        // OFLAG_COMPRESSED set → counts as full cluster regardless of
        // bitmap (compressed entries carry whole-cluster data).
        let mut buf = [0u8; 16];
        put_ext_entry(&mut buf, 0, OFLAG_COMPRESSED | 0xDEAD, 0);
        assert_eq!(
            count_allocated_in_l2_extended(
                &buf,
                65536,
                3,
                0,
                u64::MAX,
                false,
                &mut TargetUnitTracker::new(0)
            )
            .unwrap(),
            65536
        );
    }

    #[test]
    fn count_l2_extended_mixed_entries() {
        // Four entries: unallocated, fully allocated, partial (4 sc),
        // compressed.
        let full: u64 = 0x0000_0000_FFFF_FFFF;
        let partial: u64 = 0x0000_0000_0000_000F; // 4 subclusters
        let mut buf = [0u8; 64];
        put_ext_entry(&mut buf, 0, 0, 0);
        put_ext_entry(&mut buf, 1, 0x10000, full);
        put_ext_entry(&mut buf, 2, 0x20000, partial);
        put_ext_entry(&mut buf, 3, OFLAG_COMPRESSED | 0xCAFE, 0);
        // 0 + 65536 + (4 * 2048) + 65536 = 139264.
        assert_eq!(
            count_allocated_in_l2_extended(
                &buf,
                65536,
                3,
                0,
                u64::MAX,
                false,
                &mut TargetUnitTracker::new(0)
            )
            .unwrap(),
            65536 + 4 * 2048 + 65536,
        );
    }

    #[test]
    fn count_l2_extended_partial_with_cluster_size_2mib() {
        // 2 MiB cluster, subcluster_size = 65536. alloc_bits with 16
        // bits set → 16 * 65536 = 1 MiB.
        let bitmap: u64 = 0x0000_0000_0000_FFFF;
        let mut buf = [0u8; 16];
        // 0x20_0000, not 0x10_0000: a 2 MiB cluster's host offset has
        // to be 2 MiB-aligned or qemu refuses the entry (#812).
        put_ext_entry(&mut buf, 0, 0x20_0000, bitmap);
        assert_eq!(
            count_allocated_in_l2_extended(
                &buf,
                2 * 1024 * 1024,
                3,
                0,
                u64::MAX,
                false,
                &mut TargetUnitTracker::new(0)
            )
            .unwrap(),
            16 * 65536,
        );
    }

    #[test]
    fn count_l2_extended_trailing_partial_pair_ignored() {
        // One complete 16-byte pair (fully allocated) plus a 2-byte
        // tail — the tail must be ignored.
        let full: u64 = 0x0000_0000_FFFF_FFFF;
        let mut buf = [0u8; 18];
        put_ext_entry(&mut buf, 0, 0x50000, full);
        buf[16] = 0xAB; // partial tail
        buf[17] = 0xCD;
        assert_eq!(
            count_allocated_in_l2_extended(
                &buf,
                65536,
                3,
                0,
                u64::MAX,
                false,
                &mut TargetUnitTracker::new(0)
            )
            .unwrap(),
            65536
        );
    }

    #[test]
    fn count_l2_extended_zero_cluster_size_defensive() {
        let full: u64 = 0x0000_0000_FFFF_FFFF;
        let mut buf = [0u8; 16];
        put_ext_entry(&mut buf, 0, 0x50000, full);
        assert_eq!(
            count_allocated_in_l2_extended(
                &buf,
                0,
                3,
                0,
                u64::MAX,
                false,
                &mut TargetUnitTracker::new(0)
            )
            .unwrap(),
            0
        );
    }

    #[test]
    fn count_l2_extended_zero_entry_with_partial_zero_bits() {
        // l2_entry == 0 with some zero_bits set (and alloc_bits == 0):
        // matches the "StandardSubclusters(0, bitmap)" cluster_lookup
        // branch — but logically zero, so 0 source bytes.
        let bitmap: u64 = 0x0000_FFFF_0000_0000; // 16 zero subclusters
        let mut buf = [0u8; 16];
        put_ext_entry(&mut buf, 0, 0, bitmap);
        assert_eq!(
            count_allocated_in_l2_extended(
                &buf,
                65536,
                3,
                0,
                u64::MAX,
                false,
                &mut TargetUnitTracker::new(0)
            )
            .unwrap(),
            0
        );
    }

    #[test]
    fn count_l2_extended_data_file_copied_at_offset_zero_counts() {
        // A data-file image's cluster 0 with 4 KiB written (COPIED|0,
        // bitmap 0x3) is two NORMAL subclusters; without the data file
        // the same entry is INVALID and the count fails there. Cluster
        // 1's host cluster is at its guest offset, as a data file needs.
        let mut buf = [0u8; 32];
        put_ext_entry(&mut buf, 0, OFLAG_COPIED, 0x3);
        put_ext_entry(&mut buf, 1, 0x10000, 0xFFFF_FFFF);
        assert_eq!(
            count_allocated_in_l2_extended(
                &buf,
                65536,
                3,
                0,
                u64::MAX,
                true,
                &mut TargetUnitTracker::new(0)
            ),
            Ok(2 * 2048 + 65536)
        );
        assert_eq!(
            count_allocated_in_l2_extended(
                &buf,
                65536,
                3,
                0x10_0000,
                u64::MAX,
                false,
                &mut TargetUnitTracker::new(0)
            ),
            Err(RefusedL2Entry::Invalid {
                virtual_offset: 0x10_0000
            })
        );
    }

    #[test]
    fn count_l2_extended_invalid_entry_fails_but_not_past_virtual_size() {
        // An alloc-and-zero overlap inside the image fails the count; the
        // same entry past virtual_size has no guest-visible meaning and
        // is skipped, as every out-of-bounds entry is.
        let mut buf = [0u8; 32];
        put_ext_entry(&mut buf, 1, 0x50000, (1u64 << 32) | 1);
        assert_eq!(
            count_allocated_in_l2_extended(
                &buf,
                65536,
                3,
                0,
                2 * 65536,
                false,
                &mut TargetUnitTracker::new(0)
            ),
            Err(RefusedL2Entry::Invalid {
                virtual_offset: 65536
            })
        );
        assert_eq!(
            count_allocated_in_l2_extended(
                &buf,
                65536,
                3,
                0,
                65536,
                false,
                &mut TargetUnitTracker::new(0)
            ),
            Ok(0)
        );
    }

    #[test]
    fn count_l2_extended_records_target_units() {
        // Two 2 KiB subclusters in each of clusters 0 and 1, and a
        // compressed cluster 3: qemu's measure rounds each data run up
        // to a 64 KiB target cluster, so three target units hold data.
        let mut buf = [0u8; 64];
        put_ext_entry(&mut buf, 0, 0x50000, 0x3);
        put_ext_entry(&mut buf, 1, 0x60000, 0x3);
        put_ext_entry(&mut buf, 3, OFLAG_COMPRESSED | 0x70000, 0);
        let mut t = TargetUnitTracker::new(65536);
        assert_eq!(
            count_allocated_in_l2_extended(&buf, 65536, 3, 0, u64::MAX, false, &mut t),
            Ok(2 * 4096 + 65536)
        );
        assert_eq!(t.target_units_with_data, 3);
    }

    #[test]
    fn count_l2_extended_unallocated_alloc_and_zero_alloc_do_not_count() {
        // A host cluster whose bitmap is empty (UNALLOCATED_ALLOC) or all
        // zero (ZERO_ALLOC) has no data for qemu-img measure to count.
        let mut buf = [0u8; 32];
        put_ext_entry(&mut buf, 0, 0x50000, 0);
        put_ext_entry(&mut buf, 1, 0x60000, 0xFFFF_FFFFu64 << 32);
        assert_eq!(
            count_allocated_in_l2_extended(
                &buf,
                65536,
                3,
                0,
                u64::MAX,
                false,
                &mut TargetUnitTracker::new(0)
            ),
            Ok(0)
        );
    }

    #[test]
    fn walk_l2_standard_counts_what_qemu_measure_counts() {
        // NORMAL and COMPRESSED count; ZERO_PLAIN, ZERO_ALLOC and an
        // unallocated entry with flag bits do not (block/qcow2.c:5193-5202).
        let mut buf = [0u8; 6 * 8];
        put_std_entry(&mut buf, 0, OFLAG_COPIED);
        put_std_entry(&mut buf, 1, OFLAG_COPIED | 0x10000);
        put_std_entry(&mut buf, 2, QCOW_OFLAG_ZERO);
        put_std_entry(&mut buf, 3, OFLAG_COPIED | 0x20000 | QCOW_OFLAG_ZERO);
        put_std_entry(&mut buf, 4, OFLAG_COMPRESSED | 0x30000);
        let mut t = TargetUnitTracker::new(0);
        assert_eq!(
            walk_l2_standard(&buf, 4096, 3, 0, u64::MAX, false, &mut t).unwrap(),
            2 * 4096
        );
        // With a data file, COPIED at host offset 0 is NORMAL. A data
        // file has no compressed clusters and maps every host cluster at
        // its guest offset (#803), so its table is laid out that way.
        let mut buf = [0u8; 6 * 8];
        put_std_entry(&mut buf, 0, OFLAG_COPIED);
        put_std_entry(&mut buf, 1, OFLAG_COPIED | 0x1000);
        put_std_entry(&mut buf, 2, QCOW_OFLAG_ZERO);
        put_std_entry(&mut buf, 3, OFLAG_COPIED | 0x3000 | QCOW_OFLAG_ZERO);
        let mut t = TargetUnitTracker::new(0);
        assert_eq!(
            walk_l2_standard(&buf, 4096, 3, 0, u64::MAX, true, &mut t).unwrap(),
            2 * 4096
        );
    }

    #[test]
    fn metadata_walks_refuse_data_file_entries_as_qemu_does() {
        // qemu-img map and measure fail with EIO on a data-file entry
        // that is compressed or not at its guest offset (#803); the
        // walkers stop with the cluster's virtual offset and rule.
        use DataFileEntryViolation::{Compressed as C, HostOffsetMismatch as M};
        let refused = |virtual_offset, violation| RefusedL2Entry::DataFile {
            virtual_offset,
            violation,
        };
        // Classic, 4 KiB clusters: cluster 0 in place, cluster 1 moved.
        let mut buf = [0u8; 2 * 8];
        put_std_entry(&mut buf, 0, OFLAG_COPIED);
        put_std_entry(&mut buf, 1, OFLAG_COPIED | 0x2000);
        let mut t = TargetUnitTracker::new(0);
        assert_eq!(
            walk_l2_standard(&buf, 4096, 3, 0, u64::MAX, true, &mut t),
            Err(refused(0x1000, M))
        );
        // Past virtual_size the entry has no guest-visible meaning.
        let mut t = TargetUnitTracker::new(0);
        assert_eq!(
            walk_l2_standard(&buf, 4096, 3, 0, 4096, true, &mut t),
            Ok(4096)
        );
        // Without a data file both rules are off.
        let mut t = TargetUnitTracker::new(0);
        assert_eq!(
            walk_l2_standard(&buf, 4096, 3, 0, u64::MAX, false, &mut t),
            Ok(4096)
        );
        assert_eq!(
            classify_qcow2_l2_standard(OFLAG_COPIED | 0x2000, 0x1000, 4096, 3, true),
            Err(refused(0x1000, M))
        );
        put_std_entry(&mut buf, 1, OFLAG_COMPRESSED | 0x30000);
        let mut t = TargetUnitTracker::new(0);
        assert_eq!(
            walk_l2_standard(&buf, 4096, 3, 0, u64::MAX, true, &mut t),
            Err(refused(0x1000, C))
        );
        assert_eq!(
            classify_qcow2_l2_standard(OFLAG_COMPRESSED | 0x30000, 0x1000, 4096, 3, true),
            Err(refused(0x1000, C))
        );

        // Extended, 64 KiB clusters, a table based at 1 MiB.
        for (entry, bitmap, violation) in [
            (OFLAG_COPIED | 0x60000, SC_ALL_ALLOC, M),
            // A host cluster no subcluster reads is still checked.
            (OFLAG_COPIED | 0x60000, 0, M),
            (OFLAG_COMPRESSED | 0x30000, 0, C),
        ] {
            let mut buf = [0u8; 2 * 16];
            put_ext_entry(&mut buf, 0, OFLAG_COPIED | 0x10_0000, SC_ALL_ALLOC);
            put_ext_entry(&mut buf, 1, entry, bitmap);
            assert_eq!(
                count_allocated_in_l2_extended(
                    &buf,
                    65536,
                    3,
                    0x10_0000,
                    u64::MAX,
                    true,
                    &mut TargetUnitTracker::new(0)
                ),
                Err(refused(0x11_0000, violation)),
                "entry {entry:#x} bitmap {bitmap:#x}"
            );
            let mut pushed = 0usize;
            let mut emit = |_: MapExtent| -> bool {
                pushed += 1;
                true
            };
            {
                let mut sink = MapExtentCoalescer::new(&mut emit);
                assert_eq!(
                    classify_qcow2_l2_extended(
                        entry, bitmap, 0x11_0000, 65536, 65536, 3, true, &mut sink
                    ),
                    Err(refused(0x11_0000, violation)),
                    "entry {entry:#x} bitmap {bitmap:#x}"
                );
                assert!(sink.finish());
            }
            assert_eq!(pushed, 0, "nothing is pushed for a refused entry");
        }
    }

    // ---- TargetUnitTracker / walk_l2_standard (bug #286) ----

    #[test]
    fn tracker_disabled_when_unit_size_zero() {
        let mut t = TargetUnitTracker::new(0);
        t.observe_allocated(0, 4096);
        t.observe_allocated(4096, 4096);
        assert_eq!(t.target_units_with_data, 0);
    }

    #[test]
    fn tracker_counts_distinct_target_units() {
        // Two source clusters at offsets 8192 and 65536, target 64K.
        // Reproduces the qcow2-source half of the seed-37 failure
        // described in issue #286: each falls in a different target
        // cluster, so the count is 2 (not the 1 you would get from
        // ceil_div(8192, 65536)).
        let mut t = TargetUnitTracker::new(65536);
        t.observe_allocated(8192, 4096);
        t.observe_allocated(65536, 4096);
        assert_eq!(t.target_units_with_data, 2);
    }

    #[test]
    fn tracker_does_not_double_count_within_one_target_unit() {
        // Two adjacent 4K source clusters in the same 64K target unit.
        let mut t = TargetUnitTracker::new(65536);
        t.observe_allocated(0, 4096);
        t.observe_allocated(4096, 4096);
        assert_eq!(t.target_units_with_data, 1);
    }

    #[test]
    fn tracker_counts_partial_overlap_into_next_target_unit() {
        // One large source extent that straddles a target boundary.
        let mut t = TargetUnitTracker::new(65536);
        t.observe_allocated(60000, 10000); // crosses 65536
        assert_eq!(t.target_units_with_data, 2);
    }

    #[test]
    fn tracker_handles_target_smaller_than_source() {
        // Target unit smaller than source: each 64K source cluster
        // spans 16 target 4K units.
        let mut t = TargetUnitTracker::new(4096);
        t.observe_allocated(0, 65536);
        assert_eq!(t.target_units_with_data, 16);
    }

    #[test]
    fn walk_l2_standard_records_target_units() {
        // L2 with 3 non-zero entries at index 0, 16, 17 (cluster_size 4K,
        // target unit 64K → entry 0 → unit 0; entries 16,17 → unit 1).
        let mut buf = [0u8; 64 * 8];
        put_std_entry(&mut buf, 0, 0x10000);
        put_std_entry(&mut buf, 16, 0x20000);
        put_std_entry(&mut buf, 17, 0x30000);
        let mut t = TargetUnitTracker::new(65536);
        let allocated = walk_l2_standard(&buf, 4096, 3, 0, u64::MAX, false, &mut t).unwrap();
        assert_eq!(allocated, 3 * 4096);
        // Entry 0 covers virtual [0, 4096) → unit 0.
        // Entry 16 covers virtual [65536, 69632) → unit 1.
        // Entry 17 covers virtual [69632, 73728) → unit 1 (same as prev).
        assert_eq!(t.target_units_with_data, 2);
    }

    #[test]
    fn walk_l2_standard_with_base_offset() {
        // Same buffer but starting at an L1-offset of 1 GiB. The base
        // offset must shift the per-entry virtual ranges.
        let mut buf = [0u8; 8 * 8];
        put_std_entry(&mut buf, 0, 0x10000);
        let mut t = TargetUnitTracker::new(65536);
        let _ = walk_l2_standard(&buf, 4096, 3, 1 << 30, u64::MAX, false, &mut t).unwrap();
        // After the call, last_unit_idx should reflect the high offset.
        assert_eq!(t.last_unit_idx, (1u64 << 30) / 65536);
    }

    // ---- OOB L2 entry skipping ----
    // qcow2 L1 table coverage often exceeds virtual_size; on-disk L2
    // entries past virtual_size are legal but describe clusters with
    // no guest-visible meaning. The walkers must skip them so the
    // invariants allocated_bytes <= virtual_size and
    // target_units_with_data <= virtual_size.div_ceil(target_unit)
    // hold. Regression for github.com/shakenfist/instar issues #292,
    // #295, #297, #304, #308, #313, #317, #321, #330, #338.

    #[test]
    fn walk_l2_standard_skips_entries_past_virtual_size() {
        // 4 non-zero entries, cluster 4K. virtual_size = 8K → only the
        // first two entries are in-bounds.
        let mut buf = [0u8; 4 * 8];
        put_std_entry(&mut buf, 0, 0x10000);
        put_std_entry(&mut buf, 1, 0x20000);
        put_std_entry(&mut buf, 2, 0x30000);
        put_std_entry(&mut buf, 3, 0x40000);
        let mut t = TargetUnitTracker::new(0);
        let allocated = walk_l2_standard(&buf, 4096, 3, 0, 8192, false, &mut t).unwrap();
        assert_eq!(allocated, 2 * 4096);
    }

    #[test]
    fn walk_l2_standard_caps_straddling_last_cluster() {
        // virtual_size = 6000; the second 4K cluster (at offset 4096)
        // straddles virtual_size. In-bounds portion = 6000 - 4096 = 1904.
        let mut buf = [0u8; 4 * 8];
        put_std_entry(&mut buf, 0, 0x10000);
        put_std_entry(&mut buf, 1, 0x20000);
        let mut t = TargetUnitTracker::new(0);
        let allocated = walk_l2_standard(&buf, 4096, 3, 0, 6000, false, &mut t).unwrap();
        assert_eq!(allocated, 4096 + 1904);
    }

    #[test]
    fn walk_l2_standard_oob_keeps_target_units_within_cap() {
        // The bug-286 invariant: target_units_with_data must not exceed
        // virtual_size.div_ceil(target_unit_size). With OOB entries the
        // pre-fix code would inflate this; the fix keeps it bounded.
        let mut buf = [0u8; 4 * 8];
        for i in 0..4 {
            put_std_entry(&mut buf, i, 0x10000 * (i as u64 + 1));
        }
        let virtual_size: u64 = 8192;
        let target_unit: u64 = 4096;
        let mut t = TargetUnitTracker::new(target_unit);
        let _ = walk_l2_standard(&buf, 4096, 3, 0, virtual_size, false, &mut t).unwrap();
        let cap = virtual_size.div_ceil(target_unit);
        assert!(
            t.target_units_with_data <= cap,
            "target_units_with_data {} > cap {}",
            t.target_units_with_data,
            cap,
        );
    }

    #[test]
    fn count_l2_extended_skips_entries_past_virtual_size() {
        // Two pairs, both fully allocated. virtual_size = cluster_size so
        // only the first is in-bounds.
        let full: u64 = 0x0000_0000_FFFF_FFFF;
        let mut buf = [0u8; 32];
        put_ext_entry(&mut buf, 0, 0x10000, full);
        put_ext_entry(&mut buf, 1, 0x20000, full);
        assert_eq!(
            count_allocated_in_l2_extended(
                &buf,
                65536,
                3,
                0,
                65536,
                false,
                &mut TargetUnitTracker::new(0)
            )
            .unwrap(),
            65536,
        );
    }

    #[test]
    fn count_l2_extended_caps_straddling_last_cluster() {
        // One fully-allocated extended-L2 entry, virtual_size = 30000.
        // Contribution capped at 30000 - 0 = 30000 (not the full 65536).
        let full: u64 = 0x0000_0000_FFFF_FFFF;
        let mut buf = [0u8; 16];
        put_ext_entry(&mut buf, 0, 0x10000, full);
        assert_eq!(
            count_allocated_in_l2_extended(
                &buf,
                65536,
                3,
                0,
                30000,
                false,
                &mut TargetUnitTracker::new(0)
            )
            .unwrap(),
            30000,
        );
    }

    // ====================================================================
    // classify_qcow2_l2_standard tests
    // ====================================================================

    #[test]
    fn classify_standard_zero_is_hole() {
        let e = classify_qcow2_l2_standard(0, 0, 65536, 3, false).unwrap();
        assert_eq!(e.start, 0);
        assert_eq!(e.length, 65536);
        assert_eq!(e.state, MapExtentState::Hole);
    }

    #[test]
    fn classify_standard_normal_is_data() {
        // host_offset = 0x50000, no flag bits.
        let e = classify_qcow2_l2_standard(0x0005_0000, 0, 65536, 3, false).unwrap();
        assert_eq!(
            e.state,
            MapExtentState::Data {
                file_offset: 0x0005_0000
            }
        );
    }

    #[test]
    fn classify_standard_compressed_is_data() {
        // OFLAG_COMPRESSED set; offset bits in L2_OFFSET_MASK range.
        let entry = OFLAG_COMPRESSED | 0x0001_2000;
        let e = classify_qcow2_l2_standard(entry, 65536, 65536, 3, false).unwrap();
        assert_eq!(e.start, 65536);
        assert_eq!(e.length, 65536);
        // file_offset masked with L2_OFFSET_MASK.
        let want_off = entry & L2_OFFSET_MASK;
        assert_eq!(
            e.state,
            MapExtentState::Data {
                file_offset: want_off
            }
        );
    }

    #[test]
    fn classify_standard_oflag_copied_only_is_hole() {
        // OFLAG_COPIED is bit 63; on its own with no offset and no
        // external data file the entry is UNALLOCATED_PLAIN.
        let e = classify_qcow2_l2_standard(OFLAG_COPIED, 0, 65536, 3, false).unwrap();
        assert_eq!(e.state, MapExtentState::Hole);
    }

    #[test]
    fn classify_standard_data_file_copied_at_offset_zero_is_data() {
        // With an external data file, COPIED at host offset 0 is a
        // NORMAL cluster at data-file offset 0 (block/qcow2.h:724-733):
        // qemu-img map reports a data-file image's cluster 0 as data at
        // offset 0.
        let e = classify_qcow2_l2_standard(OFLAG_COPIED, 0, 65536, 3, true).unwrap();
        assert_eq!(e.state, MapExtentState::Data { file_offset: 0 });
        // Without COPIED it is still unallocated.
        let e = classify_qcow2_l2_standard(0, 0, 65536, 3, true).unwrap();
        assert_eq!(e.state, MapExtentState::Hole);
    }

    #[test]
    fn classify_standard_oflag_copied_with_offset_is_data() {
        let entry = OFLAG_COPIED | 0x0001_0000;
        let e = classify_qcow2_l2_standard(entry, 0, 65536, 3, false).unwrap();
        assert_eq!(
            e.state,
            MapExtentState::Data {
                file_offset: 0x0001_0000
            }
        );
    }

    // ====================================================================
    // classify_qcow2_l2_extended tests
    // ====================================================================

    fn extract_extents(
        l2_entry: u64,
        sc_bitmap: u64,
        virtual_offset: u64,
        cluster_size: u64,
        cluster_visible: u64,
    ) -> ([MapExtent; 40], usize) {
        extract_extents_with(
            l2_entry,
            sc_bitmap,
            virtual_offset,
            cluster_size,
            cluster_visible,
            false,
        )
    }

    fn extract_extents_with(
        l2_entry: u64,
        sc_bitmap: u64,
        virtual_offset: u64,
        cluster_size: u64,
        cluster_visible: u64,
        has_data_file: bool,
    ) -> ([MapExtent; 40], usize) {
        let mut buf = [MapExtent {
            start: 0,
            length: 0,
            state: MapExtentState::Hole,
        }; 40];
        let mut count = 0usize;
        let mut emit = |e: MapExtent| -> bool {
            assert!(count < buf.len(), "extract_extents overflowed buffer");
            buf[count] = e;
            count += 1;
            true
        };
        {
            let mut sink = MapExtentCoalescer::new(&mut emit);
            assert_eq!(
                classify_qcow2_l2_extended(
                    l2_entry,
                    sc_bitmap,
                    virtual_offset,
                    cluster_size,
                    cluster_visible,
                    3,
                    has_data_file,
                    &mut sink,
                ),
                Ok(true)
            );
            assert!(sink.finish());
        }
        (buf, count)
    }

    #[test]
    fn classify_extended_zero_entry_no_zero_bits_is_one_hole() {
        // l2_entry == 0, zero_bits == 0 → 32 Hole subclusters
        // that coalesce into one cluster-wide Hole.
        let (buf, count) = extract_extents(0, 0, 0, 65536, 65536);
        assert_eq!(count, 1);
        assert_eq!(buf[0].state, MapExtentState::Hole);
        assert_eq!(buf[0].length, 65536);
    }

    #[test]
    fn classify_extended_zero_entry_all_zero_bits_is_one_zero_alloc() {
        // l2_entry == 0, zero_bits == 0xFFFFFFFF → 32 ZeroAllocated
        // subclusters that coalesce.
        let bitmap: u64 = 0xFFFF_FFFFu64 << 32;
        let (buf, count) = extract_extents(0, bitmap, 0, 65536, 65536);
        assert_eq!(count, 1);
        assert_eq!(buf[0].state, MapExtentState::ZeroAllocated);
        assert_eq!(buf[0].length, 65536);
    }

    #[test]
    fn classify_extended_full_alloc_is_one_data() {
        // alloc_bits == 0xFFFFFFFF, zero_bits == 0, host_offset
        // non-zero. Each subcluster gets file_offset host + i*sc;
        // coalesces into one Data extent at host_offset.
        let bitmap: u64 = 0xFFFF_FFFF;
        let host_offset: u64 = 0x10_0000;
        let (buf, count) = extract_extents(host_offset, bitmap, 0, 65536, 65536);
        assert_eq!(count, 1);
        assert_eq!(buf[0].length, 65536);
        assert_eq!(
            buf[0].state,
            MapExtentState::Data {
                file_offset: host_offset
            }
        );
    }

    #[test]
    fn classify_extended_compressed_is_one_data() {
        // OFLAG_COMPRESSED set: emit Data for every subcluster with
        // file_offset = host + i*sc; coalesces to one extent at the
        // host offset.
        let host_offset: u64 = 0x4000;
        let entry = OFLAG_COMPRESSED | host_offset;
        let (buf, count) = extract_extents(entry, 0, 0, 65536, 65536);
        assert_eq!(count, 1);
        assert_eq!(buf[0].length, 65536);
        assert_eq!(
            buf[0].state,
            MapExtentState::Data {
                file_offset: host_offset
            }
        );
    }

    #[test]
    fn classify_extended_checkerboard_alloc_keeps_split() {
        // alloc_bits = 0xAAAAAAAA (every other subcluster
        // allocated), zero_bits = 0. Result: 32 separate extents
        // alternating HoleAt / Data. The coalescer cannot merge them
        // because the states differ.
        let alloc: u64 = 0xAAAA_AAAA;
        let host_offset: u64 = 0x1_0000_0000;
        let (buf, count) = extract_extents(host_offset, alloc, 0, 65536, 65536);
        assert_eq!(count, 32);
        // Even-index subclusters are UNALLOCATED_ALLOC (low bits = 0),
        // which qemu-img map reports with the host offset.
        assert_eq!(
            buf[0].state,
            MapExtentState::HoleAt {
                file_offset: host_offset
            }
        );
        // Odd-index are Data.
        match buf[1].state {
            MapExtentState::Data { file_offset } => {
                assert_eq!(file_offset, host_offset + 2048);
            }
            other => panic!("expected Data, got {:?}", other),
        }
    }

    #[test]
    fn classify_extended_one_alloc_amid_holes() {
        // alloc_bits = 1 (subcluster 0 only), zero_bits = 0.
        // 1 Data extent then 1 HoleAt extent (31 UNALLOCATED_ALLOC
        // subclusters, coalesced, at the host offset that follows).
        let alloc: u64 = 1;
        // Cluster-aligned, as qemu requires of every entry naming a
        // host cluster (#812): 0x8000 is half of a 64 KiB cluster, and
        // an image carrying it is one qemu-img refuses to read.
        let host_offset: u64 = 0x1_0000;
        let (buf, count) = extract_extents(host_offset, alloc, 0, 65536, 65536);
        assert_eq!(count, 2);
        assert_eq!(
            buf[0].state,
            MapExtentState::Data {
                file_offset: host_offset
            }
        );
        assert_eq!(buf[0].length, 2048);
        assert_eq!(
            buf[1].state,
            MapExtentState::HoleAt {
                file_offset: host_offset + 2048
            }
        );
        assert_eq!(buf[1].length, 2048 * 31);
    }

    #[test]
    fn classify_extended_invalid_entry_is_refused() {
        // A subcluster both allocated and zero, and alloc bits with no
        // host cluster, are INVALID; qemu-img map fails with EIO there.
        // Nothing is pushed for the entry.
        for (entry, bitmap, has_data_file) in [
            (0x1_0000u64, (1u64 << 32) | 1, false),
            (0, 0x3, false),
            (OFLAG_COPIED, 0x3, false),
            (0, 0x3, true),
        ] {
            let mut pushed = 0usize;
            let mut emit = |_: MapExtent| -> bool {
                pushed += 1;
                true
            };
            {
                let mut sink = MapExtentCoalescer::new(&mut emit);
                assert_eq!(
                    classify_qcow2_l2_extended(
                        entry,
                        bitmap,
                        0x20_0000,
                        65536,
                        65536,
                        3,
                        has_data_file,
                        &mut sink
                    ),
                    Err(RefusedL2Entry::Invalid {
                        virtual_offset: 0x20_0000
                    }),
                    "entry {entry:#x} bitmap {bitmap:#x} data file {has_data_file}"
                );
                assert!(sink.finish());
            }
            assert_eq!(pushed, 0);
        }
    }

    #[test]
    fn classify_extended_data_file_partial_cluster_zero() {
        // qemu-io `write -P 0xab 0 4k` on an extended-L2 data-file image
        // writes entry COPIED|0 with bitmap 0x3. qemu-img 10.0.13 map:
        // data at offset 0 for 4 KiB, then an unallocated run that still
        // reports offset 4096 (block/qcow2.c:2171-2177).
        let (buf, count) = extract_extents_with(OFLAG_COPIED, 0x3, 0, 65536, 65536, true);
        assert_eq!(count, 2);
        assert_eq!(
            buf[0],
            MapExtent {
                start: 0,
                length: 4096,
                state: MapExtentState::Data { file_offset: 0 }
            }
        );
        assert_eq!(
            buf[1],
            MapExtent {
                start: 4096,
                length: 61440,
                state: MapExtentState::HoleAt { file_offset: 4096 }
            }
        );
    }

    #[test]
    fn classify_extended_mixed_types_match_qemu_map() {
        // Cluster 1 of the mixed fixtures: subclusters 0-1 written,
        // 2-3 zeroed after being written (ZERO_ALLOC), the rest
        // UNALLOCATED_ALLOC; and cluster 2: subcluster 1 zeroed only
        // (ZERO_PLAIN amid UNALLOCATED_PLAIN). The states are what
        // qemu-img 10.0.13 map reports for them.
        let host = 0x6_0000u64;
        let bitmap = (0b1100u64 << 32) | 0b0011;
        let (buf, count) = extract_extents(host, bitmap, 0x1_0000, 65536, 65536);
        assert_eq!(count, 3);
        assert_eq!(buf[0].state, MapExtentState::Data { file_offset: host });
        assert_eq!(
            buf[1].state,
            MapExtentState::ZeroAllocatedAt {
                file_offset: host + 4096
            }
        );
        assert_eq!(buf[1].length, 4096);
        assert_eq!(
            buf[2].state,
            MapExtentState::HoleAt {
                file_offset: host + 8192
            }
        );
        let (buf, count) = extract_extents(0, 0b10u64 << 32, 0x2_0000, 65536, 65536);
        assert_eq!(count, 3);
        assert_eq!(buf[0].state, MapExtentState::Hole);
        assert_eq!(buf[1].state, MapExtentState::ZeroAllocated);
        assert_eq!(buf[2].state, MapExtentState::Hole);
        assert_eq!(buf[2].length, 30 * 2048);
    }

    #[test]
    fn classify_extended_clamps_to_cluster_visible() {
        // Fully-allocated cluster but virtual_size cuts it at half
        // the cluster size; emitted length must match
        // cluster_visible, not cluster_size.
        let bitmap: u64 = 0xFFFF_FFFF;
        let (buf, count) = extract_extents(0x1_0000, bitmap, 0, 65536, 32768);
        // We've asked for half the cluster.
        let total_len: u64 = buf[..count].iter().map(|e| e.length).sum();
        assert_eq!(total_len, 32768);
    }

    // ====================================================================
    // Smoke-test that the new helpers are wired correctly via the
    // module's public API. Full Qcow2State::map_extents end-to-end
    // coverage lives in the map integration tests (tests/test_map.py)
    // against real testdata.
    // ====================================================================

    #[test]
    fn classify_standard_compressed_offset_masked() {
        // Make sure high garbage bits don't leak into file_offset.
        let entry = OFLAG_COMPRESSED | OFLAG_COPIED | 0x0007_0000;
        let e = classify_qcow2_l2_standard(entry, 0, 65536, 3, false).unwrap();
        let want = entry & L2_OFFSET_MASK;
        assert_eq!(e.state, MapExtentState::Data { file_offset: want });
    }

    // ----------------------------------------------------------------
    // Snapshot table parser tests
    // ----------------------------------------------------------------

    /// Build a 40-byte snapshot header with the given fields.
    #[allow(clippy::too_many_arguments)]
    fn make_snapshot_header(
        l1_table_offset: u64,
        l1_size: u32,
        id_str_size: u16,
        name_size: u16,
        date_sec: u32,
        date_nsec: u32,
        vm_clock_nsec: u64,
        vm_state_size: u32,
        extra_data_size: u32,
    ) -> [u8; 40] {
        let mut buf = [0u8; 40];
        buf[0..8].copy_from_slice(&l1_table_offset.to_be_bytes());
        buf[8..12].copy_from_slice(&l1_size.to_be_bytes());
        buf[12..14].copy_from_slice(&id_str_size.to_be_bytes());
        buf[14..16].copy_from_slice(&name_size.to_be_bytes());
        buf[16..20].copy_from_slice(&date_sec.to_be_bytes());
        buf[20..24].copy_from_slice(&date_nsec.to_be_bytes());
        buf[24..32].copy_from_slice(&vm_clock_nsec.to_be_bytes());
        buf[32..36].copy_from_slice(&vm_state_size.to_be_bytes());
        buf[36..40].copy_from_slice(&extra_data_size.to_be_bytes());
        buf
    }

    #[test]
    fn snapshot_header_happy_path() {
        let buf = make_snapshot_header(
            0x4000,
            64,
            3,
            5,
            0x6000_0001,
            0x0a0b_0c0d,
            0x1122_3344_5566_7788,
            0xdead_beef,
            16,
        );
        let raw = parse_snapshot_header_bytes(&buf).expect("header parses");
        assert_eq!(raw.l1_table_offset, 0x4000);
        assert_eq!(raw.l1_size, 64);
        assert_eq!(raw.id_str_size, 3);
        assert_eq!(raw.name_size, 5);
        assert_eq!(raw.date_sec, 0x6000_0001);
        assert_eq!(raw.date_nsec, 0x0a0b_0c0d);
        assert_eq!(raw.vm_clock_nsec, 0x1122_3344_5566_7788);
        assert_eq!(raw.vm_state_size, 0xdead_beef);
        assert_eq!(raw.extra_data_size, 16);
    }

    #[test]
    fn snapshot_header_rejects_short() {
        let buf = [0u8; 39];
        assert!(parse_snapshot_header_bytes(&buf).is_none());
        let buf2 = [0u8; 0];
        assert!(parse_snapshot_header_bytes(&buf2).is_none());
    }

    #[test]
    fn snapshot_extra_data_v2_fallback() {
        // extra_data_size == 0 → all sentinels.
        let extra = parse_snapshot_extra_data(&[], 0);
        assert_eq!(extra.vm_state_size_large, 0);
        assert_eq!(extra.disk_size, 0);
        assert_eq!(extra.icount, u64::MAX);
    }

    #[test]
    fn snapshot_extra_data_v3_8() {
        // extra_data_size == 8 → vm_state_size_large only.
        let mut buf = [0u8; 8];
        buf[0..8].copy_from_slice(&0x1234_5678_9abc_def0u64.to_be_bytes());
        let extra = parse_snapshot_extra_data(&buf, 8);
        assert_eq!(extra.vm_state_size_large, 0x1234_5678_9abc_def0);
        assert_eq!(extra.disk_size, 0);
        assert_eq!(extra.icount, u64::MAX);
    }

    #[test]
    fn snapshot_extra_data_v3_16() {
        // extra_data_size == 16 → vm_state_size_large + disk_size.
        let mut buf = [0u8; 16];
        buf[0..8].copy_from_slice(&100u64.to_be_bytes());
        buf[8..16].copy_from_slice(&(1u64 << 30).to_be_bytes());
        let extra = parse_snapshot_extra_data(&buf, 16);
        assert_eq!(extra.vm_state_size_large, 100);
        assert_eq!(extra.disk_size, 1u64 << 30);
        assert_eq!(extra.icount, u64::MAX);
    }

    #[test]
    fn snapshot_extra_data_v3_24() {
        // extra_data_size == 24 → all three populated.
        let mut buf = [0u8; 24];
        buf[0..8].copy_from_slice(&100u64.to_be_bytes());
        buf[8..16].copy_from_slice(&(1u64 << 30).to_be_bytes());
        buf[16..24].copy_from_slice(&42u64.to_be_bytes());
        let extra = parse_snapshot_extra_data(&buf, 24);
        assert_eq!(extra.vm_state_size_large, 100);
        assert_eq!(extra.disk_size, 1u64 << 30);
        assert_eq!(extra.icount, 42);
    }

    #[test]
    fn snapshot_extra_data_oversized_rejected() {
        // extra_data_size > QCOW_MAX_SNAPSHOT_EXTRA_DATA → all sentinels,
        // trailing data ignored.
        let buf = [0xffu8; 32];
        let extra = parse_snapshot_extra_data(&buf, QCOW_MAX_SNAPSHOT_EXTRA_DATA + 1);
        assert_eq!(extra.vm_state_size_large, 0);
        assert_eq!(extra.disk_size, 0);
        assert_eq!(extra.icount, u64::MAX);
    }

    #[test]
    fn snapshot_extra_data_truncated_buffer() {
        // extra_data_size claims 24 but buffer only carries 12 bytes;
        // we get the first field, then sentinels for the rest.
        let mut buf = [0u8; 12];
        buf[0..8].copy_from_slice(&77u64.to_be_bytes());
        let extra = parse_snapshot_extra_data(&buf, 24);
        assert_eq!(extra.vm_state_size_large, 77);
        // buf[8..16] is partial — try_into() fails, falls back to 0.
        assert_eq!(extra.disk_size, 0);
        assert_eq!(extra.icount, u64::MAX);
    }

    #[test]
    fn snapshot_entry_to_record_v2_fallback() {
        // entry.disk_size == 0 (v2 sentinel) → record.disk_size =
        // header_virtual_size.
        let entry = SnapshotEntry::zeroed();
        let rec = snapshot_entry_to_record(&entry, 4096);
        assert_eq!(rec.disk_size, 4096);
    }

    #[test]
    fn snapshot_entry_to_record_happy_path() {
        let mut entry = SnapshotEntry::zeroed();
        entry.l1_table_offset = 0x5000;
        entry.l1_size = 16;
        entry.id_len = 3;
        entry.name_len = 5;
        entry.id[..3].copy_from_slice(b"42\0");
        entry.name[..5].copy_from_slice(b"hello");
        entry.date_sec = 1_700_000_000;
        entry.date_nsec = 12345;
        entry.vm_clock_nsec = 0xdead_beef_cafe_babe;
        entry.vm_state_size = 0;
        entry.vm_state_size_large = 256 * 1024;
        entry.disk_size = 1u64 << 30;
        entry.icount = 99;
        entry.extra_data_size = 24;
        let rec = snapshot_entry_to_record(&entry, 0);
        assert_eq!(rec.magic, shared::SnapshotEntryRecord::MAGIC);
        assert_eq!(rec.date_sec_hi, 0);
        assert_eq!(rec.date_sec_lo, 1_700_000_000);
        assert_eq!(rec.date_nsec, 12345);
        assert_eq!(rec.vm_clock_nsec, 0xdead_beef_cafe_babe);
        assert_eq!(rec.vm_state_size_large, 256 * 1024);
        assert_eq!(rec.disk_size, 1u64 << 30);
        assert_eq!(rec.icount, 99);
        assert_eq!(rec.l1_table_offset, 0x5000);
        assert_eq!(rec.l1_size, 16);
        assert_eq!(rec.extra_data_size, 24);
        assert_eq!(rec.id_len, 3);
        assert_eq!(rec.name_len, 5);
        assert_eq!(&rec.id[..3], b"42\0");
        assert_eq!(&rec.name[..5], b"hello");
        // Bytes past the populated tail are zero.
        assert!(rec.id[3..].iter().all(|&b| b == 0));
        assert!(rec.name[5..].iter().all(|&b| b == 0));
        assert!(rec._reserved.iter().all(|&b| b == 0));
    }

    #[test]
    fn snapshot_entry_to_record_long_name_truncates_to_wire_buffer() {
        // `SnapshotEntry::name` is now [u8; 256] (parser cap 255), matching
        // the wire record's destination buffer exactly.  With name_len = 300
        // (set directly, bypassing the parser's own truncation), the
        // converter must clamp against both the source buffer (256) and the
        // destination buffer (256).  The resulting wire name_len is therefore
        // 256 (source-buffer-bounded), not 300 (raw entry value).
        // Previously the source buffer was [u8; 64] and the expected result
        // was 64 — that cap was the bug fixed here; this test is deliberately
        // updated to reflect the widened buffer, not blind re-snapshotted.
        let mut entry = SnapshotEntry::zeroed();
        entry.name_len = 300;
        for (i, b) in entry.name.iter_mut().enumerate() {
            *b = (i as u8) | 0x80;
        }
        let rec = snapshot_entry_to_record(&entry, 0);
        // Source buffer is 256 bytes; dest buffer is also 256 bytes.
        assert_eq!(rec.name_len, 256);
        // All 256 source bytes land verbatim in the wire buffer.
        for (i, &b) in rec.name.iter().enumerate() {
            assert_eq!(b, (i as u8) | 0x80);
        }
    }

    #[test]
    fn snapshot_entry_to_record_long_id_truncates_to_wire_buffer() {
        // Wire record's id buffer is 32; internal is 64. A 40-byte id
        // (forced by setting id_len = 40) truncates to 32 on the wire.
        let mut entry = SnapshotEntry::zeroed();
        entry.id_len = 40;
        for (i, b) in entry.id.iter_mut().enumerate() {
            *b = (i as u8) | 0x40;
        }
        let rec = snapshot_entry_to_record(&entry, 0);
        // wire id_len is min(40, 32) = 32.
        assert_eq!(rec.id_len, 32);
        for (i, &b) in rec.id.iter().enumerate() {
            assert_eq!(b, (i as u8) | 0x40);
        }
    }

    // ---- 200-byte name round-trip tests (longname fix) -----------

    /// Build a 200-byte cyclic (a-z) name pattern into `out`.
    fn make_200_byte_name(out: &mut [u8; 200]) {
        for (i, b) in out.iter_mut().enumerate() {
            *b = b'a' + (i as u8 % 26);
        }
    }

    /// Build the bytes for a single snapshot entry with a 200-byte name.
    /// Returns the raw bytes to place in the fixture buffer and the
    /// expected post-padding byte length.
    fn longname_200_entry_bytes() -> ([u8; 512], usize) {
        let mut name = [0u8; 200];
        make_200_byte_name(&mut name);
        let id = b"1";
        let mut buf = [0u8; 512];
        let end = write_entry(&mut buf, 0, id, &name);
        (buf, end)
    }

    #[test]
    fn for_each_snapshot_entry_200_byte_name_round_trip() {
        // A 200-byte snapshot name must survive the streaming parser
        // with all 200 bytes intact and name_len == 200.
        let _guard = STREAMING_LOCK.lock().unwrap();
        unsafe {
            let (entry_bytes, _end) = longname_200_entry_bytes();
            let buf = &raw mut STREAMING_FIXTURE.buf;
            for b in (*buf).iter_mut() {
                *b = 0;
            }
            (&mut (*buf))[..entry_bytes.len()].copy_from_slice(&entry_bytes);
            let ct = make_streaming_call_table();
            let mut cache = [0u8; 512];
            let mut bytes = 0u64;
            let mut captured: Option<SnapshotEntry> = None;
            let done = for_each_snapshot_entry(
                &ct,
                0,
                1,
                0,
                512,
                8,
                cache.as_mut_ptr(),
                &mut bytes,
                |e| {
                    captured = Some(*e);
                    true
                },
            );
            assert!(done, "for_each_snapshot_entry should complete");
            let e = captured.expect("callback must have fired");
            assert_eq!(e.name_len, 200, "name_len must be 200");
            // Check all 200 bytes are the correct cyclic pattern.
            let mut expected = [0u8; 200];
            make_200_byte_name(&mut expected);
            assert_eq!(&e.name[..200], &expected[..]);
            // Bytes past name_len must be zero (zeroed() guarantee).
            assert!(
                e.name[200..].iter().all(|&b| b == 0),
                "bytes past name_len must be zero"
            );
        }
    }

    #[test]
    fn snapshot_entry_to_record_200_byte_name_round_trip() {
        // A 200-byte name that came through the parser must arrive on
        // the wire with all 200 bytes intact.
        let mut entry = SnapshotEntry::zeroed();
        entry.name_len = 200;
        let mut expected = [0u8; 200];
        make_200_byte_name(&mut expected);
        entry.name[..200].copy_from_slice(&expected);
        let rec = snapshot_entry_to_record(&entry, 4096);
        assert_eq!(rec.name_len, 200);
        assert_eq!(&rec.name[..200], &expected[..]);
        assert!(rec.name[200..].iter().all(|&b| b == 0));
    }

    #[test]
    fn snapshot_entry_to_record_255_byte_name_boundary() {
        // 255 bytes is the maximum qemu-img can create.  All 255 bytes
        // must pass through the converter without truncation.
        let mut entry = SnapshotEntry::zeroed();
        entry.name_len = 255;
        // Fill with a recognisable pattern.
        let mut expected = [0u8; 255];
        for (i, b) in expected.iter_mut().enumerate() {
            *b = (i as u8) | 0xA0;
        }
        entry.name[..255].copy_from_slice(&expected);
        let rec = snapshot_entry_to_record(&entry, 0);
        assert_eq!(rec.name_len, 255);
        assert_eq!(&rec.name[..255], &expected[..]);
        assert_eq!(rec.name[255], 0);
    }

    #[test]
    fn snapshot_entry_to_record_256_byte_name_over_limit_truncation_pin() {
        // name_len = 256 is unreachable via qemu-img (which caps
        // creation at 255), but if a caller forces it the converter
        // must clamp to the source buffer size (256) AND the
        // destination buffer size (256).  Both are 256, so the wire
        // name_len must be 256 — all 256 bytes land intact.
        // (A name_len > 256 would be clamped to 256 by entry.name.len().)
        let mut entry = SnapshotEntry::zeroed();
        entry.name_len = 257; // beyond any on-disk possibility
        for (i, b) in entry.name.iter_mut().enumerate() {
            *b = (i as u8).wrapping_add(0x20);
        }
        let rec = snapshot_entry_to_record(&entry, 0);
        // min(257, 256 [src], 256 [dst]) = 256
        assert_eq!(rec.name_len, 256);
        for (i, &b) in rec.name.iter().enumerate() {
            assert_eq!(b, (i as u8).wrapping_add(0x20));
        }
    }

    // ---- end 200-byte name round-trip tests ----------------------

    #[test]
    fn snapshot_entry_icount_absent_matches_shared() {
        assert_eq!(
            SnapshotEntry::ICOUNT_ABSENT,
            shared::SnapshotEntryRecord::ICOUNT_ABSENT
        );
        assert_eq!(SnapshotEntry::ICOUNT_ABSENT, u64::MAX);
    }

    #[test]
    fn snapshot_entry_size_tripwire() {
        // Tripwire: if SnapshotEntry's size drifts, the bounded
        // SnapshotTable's stack footprint changes and callers
        // (convert) need re-validation.  Adjust this number
        // intentionally when adding/resizing fields, after auditing
        // callers.
        //
        // Current shape: u64 + u32 + u16 + u16 + [u8;64] + [u8;256] +
        // u32 + u32 + u32 + u64 + u64 + u64 + u64 + u32
        // = 8 + 4 + 2 + 2 + 64 + 256 + 4 + 4 + 4 + 8 + 8 + 8 + 8 + 4
        // = 384 bytes (plus any Rust padding).
        //
        // `name` was widened from [u8;64] to [u8;256] when fixing the
        // list-mode 63-byte truncation bug.  The 16-entry SnapshotTable
        // grows by 16×192 = 3072 bytes (from ~3 KiB to ~6 KiB), well
        // within the 4 MiB guest stack budget.  The convert caller
        // (src/operations/convert/src/main.rs:413) allocates this as a
        // local variable; stack headroom remains ample (>2×).
        let s = core::mem::size_of::<SnapshotEntry>();
        // Sanity bounds: must fit below 512 bytes so the bounded
        // 16-entry SnapshotTable stays in the low-kilobyte range.
        assert!(
            s >= 376 && s <= 512,
            "SnapshotEntry size unexpected: {} bytes",
            s
        );
    }

    // ---- Streaming parser fixture ---------------------------------

    /// A self-contained streaming snapshot fixture in memory.
    ///
    /// Builds a small qcow2-style snapshot table in a fixed buffer
    /// and installs a `CallTable` whose `read_input_sector` services
    /// reads from the buffer, so streaming-parser tests (e.g. the
    /// 200-byte-name round trip above) can exercise
    /// `for_each_snapshot_entry` without a real device.
    struct StreamingFixture {
        // Static-sized buffer big enough for a few small entries.
        buf: [u8; 4096],
    }

    // Serialize tests that touch the shared `STREAMING_FIXTURE`
    // global. The streaming `read_input_sector` callback can only
    // close over `'static` state because it is an `extern "C" fn`,
    // hence the global buffer + lock.
    static STREAMING_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    static mut STREAMING_FIXTURE: StreamingFixture = StreamingFixture { buf: [0u8; 4096] };

    unsafe extern "C" fn streaming_read_sector(
        _device_idx: u32,
        sector: u64,
        out_buf: *mut u8,
        sector_size: usize,
    ) -> bool {
        let start = (sector as usize).saturating_mul(sector_size);
        if start + sector_size > 4096 {
            return false;
        }
        let fixture_ptr = core::ptr::addr_of!(STREAMING_FIXTURE.buf) as *const u8;
        core::ptr::copy_nonoverlapping(fixture_ptr.add(start), out_buf, sector_size);
        true
    }

    /// Write one snapshot entry into the fixture buffer at `offset`
    /// with the given id/name and return the post-entry offset.
    fn write_entry(buf: &mut [u8], offset: usize, id: &[u8], name: &[u8]) -> usize {
        // Use minimal-but-valid v3 extra-data (24 bytes carrying
        // vm_state_size_large=0, disk_size=0, icount=ABSENT).
        let id_str_size = id.len() as u16;
        let name_size = name.len() as u16;
        let extra_data_size: u32 = 24;
        let header = make_snapshot_header(
            0x4000,
            16,
            id_str_size,
            name_size,
            0,
            0,
            0,
            0,
            extra_data_size,
        );
        buf[offset..offset + 40].copy_from_slice(&header);
        // 24-byte extra-data carrying icount=ABSENT (u64::MAX).
        let extra_start = offset + 40;
        buf[extra_start..extra_start + 8].fill(0);
        buf[extra_start + 8..extra_start + 16].fill(0);
        buf[extra_start + 16..extra_start + 24].copy_from_slice(&u64::MAX.to_be_bytes());
        let id_start = extra_start + 24;
        buf[id_start..id_start + id.len()].copy_from_slice(id);
        let name_start = id_start + id.len();
        buf[name_start..name_start + name.len()].copy_from_slice(name);
        let raw_end = name_start + name.len();
        // Round up to 8-byte boundary.
        (raw_end + 7) & !7
    }

    /// Build a CallTable with every function pointer set to a
    /// trivially-correct stub. Only `read_input_sector` is
    /// overwritten by callers as needed.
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

    /// Make a CallTable with `read_input_sector` set to the
    /// streaming fixture's reader.
    fn make_streaming_call_table() -> shared::CallTable {
        shared::CallTable {
            read_input_sector: streaming_read_sector,
            ..stub_call_table()
        }
    }

    // ---- find_snapshot (two-pass ID-then-name) tests ---------------

    /// Build an in-memory `SnapshotTable` from (id, name) pairs.
    fn table_with(entries: &[(&[u8], &[u8])]) -> SnapshotTable {
        let mut table = SnapshotTable::empty();
        for (id, name) in entries {
            let mut e = SnapshotEntry::zeroed();
            e.id_len = id.len() as u16;
            e.id[..id.len()].copy_from_slice(id);
            e.name_len = name.len() as u16;
            e.name[..name.len()].copy_from_slice(name);
            table.entries[table.count] = e;
            table.count += 1;
        }
        table
    }

    #[test]
    fn find_snapshot_later_id_beats_earlier_name() {
        // The probe-1 collision shape: `id=1 name="2"` then
        // `id=2 name="x"`. qemu's two-full-pass matcher resolves
        // the needle "2" to ID 2 (index 1), not to the earlier
        // entry *named* "2" (index 0). The pre-fix per-entry walk
        // returned index 0 here.
        let table = table_with(&[(b"1", b"2"), (b"2", b"x")]);
        assert_eq!(find_snapshot(&table, b"2"), Some(1));
        // The mirrored collision: a later entry's NAME does not
        // outrank an earlier entry's ID either — "1" is an ID hit
        // on the first pass.
        let table = table_with(&[(b"1", b"x"), (b"2", b"1")]);
        assert_eq!(find_snapshot(&table, b"1"), Some(0));
    }

    #[test]
    fn find_snapshot_name_only_fallback() {
        // No ID matches the needle, so the second (name) pass
        // resolves it — including a needle that looks numeric.
        let table = table_with(&[(b"1", b"alpha"), (b"2", b"beta")]);
        assert_eq!(find_snapshot(&table, b"beta"), Some(1));
        let table = table_with(&[(b"1", b"7"), (b"2", b"x")]);
        assert_eq!(find_snapshot(&table, b"7"), Some(0));
    }

    #[test]
    fn find_snapshot_not_found() {
        let table = table_with(&[(b"1", b"alpha")]);
        assert_eq!(find_snapshot(&table, b"missing"), None);
        // Prefix of a name is not an exact-length match.
        assert_eq!(find_snapshot(&table, b"alph"), None);
        // Empty table.
        let table = table_with(&[]);
        assert_eq!(find_snapshot(&table, b"1"), None);
    }

    // ---- Byte-accurate read primitives (read_raw_sectors /
    //      read_cluster_sectors) -------------------------------------
    //
    // These two shared read primitives serve arbitrary sub-sector byte
    // ranges (`instar dd` needs byte-accurate reads to match qemu-img
    // dd): a sector-aligned fast path, and a byte-accurate
    // scratch-and-copy path for unaligned / partial windows. These tests
    // pin both paths to a deterministic, position-dependent device
    // pattern so any regression (e.g. dropping a partial tail, or
    // mis-offsetting into a multi-sector cluster) fails fast without KVM
    // or testdata.

    /// Sector size used by the read-primitive tests. Small so cases are
    /// easy to reason about by hand.
    const READ_TEST_SSZ: usize = 512;

    /// Deterministic, position-dependent device byte at absolute offset
    /// `o`. 251 is prime and < 256, so the pattern has period 251 (not a
    /// multiple of the 512-byte sector size); a sector- or
    /// cluster-misaligned copy therefore cannot accidentally match.
    fn read_test_pattern_byte(o: u64) -> u8 {
        (o % 251) as u8
    }

    /// Device capacity, in `READ_TEST_SSZ` sectors, that the read-test
    /// `read_input_sector` mock serves. Set per-test under the lock.
    static mut READ_TEST_CAPACITY_SECTORS: u64 = 0;

    /// Serialize tests that touch the `READ_TEST_CAPACITY_SECTORS`
    /// global. The mock callback is an `extern "C" fn` and can only
    /// close over `'static` state, hence the global + lock (mirrors the
    /// `STREAMING_FIXTURE` / `STREAMING_LOCK` pattern above).
    static READ_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    /// Mock `read_input_sector`: fills `out_buf` with the device pattern
    /// for `[sector*sector_size, (sector+1)*sector_size)`. Returns false
    /// for any sector at/beyond the configured capacity, so a caller
    /// reading past the end (which it must avoid by zero-filling itself)
    /// would surface as a failure rather than fabricated bytes.
    unsafe extern "C" fn read_test_sector(
        _device_idx: u32,
        sector: u64,
        out_buf: *mut u8,
        sector_size: usize,
    ) -> bool {
        if sector >= READ_TEST_CAPACITY_SECTORS {
            return false;
        }
        let base = sector * sector_size as u64;
        for i in 0..sector_size {
            *out_buf.add(i) = read_test_pattern_byte(base + i as u64);
        }
        true
    }

    // ------------------------------------------------------------------
    // Qcow2State::init over an in-memory header
    // ------------------------------------------------------------------

    /// The bytes device 0 serves to `Qcow2State::init` in the tests
    /// below. A global with a lock because the mock callback is an
    /// `extern "C" fn` and can close over nothing else, as every other
    /// mock in this module does.
    static mut INIT_IMAGE: [u8; 512] = [0u8; 512];
    static INIT_IMAGE_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    unsafe extern "C" fn init_image_read_sector(
        _device_idx: u32,
        sector: u64,
        out_buf: *mut u8,
        sector_size: usize,
    ) -> bool {
        if sector_size > 512 {
            return false;
        }
        // Sector 0 is the header under test; the rest of the device
        // reads as zeros, which is what a sparse image's unwritten
        // metadata looks like.
        core::ptr::write_bytes(out_buf, 0, sector_size);
        if sector == 0 {
            let image = core::ptr::addr_of!(INIT_IMAGE) as *const u8;
            core::ptr::copy_nonoverlapping(image, out_buf, sector_size);
        }
        true
    }

    /// Run `Qcow2State::init` over a 512-byte header.
    ///
    /// The guest reader parses the header itself rather than going
    /// through `QcowHeader::parse`, so its own validation needs its own
    /// cover.
    fn init_over_header(header: &[u8; 512]) -> Option<Qcow2State> {
        let _guard = INIT_IMAGE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let mut l1 = std::vec![0u8; MAX_SECTOR_SIZE];
        let mut l2 = std::vec![0u8; MAX_SECTOR_SIZE];
        let mut bytes_read = 0u64;
        unsafe {
            let image = core::ptr::addr_of_mut!(INIT_IMAGE) as *mut u8;
            core::ptr::copy_nonoverlapping(header.as_ptr(), image, 512);
            let call_table = shared::CallTable {
                read_input_sector: init_image_read_sector,
                ..stub_call_table()
            };
            Qcow2State::init(
                &call_table,
                0,
                512,
                // A megabyte of device, so nothing fails for want of
                // capacity: the header under test is what decides.
                2048,
                l1.as_mut_ptr(),
                l2.as_mut_ptr(),
                &mut bytes_read,
            )
        }
    }

    #[test]
    fn the_guest_reader_refuses_extended_l2_below_the_subcluster_floor() {
        // `Qcow2State::init` reads the header field by field rather
        // than through `QcowHeader::parse`, so the subcluster floor has
        // to be applied there too (issue #805). The host refuses such
        // an image before the guest runs, but the guest is told the
        // format rather than probing for it.
        let mut header = make_qcow2_header();
        header[INCOMPATIBLE_FEATURES_OFFSET..INCOMPATIBLE_FEATURES_OFFSET + 8]
            .copy_from_slice(&INCOMPAT_EXTENDED_L2.to_be_bytes());

        for bits in 9..MIN_EXTENDED_L2_CLUSTER_BITS {
            let mut small = header;
            small[CLUSTER_BITS_OFFSET..CLUSTER_BITS_OFFSET + 4]
                .copy_from_slice(&bits.to_be_bytes());
            assert!(
                init_over_header(&small).is_none(),
                "cluster_bits {bits} with extended L2 must not open"
            );
        }

        // At the floor, and without the feature, the same image opens.
        let mut at_floor = header;
        at_floor[CLUSTER_BITS_OFFSET..CLUSTER_BITS_OFFSET + 4]
            .copy_from_slice(&MIN_EXTENDED_L2_CLUSTER_BITS.to_be_bytes());
        let state = init_over_header(&at_floor).expect("512-byte subclusters open");
        assert!(state.extended_l2);
        assert_eq!(state.version, 3);

        let mut plain = make_qcow2_header();
        plain[CLUSTER_BITS_OFFSET..CLUSTER_BITS_OFFSET + 4].copy_from_slice(&12u32.to_be_bytes());
        assert!(
            init_over_header(&plain).is_some(),
            "a 4 KiB cluster without extended L2 is ordinary"
        );
    }

    fn read_test_call_table() -> shared::CallTable {
        shared::CallTable {
            read_input_sector: read_test_sector,
            ..stub_call_table()
        }
    }

    /// The reference bytes a correct read of `[offset, offset+len)`
    /// must produce: the device pattern where the range lies within
    /// `capacity_sectors * READ_TEST_SSZ`, and zero past the device end.
    fn read_test_expected(offset: u64, len: usize, capacity_sectors: u64) -> std::vec::Vec<u8> {
        let capacity = capacity_sectors * READ_TEST_SSZ as u64;
        let mut out = std::vec::Vec::with_capacity(len);
        for i in 0..len as u64 {
            let abs = offset + i;
            if abs < capacity {
                out.push(read_test_pattern_byte(abs));
            } else {
                out.push(0);
            }
        }
        out
    }

    /// Drive `read_raw_sectors` for `[virtual_offset, virtual_offset +
    /// chunk_size)` against a device of `capacity_sectors` and assert
    /// every returned byte equals the reference pattern (zero past end).
    /// Also asserts `bytes_read` advanced by a whole number of sectors.
    fn check_read_raw(virtual_offset: u64, chunk_size: u64, capacity_sectors: u64) {
        let _guard = READ_TEST_LOCK.lock().unwrap();
        unsafe {
            READ_TEST_CAPACITY_SECTORS = capacity_sectors;
        }
        let call_table = read_test_call_table();

        // Buffer must hold at least max(chunk_size, sector_size) bytes
        // per the safety contract; pad generously and sentinel it.
        let buf_len = core::cmp::max(chunk_size as usize, READ_TEST_SSZ) + 64;
        let mut buf = std::vec![0xAAu8; buf_len];
        let mut bytes_read: u64 = 0;

        let ok = unsafe {
            read_raw_sectors(
                &call_table,
                0,
                virtual_offset,
                buf.as_mut_ptr(),
                chunk_size,
                READ_TEST_SSZ,
                capacity_sectors,
                &mut bytes_read,
            )
        };
        assert!(ok, "read_raw_sectors returned false");

        let expected = read_test_expected(virtual_offset, chunk_size as usize, capacity_sectors);
        assert_eq!(
            &buf[..chunk_size as usize],
            &expected[..],
            "read_raw_sectors bytes mismatch at offset={virtual_offset} len={chunk_size}"
        );
        // Device I/O happens in whole sectors only.
        assert!(
            bytes_read.is_multiple_of(READ_TEST_SSZ as u64),
            "bytes_read {bytes_read} not a sector multiple"
        );
        // Bytes past the requested range must be untouched.
        assert!(
            buf[chunk_size as usize..].iter().all(|&b| b == 0xAA),
            "read_raw_sectors wrote past the requested range"
        );
    }

    /// Drive `read_cluster_sectors` for `[host_offset, host_offset +
    /// cluster_size)` and assert every returned byte equals the
    /// reference pattern. `read_cluster_sectors` has no past-capacity
    /// handling of its own (callers only pass in-range host offsets),
    /// so the device is sized to cover the whole range here.
    fn check_read_cluster(host_offset: u64, cluster_size: u64, capacity_sectors: u64) {
        let _guard = READ_TEST_LOCK.lock().unwrap();
        unsafe {
            READ_TEST_CAPACITY_SECTORS = capacity_sectors;
        }
        let call_table = read_test_call_table();

        let buf_len = core::cmp::max(cluster_size as usize, READ_TEST_SSZ) + 64;
        let mut buf = std::vec![0xAAu8; buf_len];
        let mut bytes_read: u64 = 0;

        let ok = unsafe {
            read_cluster_sectors(
                &call_table,
                0,
                host_offset,
                buf.as_mut_ptr(),
                cluster_size,
                READ_TEST_SSZ,
                &mut bytes_read,
            )
        };
        assert!(ok, "read_cluster_sectors returned false");

        let expected = read_test_expected(host_offset, cluster_size as usize, capacity_sectors);
        assert_eq!(
            &buf[..cluster_size as usize],
            &expected[..],
            "read_cluster_sectors bytes mismatch at host_offset={host_offset} len={cluster_size}"
        );
        assert!(
            bytes_read.is_multiple_of(READ_TEST_SSZ as u64),
            "bytes_read {bytes_read} not a sector multiple"
        );
        assert!(
            buf[cluster_size as usize..].iter().all(|&b| b == 0xAA),
            "read_cluster_sectors wrote past the requested range"
        );
    }

    // -- read_raw_sectors --------------------------------------------

    #[test]
    fn read_raw_aligned_fast_path() {
        // Offset and length both sector multiples: the fast path reads
        // whole sectors straight into buf. Multi-sector read starting
        // mid-device.
        check_read_raw(2 * 512, 4 * 512, 32);
    }

    #[test]
    fn read_raw_sub_sector_start() {
        // Offset 600 = sector 1 + 88 bytes in. Exercises the partial
        // head-sector scratch-and-copy.
        check_read_raw(600, 512, 32);
    }

    #[test]
    fn read_raw_sub_sector_length_tail() {
        // Sector-aligned start, length not a sector multiple. The
        // sector-only primitive dropped the partial tail; len=300 and
        // len=1000 both leave a non-zero tail that must be copied.
        check_read_raw(0, 300, 32);
        check_read_raw(512, 1000, 32);
    }

    #[test]
    fn read_raw_full_span() {
        // [600, 2100): partial head sector (600..1024), full interior
        // sector (1024..1536, 1536..2048), partial tail sector
        // (2048..2100) — all in one read.
        check_read_raw(600, 1500, 32);
    }

    #[test]
    fn read_raw_past_capacity_fast_path() {
        // Aligned read whose range runs off the end of an 8-sector
        // (4096-byte) device: sectors 6,7 are real, 8,9 are past end
        // and must zero-fill. Hits the fast path's `sector >= capacity`
        // branch.
        check_read_raw(6 * 512, 4 * 512, 8);
    }

    #[test]
    fn read_raw_past_capacity_byte_accurate() {
        // Unaligned read straddling the device end (8 sectors = 4096
        // bytes): starts at 3800 (in sector 7), runs to 4400 — past the
        // 4096-byte capacity. In-range bytes match the pattern; the
        // remainder zero-fills via the byte-accurate path.
        check_read_raw(3800, 600, 8);
    }

    // -- read_cluster_sectors ----------------------------------------

    #[test]
    fn read_cluster_aligned_fast_path() {
        // Sector-aligned host_offset, cluster_size a sector multiple:
        // the fast path reads whole sectors straight into buf.
        check_read_cluster(3 * 512, 4 * 512, 32);
    }

    #[test]
    fn read_cluster_sub_sector_size() {
        // cluster_size < sector_size: a single partial-sector read
        // copying just the cluster's bytes from the right offset.
        check_read_cluster(0, 200, 32);
        // ...and a sub-sector cluster that also starts partway in.
        check_read_cluster(700, 200, 32);
    }

    #[test]
    fn read_cluster_unaligned_host_offset_multi_sector() {
        // Non-sector-aligned host_offset into a multi-sector cluster —
        // a latent bug in the sector-only primitive, which mis-offset
        // into such clusters. host_offset 600 (sector 1 + 88)
        // with a 1536-byte (3-sector) cluster spans a partial head, a
        // full interior sector, and a partial tail. Assert exact bytes.
        check_read_cluster(600, 1536, 32);
    }

    // ====================================================================
    // #432: classic (non-extended) L2 zero-flag (QCOW_OFLAG_ZERO, bit 0)
    // ====================================================================
    //
    // A classic v3 L2 entry with bit 0 set reads as all zeros regardless
    // of its host-offset field. Before the 7z fix cluster_lookup ignored
    // the bit, so a host==0 zero-flag entry was mis-classified as
    // Unallocated (fell through to backing) and a host!=0 one as
    // Standard (read stale host bytes). These tests exercise both.

    // Byte size of the in-memory qcow2 image the #432 mock serves.
    const Z432_IMG_LEN: usize = 8192;

    // Serialize tests touching the Z432 globals (extern "C" callbacks can
    // only close over 'static state; mirrors the READ_TEST_LOCK pattern).
    static Z432_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    static mut Z432_IMG: [u8; Z432_IMG_LEN] = [0u8; Z432_IMG_LEN];
    static mut Z432_CAP_SECTORS: u64 = 0;

    // Sector size and cluster geometry the #432 fixture uses.
    const Z432_SSZ: usize = 512;

    unsafe extern "C" fn z432_read_sector(
        _device_idx: u32,
        sector: u64,
        out_buf: *mut u8,
        sector_size: usize,
    ) -> bool {
        let start = (sector as usize).saturating_mul(sector_size);
        if start + sector_size > Z432_IMG_LEN {
            return false;
        }
        let base = core::ptr::addr_of!(Z432_IMG) as *const u8;
        core::ptr::copy_nonoverlapping(base.add(start), out_buf, sector_size);
        true
    }

    unsafe extern "C" fn z432_capacity(_device_idx: u32) -> u64 {
        Z432_CAP_SECTORS
    }

    fn z432_call_table() -> shared::CallTable {
        shared::CallTable {
            read_input_sector: z432_read_sector,
            get_input_capacity: z432_capacity,
            ..stub_call_table()
        }
    }

    /// Build the in-memory classic-L2 fixture into `Z432_IMG` and set the
    /// served capacity. Layout (cluster_size = 512, 8-byte entries):
    ///   - L1 table at 512: L1[0] → L2 table at 1024.
    ///   - L2 table at 1024:
    ///       [0] @1024 = QCOW_OFLAG_ZERO           → host==0 zero-flag.
    ///       [1] @1032 = 2048 | COPIED | ZERO      → host!=0 zero-flag.
    ///       [2] @1040 = 2048 | COPIED             → plain Standard guard.
    ///   - Data region at host offset 2048 filled with 0xDD, so a stale
    ///     Standard read of the zero-flag entry [1] would return 0xDD.
    unsafe fn z432_build_image() {
        let mut img = [0u8; Z432_IMG_LEN];
        let mut put = |off: usize, v: u64| {
            img[off..off + 8].copy_from_slice(&v.to_be_bytes());
        };
        put(512, 1024 | OFLAG_COPIED);
        put(1024, QCOW_OFLAG_ZERO);
        put(1032, 2048 | OFLAG_COPIED | QCOW_OFLAG_ZERO);
        put(1040, 2048 | OFLAG_COPIED);
        for b in img[2048..2560].iter_mut() {
            *b = 0xDD;
        }
        let dst = core::ptr::addr_of_mut!(Z432_IMG) as *mut u8;
        core::ptr::copy_nonoverlapping(img.as_ptr(), dst, Z432_IMG_LEN);
        Z432_CAP_SECTORS = (Z432_IMG_LEN / Z432_SSZ) as u64;
    }

    /// Construct a `Qcow2State` matching the #432 fixture geometry. The
    /// caller owns the two cache buffers (each ≥ MAX_SECTOR_SIZE).
    fn z432_state(l1_cache: &mut [u8], l2_cache: &mut [u8]) -> Qcow2State {
        Qcow2State {
            device_idx: 0,
            version: 3,
            cluster_size: Z432_SSZ as u64,
            cluster_bits: 9,
            l1_size: 1,
            l1_table_offset: 512,
            incompatible_features: 0,
            compression_type: 0,
            crypt_method: 0,
            luks_ext_offset: 0,
            luks_ext_len: 0,
            extended_l2: false,
            l1_cached_sector: u64::MAX,
            l1_cache_buf: l1_cache.as_mut_ptr(),
            l2_cached_sector: u64::MAX,
            l2_cache_buf: l2_cache.as_mut_ptr(),
        }
    }

    #[test]
    fn classic_zero_flag_cluster_lookup_returns_zero() {
        let _guard = Z432_LOCK.lock().unwrap();
        unsafe {
            z432_build_image();
        }
        let call_table = z432_call_table();
        let mut l1_cache = std::vec![0u8; MAX_SECTOR_SIZE];
        let mut l2_cache = std::vec![0u8; MAX_SECTOR_SIZE];
        let mut state = z432_state(&mut l1_cache, &mut l2_cache);
        let cap = (Z432_IMG_LEN / Z432_SSZ) as u64;
        let mut bytes_read = 0u64;

        // vo=0 → L2[0], host==0 zero-flag → Zero (was Unallocated pre-fix).
        let a = unsafe { state.cluster_lookup(&call_table, 0, Z432_SSZ, cap, &mut bytes_read) };
        assert!(
            matches!(a, Some(ClusterLookup::Zero)),
            "host==0 zero-flag must resolve to Zero, got a non-Zero verdict"
        );

        // vo=512 → L2[1], host!=0 zero-flag → Zero (was Standard pre-fix).
        let b = unsafe { state.cluster_lookup(&call_table, 512, Z432_SSZ, cap, &mut bytes_read) };
        assert!(
            matches!(b, Some(ClusterLookup::Zero)),
            "host!=0 zero-flag must resolve to Zero, got a non-Zero verdict"
        );

        // vo=1024 → L2[2], no zero-flag → Standard (guard against
        // over-broadening the new branch).
        let c = unsafe { state.cluster_lookup(&call_table, 1024, Z432_SSZ, cap, &mut bytes_read) };
        assert!(
            matches!(c, Some(ClusterLookup::Standard(2048))),
            "plain allocated entry must stay Standard(2048)"
        );
    }

    #[test]
    fn classic_zero_flag_chain_read_is_all_zero() {
        let _guard = Z432_LOCK.lock().unwrap();
        unsafe {
            z432_build_image();
        }
        let call_table = z432_call_table();
        let mut l1_cache = std::vec![0u8; MAX_SECTOR_SIZE];
        let mut l2_cache = std::vec![0u8; MAX_SECTOR_SIZE];
        let state = z432_state(&mut l1_cache, &mut l2_cache);

        let mut chain_states = ChainStates::default();
        chain_states.qcow2_states[0] = Some(state);

        let mut chain_config = ChainConfig::single_chain(1);
        chain_config.devices[0].format = ImageFormat::Qcow2 as u32;
        chain_config.devices[0].cluster_size = Z432_SSZ as u32;
        chain_config.devices[0].data_device_idx = 0;

        let mut compressed_buf = std::vec![0u8; MAX_SECTOR_SIZE];
        let mut staging_buf = std::vec![0u8; MAX_SECTOR_SIZE];
        let mut staging_cluster_offset = u64::MAX;

        // Read both zero-flag clusters through the single-device chain. A
        // correct read yields all zeros; pre-fix the host!=0 entry (vo=512)
        // returned the stale 0xDD host bytes.
        for vo in [0u64, 512u64] {
            let mut buf = std::vec![0xAAu8; Z432_SSZ];
            let mut bytes_read = 0u64;
            let ok = unsafe {
                read_chain_virtual_cluster(
                    &call_table,
                    0,
                    1,
                    vo,
                    buf.as_mut_ptr(),
                    Z432_SSZ as u64,
                    Z432_SSZ,
                    &chain_config,
                    &mut chain_states,
                    compressed_buf.as_mut_ptr(),
                    staging_buf.as_mut_ptr(),
                    &mut staging_cluster_offset,
                    None,
                    None,
                    0,
                    &mut bytes_read,
                )
            };
            assert!(ok, "read_chain_virtual_cluster returned false at vo={vo}");
            assert!(
                buf.iter().all(|&b| b == 0),
                "zero-flag cluster at vo={vo} must read as all zeros, got {:02x?}",
                &buf[..16]
            );
        }
    }

    #[test]
    fn classify_standard_zero_flag_host_zero_is_zeroallocated() {
        // QCOW_OFLAG_ZERO with host_offset == 0 (ZERO_PLAIN).
        let e = classify_qcow2_l2_standard(QCOW_OFLAG_ZERO, 0, 65536, 3, false).unwrap();
        assert_eq!(e.state, MapExtentState::ZeroAllocated);
    }

    #[test]
    fn classify_standard_zero_flag_host_nonzero_is_zeroallocated_at_host() {
        // QCOW_OFLAG_ZERO with a host offset set (ZERO_ALLOC); the zero
        // flag wins over the Data classification the offset would imply,
        // and qemu-img map still reports the host offset
        // (block/qcow2.c:2171-2177; measured on qemu-img 10.0.13 as
        // `"present": true, "zero": true, "data": false, "offset": ...`).
        let entry = 0x0005_0000 | OFLAG_COPIED | QCOW_OFLAG_ZERO;
        let e = classify_qcow2_l2_standard(entry, 0, 65536, 3, false).unwrap();
        assert_eq!(
            e.state,
            MapExtentState::ZeroAllocatedAt {
                file_offset: 0x0005_0000
            }
        );
    }

    // ====================================================================
    // Chain reader: where every byte of a subcluster comes from
    // (#650, #653, #654)
    // ====================================================================
    //
    // An in-memory chain whose devices each serve bytes that say which
    // device, and which offset, they came from. The child's bytes depend
    // on the host offset, the data file's on its offset, the backing
    // file's on the virtual offset, and all three are non-zero and
    // distinct, so a subcluster read from the wrong layer, at the wrong
    // offset, or zero-filled instead of descended, shows in the output.
    // Each entry below is read through `read_chain_virtual_cluster` with
    // a sector no larger than a subcluster (the narrow I/O path) and with
    // one larger (the wide path), and the expected provenance is stated
    // per run of subclusters, in qemu's types.
    //
    // The devices are laid out as the host lays them out: the qcow2 at
    // 0, its data device (when the host attached one) at 1, marked with
    // `FLAG_DATA_DEVICE` and inside the chain's segment, and the backing
    // device after it. An earlier version of this harness kept the data
    // device outside the chain, at an index the host never uses, and so
    // could not see the reader read it as the backing file (#792): every
    // test passed against a layout no real read ever had.

    const SC_MAX_DEVS: usize = 3;
    /// Where the host puts a data-file image's data device: the slot
    /// after the image. A test passes it as `data_device_idx`, and 0 for
    /// a chain whose host attached none.
    const SC_DATA_DEV: u32 = 1;
    /// 16 KiB clusters: 512-byte subclusters, so a 512-byte sector takes
    /// the narrow path and a 4096-byte sector the wide path.
    const SC_CLUSTER: u64 = 16384;
    const SC_CLUSTER_BITS: u32 = 14;
    const SC_SC_SIZE: u64 = SC_CLUSTER / QCOW_EXTL2_SUBCLUSTERS_PER_CLUSTER as u64;
    const SC_NARROW_SSZ: usize = 512;
    const SC_WIDE_SSZ: usize = 4096;
    /// Image layout: cluster 0 header area, 1 the L1 table, 2 the L2
    /// table, 3 and 4 host data clusters. Eight virtual clusters.
    const SC_L1_OFF: u64 = SC_CLUSTER;
    const SC_L2_OFF: u64 = 2 * SC_CLUSTER;
    const SC_HOST_A: u64 = 3 * SC_CLUSTER;
    const SC_HOST_B: u64 = 4 * SC_CLUSTER;
    const SC_IMG_LEN: usize = 5 * SC_CLUSTER as usize;
    const SC_VDISK_LEN: usize = 8 * SC_CLUSTER as usize;
    /// A host offset past the end of the image: a read of it fails, so
    /// a test that passes with it proves the host cluster was not read.
    const SC_HOST_PAST_EOF: u64 = 64 * SC_CLUSTER;

    // Serialize tests touching the SC globals (extern "C" callbacks can
    // only close over 'static state; mirrors Z432_LOCK above).
    static SC_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    static mut SC_IMAGES: [*const u8; SC_MAX_DEVS] = [core::ptr::null(); SC_MAX_DEVS];
    static mut SC_LENS: [usize; SC_MAX_DEVS] = [0; SC_MAX_DEVS];
    static mut SC_SSZ: usize = SC_NARROW_SSZ;
    static mut SC_ERR_CALLS: u32 = 0;
    static mut SC_ERR_OP: [u8; 32] = [0; 32];
    static mut SC_ERR_SECTOR: u64 = 0;
    static mut SC_ERR_STATUS: u32 = 0;

    fn sc_child_byte(host_off: u64) -> u8 {
        0x40 + ((host_off / 64) % 0x40) as u8
    }
    fn sc_backing_byte(virt_off: u64) -> u8 {
        0x80 + ((virt_off / 64) % 0x40) as u8
    }
    fn sc_data_byte(host_off: u64) -> u8 {
        0xC0 + ((host_off / 64) % 0x3f) as u8
    }

    unsafe extern "C" fn sc_read_sector(
        device_idx: u32,
        sector: u64,
        out_buf: *mut u8,
        sector_size: usize,
    ) -> bool {
        let dev = device_idx as usize;
        if dev >= SC_MAX_DEVS {
            return false;
        }
        let img = *(core::ptr::addr_of!(SC_IMAGES) as *const *const u8).add(dev);
        let len = *(core::ptr::addr_of!(SC_LENS) as *const usize).add(dev);
        if img.is_null() {
            return false;
        }
        let start = (sector as usize).saturating_mul(sector_size);
        if start + sector_size > len {
            return false;
        }
        core::ptr::copy_nonoverlapping(img.add(start), out_buf, sector_size);
        true
    }

    unsafe extern "C" fn sc_capacity(device_idx: u32) -> u64 {
        let dev = device_idx as usize;
        if dev >= SC_MAX_DEVS {
            return 0;
        }
        let len = *(core::ptr::addr_of!(SC_LENS) as *const usize).add(dev);
        (len / SC_SSZ) as u64
    }

    unsafe extern "C" fn sc_ssz(_device_idx: u32) -> usize {
        SC_SSZ
    }

    /// Record what `send_error` was called with: the reader returns a
    /// bare bool, so this is the only evidence of *why* a read failed.
    unsafe extern "C" fn sc_send_err(op: *const u8, _dev: *const u8, sector: u64, status: u32) {
        SC_ERR_CALLS += 1;
        SC_ERR_SECTOR = sector;
        SC_ERR_STATUS = status;
        let dst = core::ptr::addr_of_mut!(SC_ERR_OP) as *mut u8;
        core::ptr::write_bytes(dst, 0, 32);
        for i in 0..31 {
            let b = *op.add(i);
            *dst.add(i) = b;
            if b == 0 {
                break;
            }
        }
    }

    fn sc_call_table() -> shared::CallTable {
        shared::CallTable {
            read_input_sector: sc_read_sector,
            get_input_capacity: sc_capacity,
            get_input_sector_size: sc_ssz,
            send_error: sc_send_err,
            ..stub_call_table()
        }
    }

    /// What `send_error` captured during one read: how many calls, the
    /// operation marker of the last, its `sector` and its `status`.
    #[derive(Debug)]
    struct ScErr {
        calls: u32,
        op: std::string::String,
        sector: u64,
        status: u32,
    }

    fn sc_take_err() -> ScErr {
        unsafe {
            let src = core::ptr::addr_of!(SC_ERR_OP) as *const u8;
            let mut n = 0usize;
            while n < 32 && *src.add(n) != 0 {
                n += 1;
            }
            let op = core::str::from_utf8(core::slice::from_raw_parts(src, n)).unwrap_or("?");
            ScErr {
                calls: SC_ERR_CALLS,
                op: std::string::String::from(op),
                sector: SC_ERR_SECTOR,
                status: SC_ERR_STATUS,
            }
        }
    }

    /// Where a byte of a subcluster must come from.
    #[derive(Clone, Copy, Debug)]
    enum ScOwner {
        /// The image itself, at this host cluster plus the intra-cluster
        /// offset.
        Child(u64),
        /// The external data file, likewise.
        Data(u64),
        /// The backing device, at the virtual offset.
        Backing,
        Zero,
    }

    /// The L2 entries every test image carries, as (virtual cluster,
    /// L2 word, bitmap). The data-file flag changes what clusters 2 and
    /// 3 mean, and `sc_chain` then puts every host cluster at its guest
    /// offset; nothing else depends on it.
    const SC_ENTRIES: &[(u64, u64, u64)] = &[
        // 0: a host cluster with Normal x8, ZeroAlloc x8, UnallocatedAlloc x16.
        (0, OFLAG_COPIED | SC_HOST_A, (0xFF00 << 32) | 0xFF),
        // 1: #654's entry: only subcluster 0's zero bit, no host cluster.
        (1, 0, 1 << 32),
        // 2: #653's entry: COPIED | 0 with every alloc bit.
        (2, OFLAG_COPIED, 0x0000_0000_FFFF_FFFF),
        // 3: qemu's `write -P 0xab 0 1k` on a data-file image: COPIED | 0,
        //    the first two alloc bits.
        (3, OFLAG_COPIED, 0x3),
        // 4: a host cluster whose subcluster 3 is both allocated and zero.
        (
            4,
            OFLAG_COPIED | SC_HOST_B,
            (1 << 35) | 0x0000_0000_FFFF_FFFF,
        ),
        // 5: a host cluster past the end of the image that no subcluster
        //    uses: ZeroAlloc x16, UnallocatedAlloc x16.
        (5, OFLAG_COPIED | SC_HOST_PAST_EOF, 0xFFFF << 32),
        // 6: #650's entry: subcluster 0 zero, subcluster 3 allocated, no
        //    host cluster.
        (6, 0, (1 << 32) | (1 << 3)),
        // 7: a host cluster whose Normal run is at the end: ZeroAlloc x8,
        //    UnallocatedAlloc x8, Normal x16.
        (7, OFLAG_COPIED | SC_HOST_B, (0xFF << 32) | 0xFFFF_0000),
    ];

    /// Classic (8-byte entry) images for the Standard arm, as (virtual
    /// cluster, L2 word).
    const SC_CLASSIC_ENTRIES: &[(u64, u64)] = &[
        // 0: COPIED | 0: a data-file image's virtual cluster 0.
        (0, OFLAG_COPIED),
        // 1: an ordinary host cluster.
        (1, OFLAG_COPIED | SC_HOST_A),
        // 2: unallocated.
        (2, 0),
    ];

    /// The chain under test: device 0 is the qcow2 built from the entries
    /// above, then the data device when a test attaches it (see
    /// `sc_read`), then the backing device when `backing`.
    struct ScChain {
        qcow2: std::vec::Vec<u8>,
        backing: Option<std::vec::Vec<u8>>,
        /// The backing device's qcow2 cluster size, or 0 when it is raw.
        backing_cluster: u64,
        data: std::vec::Vec<u8>,
        extended_l2: bool,
        has_data_file: bool,
    }

    fn sc_chain(extended_l2: bool, has_data_file: bool, backing: bool) -> ScChain {
        let mut img: std::vec::Vec<u8> = (0..SC_IMG_LEN as u64).map(sc_child_byte).collect();
        let l1 = SC_L1_OFF as usize;
        let l2 = SC_L2_OFF as usize;
        img[l1..l1 + SC_CLUSTER as usize].fill(0);
        img[l2..l2 + SC_CLUSTER as usize].fill(0);
        let put = |img: &mut std::vec::Vec<u8>, off: usize, v: u64| {
            img[off..off + 8].copy_from_slice(&v.to_be_bytes());
        };
        put(&mut img, l1, SC_L2_OFF | OFLAG_COPIED);
        // qemu maps a data file one to one and refuses an entry whose
        // host cluster is anywhere else (#803), so in a data-file image
        // every entry that names a host cluster names its own guest
        // offset, as qemu writes it. Tests of that refusal move an
        // offset with `sc_set_entry`.
        let placed = |ci: u64, entry: u64| {
            if has_data_file && l2_entry_names_host_cluster(entry, extended_l2, true) {
                (entry & !L2_OFFSET_MASK) | ci * SC_CLUSTER
            } else {
                entry
            }
        };
        if extended_l2 {
            for &(ci, entry, bitmap) in SC_ENTRIES {
                put(&mut img, l2 + ci as usize * 16, placed(ci, entry));
                put(&mut img, l2 + ci as usize * 16 + 8, bitmap);
            }
        } else {
            for &(ci, entry) in SC_CLASSIC_ENTRIES {
                put(&mut img, l2 + ci as usize * 8, placed(ci, entry));
            }
        }
        ScChain {
            qcow2: img,
            backing: backing.then(|| (0..SC_VDISK_LEN as u64).map(sc_backing_byte).collect()),
            backing_cluster: 0,
            data: (0..SC_VDISK_LEN as u64).map(sc_data_byte).collect(),
            extended_l2,
            has_data_file,
        }
    }

    /// The same chain over a classic qcow2 backing file with
    /// `backing_cluster`-byte clusters, which serves the same bytes as
    /// the raw backing device. Its clusters are stored in reverse order
    /// on the host, so a read that runs past the end of one backing
    /// cluster into the next host cluster gets the wrong virtual
    /// cluster's bytes instead of the right ones by coincidence.
    fn sc_chain_over_qcow2(extended_l2: bool, backing_cluster: u64) -> ScChain {
        let mut chain = sc_chain(extended_l2, false, true);
        let n = SC_VDISK_LEN as u64 / backing_cluster;
        let (l1, l2, data0) = (backing_cluster, 2 * backing_cluster, 3 * backing_cluster);
        assert!(n * 8 <= backing_cluster, "one L2 table maps the disk");
        let mut img = std::vec![0u8; (data0 + n * backing_cluster) as usize];
        img[l1 as usize..l1 as usize + 8].copy_from_slice(&(l2 | OFLAG_COPIED).to_be_bytes());
        for k in 0..n {
            let host = data0 + (n - 1 - k) * backing_cluster;
            let at = (l2 + k * 8) as usize;
            img[at..at + 8].copy_from_slice(&(host | OFLAG_COPIED).to_be_bytes());
            for i in 0..backing_cluster {
                img[(host + i) as usize] = sc_backing_byte(k * backing_cluster + i);
            }
        }
        chain.backing = Some(img);
        chain.backing_cluster = backing_cluster;
        chain
    }

    fn sc_state(chain: &ScChain, l1_cache: &mut [u8], l2_cache: &mut [u8]) -> Qcow2State {
        let mut features = 0;
        if chain.extended_l2 {
            features |= INCOMPAT_EXTENDED_L2;
        }
        if chain.has_data_file {
            features |= INCOMPAT_EXTERNAL_DATA;
        }
        Qcow2State {
            device_idx: 0,
            version: 3,
            cluster_size: SC_CLUSTER,
            cluster_bits: SC_CLUSTER_BITS,
            l1_size: 1,
            l1_table_offset: SC_L1_OFF,
            incompatible_features: features,
            compression_type: 0,
            crypt_method: 0,
            luks_ext_offset: 0,
            luks_ext_len: 0,
            extended_l2: chain.extended_l2,
            l1_cached_sector: u64::MAX,
            l1_cache_buf: l1_cache.as_mut_ptr(),
            l2_cached_sector: u64::MAX,
            l2_cache_buf: l2_cache.as_mut_ptr(),
        }
    }

    /// The device index of the chain's backing device, given whether the
    /// host attached a data device in front of it.
    fn sc_backing_idx(data_device: bool) -> usize {
        1 + data_device as usize
    }

    /// Point the mock devices at the chain's buffers, with the data
    /// device in the slot after the qcow2 when `data_device`. The caller
    /// holds `SC_LOCK` and clears them again with `sc_detach`.
    unsafe fn sc_attach(chain: &ScChain, sector_size: usize, data_device: bool) {
        let imgs = core::ptr::addr_of_mut!(SC_IMAGES) as *mut *const u8;
        let lens = core::ptr::addr_of_mut!(SC_LENS) as *mut usize;
        for i in 0..SC_MAX_DEVS {
            *imgs.add(i) = core::ptr::null();
            *lens.add(i) = 0;
        }
        *imgs = chain.qcow2.as_ptr();
        *lens = chain.qcow2.len();
        if data_device {
            *imgs.add(SC_DATA_DEV as usize) = chain.data.as_ptr();
            *lens.add(SC_DATA_DEV as usize) = chain.data.len();
        }
        if let Some(b) = &chain.backing {
            let at = sc_backing_idx(data_device);
            *imgs.add(at) = b.as_ptr();
            *lens.add(at) = b.len();
        }
        SC_SSZ = sector_size;
        SC_ERR_CALLS = 0;
        SC_ERR_SECTOR = 0;
        SC_ERR_STATUS = 0;
        core::ptr::write_bytes(core::ptr::addr_of_mut!(SC_ERR_OP) as *mut u8, 0, 32);
    }

    unsafe fn sc_detach() {
        let imgs = core::ptr::addr_of_mut!(SC_IMAGES) as *mut *const u8;
        for i in 0..SC_MAX_DEVS {
            *imgs.add(i) = core::ptr::null();
        }
    }

    /// Read `[virt_off, virt_off + len)` through the chain with the given
    /// sector size. The buffer starts as 0x33, a byte no device serves,
    /// so a byte the reader never wrote is visible.
    ///
    /// `data_device_idx` is what the host writes for the qcow2:
    /// `SC_DATA_DEV` when it attached the data device, which then sits at
    /// that index, marked, between the qcow2 and the backing device, in
    /// one segment covering all three; 0 when it attached none, and the
    /// backing device follows the qcow2 directly.
    fn sc_read(
        chain: &ScChain,
        data_device_idx: u32,
        sector_size: usize,
        virt_off: u64,
        len: u64,
    ) -> (bool, std::vec::Vec<u8>, ScErr) {
        assert!(
            data_device_idx == 0 || data_device_idx == SC_DATA_DEV,
            "the host puts a data device in the slot after its owner"
        );
        let data_device = data_device_idx == SC_DATA_DEV;
        let backing_idx = sc_backing_idx(data_device);
        let _guard = SC_LOCK.lock().unwrap();
        unsafe { sc_attach(chain, sector_size, data_device) };
        let call_table = sc_call_table();
        let mut l1_cache = std::vec![0u8; MAX_SECTOR_SIZE];
        let mut l2_cache = std::vec![0u8; MAX_SECTOR_SIZE];
        let mut chain_states = ChainStates::default();
        chain_states.qcow2_states[0] = Some(sc_state(chain, &mut l1_cache, &mut l2_cache));
        let mut backing_l1_cache = std::vec![0u8; MAX_SECTOR_SIZE];
        let mut backing_l2_cache = std::vec![0u8; MAX_SECTOR_SIZE];
        let bc = chain.backing_cluster;
        if bc != 0 {
            chain_states.qcow2_states[backing_idx] = Some(Qcow2State {
                device_idx: backing_idx as u32,
                version: 3,
                cluster_size: bc,
                cluster_bits: bc.trailing_zeros(),
                l1_size: 1,
                l1_table_offset: bc,
                incompatible_features: 0,
                compression_type: 0,
                crypt_method: 0,
                luks_ext_offset: 0,
                luks_ext_len: 0,
                extended_l2: false,
                l1_cached_sector: u64::MAX,
                l1_cache_buf: backing_l1_cache.as_mut_ptr(),
                l2_cached_sector: u64::MAX,
                l2_cache_buf: backing_l2_cache.as_mut_ptr(),
            });
        }

        let chain_len = 1 + data_device as usize + chain.backing.is_some() as usize;
        let mut chain_config = ChainConfig::single_chain(chain_len as u32);
        chain_config.devices[0].format = ImageFormat::Qcow2 as u32;
        chain_config.devices[0].cluster_size = SC_CLUSTER as u32;
        chain_config.devices[0].data_device_idx = data_device_idx;
        if data_device {
            // What the host writes for a data file: raw, marked, sized
            // as the file.
            let data = &mut chain_config.devices[SC_DATA_DEV as usize];
            data.format = ImageFormat::Raw as u32;
            data.flags = shared::ChainDeviceInfo::FLAG_DATA_DEVICE;
            data.virtual_size = chain.data.len() as u64;
        }
        if chain.backing.is_some() {
            let format = if bc != 0 {
                ImageFormat::Qcow2
            } else {
                ImageFormat::Raw
            };
            chain_config.devices[backing_idx].format = format as u32;
            chain_config.devices[backing_idx].cluster_size = bc as u32;
            chain_config.devices[backing_idx].data_device_idx = 0;
        }
        assert!(
            chain_config.segmentation_covers(chain_len)
                && chain_config.data_devices_are_owned(chain_len),
            "the harness must build a config chain init accepts"
        );

        let mut compressed_buf = std::vec![0u8; MAX_SECTOR_SIZE];
        let mut staging_buf = std::vec![0u8; MAX_SECTOR_SIZE];
        let mut staging_cluster_offset = u64::MAX;
        let mut buf = std::vec![0x33u8; len as usize];
        let mut bytes_read = 0u64;
        let ok = unsafe {
            read_chain_virtual_cluster(
                &call_table,
                0,
                chain_len,
                virt_off,
                buf.as_mut_ptr(),
                len,
                sector_size,
                &chain_config,
                &mut chain_states,
                compressed_buf.as_mut_ptr(),
                staging_buf.as_mut_ptr(),
                &mut staging_cluster_offset,
                None,
                None,
                0,
                &mut bytes_read,
            )
        };
        let err = sc_take_err();
        unsafe { sc_detach() };
        (ok, buf, err)
    }

    /// The whole-cluster verdict `cluster_lookup` gives virtual cluster
    /// `ci` of the chain.
    fn sc_lookup(chain: &ScChain, sector_size: usize, ci: u64) -> Option<ClusterLookup> {
        let _guard = SC_LOCK.lock().unwrap();
        unsafe { sc_attach(chain, sector_size, false) };
        let call_table = sc_call_table();
        let mut l1_cache = std::vec![0u8; MAX_SECTOR_SIZE];
        let mut l2_cache = std::vec![0u8; MAX_SECTOR_SIZE];
        let mut state = sc_state(chain, &mut l1_cache, &mut l2_cache);
        let cap = (SC_IMG_LEN / sector_size) as u64;
        let mut bytes_read = 0u64;
        let v = unsafe {
            state.cluster_lookup(
                &call_table,
                ci * SC_CLUSTER,
                sector_size,
                cap,
                &mut bytes_read,
            )
        };
        unsafe { sc_detach() };
        v
    }

    /// The bytes `[virt_off, virt_off + len)` must hold, given the owner
    /// of each run of subclusters of the cluster the range lies in.
    fn sc_expected(runs: &[(ScOwner, u32)], virt_off: u64, len: u64) -> std::vec::Vec<u8> {
        let mut owners = std::vec::Vec::new();
        for &(owner, n) in runs {
            for _ in 0..n {
                owners.push(owner);
            }
        }
        assert_eq!(owners.len(), 32, "runs must cover the cluster");
        let cluster_base = virt_off - virt_off % SC_CLUSTER;
        assert!(
            virt_off + len <= cluster_base + SC_CLUSTER,
            "range within one cluster"
        );
        (virt_off..virt_off + len)
            .map(|v| {
                let intra = v - cluster_base;
                match owners[(intra / SC_SC_SIZE) as usize] {
                    ScOwner::Child(host) => sc_child_byte(host + intra),
                    ScOwner::Data(host) => sc_data_byte(host + intra),
                    ScOwner::Backing => sc_backing_byte(v),
                    ScOwner::Zero => 0,
                }
            })
            .collect()
    }

    /// Both I/O paths, named for the assertion messages.
    const SC_ARMS: [(&str, usize); 2] = [("narrow", SC_NARROW_SSZ), ("wide", SC_WIDE_SSZ)];

    /// Read the range through both arms and check every byte's owner.
    fn sc_assert_provenance(
        chain: &ScChain,
        data_device_idx: u32,
        virt_off: u64,
        len: u64,
        runs: &[(ScOwner, u32)],
        label: &str,
    ) {
        let want = sc_expected(runs, virt_off, len);
        for (arm, ssz) in SC_ARMS {
            let (ok, got, err) = sc_read(chain, data_device_idx, ssz, virt_off, len);
            assert!(
                ok,
                "{label} ({arm} arm): read of {len} at {virt_off} failed: {err:?}"
            );
            assert_eq!(err.calls, 0, "{label} ({arm} arm): no error may be raised");
            if let Some(i) = (0..want.len()).find(|&i| got[i] != want[i]) {
                panic!(
                    "{label} ({arm} arm): byte {} (virtual offset {}, subcluster {}) is {:#04x}, \
                     expected {:#04x}; runs {runs:?}",
                    i,
                    virt_off + i as u64,
                    (virt_off + i as u64) % SC_CLUSTER / SC_SC_SIZE,
                    got[i],
                    want[i]
                );
            }
        }
    }

    /// Read the cluster at `cluster_off` through both arms, whole and as
    /// a window inside it, and check every read is refused by name:
    /// once, with the invalid-L2-entry marker, the cluster's virtual
    /// offset and the device index. The window's refusal names the
    /// cluster, not where the read began, as the map and measure walkers
    /// name it and as the data-file refusal does.
    fn sc_assert_refused(chain: &ScChain, data_device_idx: u32, cluster_off: u64, label: &str) {
        assert_eq!(
            cluster_off % SC_CLUSTER,
            0,
            "{label}: name a cluster's first byte"
        );
        for (arm, ssz) in SC_ARMS {
            for (off, len) in [(0, SC_CLUSTER), (SC_CLUSTER / 2 + 512, 1024)] {
                let virt_off = cluster_off + off;
                let (ok, _, err) = sc_read(chain, data_device_idx, ssz, virt_off, len);
                let what = std::format!("{label} ({arm} arm, {len} at {virt_off})");
                assert!(!ok, "{what}: qemu fails this read with EIO, so must instar");
                assert_eq!(
                    err.calls, 1,
                    "{what}: the refusal must be raised on send_error exactly once"
                );
                assert_eq!(
                    err.op,
                    shared::InvalidL2EntryRefusal::OPERATION,
                    "{what}: the read must fail by raising the invalid-entry refusal"
                );
                assert_eq!(
                    err.sector, cluster_off,
                    "{what}: the refusal names the cluster's virtual byte offset"
                );
                assert_eq!(err.status, 0, "{what}: the refusal names chain device 0");
            }
        }
    }

    use ScOwner::{Backing, Child, Data, Zero};

    #[test]
    fn sc_harness_geometry_selects_both_arms() {
        // Vacuity guard: the sector sizes must straddle the subcluster
        // size, or both reads below take the same path.
        assert!(SC_NARROW_SSZ as u64 <= SC_SC_SIZE);
        assert!(SC_WIDE_SSZ as u64 > SC_SC_SIZE);
        // And the three patterns never collide with each other or zero.
        for off in (0..SC_VDISK_LEN as u64).step_by(64) {
            let (c, b, d) = (sc_child_byte(off), sc_backing_byte(off), sc_data_byte(off));
            assert!(c != 0 && b != 0 && d != 0 && c != b && b != d && c != d);
            assert!(c != 0x33 && b != 0x33 && d != 0x33);
        }
    }

    #[test]
    fn sc_mixed_cluster_bytes_come_from_the_right_layer() {
        let normal_zero_unalloc = |unalloc| [(Child(SC_HOST_A), 8), (Zero, 8), (unalloc, 16)];
        let chain = sc_chain(true, false, true);
        sc_assert_provenance(
            &chain,
            0,
            0,
            SC_CLUSTER,
            &normal_zero_unalloc(Backing),
            "N Za Ua, backing",
        );
        // Without a backing device the unallocated run is zeros.
        let chain = sc_chain(true, false, false);
        sc_assert_provenance(
            &chain,
            0,
            0,
            SC_CLUSTER,
            &normal_zero_unalloc(Zero),
            "N Za Ua, no backing",
        );
        // A Normal run that is not at the start of the cluster.
        let chain = sc_chain(true, false, true);
        let runs = [(Zero, 8), (Backing, 8), (Child(SC_HOST_B), 16)];
        sc_assert_provenance(
            &chain,
            0,
            7 * SC_CLUSTER,
            SC_CLUSTER,
            &runs,
            "Za Ua N, backing",
        );
    }

    #[test]
    fn sc_partial_and_unaligned_reads_fill_exactly_the_bytes_asked() {
        let chain = sc_chain(true, false, true);
        let runs = [(Child(SC_HOST_A), 8), (Zero, 8), (Backing, 16)];
        // One wide sector; one narrow sector inside the zero run; windows
        // that start and end inside subclusters and cross a run boundary
        // (Normal to ZeroAlloc at 4096, ZeroAlloc to UnallocatedAlloc at
        // 8192); and the last bytes of the cluster.
        for (off, len) in [
            (4096, 4096),
            (4608, 512),
            (4000, 200),
            (8100, 300),
            (16284, 100),
        ] {
            let label = std::format!("window {len}@{off}");
            sc_assert_provenance(&chain, 0, off, len, &runs, &label);
        }
        // The same windows in a cluster whose Normal run is last.
        let runs = [(Zero, 8), (Backing, 8), (Child(SC_HOST_B), 16)];
        for (off, len) in [(0, 4096), (3900, 400), (8000, 300), (12345, 678)] {
            let label = std::format!("window {len}@{off} of cluster 7");
            sc_assert_provenance(&chain, 0, 7 * SC_CLUSTER + off, len, &runs, &label);
        }
    }

    #[test]
    fn sc_unallocated_runs_split_at_smaller_backing_clusters() {
        // A run of unallocated subclusters is handed to the backing
        // device in one read. When the backing file is a qcow2 whose
        // clusters are smaller than the run, that read crosses its
        // cluster boundaries, and each backing cluster is somewhere else
        // on the host. 1024 is a cluster smaller than the wide arm's
        // sector, and 16384 the child's own cluster size, as a control.
        for bc in [1024u64, 2048, 4096, 8192, SC_CLUSTER] {
            let chain = sc_chain_over_qcow2(true, bc);
            sc_assert_provenance(
                &chain,
                0,
                0,
                SC_CLUSTER,
                &[(Child(SC_HOST_A), 8), (Zero, 8), (Backing, 16)],
                &std::format!("N Za Ua over {bc}-byte backing clusters"),
            );
            sc_assert_provenance(
                &chain,
                0,
                SC_CLUSTER,
                SC_CLUSTER,
                &[(Zero, 1), (Backing, 31)],
                &std::format!("#654 over {bc}-byte backing clusters"),
            );
            sc_assert_provenance(
                &chain,
                0,
                7 * SC_CLUSTER + 3900,
                5000,
                &[(Zero, 8), (Backing, 8), (Child(SC_HOST_B), 16)],
                &std::format!("window over {bc}-byte backing clusters"),
            );
            // A classic child's wholly unallocated cluster goes to the
            // backing device as one chunk too.
            let chain = sc_chain_over_qcow2(false, bc);
            sc_assert_provenance(
                &chain,
                0,
                2 * SC_CLUSTER,
                SC_CLUSTER,
                &[(Backing, 32)],
                &std::format!("classic unallocated over {bc}-byte backing clusters"),
            );
        }
    }

    #[test]
    fn sc_issue_654_unallocated_subclusters_read_the_backing_file() {
        // #654: subcluster 0 has its zero bit, the other 31 have neither
        // bit. qemu reads them from the backing file; instar zero-filled
        // them, because the host offset was 0.
        let chain = sc_chain(true, false, true);
        let runs = [(Zero, 1), (Backing, 31)];
        sc_assert_provenance(&chain, 0, SC_CLUSTER, SC_CLUSTER, &runs, "#654");
        assert!(matches!(
            sc_lookup(&chain, SC_NARROW_SSZ, 1),
            Some(ClusterLookup::StandardSubclusters(0, b)) if b == 1 << 32
        ));
        // And at the bottom of the chain they are zeros.
        let chain = sc_chain(true, false, false);
        sc_assert_provenance(
            &chain,
            0,
            SC_CLUSTER,
            SC_CLUSTER,
            &[(Zero, 32)],
            "#654, no backing",
        );
    }

    #[test]
    fn sc_issue_653_entry_is_refused_by_name_without_a_data_file() {
        // #653: COPIED | 0 with every alloc bit. Without a data file there
        // is no host cluster, and before the classifier instar served the
        // image's header and tables (host offset 0) as guest data.
        for backing in [false, true] {
            let chain = sc_chain(true, false, backing);
            assert!(matches!(
                sc_lookup(&chain, SC_NARROW_SSZ, 2),
                Some(ClusterLookup::Invalid)
            ));
            sc_assert_refused(&chain, 0, 2 * SC_CLUSTER, "#653");
        }
    }

    #[test]
    fn sc_issue_653_entry_reads_the_data_file_with_one() {
        // With a data file the same entry is virtual cluster 0's normal
        // shape: a whole cluster at data-file offset 0 (qcow2.h:729-730).
        let mut chain = sc_chain(true, true, true);
        sc_set_entry(&mut chain, 0, OFLAG_COPIED, 0x0000_0000_FFFF_FFFF);
        assert!(matches!(
            sc_lookup(&chain, SC_NARROW_SSZ, 0),
            Some(ClusterLookup::Standard(0))
        ));
        sc_assert_provenance(
            &chain,
            SC_DATA_DEV,
            0,
            SC_CLUSTER,
            &[(Data(0), 32)],
            "#653 + data file",
        );
    }

    #[test]
    fn sc_partial_data_file_cluster_reads_the_data_file_then_descends() {
        // What qemu writes for a 1 KiB write at offset 0 of a data-file
        // image with 16 KiB clusters: COPIED | 0, bitmap 0x3. The first
        // two subclusters are in the data file at offset 0; the rest are
        // UnallocatedAlloc and read the backing file, or zeros without
        // one. instar's convert wrote zeros for the whole cluster.
        let partial = |has_data_file, backing| {
            let mut chain = sc_chain(true, has_data_file, backing);
            sc_set_entry(&mut chain, 0, OFLAG_COPIED, 0x3);
            chain
        };
        let chain = partial(true, true);
        let runs = [(Data(0), 2), (Backing, 30)];
        sc_assert_provenance(
            &chain,
            SC_DATA_DEV,
            0,
            SC_CLUSTER,
            &runs,
            "data-file partial, backing",
        );
        assert!(matches!(
            sc_lookup(&chain, SC_NARROW_SSZ, 0),
            Some(ClusterLookup::StandardSubclusters(e, 0x3)) if e == OFLAG_COPIED
        ));
        let chain = partial(true, false);
        let runs = [(Data(0), 2), (Zero, 30)];
        sc_assert_provenance(
            &chain,
            SC_DATA_DEV,
            0,
            SC_CLUSTER,
            &runs,
            "data-file partial, no backing",
        );
        // Without the data file the same words are invalid.
        let chain = partial(false, true);
        sc_assert_refused(&chain, 0, 0, "data-file partial entry, no data file");
    }

    #[test]
    fn sc_data_file_host_clusters_are_read_from_the_data_device() {
        // A data-file image's non-zero host offsets are data-file offsets
        // too: cluster 7's Normal run is at its guest offset in the data
        // device, not in the image.
        let chain = sc_chain(true, true, true);
        let runs = [(Zero, 8), (Backing, 8), (Data(7 * SC_CLUSTER), 16)];
        sc_assert_provenance(
            &chain,
            SC_DATA_DEV,
            7 * SC_CLUSTER,
            SC_CLUSTER,
            &runs,
            "Za Ua N, data file",
        );
    }

    #[test]
    fn sc_alloc_and_zero_overlap_is_refused_by_name() {
        // A subcluster both allocated and zero makes the whole entry
        // invalid (qcow2.h:761-762), with or without a data file.
        for has_data_file in [false, true] {
            let chain = sc_chain(true, has_data_file, true);
            let data_dev = if has_data_file { SC_DATA_DEV } else { 0 };
            assert!(matches!(
                sc_lookup(&chain, SC_NARROW_SSZ, 4),
                Some(ClusterLookup::Invalid)
            ));
            sc_assert_refused(&chain, data_dev, 4 * SC_CLUSTER, "alloc-zero overlap");
        }
    }

    #[test]
    fn sc_host_cluster_is_not_read_when_no_run_is_normal() {
        // Cluster 5's host offset is past the end of the image, so a read
        // of it fails. Its subclusters are all ZeroAlloc or
        // UnallocatedAlloc, so neither arm has any reason to read it: the
        // wide arm's single chunk read is for Normal runs only.
        let chain = sc_chain(true, false, true);
        let runs = [(Zero, 16), (Backing, 16)];
        sc_assert_provenance(
            &chain,
            0,
            5 * SC_CLUSTER,
            SC_CLUSTER,
            &runs,
            "Za Ua past EOF",
        );
        // Including a window that lies wholly in the unallocated run.
        sc_assert_provenance(
            &chain,
            0,
            5 * SC_CLUSTER + 8192,
            4096,
            &runs,
            "Ua window past EOF",
        );
    }

    #[test]
    fn sc_missing_data_device_fails_closed() {
        // The header declares a data file but no data device is attached
        // (data_device_idx 0). Host offset 0 would then be the image's
        // own header, so every read that takes bytes from a Normal
        // subcluster fails, without claiming the entry is invalid.
        let chain = sc_chain(true, true, true);
        for (ci, label) in [(2, "Standard"), (3, "mixed"), (0, "mixed at host 0")] {
            for (arm, ssz) in SC_ARMS {
                let (ok, _, err) = sc_read(&chain, 0, ssz, ci * SC_CLUSTER, SC_CLUSTER);
                assert!(!ok, "{label} ({arm} arm): must fail without a data device");
                assert_eq!(
                    err.calls, 0,
                    "{label} ({arm} arm): this is not an invalid entry"
                );
            }
        }
        // Reads that touch no Normal subcluster still succeed.
        sc_assert_provenance(
            &chain,
            0,
            SC_CLUSTER,
            SC_CLUSTER,
            &[(Zero, 1), (Backing, 31)],
            "#654, data file declared",
        );
    }

    #[test]
    fn sc_classic_data_file_cluster_zero_reads_the_data_file() {
        // Classic L2, data file: COPIED | 0 is virtual cluster 0 at
        // data-file offset 0, and a non-zero host offset is a data-file
        // offset, which is cluster 1's own. Before the classifier the
        // first read the data device only because the host had put it
        // next in the chain.
        let chain = sc_chain(false, true, true);
        assert!(matches!(
            sc_lookup(&chain, SC_NARROW_SSZ, 0),
            Some(ClusterLookup::Standard(0))
        ));
        sc_assert_provenance(
            &chain,
            SC_DATA_DEV,
            0,
            SC_CLUSTER,
            &[(Data(0), 32)],
            "classic COPIED|0, data file",
        );
        sc_assert_provenance(
            &chain,
            SC_DATA_DEV,
            SC_CLUSTER,
            SC_CLUSTER,
            &[(Data(SC_CLUSTER), 32)],
            "classic non-zero host offset, data file",
        );
        sc_assert_provenance(
            &chain,
            SC_DATA_DEV,
            2 * SC_CLUSTER,
            SC_CLUSTER,
            &[(Backing, 32)],
            "classic unallocated, data file",
        );
        // Without a data file COPIED | 0 is unallocated and reads the
        // backing file; the host cluster is in the image.
        let chain = sc_chain(false, false, true);
        assert!(matches!(
            sc_lookup(&chain, SC_NARROW_SSZ, 0),
            Some(ClusterLookup::Unallocated)
        ));
        sc_assert_provenance(
            &chain,
            0,
            0,
            SC_CLUSTER,
            &[(Backing, 32)],
            "classic COPIED|0, no data file",
        );
        sc_assert_provenance(
            &chain,
            0,
            SC_CLUSTER,
            SC_CLUSTER,
            &[(Child(SC_HOST_A), 32)],
            "classic host A, no data file",
        );
    }

    /// Overwrite virtual cluster `ci`'s L2 entry. A classic image has
    /// no bitmap, so `bitmap` must then be 0.
    fn sc_set_entry(chain: &mut ScChain, ci: u64, entry: u64, bitmap: u64) {
        if !chain.extended_l2 {
            assert_eq!(bitmap, 0, "a classic L2 entry has no bitmap");
            let at = SC_L2_OFF as usize + ci as usize * 8;
            chain.qcow2[at..at + 8].copy_from_slice(&entry.to_be_bytes());
            return;
        }
        let at = SC_L2_OFF as usize + ci as usize * 16;
        chain.qcow2[at..at + 8].copy_from_slice(&entry.to_be_bytes());
        chain.qcow2[at + 8..at + 16].copy_from_slice(&bitmap.to_be_bytes());
    }

    /// Read virtual cluster `ci` of a data-file chain through both arms,
    /// whole and as a window inside it, and check every read is refused
    /// by name: once, with the data-file marker, the cluster's guest
    /// offset and the rule's status (#803).
    fn sc_assert_data_file_refused(chain: &ScChain, ci: u64, status: u32, label: &str) {
        for (arm, ssz) in SC_ARMS {
            for (off, len) in [(0, SC_CLUSTER), (SC_CLUSTER / 2 + 512, 1024)] {
                let virt_off = ci * SC_CLUSTER + off;
                let (ok, _, err) = sc_read(chain, SC_DATA_DEV, ssz, virt_off, len);
                let what = std::format!("{label} ({arm} arm, {len} at {virt_off})");
                assert!(!ok, "{what}: qemu fails this read with EIO, so must instar");
                assert_eq!(err.calls, 1, "{what}: the refusal is raised exactly once");
                assert_eq!(
                    err.op,
                    shared::DataFileEntryRefusal::OPERATION,
                    "{what}: the read must fail by raising the data-file refusal"
                );
                assert_eq!(
                    err.sector,
                    ci * SC_CLUSTER,
                    "{what}: the refusal names the cluster's guest offset"
                );
                assert_eq!(err.status, status, "{what}: the refusal names the rule");
            }
        }
    }

    #[test]
    fn sc_data_file_compressed_entry_is_refused_by_name() {
        // A data-file image has no compressed clusters. qemu fails the
        // read (block/qcow2-cluster.c:668-675 at v10.0.0); instar used to
        // inflate it from the image, and failed only because the bytes
        // there were not a deflate stream (#803).
        for extended_l2 in [false, true] {
            for backing in [false, true] {
                let mut chain = sc_chain(extended_l2, true, backing);
                sc_set_entry(&mut chain, 1, OFLAG_COMPRESSED | SC_HOST_A, 0);
                sc_assert_data_file_refused(
                    &chain,
                    1,
                    shared::DataFileEntryRefusal::STATUS_COMPRESSED,
                    &std::format!("compressed, extended {extended_l2}, backing {backing}"),
                );
            }
        }
    }

    #[test]
    fn sc_data_file_host_offset_that_is_not_the_guest_offset_is_refused() {
        // qemu maps a data file one to one and fails a read whose entry
        // names any other host cluster (block/qcow2-cluster.c:696-704 at
        // v10.0.0). instar used to read the data file at the entry's
        // offset and return those bytes under success (#803). Every type
        // that names a host cluster is refused, through the Standard arm,
        // the mixed arm's narrow and wide paths, and the zero and
        // unallocated verdicts, which qemu checks before reading nothing.
        let moved = OFLAG_COPIED | SC_HOST_A;
        let classic: &[(u64, &str)] = &[
            (moved, "classic normal"),
            (moved | QCOW_OFLAG_ZERO, "classic zero-alloc"),
            (OFLAG_COPIED, "classic COPIED|0 at cluster 1"),
        ];
        let extended: &[(u64, u64, &str)] = &[
            (moved, 0x0000_0000_FFFF_FFFF, "extended normal"),
            (moved, (0xFF00 << 32) | 0xFF, "extended mixed"),
            (moved, 0xFFFF_FFFF << 32, "extended zero-alloc"),
            (moved, 0, "extended unallocated-alloc"),
            (OFLAG_COPIED, 0x3, "extended COPIED|0 at cluster 1"),
        ];
        let status = shared::DataFileEntryRefusal::STATUS_HOST_OFFSET_MISMATCH;
        for backing in [false, true] {
            for &(entry, label) in classic {
                let mut chain = sc_chain(false, true, backing);
                sc_set_entry(&mut chain, 1, entry, 0);
                sc_assert_data_file_refused(&chain, 1, status, label);
            }
            for &(entry, bitmap, label) in extended {
                let mut chain = sc_chain(true, true, backing);
                sc_set_entry(&mut chain, 1, entry, bitmap);
                sc_assert_data_file_refused(&chain, 1, status, label);
            }
        }
        // The same entries are not refused without a data file: the
        // host offset is then into the image, wherever it is.
        let mut chain = sc_chain(true, false, true);
        sc_set_entry(&mut chain, 1, moved, 0x0000_0000_FFFF_FFFF);
        sc_assert_provenance(
            &chain,
            0,
            SC_CLUSTER,
            SC_CLUSTER,
            &[(Child(SC_HOST_A), 32)],
            "moved host, no data file",
        );
    }

    #[test]
    fn sc_data_file_invalid_entry_is_refused_as_invalid_first() {
        // An entry that is both invalid and not at its guest offset gets
        // qemu's invalid-entry refusal: get_host_offset breaks out for
        // QCOW2_SUBCLUSTER_INVALID before the offset rule
        // (block/qcow2-cluster.c:666-667).
        let mut chain = sc_chain(true, true, true);
        sc_set_entry(
            &mut chain,
            1,
            OFLAG_COPIED | SC_HOST_A,
            (1 << 35) | 0x0000_0000_FFFF_FFFF,
        );
        sc_assert_refused(&chain, SC_DATA_DEV, SC_CLUSTER, "moved alloc-zero overlap");
    }

    #[test]
    fn sc_issue_792_unallocated_cluster_in_a_data_file_image_reads_the_backing_file() {
        // #792: the host puts a data-file image's data device in the
        // slot after the image, so the next device the reader tried for
        // a cluster the image leaves unallocated was the data file, read
        // at the virtual offset as though it were a raw backing file.
        // qemu reads the backing file. Classic L2: cluster 2 has no
        // entry.
        let chain = sc_chain(false, true, true);
        assert!(matches!(
            sc_lookup(&chain, SC_NARROW_SSZ, 2),
            Some(ClusterLookup::Unallocated)
        ));
        sc_assert_provenance(
            &chain,
            SC_DATA_DEV,
            2 * SC_CLUSTER,
            SC_CLUSTER,
            &[(Backing, 32)],
            "#792, classic",
        );
        // Extended L2: every subcluster unallocated, with and without a
        // host cluster, is a whole-cluster Unallocated verdict, and the
        // same `continue` to the next device.
        for (entry, label) in [
            (0, "#792, extended, no host cluster"),
            (OFLAG_COPIED | SC_CLUSTER, "#792, extended, host cluster"),
        ] {
            let mut chain = sc_chain(true, true, true);
            sc_set_entry(&mut chain, 1, entry, 0);
            assert!(
                matches!(
                    sc_lookup(&chain, SC_NARROW_SSZ, 1),
                    Some(ClusterLookup::Unallocated)
                ),
                "{label}"
            );
            sc_assert_provenance(
                &chain,
                SC_DATA_DEV,
                SC_CLUSTER,
                SC_CLUSTER,
                &[(Backing, 32)],
                label,
            );
        }
    }

    #[test]
    fn sc_issue_792_unallocated_cluster_without_a_backing_file_reads_zeros() {
        // #792's second case: with no backing file the data device was
        // the last device in the chain, so a cluster qemu reads as zeros
        // came back as whatever the data file held at that offset, which
        // `data_file_raw=off` leaves unrelated to the guest's disk.
        let chain = sc_chain(false, true, false);
        sc_assert_provenance(
            &chain,
            SC_DATA_DEV,
            2 * SC_CLUSTER,
            SC_CLUSTER,
            &[(Zero, 32)],
            "#792, classic, no backing",
        );
        for (entry, label) in [
            (0, "#792, extended, no host cluster, no backing"),
            (
                OFLAG_COPIED | SC_CLUSTER,
                "#792, extended, host cluster, no backing",
            ),
        ] {
            let mut chain = sc_chain(true, true, false);
            sc_set_entry(&mut chain, 1, entry, 0);
            sc_assert_provenance(
                &chain,
                SC_DATA_DEV,
                SC_CLUSTER,
                SC_CLUSTER,
                &[(Zero, 32)],
                label,
            );
        }
    }

    #[test]
    fn sc_issue_792_unallocated_subcluster_runs_descend_past_the_data_device() {
        // The reader's other way down the chain: a run of unallocated
        // subclusters in a mixed cluster re-enters the reader at the next
        // device, which is the data device too. With a backing file the
        // run must read it, and without one, zeros.
        for (backing, unalloc, label) in [(true, Backing, "backing"), (false, Zero, "no backing")] {
            let chain = sc_chain(true, true, backing);
            // #654's entry: subcluster 0 zero, the rest unallocated.
            sc_assert_provenance(
                &chain,
                SC_DATA_DEV,
                SC_CLUSTER,
                SC_CLUSTER,
                &[(Zero, 1), (unalloc, 31)],
                &std::format!("#654's entry in a data-file image, {label}"),
            );
            // A Normal run read from the data file, a zero run, and an
            // unallocated run, whole and as a window inside the last.
            let runs = [(Data(0), 8), (Zero, 8), (unalloc, 16)];
            sc_assert_provenance(
                &chain,
                SC_DATA_DEV,
                0,
                SC_CLUSTER,
                &runs,
                &std::format!("N Za Ua in a data-file image, {label}"),
            );
            sc_assert_provenance(
                &chain,
                SC_DATA_DEV,
                8192 + 100,
                3000,
                &runs,
                &std::format!("a window in the unallocated run, {label}"),
            );
        }
    }

    #[test]
    fn extended_l2_alloc_bit_at_host_zero_is_invalid() {
        // #650's entry: qemu classifies an unallocated entry with any
        // alloc bit as QCOW2_SUBCLUSTER_INVALID (block/qcow2.h:771-772 at
        // v10.0.0), so the lookup must say Invalid rather than hand the
        // reader a StandardSubclusters bitmap to zero-fill.
        let chain = sc_chain(true, false, false);
        assert!(
            matches!(
                sc_lookup(&chain, SC_WIDE_SSZ, 6),
                Some(ClusterLookup::Invalid)
            ),
            "an all-zero extended-L2 entry with an alloc bit set and no data file \
             must resolve to Invalid"
        );
    }

    #[test]
    fn extended_l2_wide_path_refuses_an_alloc_bit_at_host_zero() {
        // #650 was the wide path leaving the caller's buffer untouched
        // under a `true` return for this entry; its fix zero-filled the
        // subcluster; qemu fails the read with EIO (#653), and so does
        // instar, by name. Both arms are exercised by sc_assert_refused.
        let chain = sc_chain(true, false, false);
        sc_assert_refused(&chain, 0, 6 * SC_CLUSTER, "#650");
    }
    // ====================================================================
    // VDI chain-reader arm (read_chain_virtual_cluster ImageFormat::Vdi)
    // ====================================================================
    //
    // These exercise the guest-side arm added for VDI input: hole /
    // discarded blocks read as zeros, allocated blocks map through the
    // non-identity block map (offset_data 1024 forces the unaligned
    // read path), and reads at or past the device capacity zero-fill
    // rather than error (qemu's no-EOF-validation semantics), including
    // a straddle that zero-fills only the truncated tail.
    //
    // The mock serves a synthetic VDI image from a heap buffer via a
    // raw pointer + capacity in a `static mut`, guarded by a lock that
    // serializes these tests (the `read_input_sector` callback is an
    // `extern "C" fn` and can only close over `'static` state — same
    // pattern as `READ_TEST_*` above).

    #[cfg(feature = "vdi-input")]
    static VDI_MOCK_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    #[cfg(feature = "vdi-input")]
    static mut VDI_MOCK_PTR: *const u8 = core::ptr::null();
    #[cfg(feature = "vdi-input")]
    static mut VDI_MOCK_CAP_SECTORS: u64 = 0;

    /// Guest sector size for the VDI arm tests. 4096 is NOT a divisor of
    /// offset_data (1024), so an allocated read takes the unaligned path.
    #[cfg(feature = "vdi-input")]
    const VDI_TEST_SSZ: usize = 4096;

    /// Deterministic device byte at absolute offset `o`; period 251 so a
    /// misaligned copy cannot accidentally match.
    #[cfg(feature = "vdi-input")]
    fn vdi_pattern_byte(o: u64) -> u8 {
        (o % 251) as u8
    }

    /// Mock `read_input_sector`: copies `sector_size` bytes from the mock
    /// image. Returns false for any sector at/beyond the configured
    /// capacity, so a read the arm fails to clamp would surface as an
    /// error rather than fabricated bytes.
    #[cfg(feature = "vdi-input")]
    unsafe extern "C" fn vdi_mock_read_sector(
        _device_idx: u32,
        sector: u64,
        out_buf: *mut u8,
        sector_size: usize,
    ) -> bool {
        if sector >= VDI_MOCK_CAP_SECTORS {
            return false;
        }
        let start = match (sector as usize).checked_mul(sector_size) {
            Some(s) => s,
            None => return false,
        };
        core::ptr::copy_nonoverlapping(VDI_MOCK_PTR.add(start), out_buf, sector_size);
        true
    }

    #[cfg(feature = "vdi-input")]
    unsafe extern "C" fn vdi_mock_capacity(_device_idx: u32) -> u64 {
        VDI_MOCK_CAP_SECTORS
    }

    #[cfg(feature = "vdi-input")]
    fn vdi_call_table() -> shared::CallTable {
        shared::CallTable {
            read_input_sector: vdi_mock_read_sector,
            get_input_capacity: vdi_mock_capacity,
            ..stub_call_table()
        }
    }

    /// Build a minimal valid 512-byte VDI header (all UUIDs zero).
    #[cfg(feature = "vdi-input")]
    fn build_vdi_header(
        offset_bmap: u32,
        offset_data: u32,
        disk_size: u64,
        blocks_in_image: u32,
    ) -> [u8; 512] {
        use shared::{write_le_u32, write_le_u64};
        let mut buf = [0u8; 512];
        write_le_u32(&mut buf, vdi::SIGNATURE_OFFSET, vdi::VDI_SIGNATURE);
        write_le_u32(&mut buf, vdi::VERSION_OFFSET, vdi::VDI_VERSION_1_1);
        write_le_u32(&mut buf, vdi::IMAGE_TYPE_OFFSET, 1);
        write_le_u32(&mut buf, vdi::OFFSET_BMAP_OFFSET, offset_bmap);
        write_le_u32(&mut buf, vdi::OFFSET_DATA_OFFSET, offset_data);
        write_le_u32(&mut buf, vdi::SECTOR_SIZE_OFFSET, vdi::VDI_SECTOR_SIZE);
        write_le_u64(&mut buf, vdi::DISK_SIZE_OFFSET, disk_size);
        write_le_u32(&mut buf, vdi::BLOCK_SIZE_OFFSET, vdi::VDI_BLOCK_SIZE);
        write_le_u32(&mut buf, vdi::BLOCKS_IN_IMAGE_OFFSET, blocks_in_image);
        buf
    }

    /// Install a synthetic VDI image (pattern everywhere, then the header
    /// at 0 and the LE u32 block map at `offset_bmap`), init a
    /// [`vdi::VdiState`], and read one chunk through
    /// [`read_chain_virtual_cluster`] as a single-device chain. Returns
    /// the produced bytes.
    #[cfg(feature = "vdi-input")]
    fn run_vdi_chain_read(
        header: &[u8; 512],
        offset_bmap: usize,
        bmap: &[u32],
        cap_sectors: u64,
        virtual_offset: u64,
        chunk_size: u64,
    ) -> std::vec::Vec<u8> {
        let _guard = VDI_MOCK_LOCK.lock().unwrap();

        let len = cap_sectors as usize * VDI_TEST_SSZ;
        let mut image = std::vec![0u8; len];
        for (i, b) in image.iter_mut().enumerate() {
            *b = vdi_pattern_byte(i as u64);
        }
        image[..512].copy_from_slice(header);
        for (i, &entry) in bmap.iter().enumerate() {
            let off = offset_bmap + i * 4;
            image[off..off + 4].copy_from_slice(&entry.to_le_bytes());
        }

        unsafe {
            VDI_MOCK_PTR = image.as_ptr();
            VDI_MOCK_CAP_SECTORS = cap_sectors;
        }
        let call_table = vdi_call_table();

        let mut bmap_cache = std::vec![0u8; MAX_SECTOR_SIZE];
        let mut data_cache = std::vec![0u8; MAX_SECTOR_SIZE];
        let mut bytes_read = 0u64;
        let state = unsafe {
            vdi::VdiState::init(
                &call_table,
                0,
                VDI_TEST_SSZ,
                cap_sectors,
                bmap_cache.as_mut_ptr(),
                data_cache.as_mut_ptr(),
                &mut bytes_read,
            )
        }
        .expect("VdiState::init should succeed for a valid header");

        let mut chain_states = ChainStates::default();
        chain_states.vdi_states[0] = Some(state);

        let mut chain_config = ChainConfig::single_chain(1);
        chain_config.devices[0].format = ImageFormat::Vdi as u32;
        chain_config.devices[0].cluster_size = VDI_TEST_SSZ as u32;
        chain_config.devices[0].data_device_idx = 0;

        let mut compressed_buf = std::vec![0u8; MAX_SECTOR_SIZE];
        let mut staging_buf = std::vec![0u8; MAX_SECTOR_SIZE];
        let mut staging_cluster_offset = u64::MAX;

        let mut out = std::vec![0xAAu8; chunk_size as usize];
        let ok = unsafe {
            read_chain_virtual_cluster(
                &call_table,
                0,
                1,
                virtual_offset,
                out.as_mut_ptr(),
                chunk_size,
                VDI_TEST_SSZ,
                &chain_config,
                &mut chain_states,
                compressed_buf.as_mut_ptr(),
                staging_buf.as_mut_ptr(),
                &mut staging_cluster_offset,
                None,
                None,
                0,
                &mut bytes_read,
            )
        };
        // Drop the dangling global before `image` is freed.
        unsafe {
            VDI_MOCK_PTR = core::ptr::null();
        }
        assert!(ok, "read_chain_virtual_cluster returned false");
        out
    }

    #[cfg(feature = "vdi-input")]
    #[test]
    fn vdi_arm_unallocated_block_reads_zeros() {
        // Dynamic bmap with holes: block 1 is allocated (entry 0), the
        // rest are unallocated. Reading the hole at block 0 yields zeros.
        let block = vdi::VDI_BLOCK_SIZE as u64;
        let header = build_vdi_header(512, 1024, 4 * block, 4);
        let bmap = [
            vdi::VDI_BLOCK_UNALLOCATED,
            0,
            vdi::VDI_BLOCK_UNALLOCATED,
            vdi::VDI_BLOCK_UNALLOCATED,
        ];
        let out = run_vdi_chain_read(&header, 512, &bmap, 2, 0, VDI_TEST_SSZ as u64);
        assert!(
            out.iter().all(|&b| b == 0),
            "unallocated VDI block must read as zeros, got {:02x?}",
            &out[..16]
        );
    }

    #[cfg(feature = "vdi-input")]
    #[test]
    fn vdi_arm_discarded_block_reads_zeros() {
        // A discarded sentinel (0xfffffffe) reads as zeros, exactly like
        // an unallocated block.
        let block = vdi::VDI_BLOCK_SIZE as u64;
        let header = build_vdi_header(512, 1024, 4 * block, 4);
        let bmap = [
            vdi::VDI_BLOCK_DISCARDED,
            vdi::VDI_BLOCK_UNALLOCATED,
            vdi::VDI_BLOCK_UNALLOCATED,
            vdi::VDI_BLOCK_UNALLOCATED,
        ];
        let out = run_vdi_chain_read(&header, 512, &bmap, 2, 0, VDI_TEST_SSZ as u64);
        assert!(
            out.iter().all(|&b| b == 0),
            "discarded VDI block must read as zeros, got {:02x?}",
            &out[..16]
        );
    }

    #[cfg(feature = "vdi-input")]
    #[test]
    fn vdi_arm_allocated_nonidentity_unaligned_reads_data() {
        // Non-identity block map: block index 1 maps to allocation entry
        // 0 (host = offset_data + 0 = 1024). offset_data 1024 is not
        // aligned to the 4096-byte guest sector, so the unaligned read
        // path is exercised. The returned bytes must equal the device
        // pattern at host offset 1024.
        let block = vdi::VDI_BLOCK_SIZE as u64;
        let header = build_vdi_header(512, 1024, 4 * block, 4);
        let bmap = [
            vdi::VDI_BLOCK_UNALLOCATED,
            0,
            vdi::VDI_BLOCK_DISCARDED,
            vdi::VDI_BLOCK_UNALLOCATED,
        ];
        let chunk = VDI_TEST_SSZ as u64;
        // block 1: virtual offset 1 MiB, intra-block offset 0.
        let out = run_vdi_chain_read(&header, 512, &bmap, 2, block, chunk);
        let expected: std::vec::Vec<u8> = (0..chunk).map(|i| vdi_pattern_byte(1024 + i)).collect();
        assert_eq!(
            out, expected,
            "allocated VDI block must return device data via the unaligned path"
        );
    }

    #[cfg(feature = "vdi-input")]
    #[test]
    fn vdi_arm_allocated_past_capacity_zero_fills() {
        // An allocated entry whose host offset lands far past the device
        // capacity must zero-fill the whole block, not error — qemu never
        // validates VDI file length.
        let block = vdi::VDI_BLOCK_SIZE as u64;
        let header = build_vdi_header(512, 1024, 4 * block, 4);
        // entry 100 → host = 1024 + 100 MiB, far past the 2-sector cap.
        let bmap = [
            100,
            vdi::VDI_BLOCK_UNALLOCATED,
            vdi::VDI_BLOCK_UNALLOCATED,
            vdi::VDI_BLOCK_UNALLOCATED,
        ];
        let out = run_vdi_chain_read(&header, 512, &bmap, 2, 0, VDI_TEST_SSZ as u64);
        assert!(
            out.iter().all(|&b| b == 0),
            "past-capacity VDI block must zero-fill, got {:02x?}",
            &out[..16]
        );
    }

    #[cfg(feature = "vdi-input")]
    #[test]
    fn vdi_arm_allocated_straddle_zero_fills_tail() {
        // An allocated block that starts in-file but whose read runs off
        // the end of the device: the in-capacity prefix returns device
        // data, and only the truncated tail zero-fills.
        let block = vdi::VDI_BLOCK_SIZE as u64;
        let header = build_vdi_header(512, 1024, 4 * block, 4);
        let bmap = [
            0,
            vdi::VDI_BLOCK_UNALLOCATED,
            vdi::VDI_BLOCK_UNALLOCATED,
            vdi::VDI_BLOCK_UNALLOCATED,
        ];
        // Capacity 2 sectors = 8192 bytes. Block 0 → host 1024; a 8192-byte
        // read runs to 9216, past the 8192-byte end. Prefix length is
        // 8192 - 1024 = 7168 device bytes; the remaining 1024 bytes zero.
        let cap_sectors = 2u64;
        let chunk = 2 * VDI_TEST_SSZ as u64; // 8192
        let out = run_vdi_chain_read(&header, 512, &bmap, cap_sectors, 0, chunk);
        let cap_bytes = cap_sectors * VDI_TEST_SSZ as u64;
        let prefix = (cap_bytes - 1024) as usize; // 7168
        let expected: std::vec::Vec<u8> = (0..chunk)
            .map(|i| {
                if (i as usize) < prefix {
                    vdi_pattern_byte(1024 + i)
                } else {
                    0
                }
            })
            .collect();
        assert_eq!(
            out, expected,
            "straddling VDI read must return the in-file prefix and zero the truncated tail"
        );
    }

    /// Install `image` as a single-device VDI chain and run
    /// [`init_chain_states`]. Returns `(init_ok, state_is_none)` so a caller
    /// can assert the clean-failure contract. Mirrors the init path in
    /// `q1_arm_encrypted_init_fails_cleanly`.
    #[cfg(feature = "vdi-input")]
    fn run_vdi_init(image: &[u8], cap_sectors: u64) -> (bool, bool) {
        let _guard = VDI_MOCK_LOCK.lock().unwrap();
        unsafe {
            VDI_MOCK_PTR = image.as_ptr();
            VDI_MOCK_CAP_SECTORS = cap_sectors;
        }
        let call_table = vdi_call_table();

        let mut chain_states = ChainStates::default();
        let mut chain_config = ChainConfig::single_chain(1);
        chain_config.devices[0].format = ImageFormat::Vdi as u32;

        let mut cache = std::vec![0u8; 2 * MAX_SECTOR_SIZE];
        let dynamic_bufs_start = cache.as_mut_ptr() as usize;
        let mut bytes_read = 0u64;
        let ok = unsafe {
            init_chain_states(
                &call_table,
                &chain_config,
                &mut chain_states,
                1,
                VDI_TEST_SSZ,
                dynamic_bufs_start,
                0,
                0,
                &mut bytes_read,
            )
        };
        let state_none = chain_states.vdi_states[0].is_none();
        unsafe {
            VDI_MOCK_PTR = core::ptr::null();
        }
        let _ = &cache;
        (ok, state_none)
    }

    // (f) A malformed backing VDI (corrupt signature) is refused by
    // VdiState::init, so the chain arm records no state and init fails
    // cleanly — mirroring q1_arm_encrypted_init_fails_cleanly and
    // dmg_arm_empty_table_refusal_propagates.
    #[cfg(feature = "vdi-input")]
    #[test]
    fn vdi_arm_malformed_backing_init_fails_cleanly() {
        let mut header = build_vdi_header(512, 1024, 4 * vdi::VDI_BLOCK_SIZE as u64, 4);
        header[vdi::SIGNATURE_OFFSET] ^= 0xff; // break the VDI signature
        let cap_sectors = 2u64;
        let mut image = std::vec![0u8; cap_sectors as usize * VDI_TEST_SSZ];
        image[..512].copy_from_slice(&header);
        let (ok, state_none) = run_vdi_init(&image, cap_sectors);
        assert!(!ok, "malformed VDI backing must fail chain init");
        assert!(
            state_none,
            "no state should be recorded for the refused VDI device"
        );
    }

    // (g) Backing-format-mismatch pin: a chain device declared VDI whose
    // backing bytes are actually a QCOW2 image — the state a mislabelled
    // overlay EXT_BACKING_FORMAT="vdi" would produce. The guest arm takes the
    // device format from the host-populated ChainConfig (not from the overlay
    // extension: shared::BackingFormat has no VDI variant and parses "vdi" as
    // Unknown), so VdiState::init runs on the QCOW2 bytes, finds no VDI
    // signature, and refuses. Behaviour pin from the pre-push audit: the
    // mismatch is a CLEAN init failure (no zero-fill, no fabricated data),
    // NOT a silent reinterpretation of the bytes.
    #[cfg(feature = "vdi-input")]
    #[test]
    fn vdi_arm_backing_format_mismatch_refuses_cleanly() {
        let mut backing = make_qcow2_header();
        backing[0..4].copy_from_slice(&QCOW2_MAGIC.to_be_bytes());
        // The QCOW2 bytes must not alias the VDI signature at offset 0x40.
        let sig = u32::from_le_bytes([
            backing[vdi::SIGNATURE_OFFSET],
            backing[vdi::SIGNATURE_OFFSET + 1],
            backing[vdi::SIGNATURE_OFFSET + 2],
            backing[vdi::SIGNATURE_OFFSET + 3],
        ]);
        assert_ne!(
            sig,
            vdi::VDI_SIGNATURE,
            "qcow2 backing bytes must not accidentally carry the VDI signature"
        );
        let cap_sectors = 2u64;
        let mut image = std::vec![0u8; cap_sectors as usize * VDI_TEST_SSZ];
        image[..512].copy_from_slice(&backing);
        let (ok, state_none) = run_vdi_init(&image, cap_sectors);
        assert!(
            !ok,
            "a VDI-declared / QCOW2-actual backing must fail chain init"
        );
        assert!(
            state_none,
            "no VDI state should be recorded for the mismatched backing"
        );
    }

    // ====================================================================
    // Parallels chain-reader arm (read_chain_virtual_cluster
    // ImageFormat::Parallels)
    // ====================================================================
    //
    // These exercise the guest-side arm added for Parallels input. Unlike
    // the VDI/VHD arms, this arm walks the chunk one parallels cluster at a
    // time: adjacent clusters are non-contiguous on the host and, while
    // `convert`/`dd` clamp a chunk to the top device's cluster boundary,
    // `compare` uses the LARGER of the two chains' cluster sizes (capped at
    // MAX_SECTOR_SIZE) and `bench`/`rebase` use their qcow2 cluster size, so
    // a 65536-byte chunk can span sixteen 4 KiB parallels clusters. The
    // `..._small_cluster_multi_cluster_span` test is that chunk-boundary
    // pin (ChainDeviceInfo.cluster_size = 4096). Both magics are driven
    // through the arm to prove the per-magic off_multiplier decodes to
    // identical bytes; holes read as zeros; past-capacity and straddling
    // reads zero-fill without error (qemu's no-file-length-validation
    // semantics).
    //
    // Same `'static`-mock pattern as the VDI arm tests above.

    #[cfg(feature = "parallels-input")]
    static PLS_MOCK_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    #[cfg(feature = "parallels-input")]
    static mut PLS_MOCK_PTR: *const u8 = core::ptr::null();
    #[cfg(feature = "parallels-input")]
    static mut PLS_MOCK_CAP_SECTORS: u64 = 0;
    #[cfg(feature = "parallels-input")]
    static mut PLS_MOCK_SSZ: usize = 512;

    /// Deterministic device byte at absolute offset `o`; period 251 so a
    /// misaligned copy cannot accidentally match.
    #[cfg(feature = "parallels-input")]
    fn pls_pattern_byte(o: u64) -> u8 {
        (o % 251) as u8
    }

    /// Mock `read_input_sector`: copies `sector_size` bytes from the mock
    /// image. Returns false for any sector at/beyond the configured
    /// capacity, so a read the arm fails to clamp surfaces as an error
    /// rather than fabricated bytes.
    #[cfg(feature = "parallels-input")]
    unsafe extern "C" fn pls_mock_read_sector(
        _device_idx: u32,
        sector: u64,
        out_buf: *mut u8,
        sector_size: usize,
    ) -> bool {
        if sector >= PLS_MOCK_CAP_SECTORS {
            return false;
        }
        let start = match (sector as usize).checked_mul(sector_size) {
            Some(s) => s,
            None => return false,
        };
        core::ptr::copy_nonoverlapping(PLS_MOCK_PTR.add(start), out_buf, sector_size);
        true
    }

    #[cfg(feature = "parallels-input")]
    unsafe extern "C" fn pls_mock_capacity(_device_idx: u32) -> u64 {
        PLS_MOCK_CAP_SECTORS
    }

    #[cfg(feature = "parallels-input")]
    unsafe extern "C" fn pls_mock_ssz(_device_idx: u32) -> usize {
        PLS_MOCK_SSZ
    }

    #[cfg(feature = "parallels-input")]
    fn pls_call_table() -> shared::CallTable {
        shared::CallTable {
            read_input_sector: pls_mock_read_sector,
            get_input_capacity: pls_mock_capacity,
            get_input_sector_size: pls_mock_ssz,
            ..stub_call_table()
        }
    }

    /// Build a minimal valid Parallels header (64 bytes) inside a 512-byte
    /// sector: only the fields the reader consumes are set.
    #[cfg(feature = "parallels-input")]
    fn build_pls_header(
        magic: [u8; 16],
        tracks: u32,
        bat_entries: u32,
        nb_sectors: u64,
    ) -> [u8; 512] {
        use shared::{write_le_u32, write_le_u64};
        let mut buf = [0u8; 512];
        buf[..16].copy_from_slice(&magic);
        write_le_u32(
            &mut buf,
            parallels::VERSION_OFFSET,
            shared::format_detection::PARALLELS_VERSION,
        );
        write_le_u32(&mut buf, parallels::TRACKS_OFFSET, tracks);
        write_le_u32(&mut buf, parallels::BAT_ENTRIES_OFFSET, bat_entries);
        write_le_u64(&mut buf, parallels::NB_SECTORS_OFFSET, nb_sectors);
        buf
    }

    /// Install a synthetic Parallels image (pattern everywhere, then the
    /// header at 0 and the LE u32 BAT at [`parallels::HEADER_SIZE`]), init a
    /// [`parallels::ParallelsState`], and read one chunk through
    /// [`read_chain_virtual_cluster`] as a single-device chain. The chain's
    /// `ChainDeviceInfo.cluster_size` is set to `info_cluster_size` (pass 0
    /// to model the pre-info-plumbing state — the arm must still be correct,
    /// since its cluster boundary comes from the header-derived
    /// `state.cluster_size`, not from the chunk). Returns the produced bytes.
    #[cfg(feature = "parallels-input")]
    fn run_pls_chain_read(
        header: &[u8; 512],
        bat: &[u32],
        cap_sectors: u64,
        sector_size: usize,
        info_cluster_size: u32,
        virtual_offset: u64,
        chunk_size: u64,
    ) -> std::vec::Vec<u8> {
        let _guard = PLS_MOCK_LOCK.lock().unwrap();

        let len = cap_sectors as usize * sector_size;
        let mut image = std::vec![0u8; len];
        for (i, b) in image.iter_mut().enumerate() {
            *b = pls_pattern_byte(i as u64);
        }
        image[..512].copy_from_slice(header);
        for (i, &entry) in bat.iter().enumerate() {
            let off = parallels::HEADER_SIZE + i * 4;
            image[off..off + 4].copy_from_slice(&entry.to_le_bytes());
        }

        unsafe {
            PLS_MOCK_PTR = image.as_ptr();
            PLS_MOCK_CAP_SECTORS = cap_sectors;
            PLS_MOCK_SSZ = sector_size;
        }
        let call_table = pls_call_table();

        let mut bat_cache = std::vec![0u8; MAX_SECTOR_SIZE];
        let mut data_cache = std::vec![0u8; MAX_SECTOR_SIZE];
        let mut bytes_read = 0u64;
        let state = unsafe {
            parallels::ParallelsState::init(
                &call_table,
                0,
                sector_size,
                cap_sectors,
                bat_cache.as_mut_ptr(),
                data_cache.as_mut_ptr(),
                &mut bytes_read,
            )
        }
        .expect("ParallelsState::init should succeed for a valid header");

        let mut chain_states = ChainStates::default();
        chain_states.parallels_states[0] = Some(state);

        let mut chain_config = ChainConfig::single_chain(1);
        chain_config.devices[0].format = ImageFormat::Parallels as u32;
        chain_config.devices[0].cluster_size = info_cluster_size;
        chain_config.devices[0].data_device_idx = 0;

        let mut compressed_buf = std::vec![0u8; MAX_SECTOR_SIZE];
        let mut staging_buf = std::vec![0u8; MAX_SECTOR_SIZE];
        let mut staging_cluster_offset = u64::MAX;

        let mut out = std::vec![0xAAu8; chunk_size as usize];
        let ok = unsafe {
            read_chain_virtual_cluster(
                &call_table,
                0,
                1,
                virtual_offset,
                out.as_mut_ptr(),
                chunk_size,
                sector_size,
                &chain_config,
                &mut chain_states,
                compressed_buf.as_mut_ptr(),
                staging_buf.as_mut_ptr(),
                &mut staging_cluster_offset,
                None,
                None,
                0,
                &mut bytes_read,
            )
        };
        // Drop the dangling global before `image` is freed.
        unsafe {
            PLS_MOCK_PTR = core::ptr::null();
        }
        assert!(ok, "read_chain_virtual_cluster returned false");
        out
    }

    #[cfg(feature = "parallels-input")]
    #[test]
    fn pls_arm_hole_reads_zeros() {
        // BAT value 0 → unallocated cluster; a parallels image has no lower
        // device, so the arm zero-fills in place.
        let header = build_pls_header(shared::format_detection::PARALLELS_MAGIC_V2, 128, 4, 4096);
        let out = run_pls_chain_read(&header, &[0, 0, 0, 0], 2, 4096, 65536, 0, 4096);
        assert!(
            out.iter().all(|&b| b == 0),
            "unallocated parallels cluster must read as zeros, got {:02x?}",
            &out[..16]
        );
    }

    #[cfg(feature = "parallels-input")]
    #[test]
    fn pls_arm_both_magics_identical_reads() {
        // The per-magic gotcha, through the arm: with tracks=128 the v1 BAT
        // `[0x80, 0x100]` (sector numbers, off_multiplier 1) and the ext BAT
        // `[1, 2]` (cluster indices, off_multiplier tracks) both decode
        // cluster 0 to host 0x10000. A full-cluster (65536) read must return
        // the identical device bytes under either magic.
        let expect: std::vec::Vec<u8> = (0..65536u64)
            .map(|i| pls_pattern_byte(0x10000 + i))
            .collect();

        let v1 = build_pls_header(shared::format_detection::PARALLELS_MAGIC_V1, 128, 2, 4096);
        let out_v1 = run_pls_chain_read(&v1, &[0x80, 0x100], 48, 4096, 65536, 0, 65536);
        assert_eq!(out_v1, expect, "v1 magic (sector-valued BAT)");

        let ext = build_pls_header(shared::format_detection::PARALLELS_MAGIC_V2, 128, 2, 4096);
        let out_ext = run_pls_chain_read(&ext, &[1, 2], 48, 4096, 65536, 0, 65536);
        assert_eq!(out_ext, expect, "ext magic (cluster-valued BAT)");

        assert_eq!(out_v1, out_ext, "both magics must produce identical reads");
    }

    #[cfg(feature = "parallels-input")]
    #[test]
    fn pls_arm_non_contiguous_bat_multi_cluster_chunk() {
        // ext magic, tracks=128: BAT [0, 2, 0, 1] — a hole, a non-identity
        // allocation (cluster 1 → entry 2 → host 0x20000), a second hole,
        // then cluster 3 → entry 1 → host 0x10000. A single 4-cluster chunk
        // (262144 bytes) crosses three cluster boundaries and must decode
        // each cluster independently.
        let header = build_pls_header(shared::format_detection::PARALLELS_MAGIC_V2, 128, 4, 16384);
        let out = run_pls_chain_read(&header, &[0, 2, 0, 1], 48, 4096, 65536, 0, 4 * 65536);
        let cl = 65536usize;
        assert!(out[..cl].iter().all(|&b| b == 0), "cluster 0 hole");
        let want1: std::vec::Vec<u8> = (0..cl as u64)
            .map(|i| pls_pattern_byte(0x20000 + i))
            .collect();
        assert_eq!(out[cl..2 * cl], want1[..], "cluster 1 → host 0x20000");
        assert!(
            out[2 * cl..3 * cl].iter().all(|&b| b == 0),
            "cluster 2 hole"
        );
        let want3: std::vec::Vec<u8> = (0..cl as u64)
            .map(|i| pls_pattern_byte(0x10000 + i))
            .collect();
        assert_eq!(out[3 * cl..4 * cl], want3[..], "cluster 3 → host 0x10000");
    }

    #[cfg(feature = "parallels-input")]
    #[test]
    fn pls_arm_unaligned_data_offset() {
        // Parallels data offsets are 512-aligned but not necessarily aligned
        // to the guest's virtio sector. v1 magic (off_multiplier 1), a BAT
        // value of 3 → host = 3 * 512 = 1536, which is not a multiple of the
        // 4096-byte guest sector, so the arm takes the unaligned read path.
        let header = build_pls_header(shared::format_detection::PARALLELS_MAGIC_V1, 8, 1, 8);
        let out = run_pls_chain_read(&header, &[3], 2, 4096, 4096, 0, 4096);
        let want: std::vec::Vec<u8> = (0..4096u64).map(|i| pls_pattern_byte(1536 + i)).collect();
        assert_eq!(
            out, want,
            "unaligned parallels data offset must read device data via the unaligned path"
        );
    }

    #[cfg(feature = "parallels-input")]
    #[test]
    fn pls_arm_allocated_past_capacity_zero_fills() {
        // ext magic, BAT entry 100 → host = 100 * 128 * 512 = 0x640000, far
        // past the 2-sector capacity. qemu never validates parallels file
        // length, so the whole cluster zero-fills rather than erroring.
        let header = build_pls_header(shared::format_detection::PARALLELS_MAGIC_V2, 128, 4, 4096);
        let out = run_pls_chain_read(&header, &[100, 0, 0, 0], 2, 4096, 65536, 0, 4096);
        assert!(
            out.iter().all(|&b| b == 0),
            "past-capacity parallels cluster must zero-fill, got {:02x?}",
            &out[..16]
        );
    }

    #[cfg(feature = "parallels-input")]
    #[test]
    fn pls_arm_allocated_straddle_zero_fills_tail() {
        // An allocated cluster that starts in-file but whose read runs off
        // the device end: the in-capacity prefix returns device data and
        // only the truncated tail zero-fills. sector_size 512 lets the
        // capacity land mid-cluster. ext magic, tracks=8 (4 KiB cluster),
        // BAT [1] → host = 1 * 8 * 512 = 4096. Capacity 13 sectors = 6656
        // bytes: a 4096-byte cluster read from 4096 has 2560 in-file bytes
        // then 1536 zero.
        let header = build_pls_header(shared::format_detection::PARALLELS_MAGIC_V2, 8, 1, 16);
        let out = run_pls_chain_read(&header, &[1], 13, 512, 4096, 0, 4096);
        let prefix = 2560usize; // 6656 - 4096
        let want: std::vec::Vec<u8> = (0..4096u64)
            .map(|i| {
                if (i as usize) < prefix {
                    pls_pattern_byte(4096 + i)
                } else {
                    0
                }
            })
            .collect();
        assert_eq!(
            out, want,
            "straddling parallels read must return the in-file prefix and zero the truncated tail"
        );
    }

    #[cfg(feature = "parallels-input")]
    #[test]
    fn pls_arm_small_cluster_multi_cluster_span() {
        // THE CHUNK-BOUNDARY PIN. tracks=8 → 4 KiB clusters, and a 65536-byte
        // chunk (as `compare`/`bench`/`rebase` can hand the arm) spans
        // sixteen of them. ChainDeviceInfo.cluster_size is 4096, but the arm
        // relies on the header-derived cluster size to walk cluster-by-cluster
        // through the scattered ext BAT. Every cluster — hole or allocated —
        // must decode independently.
        let header = build_pls_header(shared::format_detection::PARALLELS_MAGIC_V2, 8, 16, 128);
        // ext off_multiplier=tracks: entry e → host = e * 4096 (= sector e).
        let bat = [0u32, 5, 0, 3, 7, 0, 0, 2, 0, 9, 0, 0, 0, 0, 0, 11];
        let out = run_pls_chain_read(&header, &bat, 16, 4096, 4096, 0, 65536);
        let cl = 4096usize;
        for (i, &entry) in bat.iter().enumerate() {
            let region = &out[i * cl..(i + 1) * cl];
            if entry == 0 {
                assert!(
                    region.iter().all(|&b| b == 0),
                    "cluster {i} hole must be zero"
                );
            } else {
                let base = entry as u64 * 4096;
                let want: std::vec::Vec<u8> =
                    (0..cl as u64).map(|j| pls_pattern_byte(base + j)).collect();
                assert_eq!(region, &want[..], "cluster {i} → host {base:#x}");
            }
        }
    }

    #[cfg(feature = "parallels-input")]
    #[test]
    fn pls_arm_chunk_starting_at_cluster_boundary() {
        // A chunk that begins partway into the image at a cluster boundary
        // (as `compare` produces once virtual_offset advances) and spans a
        // hole→allocated boundary. tracks=8, ext BAT [0,1,0,3]; read the two
        // clusters 2 and 3 starting at virtual offset 8192: cluster 2 is a
        // hole, cluster 3 → entry 3 → host 0x3000.
        let header = build_pls_header(shared::format_detection::PARALLELS_MAGIC_V2, 8, 4, 32);
        let out = run_pls_chain_read(&header, &[0, 1, 0, 3], 4, 4096, 4096, 8192, 8192);
        let cl = 4096usize;
        assert!(out[..cl].iter().all(|&b| b == 0), "cluster 2 hole");
        let want: std::vec::Vec<u8> = (0..cl as u64)
            .map(|j| pls_pattern_byte(3 * 4096 + j))
            .collect();
        assert_eq!(out[cl..2 * cl], want[..], "cluster 3 → host 0x3000");
    }

    /// Install a Parallels `header` (+ optional BAT) as a single-device chain
    /// and run [`init_chain_states`]. Returns `(init_ok, state_is_none)`.
    #[cfg(feature = "parallels-input")]
    fn run_pls_init(header: &[u8; 512], cap_sectors: u64) -> (bool, bool) {
        let _guard = PLS_MOCK_LOCK.lock().unwrap();
        let sector_size = 4096usize;
        let mut image = std::vec![0u8; cap_sectors as usize * sector_size];
        image[..512].copy_from_slice(header);
        unsafe {
            PLS_MOCK_PTR = image.as_ptr();
            PLS_MOCK_CAP_SECTORS = cap_sectors;
            PLS_MOCK_SSZ = sector_size;
        }
        let call_table = pls_call_table();

        let mut chain_states = ChainStates::default();
        let mut chain_config = ChainConfig::single_chain(1);
        chain_config.devices[0].format = ImageFormat::Parallels as u32;

        let mut cache = std::vec![0u8; 2 * MAX_SECTOR_SIZE];
        let dynamic_bufs_start = cache.as_mut_ptr() as usize;
        let mut bytes_read = 0u64;
        let ok = unsafe {
            init_chain_states(
                &call_table,
                &chain_config,
                &mut chain_states,
                1,
                sector_size,
                dynamic_bufs_start,
                0,
                0,
                &mut bytes_read,
            )
        };
        let state_none = chain_states.parallels_states[0].is_none();
        unsafe {
            PLS_MOCK_PTR = core::ptr::null();
        }
        let _ = &cache;
        (ok, state_none)
    }

    // (i) A corrupt Parallels backing header (valid magic, but tracks == 0 —
    // an invalid geometry ParallelsHeader::parse refuses) is rejected by
    // ParallelsState::init, so the chain arm records no state and init fails
    // cleanly — the Parallels mirror of q1_arm_encrypted_init_fails_cleanly.
    #[cfg(feature = "parallels-input")]
    #[test]
    fn pls_arm_malformed_backing_init_fails_cleanly() {
        // tracks = 0 makes cluster_size 0; ParallelsHeader::parse refuses it.
        let header = build_pls_header(shared::format_detection::PARALLELS_MAGIC_V2, 0, 4, 4096);
        let (ok, state_none) = run_pls_init(&header, 2);
        assert!(!ok, "corrupt Parallels backing must fail chain init");
        assert!(
            state_none,
            "no state should be recorded for the refused Parallels device"
        );
    }

    // ====================================================================
    // QCOW1 chain-reader arm (feature = "qcow1-input")
    // ====================================================================
    //
    // These exercise the guest-side arm added for QCOW1 input. It combines
    // three precedents: the Parallels per-cluster walk (qcow1 clusters can be
    // 512 B, smaller than any chunk); the Qcow2 arm's BACKING FALL-THROUGH (an
    // unallocated cluster descends to the next chain device via recursion into
    // `read_chain_virtual_cluster` for its own sub-span — NOT zero-fill — with
    // zeros only at the bottom of the chain); and the Vdi/Parallels
    // capacity-clamped zero-fill for past-EOF/straddle. Unlike the
    // single-device vdi/pls mocks, the mock here dispatches on `device_idx` so
    // a multi-device chain (qcow1 overlay over a raw backing) can be modelled.

    #[cfg(feature = "qcow1-input")]
    const Q1_MAX_DEVS: usize = 3;
    #[cfg(feature = "qcow1-input")]
    static Q1_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    #[cfg(feature = "qcow1-input")]
    static mut Q1_IMAGES: [*const u8; Q1_MAX_DEVS] = [core::ptr::null(); Q1_MAX_DEVS];
    #[cfg(feature = "qcow1-input")]
    static mut Q1_LENS: [usize; Q1_MAX_DEVS] = [0; Q1_MAX_DEVS];
    #[cfg(feature = "qcow1-input")]
    static mut Q1_SSZ: usize = 512;

    /// Overlay device byte at absolute host offset `o`.
    #[cfg(feature = "qcow1-input")]
    fn q1_overlay_byte(o: u64) -> u8 {
        (o % 251) as u8
    }
    /// Backing device byte at virtual offset `o`; a distinct period and a +1
    /// bias so a wrong-device read cannot silently match the overlay pattern.
    #[cfg(feature = "qcow1-input")]
    fn q1_backing_byte(o: u64) -> u8 {
        ((o % 241) as u8).wrapping_add(1)
    }

    /// Per-device mock: fails any sector at/beyond the device length so a read
    /// the arm fails to clamp surfaces as an error, not fabricated bytes.
    #[cfg(feature = "qcow1-input")]
    unsafe extern "C" fn q1_read_sector(
        device_idx: u32,
        sector: u64,
        out_buf: *mut u8,
        sector_size: usize,
    ) -> bool {
        let d = device_idx as usize;
        if d >= Q1_MAX_DEVS {
            return false;
        }
        let imgs = core::ptr::addr_of!(Q1_IMAGES) as *const *const u8;
        let lens = core::ptr::addr_of!(Q1_LENS) as *const usize;
        let ptr = *imgs.add(d);
        let len = *lens.add(d);
        if ptr.is_null() {
            return false;
        }
        let start = match (sector as usize).checked_mul(sector_size) {
            Some(s) => s,
            None => return false,
        };
        if start + sector_size > len {
            return false;
        }
        core::ptr::copy_nonoverlapping(ptr.add(start), out_buf, sector_size);
        true
    }

    #[cfg(feature = "qcow1-input")]
    unsafe extern "C" fn q1_capacity(device_idx: u32) -> u64 {
        let d = device_idx as usize;
        if d >= Q1_MAX_DEVS {
            return 0;
        }
        let lens = core::ptr::addr_of!(Q1_LENS) as *const usize;
        (*lens.add(d) / Q1_SSZ) as u64
    }

    #[cfg(feature = "qcow1-input")]
    unsafe extern "C" fn q1_ssz(_device_idx: u32) -> usize {
        Q1_SSZ
    }

    #[cfg(feature = "qcow1-input")]
    fn q1_call_table() -> shared::CallTable {
        shared::CallTable {
            read_input_sector: q1_read_sector,
            get_input_capacity: q1_capacity,
            get_input_sector_size: q1_ssz,
            ..stub_call_table()
        }
    }

    #[cfg(feature = "qcow1-input")]
    struct Q1Spec {
        cluster_bits: u8,
        l2_bits: u8,
        virtual_size: u64,
        crypt_method: u32,
    }

    #[cfg(feature = "qcow1-input")]
    fn build_q1_header_bytes(spec: &Q1Spec, l1_table_offset: u64) -> [u8; 512] {
        use shared::{write_be_u32, write_be_u64};
        let mut buf = [0u8; 512];
        write_be_u32(
            &mut buf,
            qcow1::MAGIC_OFFSET,
            shared::format_detection::QCOW2_MAGIC,
        );
        write_be_u32(&mut buf, qcow1::VERSION_OFFSET, qcow1::QCOW1_VERSION);
        write_be_u64(&mut buf, qcow1::SIZE_OFFSET, spec.virtual_size);
        buf[qcow1::CLUSTER_BITS_OFFSET] = spec.cluster_bits;
        buf[qcow1::L2_BITS_OFFSET] = spec.l2_bits;
        write_be_u32(&mut buf, qcow1::CRYPT_METHOD_OFFSET, spec.crypt_method);
        write_be_u64(&mut buf, qcow1::L1_TABLE_OFFSET_OFFSET, l1_table_offset);
        buf
    }

    #[cfg(feature = "qcow1-input")]
    fn q1_put_u64(img: &mut [u8], byte_off: usize, val: u64) {
        img[byte_off..byte_off + 8].copy_from_slice(&val.to_be_bytes());
    }

    /// Build a single-L1-entry qcow1 overlay image: header at 0, L1[0] pointing
    /// at `l2_table_offset`, the given `l2_values` (l2_index → raw u64 entry),
    /// and each `(host, len)` in `data_fills` filled with the overlay pattern.
    /// Everything else is zero, so any L2 index not listed reads as a hole.
    #[cfg(feature = "qcow1-input")]
    #[allow(clippy::too_many_arguments)]
    fn build_q1_overlay(
        cluster_bits: u8,
        l2_bits: u8,
        virtual_size: u64,
        total_len: usize,
        crypt_method: u32,
        l1_table_offset: u64,
        l2_table_offset: u64,
        l2_values: &[(u64, u64)],
        data_fills: &[(u64, u64)],
    ) -> std::vec::Vec<u8> {
        let mut img = std::vec![0u8; total_len];
        let hdr = build_q1_header_bytes(
            &Q1Spec {
                cluster_bits,
                l2_bits,
                virtual_size,
                crypt_method,
            },
            l1_table_offset,
        );
        img[..512].copy_from_slice(&hdr);
        q1_put_u64(&mut img, l1_table_offset as usize, l2_table_offset);
        for &(idx, val) in l2_values {
            q1_put_u64(&mut img, (l2_table_offset + idx * 8) as usize, val);
        }
        for &(host, len) in data_fills {
            for i in 0..len {
                img[(host + i) as usize] = q1_overlay_byte(host + i);
            }
        }
        img
    }

    /// A device in the mock chain: its raw bytes and its detected format.
    #[cfg(feature = "qcow1-input")]
    struct Q1Device {
        bytes: std::vec::Vec<u8>,
        format: ImageFormat,
    }

    /// Init per-device qcow1 state, wire a `ChainConfig`, and read one span
    /// through [`read_chain_virtual_cluster`] over the whole chain. Returns the
    /// produced bytes. The ChainDeviceInfo cluster_size is populated from the
    /// header (the arm ignores it — its boundary is the header-derived
    /// `state.cluster_size`).
    #[cfg(feature = "qcow1-input")]
    fn run_q1_chain_read(
        devices: &[Q1Device],
        sector_size: usize,
        virtual_offset: u64,
        chunk_size: u64,
    ) -> std::vec::Vec<u8> {
        let _guard = Q1_LOCK.lock().unwrap();
        assert!(devices.len() <= Q1_MAX_DEVS);

        unsafe {
            Q1_SSZ = sector_size;
            let imgs = core::ptr::addr_of_mut!(Q1_IMAGES) as *mut *const u8;
            let lens = core::ptr::addr_of_mut!(Q1_LENS) as *mut usize;
            for i in 0..Q1_MAX_DEVS {
                if i < devices.len() {
                    *imgs.add(i) = devices[i].bytes.as_ptr();
                    *lens.add(i) = devices[i].bytes.len();
                } else {
                    *imgs.add(i) = core::ptr::null();
                    *lens.add(i) = 0;
                }
            }
        }
        let call_table = q1_call_table();

        // Two cache buffers (L1 + L2) per device, kept alive for the read.
        let mut caches: std::vec::Vec<std::vec::Vec<u8>> = std::vec::Vec::new();
        for _ in 0..devices.len() {
            caches.push(std::vec![0u8; MAX_SECTOR_SIZE]);
            caches.push(std::vec![0u8; MAX_SECTOR_SIZE]);
        }

        let mut chain_states = ChainStates::default();
        let mut chain_config = ChainConfig::single_chain(devices.len() as u32);

        let mut bytes_read = 0u64;
        for (i, d) in devices.iter().enumerate() {
            chain_config.devices[i].format = d.format as u32;
            chain_config.devices[i].data_device_idx = 0;
            let cap = unsafe { (call_table.get_input_capacity)(i as u32) };
            if matches!(d.format, ImageFormat::Qcow1) {
                let l1 = caches[i * 2].as_mut_ptr();
                let l2 = caches[i * 2 + 1].as_mut_ptr();
                chain_states.qcow1_states[i] = unsafe {
                    qcow1::Qcow1State::init(
                        &call_table,
                        i as u32,
                        sector_size,
                        cap,
                        l1,
                        l2,
                        &mut bytes_read,
                    )
                };
                let cs = chain_states.qcow1_states[i]
                    .as_ref()
                    .expect("Qcow1State::init should succeed for a valid header")
                    .cluster_size;
                chain_config.devices[i].cluster_size = cs as u32;
            }
        }

        let mut compressed_buf = std::vec![0u8; COMPRESSED_BUF_SIZE];
        let mut staging_buf = std::vec![0u8; MAX_CLUSTER_SIZE];
        let mut staging_cluster_offset = u64::MAX;

        let mut out = std::vec![0xAAu8; chunk_size as usize];
        let ok = unsafe {
            read_chain_virtual_cluster(
                &call_table,
                0,
                devices.len(),
                virtual_offset,
                out.as_mut_ptr(),
                chunk_size,
                sector_size,
                &chain_config,
                &mut chain_states,
                compressed_buf.as_mut_ptr(),
                staging_buf.as_mut_ptr(),
                &mut staging_cluster_offset,
                None,
                None,
                0,
                &mut bytes_read,
            )
        };
        unsafe {
            let imgs = core::ptr::addr_of_mut!(Q1_IMAGES) as *mut *const u8;
            for i in 0..Q1_MAX_DEVS {
                *imgs.add(i) = core::ptr::null();
            }
        }
        assert!(ok, "read_chain_virtual_cluster returned false");
        out
    }

    // (a) An unallocated overlay cluster descends to the backing device.
    #[cfg(feature = "qcow1-input")]
    #[test]
    fn q1_arm_unallocated_descends_to_backing() {
        // Overlay: 4 KiB clusters, cluster 0 is a hole (no L2 value). Backing:
        // a raw device whose byte at virtual offset v is q1_backing_byte(v).
        let overlay = build_q1_overlay(12, 9, 64 * 1024, 64 * 1024, 0, 0x200, 0x400, &[], &[]);
        let mut backing = std::vec![0u8; 64 * 1024];
        for (i, b) in backing.iter_mut().enumerate() {
            *b = q1_backing_byte(i as u64);
        }
        let devices = [
            Q1Device {
                bytes: overlay,
                format: ImageFormat::Qcow1,
            },
            Q1Device {
                bytes: backing,
                format: ImageFormat::Raw,
            },
        ];
        let out = run_q1_chain_read(&devices, 512, 0, 4096);
        let want: std::vec::Vec<u8> = (0..4096u64).map(q1_backing_byte).collect();
        assert_eq!(
            out, want,
            "unallocated qcow1 cluster must read through to the backing device"
        );
    }

    // (b) One chunk with interleaved allocated + unallocated clusters: the
    // allocated sub-spans come from the overlay, the holes from the backing.
    #[cfg(feature = "qcow1-input")]
    #[test]
    fn q1_arm_mixed_chunk_allocated_and_backing() {
        // Overlay: cluster 0 → host 0x2000, cluster 1 hole, cluster 2 → host
        // 0x3000, cluster 3 hole. A single 4-cluster (16384-byte) chunk mixes
        // allocated (overlay) and unallocated (backing) sub-spans.
        let overlay = build_q1_overlay(
            12,
            9,
            64 * 1024,
            64 * 1024,
            0,
            0x200,
            0x400,
            &[(0, 0x2000), (2, 0x3000)],
            &[(0x2000, 4096), (0x3000, 4096)],
        );
        let mut backing = std::vec![0u8; 64 * 1024];
        for (i, b) in backing.iter_mut().enumerate() {
            *b = q1_backing_byte(i as u64);
        }
        let devices = [
            Q1Device {
                bytes: overlay,
                format: ImageFormat::Qcow1,
            },
            Q1Device {
                bytes: backing,
                format: ImageFormat::Raw,
            },
        ];
        let out = run_q1_chain_read(&devices, 512, 0, 4 * 4096);
        let cl = 4096usize;
        // Cluster 0: overlay @ host 0x2000.
        let w0: std::vec::Vec<u8> = (0..cl as u64)
            .map(|i| q1_overlay_byte(0x2000 + i))
            .collect();
        assert_eq!(out[..cl], w0[..], "cluster 0 from overlay");
        // Cluster 1: hole → backing @ virtual 4096.
        let w1: std::vec::Vec<u8> = (0..cl as u64).map(|i| q1_backing_byte(4096 + i)).collect();
        assert_eq!(out[cl..2 * cl], w1[..], "cluster 1 from backing");
        // Cluster 2: overlay @ host 0x3000.
        let w2: std::vec::Vec<u8> = (0..cl as u64)
            .map(|i| q1_overlay_byte(0x3000 + i))
            .collect();
        assert_eq!(out[2 * cl..3 * cl], w2[..], "cluster 2 from overlay");
        // Cluster 3: hole → backing @ virtual 12288.
        let w3: std::vec::Vec<u8> = (0..cl as u64).map(|i| q1_backing_byte(12288 + i)).collect();
        assert_eq!(out[3 * cl..4 * cl], w3[..], "cluster 3 from backing");
    }

    // (c) A compressed (raw-DEFLATE) cluster inflates end-to-end, including a
    // windowed sub-cluster read.
    #[cfg(feature = "qcow1-input")]
    #[test]
    fn q1_arm_compressed_cluster_end_to_end() {
        // A compressible-but-position-sensitive 4 KiB plaintext.
        let plaintext: std::vec::Vec<u8> = (0..4096u64).map(|i| ((i >> 2) & 0x3f) as u8).collect();
        // Raw DEFLATE (no zlib header) — exactly what qcow1 stores.
        let blob = miniz_oxide::deflate::compress_to_vec(&plaintext, 6);
        assert!(
            blob.len() < 4096,
            "compressed blob must fit the csize field (< cluster_size), got {}",
            blob.len()
        );
        // Place the blob at an UNALIGNED host offset to exercise the
        // byte-accurate read; encode the compressed L2 entry.
        let host = 0x2003u64;
        let shift = 63 - 12u32; // 51
        let entry = (1u64 << 63) | ((blob.len() as u64) << shift) | host;

        let mut overlay = build_q1_overlay(
            12,
            9,
            64 * 1024,
            64 * 1024,
            0,
            0x200,
            0x400,
            &[(0, entry)],
            &[],
        );
        overlay[host as usize..host as usize + blob.len()].copy_from_slice(&blob);

        // Full-cluster read.
        let devices = [Q1Device {
            bytes: overlay,
            format: ImageFormat::Qcow1,
        }];
        let out = run_q1_chain_read(&devices, 512, 0, 4096);
        assert_eq!(
            out, plaintext,
            "compressed cluster must inflate to plaintext"
        );

        // Windowed read: 1024 bytes starting 100 into the cluster copies the
        // matching slice of the inflated cluster.
        let overlay2 = {
            let mut o = build_q1_overlay(
                12,
                9,
                64 * 1024,
                64 * 1024,
                0,
                0x200,
                0x400,
                &[(0, entry)],
                &[],
            );
            o[host as usize..host as usize + blob.len()].copy_from_slice(&blob);
            o
        };
        let devices2 = [Q1Device {
            bytes: overlay2,
            format: ImageFormat::Qcow1,
        }];
        let out2 = run_q1_chain_read(&devices2, 512, 100, 1024);
        assert_eq!(
            out2[..],
            plaintext[100..1124],
            "windowed compressed read must copy the right sub-span"
        );
    }

    // (d) A 512-byte-cluster walk across a chunk with scattered allocations and
    // holes (no backing → holes read as zeros).
    #[cfg(feature = "qcow1-input")]
    #[test]
    fn q1_arm_small_cluster_walk() {
        // cluster_bits=9 (512-byte clusters), l2_bits=12 (4096 entries).
        // Clusters 0,2,5 allocated (data past the 32 KiB L2 table); the rest
        // are holes. A 4096-byte chunk spans eight 512-byte clusters.
        let overlay = build_q1_overlay(
            9,
            12,
            16 * 1024,
            64 * 1024,
            0,
            0x200,
            0x400,
            &[(0, 0x9000), (2, 0x9200), (5, 0x9400)],
            &[(0x9000, 512), (0x9200, 512), (0x9400, 512)],
        );
        let devices = [Q1Device {
            bytes: overlay,
            format: ImageFormat::Qcow1,
        }];
        let out = run_q1_chain_read(&devices, 512, 0, 4096);
        let cl = 512usize;
        let alloc: [(usize, u64); 3] = [(0, 0x9000), (2, 0x9200), (5, 0x9400)];
        for c in 0..8usize {
            let region = &out[c * cl..(c + 1) * cl];
            if let Some(&(_, host)) = alloc.iter().find(|&&(idx, _)| idx == c) {
                let want: std::vec::Vec<u8> =
                    (0..cl as u64).map(|j| q1_overlay_byte(host + j)).collect();
                assert_eq!(region, &want[..], "cluster {c} → host {host:#x}");
            } else {
                assert!(
                    region.iter().all(|&b| b == 0),
                    "cluster {c} hole must be zero"
                );
            }
        }
    }

    // (e) An allocated cluster whose host offset is past capacity zero-fills.
    #[cfg(feature = "qcow1-input")]
    #[test]
    fn q1_arm_allocated_past_capacity_zero_fills() {
        // L2[0] points 1 MiB into a 64 KiB device: qemu never validates file
        // length, so the whole cluster zero-fills rather than erroring.
        let overlay = build_q1_overlay(
            12,
            9,
            64 * 1024,
            64 * 1024,
            0,
            0x200,
            0x400,
            &[(0, 0x100000)],
            &[],
        );
        let devices = [Q1Device {
            bytes: overlay,
            format: ImageFormat::Qcow1,
        }];
        let out = run_q1_chain_read(&devices, 512, 0, 4096);
        assert!(
            out.iter().all(|&b| b == 0),
            "past-capacity qcow1 cluster must zero-fill, got {:02x?}",
            &out[..16]
        );
    }

    // (f) A straddling allocated cluster returns the in-file prefix and zero
    // fills the truncated tail.
    #[cfg(feature = "qcow1-input")]
    #[test]
    fn q1_arm_allocated_straddle_zero_fills_tail() {
        // L2[0] → host 8192. Device length 10752 (21 × 512) so a 4096-byte
        // cluster read from 8192 has 2560 in-file bytes then 1536 zero.
        let total_len = 21 * 512usize; // 10752
        let overlay = build_q1_overlay(
            12,
            9,
            64 * 1024,
            total_len,
            0,
            0x200,
            0x400,
            &[(0, 8192)],
            &[(8192, 2560)],
        );
        let devices = [Q1Device {
            bytes: overlay,
            format: ImageFormat::Qcow1,
        }];
        let out = run_q1_chain_read(&devices, 512, 0, 4096);
        let prefix = 2560usize;
        let want: std::vec::Vec<u8> = (0..4096u64)
            .map(|i| {
                if (i as usize) < prefix {
                    q1_overlay_byte(8192 + i)
                } else {
                    0
                }
            })
            .collect();
        assert_eq!(
            out, want,
            "straddling qcow1 read must return the in-file prefix and zero the tail"
        );
    }

    // (g) With no backing device, an unallocated cluster reads as zeros.
    #[cfg(feature = "qcow1-input")]
    #[test]
    fn q1_arm_no_backing_unallocated_reads_zeros() {
        let overlay = build_q1_overlay(12, 9, 64 * 1024, 64 * 1024, 0, 0x200, 0x400, &[], &[]);
        let devices = [Q1Device {
            bytes: overlay,
            format: ImageFormat::Qcow1,
        }];
        let out = run_q1_chain_read(&devices, 512, 0, 4096);
        assert!(
            out.iter().all(|&b| b == 0),
            "bottom-of-chain unallocated qcow1 cluster must read as zeros"
        );
    }

    // (h) An encrypted image fails chain init (and the op therefore fails
    // cleanly) — the reader-level crypt refusal propagates like the other arms.
    #[cfg(feature = "qcow1-input")]
    #[test]
    fn q1_arm_encrypted_init_fails_cleanly() {
        let _guard = Q1_LOCK.lock().unwrap();
        let mut img = std::vec![0u8; 64 * 1024];
        let hdr = build_q1_header_bytes(
            &Q1Spec {
                cluster_bits: 12,
                l2_bits: 9,
                virtual_size: 64 * 1024,
                crypt_method: 1, // AES: parses (for info) but init refuses.
            },
            0x200,
        );
        img[..512].copy_from_slice(&hdr);

        unsafe {
            Q1_SSZ = 512;
            let imgs = core::ptr::addr_of_mut!(Q1_IMAGES) as *mut *const u8;
            let lens = core::ptr::addr_of_mut!(Q1_LENS) as *mut usize;
            *imgs = img.as_ptr();
            *lens = img.len();
        }
        let call_table = q1_call_table();

        let mut chain_states = ChainStates::default();
        let mut chain_config = ChainConfig::single_chain(1);
        chain_config.devices[0].format = ImageFormat::Qcow1 as u32;

        let mut cache = std::vec![0u8; 2 * MAX_SECTOR_SIZE];
        let dynamic_bufs_start = cache.as_mut_ptr() as usize;
        let mut bytes_read = 0u64;
        let ok = unsafe {
            init_chain_states(
                &call_table,
                &chain_config,
                &mut chain_states,
                1,
                512,
                dynamic_bufs_start,
                // No DMG device in this chain; the DMG scratch args are
                // unused (0/0 is fine — the DMG arm is never reached).
                0,
                0,
                &mut bytes_read,
            )
        };
        unsafe {
            let imgs = core::ptr::addr_of_mut!(Q1_IMAGES) as *mut *const u8;
            *imgs = core::ptr::null();
        }
        assert!(!ok, "encrypted qcow1 must fail chain init");
        assert!(
            chain_states.qcow1_states[0].is_none(),
            "no state should be recorded for the refused encrypted device"
        );
    }

    // ========================================================================
    // VHD chain-reader arm (read_chain_virtual_cluster ImageFormat::Vhd),
    // differencing composition path.
    //
    // Devices are dispatched by device_idx exactly as the qcow1 mock above
    // does, so a differencing child can be built over a distinguishable
    // backing device. The read-path tests build per-device state directly
    // with `VhdState::init` -- the same bypass the qcow1 harness above uses
    // for its own init-independent reads -- and drive
    // `read_chain_virtual_cluster` straight, so a fixture need not satisfy
    // the chain config `init_chain_states` checks to be read. Only the
    // init-judgement test goes through `init_chain_states` itself.
    // ========================================================================

    #[cfg(feature = "vhd-input")]
    const VHD_MAX_DEVS: usize = 3;
    #[cfg(feature = "vhd-input")]
    static VHD_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    #[cfg(feature = "vhd-input")]
    static mut VHD_IMAGES: [*const u8; VHD_MAX_DEVS] = [core::ptr::null(); VHD_MAX_DEVS];
    #[cfg(feature = "vhd-input")]
    static mut VHD_LENS: [usize; VHD_MAX_DEVS] = [0; VHD_MAX_DEVS];
    #[cfg(feature = "vhd-input")]
    static mut VHD_SSZ: usize = 512;
    #[cfg(feature = "vhd-input")]
    static mut VHD_ERR_OP: [u8; 32] = [0; 32];
    #[cfg(feature = "vhd-input")]
    static mut VHD_ERR_STATUS: u32 = 0;
    #[cfg(feature = "vhd-input")]
    static mut VHD_ERR_CALLS: u32 = 0;
    /// The last message the refusal path handed `debug_print`,
    /// null-stripped. The refusal now says whether the child it
    /// refused had a parent behind it in its own chain, which is the
    /// only place that per-chain judgement is observable from outside.
    #[cfg(feature = "vhd-input")]
    static mut VHD_DBG_BUF: [u8; 160] = [0u8; 160];
    #[cfg(feature = "vhd-input")]
    static mut VHD_DBG_LEN: usize = 0;

    /// Differencing child byte at absolute host offset `o`.
    #[cfg(feature = "vhd-input")]
    fn vhd_child_byte(o: u64) -> u8 {
        (o % 251) as u8
    }
    /// Parent (backing) device byte at virtual offset `o`; a distinct
    /// period and a +1 bias so a wrong-device read cannot silently match
    /// the child's pattern.
    #[cfg(feature = "vhd-input")]
    fn vhd_parent_byte(o: u64) -> u8 {
        ((o % 241) as u8).wrapping_add(1)
    }

    /// Per-device mock: fails any sector at/beyond the device length so a
    /// read the arm fails to clamp surfaces as an error, not fabricated
    /// bytes.
    ///
    /// It also refuses a read at any size but the device's own. A real
    /// virtio device serves one sector size and nothing else, so a
    /// caller that passes the wrong one gets an error rather than the
    /// bytes it happened to want. Without this the mock derives the byte
    /// offset from `sector * sector_size` and lands on the right bytes
    /// even when told the wrong size, which makes a whole class of
    /// sector-size mistake invisible to every test.
    #[cfg(feature = "vhd-input")]
    unsafe extern "C" fn vhd_read_sector(
        device_idx: u32,
        sector: u64,
        out_buf: *mut u8,
        sector_size: usize,
    ) -> bool {
        let d = device_idx as usize;
        if d >= VHD_MAX_DEVS {
            return false;
        }
        if sector_size != VHD_SSZ {
            return false;
        }
        let imgs = core::ptr::addr_of!(VHD_IMAGES) as *const *const u8;
        let lens = core::ptr::addr_of!(VHD_LENS) as *const usize;
        let ptr = *imgs.add(d);
        let len = *lens.add(d);
        if ptr.is_null() {
            return false;
        }
        let start = match (sector as usize).checked_mul(sector_size) {
            Some(s) => s,
            None => return false,
        };
        if start + sector_size > len {
            return false;
        }
        core::ptr::copy_nonoverlapping(ptr.add(start), out_buf, sector_size);
        true
    }

    #[cfg(feature = "vhd-input")]
    unsafe extern "C" fn vhd_capacity(device_idx: u32) -> u64 {
        let d = device_idx as usize;
        if d >= VHD_MAX_DEVS {
            return 0;
        }
        let lens = core::ptr::addr_of!(VHD_LENS) as *const usize;
        (*lens.add(d) / VHD_SSZ) as u64
    }

    #[cfg(feature = "vhd-input")]
    unsafe extern "C" fn vhd_ssz(_device_idx: u32) -> usize {
        VHD_SSZ
    }

    /// Record what `send_error` was called with.
    ///
    /// `init_chain_states` returns a bare `bool`, so this channel
    /// carries the only evidence of *why* a device was rejected. A test
    /// that asserts the return value alone passes for any init failure,
    /// including a broken fixture, which is exactly the failure the
    /// differencing refusal must not be confused with.
    #[cfg(feature = "vhd-input")]
    unsafe extern "C" fn vhd_send_err(op: *const u8, _sub: *const u8, _off: u64, status: u32) {
        VHD_ERR_CALLS += 1;
        VHD_ERR_STATUS = status;
        let dst = core::ptr::addr_of_mut!(VHD_ERR_OP) as *mut u8;
        core::ptr::write_bytes(dst, 0, 32);
        for i in 0..31 {
            let b = *op.add(i);
            *dst.add(i) = b;
            if b == 0 {
                break;
            }
        }
    }

    #[cfg(feature = "vhd-input")]
    fn vhd_reset_errors() {
        unsafe {
            VHD_ERR_CALLS = 0;
            VHD_ERR_STATUS = 0;
            let dst = core::ptr::addr_of_mut!(VHD_ERR_OP) as *mut u8;
            core::ptr::write_bytes(dst, 0, 32);
            let dbg = core::ptr::addr_of_mut!(VHD_DBG_BUF) as *mut u8;
            core::ptr::write_bytes(dbg, 0, 160);
            VHD_DBG_LEN = 0;
        }
    }

    /// How many times `send_error` was called since the last reset, the
    /// operation marker of the last call, and its status.
    #[cfg(feature = "vhd-input")]
    fn vhd_last_error() -> (u32, std::string::String, u32) {
        unsafe {
            let src = core::ptr::addr_of!(VHD_ERR_OP) as *const u8;
            let mut n = 0usize;
            while n < 32 && *src.add(n) != 0 {
                n += 1;
            }
            let op =
                core::str::from_utf8(core::slice::from_raw_parts(src, n)).unwrap_or("<not utf-8>");
            (VHD_ERR_CALLS, std::string::String::from(op), VHD_ERR_STATUS)
        }
    }

    #[cfg(feature = "vhd-input")]
    unsafe extern "C" fn vhd_dbg(msg: *const u8) {
        let mut n = 0usize;
        while n < 159 && *msg.add(n) != 0 {
            n += 1;
        }
        let dst = core::ptr::addr_of_mut!(VHD_DBG_BUF) as *mut u8;
        core::ptr::write_bytes(dst, 0, 160);
        core::ptr::copy_nonoverlapping(msg, dst, n);
        VHD_DBG_LEN = n;
    }

    /// The last `debug_print` message since the last reset.
    #[cfg(feature = "vhd-input")]
    fn vhd_last_debug() -> std::string::String {
        unsafe {
            let n = VHD_DBG_LEN;
            let src = core::ptr::addr_of!(VHD_DBG_BUF) as *const u8;
            let slice = core::slice::from_raw_parts(src, n);
            std::string::String::from_utf8_lossy(slice).into_owned()
        }
    }

    #[cfg(feature = "vhd-input")]
    fn vhd_call_table() -> shared::CallTable {
        shared::CallTable {
            read_input_sector: vhd_read_sector,
            get_input_capacity: vhd_capacity,
            get_input_sector_size: vhd_ssz,
            send_error: vhd_send_err,
            debug_print: vhd_dbg,
            ..stub_call_table()
        }
    }

    #[cfg(feature = "vhd-input")]
    fn vhd_put_u32(img: &mut [u8], off: usize, val: u32) {
        img[off..off + 4].copy_from_slice(&val.to_be_bytes());
    }
    #[cfg(feature = "vhd-input")]
    fn vhd_put_u64(img: &mut [u8], off: usize, val: u64) {
        img[off..off + 8].copy_from_slice(&val.to_be_bytes());
    }

    /// Stamp the footer copy at offset 0 with its own checksum, which is
    /// the last thing a VHD writer does.
    ///
    /// Every synthetic image below needs it: a reader that acts on a
    /// footer's fields verifies the checksum (issue #583), so a fixture
    /// that leaves the field zero is one no reader will open -- and one
    /// Hyper-V, qemu and instar's own emitter would never have written.
    #[cfg(feature = "vhd-input")]
    fn vhd_stamp_footer_checksum(img: &mut [u8]) {
        let checksum = vhd::compute_checksum(&img[..vhd::FOOTER_SIZE], vhd::FOOTER_CHECKSUM_OFFSET);
        vhd_put_u32(img, vhd::FOOTER_CHECKSUM_OFFSET, checksum);
    }

    /// A device in the mock chain: its raw bytes and its detected format.
    #[cfg(feature = "vhd-input")]
    struct VhdDevice {
        bytes: std::vec::Vec<u8>,
        format: ImageFormat,
    }

    /// Build a dynamic or differencing VHD with one BAT entry per
    /// element of `bitmaps`: `None` leaves the block unallocated,
    /// `Some(bits)` allocates it with that sector bitmap (zero-padded to
    /// the mandatory 512-byte minimum every block size used here rounds
    /// up to) and a payload filled with the child's byte pattern.
    ///
    /// `first_bat_sector` places the first block's bitmap, and so the
    /// whole data region. Varying it does two things the tests rely on:
    /// it moves the payload off a device-sector boundary for a device
    /// whose sectors are larger than 512 bytes, and it gives two
    /// differencing devices in one chain distinct byte patterns, since
    /// the pattern is keyed on absolute host offset. `device_align` pads
    /// the image out to a whole device sector; it is 512 for the
    /// 512-byte-sector fixtures, which leaves their length unchanged, so
    /// a read the arm fails to clamp still runs off the end of the mock
    /// and fails rather than landing in padding.
    #[cfg(feature = "vhd-input")]
    fn build_vhd_differencing_blocks(
        disk_type: u32,
        block_size: u32,
        first_bat_sector: u32,
        device_align: usize,
        bitmaps: &[Option<&[u8]>],
    ) -> std::vec::Vec<u8> {
        let table_offset = 1536u64; // 512 (footer) + 1024 (dynamic header)
        let entries = bitmaps.len() as u32;
        assert!(entries > 0);
        // One block occupies its 512-byte bitmap then its payload, and
        // the blocks sit back to back from `first_bat_sector`.
        let block_stride_sectors = 1 + block_size / 512;
        let allocated = bitmaps.iter().filter(|b| b.is_some()).count();
        let data_end =
            (first_bat_sector as usize + allocated * block_stride_sectors as usize) * 512;
        let total_len = data_end.next_multiple_of(device_align);

        let mut img = std::vec![0u8; total_len];
        vhd_put_u64(&mut img, vhd::FOOTER_COOKIE_OFFSET, vhd::VHD_COOKIE);
        vhd_put_u64(&mut img, vhd::FOOTER_DATA_OFFSET_OFFSET, 512);
        vhd_put_u64(
            &mut img,
            vhd::FOOTER_CURRENT_SIZE_OFFSET,
            entries as u64 * block_size as u64,
        );
        vhd_put_u32(&mut img, vhd::FOOTER_DISK_TYPE_OFFSET, disk_type);

        let dyn_off = 512usize;
        vhd_put_u64(
            &mut img,
            dyn_off + vhd::DYN_COOKIE_OFFSET,
            vhd::CXSPARSE_COOKIE,
        );
        vhd_put_u64(
            &mut img,
            dyn_off + vhd::DYN_TABLE_OFFSET_OFFSET,
            table_offset,
        );
        vhd_put_u32(
            &mut img,
            dyn_off + vhd::DYN_MAX_TABLE_ENTRIES_OFFSET,
            entries,
        );
        vhd_put_u32(&mut img, dyn_off + vhd::DYN_BLOCK_SIZE_OFFSET, block_size);

        let mut bat_sector = first_bat_sector;
        for (i, bitmap) in bitmaps.iter().enumerate() {
            let bat_entry_off = table_offset as usize + i * 4;
            match bitmap {
                None => vhd_put_u32(&mut img, bat_entry_off, vhd::BAT_UNALLOCATED),
                Some(bits) => {
                    vhd_put_u32(&mut img, bat_entry_off, bat_sector);
                    let bitmap_off = bat_sector as usize * 512;
                    let payload_off = bitmap_off + 512;
                    img[bitmap_off..bitmap_off + bits.len()].copy_from_slice(bits);
                    for b in 0..block_size as u64 {
                        img[payload_off + b as usize] = vhd_child_byte(payload_off as u64 + b);
                    }
                    bat_sector += block_stride_sectors;
                }
            }
        }
        vhd_stamp_footer_checksum(&mut img);
        img
    }

    /// The single-block fixture the composing tests are mostly built
    /// from: one allocated block whose bitmap is `bitmap`, placed so its
    /// payload starts at host offset 4608.
    #[cfg(feature = "vhd-input")]
    fn build_vhd_differencing_single_block(
        disk_type: u32,
        block_size: u32,
        bitmap: &[u8],
    ) -> std::vec::Vec<u8> {
        build_vhd_differencing_blocks(disk_type, block_size, 8, 512, &[Some(bitmap)])
    }

    /// A single-entry differencing (or dynamic) VHD whose one block is
    /// unallocated: BAT_UNALLOCATED, no bitmap or payload region at all.
    #[cfg(feature = "vhd-input")]
    fn build_vhd_unallocated_block(disk_type: u32, block_size: u32) -> std::vec::Vec<u8> {
        let table_offset = 1536u64;
        let total_len = ((table_offset as usize + 4 + 511) & !511).max(2048);
        let mut img = std::vec![0u8; total_len];
        vhd_put_u64(&mut img, vhd::FOOTER_COOKIE_OFFSET, vhd::VHD_COOKIE);
        vhd_put_u64(&mut img, vhd::FOOTER_DATA_OFFSET_OFFSET, 512);
        vhd_put_u64(&mut img, vhd::FOOTER_CURRENT_SIZE_OFFSET, block_size as u64);
        vhd_put_u32(&mut img, vhd::FOOTER_DISK_TYPE_OFFSET, disk_type);
        let dyn_off = 512usize;
        vhd_put_u64(
            &mut img,
            dyn_off + vhd::DYN_COOKIE_OFFSET,
            vhd::CXSPARSE_COOKIE,
        );
        vhd_put_u64(
            &mut img,
            dyn_off + vhd::DYN_TABLE_OFFSET_OFFSET,
            table_offset,
        );
        vhd_put_u32(&mut img, dyn_off + vhd::DYN_MAX_TABLE_ENTRIES_OFFSET, 1);
        vhd_put_u32(&mut img, dyn_off + vhd::DYN_BLOCK_SIZE_OFFSET, block_size);
        vhd_put_u32(&mut img, table_offset as usize, vhd::BAT_UNALLOCATED);
        vhd_stamp_footer_checksum(&mut img);
        img
    }

    /// A two-block *non-differencing* dynamic VHD: block 0 allocated
    /// (child pattern), block 1 unallocated. Used by the regression
    /// guard, which must see both cases read the way a plain dynamic
    /// VHD always has: allocated from the child, unallocated from the
    /// backing device.
    #[cfg(feature = "vhd-input")]
    fn build_vhd_dynamic_two_block(block_size: u32) -> std::vec::Vec<u8> {
        let table_offset = 1536u64;
        let bat_sector0: u32 = 8;
        let bitmap0_off = (bat_sector0 as u64 * 512) as usize;
        let payload0_off = bitmap0_off + 512;
        let total_len = payload0_off + block_size as usize;

        let mut img = std::vec![0u8; total_len];
        vhd_put_u64(&mut img, vhd::FOOTER_COOKIE_OFFSET, vhd::VHD_COOKIE);
        vhd_put_u64(&mut img, vhd::FOOTER_DATA_OFFSET_OFFSET, 512);
        vhd_put_u64(
            &mut img,
            vhd::FOOTER_CURRENT_SIZE_OFFSET,
            2 * block_size as u64,
        );
        vhd_put_u32(
            &mut img,
            vhd::FOOTER_DISK_TYPE_OFFSET,
            vhd::DISK_TYPE_DYNAMIC,
        );
        let dyn_off = 512usize;
        vhd_put_u64(
            &mut img,
            dyn_off + vhd::DYN_COOKIE_OFFSET,
            vhd::CXSPARSE_COOKIE,
        );
        vhd_put_u64(
            &mut img,
            dyn_off + vhd::DYN_TABLE_OFFSET_OFFSET,
            table_offset,
        );
        vhd_put_u32(&mut img, dyn_off + vhd::DYN_MAX_TABLE_ENTRIES_OFFSET, 2);
        vhd_put_u32(&mut img, dyn_off + vhd::DYN_BLOCK_SIZE_OFFSET, block_size);
        vhd_put_u32(&mut img, table_offset as usize, bat_sector0);
        vhd_put_u32(&mut img, table_offset as usize + 4, vhd::BAT_UNALLOCATED);
        for i in 0..block_size as u64 {
            img[payload0_off + i as usize] = vhd_child_byte(payload0_off as u64 + i);
        }
        vhd_stamp_footer_checksum(&mut img);
        img
    }

    /// A raw backing device of `len` bytes, filled with the parent's byte
    /// pattern keyed on virtual (= host, for a raw device) offset.
    #[cfg(feature = "vhd-input")]
    fn build_vhd_parent_raw(len: usize) -> std::vec::Vec<u8> {
        let mut img = std::vec![0u8; len];
        for (i, b) in img.iter_mut().enumerate() {
            *b = vhd_parent_byte(i as u64);
        }
        img
    }

    /// Init per-device VHD state directly (bypassing the chain config
    /// `init_chain_states` requires, which these fixtures do not carry)
    /// and run one span through `read_chain_virtual_cluster`. Returns
    /// whether the read succeeded and the output buffer, sentinel-filled
    /// beforehand so a false return that leaves the buffer untouched is
    /// visibly wrong rather than a coincidental match.
    #[cfg(feature = "vhd-input")]
    fn run_vhd_chain_read(
        devices: &[VhdDevice],
        sector_size: usize,
        virtual_offset: u64,
        chunk_size: u64,
    ) -> (bool, std::vec::Vec<u8>) {
        // The mock's device table is process-wide mutable state, so one
        // test at a time. Recovering the poisoned guard rather than
        // unwrapping it matters because the asserts below run while it
        // is held: unwrapping would turn the first genuine failure into
        // a PoisonError in every later test, hiding the one that
        // actually broke.
        let _guard = VHD_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        assert!(devices.len() <= VHD_MAX_DEVS);

        unsafe {
            VHD_SSZ = sector_size;
            let imgs = core::ptr::addr_of_mut!(VHD_IMAGES) as *mut *const u8;
            let lens = core::ptr::addr_of_mut!(VHD_LENS) as *mut usize;
            for i in 0..VHD_MAX_DEVS {
                if i < devices.len() {
                    *imgs.add(i) = devices[i].bytes.as_ptr();
                    *lens.add(i) = devices[i].bytes.len();
                } else {
                    *imgs.add(i) = core::ptr::null();
                    *lens.add(i) = 0;
                }
            }
        }
        let call_table = vhd_call_table();

        // Two cache buffers (BAT + data) per device, kept alive for the
        // read.
        let mut caches: std::vec::Vec<std::vec::Vec<u8>> = std::vec::Vec::new();
        for _ in 0..devices.len() {
            caches.push(std::vec![0u8; MAX_SECTOR_SIZE]);
            caches.push(std::vec![0u8; MAX_SECTOR_SIZE]);
        }

        let mut chain_states = ChainStates::default();
        let mut chain_config = ChainConfig::single_chain(devices.len() as u32);

        let mut bytes_read = 0u64;
        for (i, d) in devices.iter().enumerate() {
            chain_config.devices[i].format = d.format as u32;
            chain_config.devices[i].data_device_idx = 0;
            if matches!(d.format, ImageFormat::Vhd) {
                let cap = unsafe { (call_table.get_input_capacity)(i as u32) };
                let bat_buf = caches[i * 2].as_mut_ptr();
                let data_buf = caches[i * 2 + 1].as_mut_ptr();
                chain_states.vhd_states[i] = unsafe {
                    VhdState::init(
                        &call_table,
                        i as u32,
                        sector_size,
                        cap,
                        bat_buf,
                        data_buf,
                        &mut bytes_read,
                    )
                };
                assert!(
                    chain_states.vhd_states[i].is_some(),
                    "VhdState::init should succeed for a valid synthetic header (device {i})"
                );
            }
        }

        let mut compressed_buf = std::vec![0u8; COMPRESSED_BUF_SIZE];
        let mut staging_buf = std::vec![0u8; MAX_CLUSTER_SIZE];
        let mut staging_cluster_offset = u64::MAX;

        let mut out = std::vec![0xAAu8; chunk_size as usize];
        let ok = unsafe {
            read_chain_virtual_cluster(
                &call_table,
                0,
                devices.len(),
                virtual_offset,
                out.as_mut_ptr(),
                chunk_size,
                sector_size,
                &chain_config,
                &mut chain_states,
                compressed_buf.as_mut_ptr(),
                staging_buf.as_mut_ptr(),
                &mut staging_cluster_offset,
                None,
                None,
                0,
                &mut bytes_read,
            )
        };
        unsafe {
            let imgs = core::ptr::addr_of_mut!(VHD_IMAGES) as *mut *const u8;
            for i in 0..VHD_MAX_DEVS {
                *imgs.add(i) = core::ptr::null();
            }
        }
        (ok, out)
    }

    // (a) THE REGRESSION GUARD: a non-differencing dynamic VHD over a
    // backing device must read as a plain dynamic VHD always has --
    // allocated served from the child, unallocated descending to the
    // backing device. `is_differencing` is false throughout, so neither
    // the sector-bitmap composition nor the differencing child's
    // bottom-of-chain refusal is ever reached.
    /// A dynamic VHD whose BAT places a block on the image's own
    /// metadata is refused, rather than serving that metadata to the
    /// guest as payload.
    ///
    /// With a BAT entry of 0, the block's sector bitmap lands on the
    /// footer copy and its payload on the dynamic header, so a read of
    /// guest block 0 returned `cxsparse...` -- the image's own
    /// structure. Measured against qemu-img 10.0.13, which reads the
    /// same bytes out, so this is deliberately stricter than qemu and
    /// matches what instar's VHDX reader already does (issue #662).
    #[cfg(feature = "vhd-input")]
    #[test]
    fn vhd_arm_refuses_a_block_placed_on_the_images_own_metadata() {
        let block_size = 4096u32;
        let sound = build_vhd_dynamic_two_block(block_size);
        let parent = build_vhd_parent_raw(2 * block_size as usize);

        // Sound as built: block 0 is allocated at sector 8.
        let devices = [
            VhdDevice {
                bytes: sound.clone(),
                format: ImageFormat::Vhd,
            },
            VhdDevice {
                bytes: parent.clone(),
                format: ImageFormat::Raw,
            },
        ];
        let (ok, _) = run_vhd_chain_read(&devices, 512, 0, block_size as u64);
        assert!(ok, "the sound fixture must read, or this proves nothing");

        // Repoint block 0 at sector 0: its bitmap covers the footer copy
        // and its payload the dynamic header.
        for entry in [0u32, 1, 3] {
            let mut crafted = sound.clone();
            let table_offset = 1536usize;
            vhd_put_u32(&mut crafted, table_offset, entry);
            let devices = [
                VhdDevice {
                    bytes: crafted,
                    format: ImageFormat::Vhd,
                },
                VhdDevice {
                    bytes: parent.clone(),
                    format: ImageFormat::Raw,
                },
            ];
            let (ok, out) = run_vhd_chain_read(&devices, 512, 0, block_size as u64);
            assert!(
                !ok,
                "BAT entry {entry} places a block on the image's own metadata and \
                 must be refused; the read returned {:?}",
                &out[..8]
            );
        }
    }

    /// A dynamic VHD whose footer copy at offset 0 carries the cookie
    /// and a wrong checksum is refused, not re-read from its trailing
    /// footer.
    ///
    /// The fallback to the last sector exists for a fixed VHD, which
    /// keeps no copy at offset 0 at all. Using it for a *bad* copy
    /// would open an image qemu's vpc driver refuses ("Incorrect header
    /// checksum") with the image's two footers disagreeing about its
    /// own geometry, so `init` tells "no footer here" from "a footer
    /// here that does not hold up" (issue #583).
    ///
    /// This is the reader's own guard rather than format detection's:
    /// detection refuses such an image too, but the guest is told the
    /// format by the host, which can learn it from a parent image's
    /// recorded backing format rather than by probing.
    #[cfg(feature = "vhd-input")]
    #[test]
    fn vhd_init_refuses_a_bad_footer_copy_rather_than_falling_back() {
        let block_size = 4096u32;
        let good = build_vhd_dynamic_two_block(block_size);

        // The trailing footer is sound in both images: a dynamic VHD's
        // copy at 0 and its real footer are byte-identical, so this is
        // exactly the shape where a fallback would succeed.
        let mut with_tail = good.clone();
        let tail = with_tail.len() - vhd::FOOTER_SIZE;
        let footer: std::vec::Vec<u8> = good[..vhd::FOOTER_SIZE].to_vec();
        with_tail[tail..].copy_from_slice(&footer);

        let mut bad = with_tail.clone();
        vhd_put_u32(&mut bad, vhd::FOOTER_CHECKSUM_OFFSET, 0xdead_beef);

        for (name, img, expect_some) in [
            ("a sound footer copy", with_tail, true),
            ("a footer copy whose checksum fails", bad, false),
        ] {
            let _guard = VHD_LOCK.lock().unwrap_or_else(|e| e.into_inner());
            let mut bat_buf = std::vec![0u8; MAX_SECTOR_SIZE];
            let mut data_buf = std::vec![0u8; MAX_SECTOR_SIZE];
            let mut bytes_read = 0u64;
            unsafe {
                VHD_SSZ = 512;
                let imgs = core::ptr::addr_of_mut!(VHD_IMAGES) as *mut *const u8;
                let lens = core::ptr::addr_of_mut!(VHD_LENS) as *mut usize;
                *imgs = img.as_ptr();
                *lens = img.len();
                for i in 1..VHD_MAX_DEVS {
                    *imgs.add(i) = core::ptr::null();
                    *lens.add(i) = 0;
                }
                let call_table = vhd_call_table();
                let cap = (call_table.get_input_capacity)(0);
                let state = VhdState::init(
                    &call_table,
                    0,
                    512,
                    cap,
                    bat_buf.as_mut_ptr(),
                    data_buf.as_mut_ptr(),
                    &mut bytes_read,
                );
                assert_eq!(
                    state.is_some(),
                    expect_some,
                    "{name}: init should {} the image",
                    if expect_some { "open" } else { "refuse" }
                );
            }
        }
    }

    #[cfg(feature = "vhd-input")]
    #[test]
    fn vhd_arm_dynamic_reads_as_a_plain_dynamic_vhd() {
        let block_size = 4096u32;
        let child = build_vhd_dynamic_two_block(block_size);
        let parent = build_vhd_parent_raw(2 * block_size as usize);
        let devices = [
            VhdDevice {
                bytes: child,
                format: ImageFormat::Vhd,
            },
            VhdDevice {
                bytes: parent,
                format: ImageFormat::Raw,
            },
        ];

        let (ok, out) = run_vhd_chain_read(&devices, 512, 0, block_size as u64);
        assert!(ok, "allocated dynamic-VHD block must read");
        let payload_off = 8u64 * 512 + 512;
        let want: std::vec::Vec<u8> = (0..block_size as u64)
            .map(|i| vhd_child_byte(payload_off + i))
            .collect();
        assert_eq!(
            out, want,
            "allocated block must read from the child, as a plain dynamic VHD always has"
        );

        let (ok, out) = run_vhd_chain_read(&devices, 512, block_size as u64, block_size as u64);
        assert!(ok, "unallocated dynamic-VHD block must descend to backing");
        let want: std::vec::Vec<u8> = (0..block_size as u64)
            .map(|i| vhd_parent_byte(block_size as u64 + i))
            .collect();
        assert_eq!(
            out, want,
            "unallocated block must read from the backing device, as a plain dynamic VHD always has"
        );

        // And with nothing behind it. The bottom-of-chain guard on the
        // unallocated case fires only for a differencing child; a lone
        // dynamic VHD must still zero-fill, which is what reading every
        // sparse dynamic image depends on. `run_vhd_chain_read`
        // sentinel-fills the output, so an all-zero result is the arm's
        // work rather than an untouched buffer.
        let lone = [VhdDevice {
            bytes: build_vhd_unallocated_block(vhd::DISK_TYPE_DYNAMIC, block_size),
            format: ImageFormat::Vhd,
        }];
        let (ok, out) = run_vhd_chain_read(&lone, 512, 0, block_size as u64);
        assert!(ok, "a lone dynamic VHD's unallocated block must still read");
        assert_eq!(
            out,
            std::vec![0u8; block_size as usize],
            "a lone dynamic VHD's unallocated block must zero-fill rather than fail"
        );
    }

    // (b) An allocated block whose sector bitmap is all-zero reads wholly
    // from the parent.
    #[cfg(feature = "vhd-input")]
    #[test]
    fn vhd_arm_allocated_block_all_zero_bitmap_reads_wholly_from_parent() {
        let block_size = 4096u32;
        let child =
            build_vhd_differencing_single_block(vhd::DISK_TYPE_DIFFERENCING, block_size, &[0x00]);
        let parent = build_vhd_parent_raw(block_size as usize);
        let devices = [
            VhdDevice {
                bytes: child,
                format: ImageFormat::Vhd,
            },
            VhdDevice {
                bytes: parent,
                format: ImageFormat::Raw,
            },
        ];
        let (ok, out) = run_vhd_chain_read(&devices, 512, 0, block_size as u64);
        assert!(
            ok,
            "an all-parent-owned block must read successfully with a parent present"
        );
        let want: std::vec::Vec<u8> = (0..block_size as u64).map(vhd_parent_byte).collect();
        assert_eq!(
            out, want,
            "an all-zero bitmap must read wholly from the parent"
        );
    }

    // (c) All-ones reads wholly from the child.
    #[cfg(feature = "vhd-input")]
    #[test]
    fn vhd_arm_allocated_block_all_ones_bitmap_reads_wholly_from_child() {
        let block_size = 4096u32;
        let child =
            build_vhd_differencing_single_block(vhd::DISK_TYPE_DIFFERENCING, block_size, &[0xFF]);
        let parent = build_vhd_parent_raw(block_size as usize);
        let devices = [
            VhdDevice {
                bytes: child,
                format: ImageFormat::Vhd,
            },
            VhdDevice {
                bytes: parent,
                format: ImageFormat::Raw,
            },
        ];
        let (ok, out) = run_vhd_chain_read(&devices, 512, 0, block_size as u64);
        assert!(ok);
        let payload_off = 8u64 * 512 + 512;
        let want: std::vec::Vec<u8> = (0..block_size as u64)
            .map(|i| vhd_child_byte(payload_off + i))
            .collect();
        assert_eq!(
            out, want,
            "an all-ones bitmap must read wholly from the child"
        );
    }

    // (d) THE POLARITY PIN. A mixed bitmap reads each sector from the
    // right device. The child and parent byte patterns use different
    // moduli specifically so that negating sector_bit_is_child_owned's
    // bit test corrupts at least one half of the buffer rather than
    // producing a coincidentally-matching read.
    #[cfg(feature = "vhd-input")]
    #[test]
    fn vhd_arm_mixed_bitmap_reads_each_sector_from_the_right_device() {
        let block_size = 4096u32;
        // 0xF0: sectors 0..4 (bytes 0..2048) are the child's, sectors
        // 4..8 (bytes 2048..4096) are the parent's.
        let child =
            build_vhd_differencing_single_block(vhd::DISK_TYPE_DIFFERENCING, block_size, &[0xF0]);
        let parent = build_vhd_parent_raw(block_size as usize);
        let devices = [
            VhdDevice {
                bytes: child,
                format: ImageFormat::Vhd,
            },
            VhdDevice {
                bytes: parent,
                format: ImageFormat::Raw,
            },
        ];
        let (ok, out) = run_vhd_chain_read(&devices, 512, 0, block_size as u64);
        assert!(ok);
        let payload_off = 8u64 * 512 + 512;
        let mut want = std::vec::Vec::with_capacity(block_size as usize);
        for i in 0..2048u64 {
            want.push(vhd_child_byte(payload_off + i));
        }
        for i in 2048..block_size as u64 {
            want.push(vhd_parent_byte(i));
        }
        assert_eq!(
            out, want,
            "a mixed bitmap must serve the child-owned sectors from the child \
             and the rest from the parent"
        );
    }

    // (e) An unallocated block still descends to the parent when a device
    // follows.
    #[cfg(feature = "vhd-input")]
    #[test]
    fn vhd_arm_unallocated_block_descends_to_parent_when_a_device_follows() {
        let block_size = 4096u32;
        let child = build_vhd_unallocated_block(vhd::DISK_TYPE_DIFFERENCING, block_size);
        let parent = build_vhd_parent_raw(block_size as usize);
        let devices = [
            VhdDevice {
                bytes: child,
                format: ImageFormat::Vhd,
            },
            VhdDevice {
                bytes: parent,
                format: ImageFormat::Raw,
            },
        ];
        let (ok, out) = run_vhd_chain_read(&devices, 512, 0, block_size as u64);
        assert!(
            ok,
            "an unallocated differencing block must still descend when a parent follows"
        );
        let want: std::vec::Vec<u8> = (0..block_size as u64).map(vhd_parent_byte).collect();
        assert_eq!(out, want);
    }

    // (f) A differencing child is admitted at init when a device sits
    // behind it in its own chain, and refused when none does. Asserting
    // either for a lone device is not enough: `dev_idx + 1 >=
    // device_count` refuses that case too, so a single-device test
    // cannot tell the per-chain rule from the array-bound one.
    //
    // The second and third cases are the shape that separates them,
    // and they are the same two devices: `device_count` bounds a flat
    // array, not a chain, so whether device 1 is device 0's parent is
    // a question only the config's segmentation answers. Declared as
    // one chain the child has a parent behind it and composes;
    // declared as two -- which is how `compare diff.vhd base.raw` lays
    // its arguments out -- it has none and is refused, where
    // `dev_idx + 1 >= device_count` would have admitted it and read
    // every parent-owned sector out of an unrelated image (issues
    // #547, #614).
    #[cfg(feature = "vhd-input")]
    #[test]
    fn vhd_init_refuses_a_differencing_child_with_no_parent_in_its_own_chain() {
        for (disk_type, device_count, segments, refused, label) in [
            (
                vhd::DISK_TYPE_DIFFERENCING,
                1u32,
                &[(0u32, 1u32)][..],
                true,
                "a lone differencing device",
            ),
            (
                vhd::DISK_TYPE_DIFFERENCING,
                2u32,
                &[(0, 2)][..],
                false,
                "a differencing device at index 0 of a one-chain two-device array",
            ),
            (
                vhd::DISK_TYPE_DIFFERENCING,
                2u32,
                &[(0, 1), (1, 1)][..],
                true,
                "a differencing device at index 0 of a two-chain two-device array",
            ),
            // The controls. One header field differs from the cases
            // above and nothing else does, so an assertion that passes
            // because the synthetic footer, the hand-built cache or a
            // stub call-table entry is broken -- rather than because
            // the refusal fired -- cannot pass here.
            (
                vhd::DISK_TYPE_DYNAMIC,
                1u32,
                &[(0, 1)][..],
                false,
                "a lone dynamic device",
            ),
            (
                vhd::DISK_TYPE_DYNAMIC,
                2u32,
                &[(0, 2)][..],
                false,
                "a dynamic device at index 0 of a two-device array",
            ),
        ] {
            let _guard = VHD_LOCK.lock().unwrap_or_else(|e| e.into_inner());
            let block_size = 4096u32;
            let img = build_vhd_unallocated_block(disk_type, block_size);
            // The follower is a second raw device, exactly as a
            // two-image operation lays its arguments out. Whether it is
            // this child's parent is the segmentation's to say, which
            // is the whole point.
            let follower = build_vhd_parent_raw(block_size as usize);
            unsafe {
                VHD_SSZ = 512;
                let imgs = core::ptr::addr_of_mut!(VHD_IMAGES) as *mut *const u8;
                let lens = core::ptr::addr_of_mut!(VHD_LENS) as *mut usize;
                *imgs = img.as_ptr();
                *lens = img.len();
                *imgs.add(1) = follower.as_ptr();
                *lens.add(1) = follower.len();
            }
            let call_table = vhd_call_table();

            let mut chain_states = ChainStates::default();
            // Built by hand rather than with `single_chain`: the
            // segmentation is the variable under test here, so it is
            // spelt out per case.
            let mut chain_config = ChainConfig::new();
            chain_config.device_count = device_count;
            chain_config.segment_count = segments.len() as u32;
            for (i, (first, count)) in segments.iter().enumerate() {
                chain_config.segments[i] = shared::ChainSegment {
                    first: *first,
                    count: *count,
                };
            }
            chain_config.devices[0].format = ImageFormat::Vhd as u32;
            if device_count > 1 {
                chain_config.devices[1].format = ImageFormat::Raw as u32;
            }

            let mut cache = std::vec![0u8; 4 * MAX_SECTOR_SIZE];
            let dynamic_bufs_start = cache.as_mut_ptr() as usize;
            let mut bytes_read = 0u64;
            vhd_reset_errors();
            let ok = unsafe {
                init_chain_states(
                    &call_table,
                    &chain_config,
                    &mut chain_states,
                    device_count as usize,
                    512,
                    dynamic_bufs_start,
                    0,
                    0,
                    &mut bytes_read,
                )
            };
            unsafe {
                let imgs = core::ptr::addr_of_mut!(VHD_IMAGES) as *mut *const u8;
                *imgs = core::ptr::null();
                *imgs.add(1) = core::ptr::null();
            }
            let _ = &cache;
            let (calls, op, status) = vhd_last_error();
            if refused {
                assert!(!ok, "a differencing VHD must fail chain init: {label}");
                // Why it failed, not just that it did. `init_chain_states`
                // returns a bare bool, so without this the assertion
                // above is satisfied by any init failure at all.
                assert_eq!(
                    calls, 1,
                    "the refusal must be raised on send_error exactly once: {label}"
                );
                assert_eq!(
                    op,
                    shared::DifferencingRefusal::OPERATION,
                    "init must fail by raising the differencing refusal, not for \
                     some unrelated reason: {label}"
                );
                assert_eq!(
                    status,
                    shared::DifferencingRefusal::STATUS_VHD,
                    "the refusal must name VHD rather than VHDX: {label}"
                );
                // The reason, which is the whole of the narrowing: a
                // child is refused for having no parent in its own
                // chain and for nothing else.
                let msg = vhd_last_debug();
                assert!(
                    msg.contains("(no parent in chain)"),
                    "the refusal must say no parent is in the chain for {label}, \
                     said {msg:?}"
                );
            } else {
                assert!(
                    ok,
                    "chain init must succeed, or the refusal assertions prove \
                     nothing: {label}"
                );
                assert_eq!(calls, 0, "an admitted VHD must raise no refusal: {label}");
                // An admitted differencing child must be admitted *as*
                // one: the state the reader will consult has to carry
                // the differencing disk type, or the composing arm it
                // unlocks is never reached and this case would pass
                // while proving nothing about the lift.
                let state = chain_states.vhd_states[0]
                    .as_ref()
                    .unwrap_or_else(|| panic!("no VHD state recorded for {label}"));
                assert_eq!(
                    state.disk_type, disk_type,
                    "the recorded state must carry the fixture's disk type: {label}"
                );
            }
        }
    }

    // (g) A wholly parent-owned chunk with no device behind the child
    // fails the read rather than zero-filling.
    #[cfg(feature = "vhd-input")]
    #[test]
    fn vhd_arm_all_parent_owned_chunk_fails_without_a_following_device() {
        let block_size = 4096u32;
        let child =
            build_vhd_differencing_single_block(vhd::DISK_TYPE_DIFFERENCING, block_size, &[0x00]);
        let devices = [VhdDevice {
            bytes: child,
            format: ImageFormat::Vhd,
        }];
        let (ok, _out) = run_vhd_chain_read(&devices, 512, 0, block_size as u64);
        assert!(
            !ok,
            "a wholly parent-owned chunk with no parent device behind the child \
             must fail the read, not zero-fill"
        );
    }

    // (h) An unallocated block with no device behind the child also
    // fails -- a separate code path from (g), reached straight off
    // block_lookup's Unallocated arm rather than through the sector
    // bitmap.
    #[cfg(feature = "vhd-input")]
    #[test]
    fn vhd_arm_unallocated_block_fails_without_a_following_device() {
        let block_size = 4096u32;
        let child = build_vhd_unallocated_block(vhd::DISK_TYPE_DIFFERENCING, block_size);
        let devices = [VhdDevice {
            bytes: child,
            format: ImageFormat::Vhd,
        }];
        let (ok, _out) = run_vhd_chain_read(&devices, 512, 0, block_size as u64);
        assert!(
            !ok,
            "an unallocated block with no parent device behind the child must fail the read"
        );
    }

    // (i) A mixed chunk's parent-owned share also fails without a
    // following device -- the Mixed arm's bottom-of-chain guard, the
    // third route by which a parent-owned sector could otherwise be
    // zero-filled, reached through its own branch rather than (g)'s or
    // (h)'s.
    #[cfg(feature = "vhd-input")]
    #[test]
    fn vhd_arm_mixed_chunk_fails_without_a_following_device() {
        let block_size = 4096u32;
        let child =
            build_vhd_differencing_single_block(vhd::DISK_TYPE_DIFFERENCING, block_size, &[0xF0]);
        let devices = [VhdDevice {
            bytes: child,
            format: ImageFormat::Vhd,
        }];
        let (ok, _out) = run_vhd_chain_read(&devices, 512, 0, block_size as u64);
        assert!(
            !ok,
            "a mixed chunk's parent-owned share must fail the read with no \
             parent device behind the child"
        );
    }

    // (j) A chunk starting part way through a 512-byte sector is split at
    // the right sector rather than the chunk's own start.
    #[cfg(feature = "vhd-input")]
    #[test]
    fn vhd_arm_chunk_starting_part_way_through_a_sector() {
        let block_size = 4096u32;
        let child =
            build_vhd_differencing_single_block(vhd::DISK_TYPE_DIFFERENCING, block_size, &[0xF0]);
        let parent = build_vhd_parent_raw(block_size as usize);
        let devices = [
            VhdDevice {
                bytes: child,
                format: ImageFormat::Vhd,
            },
            VhdDevice {
                bytes: parent,
                format: ImageFormat::Raw,
            },
        ];
        let start = 100u64; // part way through sector 0, which is child-owned
        let chunk = block_size as u64 - start;
        let (ok, out) = run_vhd_chain_read(&devices, 512, start, chunk);
        assert!(ok);
        let payload_off = 8u64 * 512 + 512;
        let mut want = std::vec::Vec::with_capacity(chunk as usize);
        for i in start..2048u64 {
            want.push(vhd_child_byte(payload_off + i));
        }
        for i in 2048..block_size as u64 {
            want.push(vhd_parent_byte(i));
        }
        assert_eq!(
            out, want,
            "a chunk starting mid-sector must still split at the right sector"
        );
    }

    // (k) A chunk starting part way through a block -- not at sector 0 of
    // the block, and spanning an ownership change -- resolves the
    // block-relative first_sector correctly.
    #[cfg(feature = "vhd-input")]
    #[test]
    fn vhd_arm_chunk_starting_part_way_through_a_block() {
        let block_size = 4096u32;
        // 0x0F: sectors 0..4 are the parent's, sectors 4..8 the child's.
        let child =
            build_vhd_differencing_single_block(vhd::DISK_TYPE_DIFFERENCING, block_size, &[0x0F]);
        let parent = build_vhd_parent_raw(block_size as usize);
        let devices = [
            VhdDevice {
                bytes: child,
                format: ImageFormat::Vhd,
            },
            VhdDevice {
                bytes: parent,
                format: ImageFormat::Raw,
            },
        ];
        let start = 1536u64; // sector 3 (parent-owned), mid-block
        let chunk = 2048u64; // through sector 6, crossing into the child's run
        let (ok, out) = run_vhd_chain_read(&devices, 512, start, chunk);
        assert!(ok);
        let payload_off = 8u64 * 512 + 512;
        let mut want = std::vec::Vec::with_capacity(chunk as usize);
        for i in start..2048u64 {
            want.push(vhd_parent_byte(i));
        }
        for i in 2048..start + chunk {
            want.push(vhd_child_byte(payload_off + i));
        }
        assert_eq!(
            out, want,
            "a chunk starting part way through a block must resolve first_sector correctly"
        );
    }

    // (l) A 4096-byte device sector. Every test above runs at 512, so
    // none of them exercises the arithmetic that converts between the
    // bitmap's fixed 512-byte granule and a larger device sector.
    //
    // Two placements, because a child run shorter than a device sector
    // has two shapes. With the first block's bitmap at sector 9 (host
    // offset 4608, 512 bytes into device sector 1) the bitmap byte fetch
    // and the payload reads are both misaligned against the device's
    // sectors, and an offset mistake in either returns the wrong bytes
    // while still reporting success. With it at sector 7 the payload
    // lands at host offset 4096, so the child's 2048-byte run starts on
    // a device sector boundary and ends part way through that sector.
    #[cfg(feature = "vhd-input")]
    #[test]
    fn vhd_arm_mixed_bitmap_on_a_large_sector_device() {
        let block_size = 4096u32;
        for (first_bat_sector, payload_intra_sector, label) in [
            (9u32, 1024u64, "a payload part way into a device sector"),
            (7u32, 0u64, "a payload on a device sector boundary"),
        ] {
            let child = build_vhd_differencing_blocks(
                vhd::DISK_TYPE_DIFFERENCING,
                block_size,
                first_bat_sector,
                4096,
                &[Some(&[0xF0])],
            );
            let parent = build_vhd_parent_raw(block_size as usize);
            let devices = [
                VhdDevice {
                    bytes: child,
                    format: ImageFormat::Vhd,
                },
                VhdDevice {
                    bytes: parent,
                    format: ImageFormat::Raw,
                },
            ];
            let (ok, out) = run_vhd_chain_read(&devices, 4096, 0, block_size as u64);
            assert!(
                ok,
                "a 4096-byte-sector differencing device must compose: {label}"
            );
            let payload_off = first_bat_sector as u64 * 512 + 512;
            assert_eq!(
                payload_off % 4096,
                payload_intra_sector,
                "fixture placement: {label}"
            );
            let mut want = std::vec::Vec::with_capacity(block_size as usize);
            for i in 0..2048u64 {
                want.push(vhd_child_byte(payload_off + i));
            }
            for i in 2048..block_size as u64 {
                want.push(vhd_parent_byte(i));
            }
            assert_eq!(
                out, want,
                "a 4096-byte-sector device must resolve the same ownership as a \
                 512-byte-sector one: {label}"
            );
        }
    }

    // (m) A differencing child over a differencing child over a raw
    // parent. The Mixed and AllParent arms recurse with
    // `chain_start + dev_offset + 1`, and a two-device chain cannot tell
    // a correct index from one that happens to land on the only other
    // device. The two differencing devices are built at different
    // `first_bat_sector`s so their payloads sit at different host
    // offsets; since the child pattern is keyed on absolute offset, that
    // makes a read from the wrong device visible rather than a
    // coincidental match.
    #[cfg(feature = "vhd-input")]
    #[test]
    fn vhd_arm_composes_a_differencing_child_over_a_differencing_parent() {
        let block_size = 4096u32;
        // Top: sectors 0..4 (bytes 0..2048) are its own.
        let top = build_vhd_differencing_blocks(
            vhd::DISK_TYPE_DIFFERENCING,
            block_size,
            8,
            512,
            &[Some(&[0xF0])],
        );
        // Middle: sectors 4 and 5 (bytes 2048..3072) are its own; the
        // rest falls through to the raw parent.
        let middle = build_vhd_differencing_blocks(
            vhd::DISK_TYPE_DIFFERENCING,
            block_size,
            10,
            512,
            &[Some(&[0x0C])],
        );
        let parent = build_vhd_parent_raw(block_size as usize);
        let devices = [
            VhdDevice {
                bytes: top,
                format: ImageFormat::Vhd,
            },
            VhdDevice {
                bytes: middle,
                format: ImageFormat::Vhd,
            },
            VhdDevice {
                bytes: parent,
                format: ImageFormat::Raw,
            },
        ];
        let (ok, out) = run_vhd_chain_read(&devices, 512, 0, block_size as u64);
        assert!(ok, "a three-device differencing chain must compose");
        let top_payload = 8u64 * 512 + 512;
        let middle_payload = 10u64 * 512 + 512;
        let mut want = std::vec::Vec::with_capacity(block_size as usize);
        for i in 0..2048u64 {
            want.push(vhd_child_byte(top_payload + i));
        }
        for i in 2048..3072u64 {
            want.push(vhd_child_byte(middle_payload + i));
        }
        for i in 3072..block_size as u64 {
            want.push(vhd_parent_byte(i));
        }
        assert_eq!(
            out, want,
            "each sector must come from the first device in the chain that owns it"
        );
    }

    // (n) The bottom-of-chain guard fires for a differencing device that
    // is not the head of the chain. (g), (h) and (i) all put the
    // unparented differencing device at index 0; this one reaches the
    // same guard one level down, through the top child's Mixed arm.
    #[cfg(feature = "vhd-input")]
    #[test]
    fn vhd_arm_mid_chain_differencing_device_fails_at_the_bottom() {
        let block_size = 4096u32;
        let top = build_vhd_differencing_blocks(
            vhd::DISK_TYPE_DIFFERENCING,
            block_size,
            8,
            512,
            &[Some(&[0xF0])],
        );
        let middle = build_vhd_differencing_blocks(
            vhd::DISK_TYPE_DIFFERENCING,
            block_size,
            10,
            512,
            &[Some(&[0xF0])],
        );
        let devices = [
            VhdDevice {
                bytes: top,
                format: ImageFormat::Vhd,
            },
            VhdDevice {
                bytes: middle,
                format: ImageFormat::Vhd,
            },
        ];
        let (ok, _out) = run_vhd_chain_read(&devices, 512, 0, block_size as u64);
        assert!(
            !ok,
            "a differencing device at the bottom of the chain must fail the \
             read even when it is not the head"
        );
    }

    // (o) An ownership run crossing a bitmap byte boundary. Every arm
    // test above uses a one-byte bitmap, so only the pure coalescer
    // covers the multi-byte walk; this drives it through the arm, where
    // a wrong byte index would be read as real ownership.
    #[cfg(feature = "vhd-input")]
    #[test]
    fn vhd_arm_ownership_run_crossing_a_bitmap_byte() {
        // 8192 bytes is 16 sectors, so a two-byte bitmap. 0x0F, 0xF0
        // gives sectors 0..4 to the parent, 4..12 to the child and
        // 12..16 to the parent, so the child's run spans the byte
        // boundary at sector 8.
        let block_size = 8192u32;
        let child = build_vhd_differencing_blocks(
            vhd::DISK_TYPE_DIFFERENCING,
            block_size,
            8,
            512,
            &[Some(&[0x0F, 0xF0])],
        );
        let parent = build_vhd_parent_raw(block_size as usize);
        let devices = [
            VhdDevice {
                bytes: child,
                format: ImageFormat::Vhd,
            },
            VhdDevice {
                bytes: parent,
                format: ImageFormat::Raw,
            },
        ];
        let (ok, out) = run_vhd_chain_read(&devices, 512, 0, block_size as u64);
        assert!(ok);
        let payload_off = 8u64 * 512 + 512;
        let mut want = std::vec::Vec::with_capacity(block_size as usize);
        for i in 0..2048u64 {
            want.push(vhd_parent_byte(i));
        }
        for i in 2048..6144u64 {
            want.push(vhd_child_byte(payload_off + i));
        }
        for i in 6144..block_size as u64 {
            want.push(vhd_parent_byte(i));
        }
        assert_eq!(
            out, want,
            "a run spanning two bitmap bytes must be served as one run from \
             the right device"
        );
    }

    // (p) A chunk reaching past the block its bitmap describes is
    // refused. Every other fixture here is a single block, so nothing
    // exercised the crossing case through the arm. A bitmap describes
    // its own block only, so the sectors past the boundary have no
    // owner here, and inventing one is exactly the silent wrong read
    // the composition must never produce.
    //
    // All three ownership shapes of the described prefix are driven,
    // because they refuse by different routes. An all-parent or
    // all-child prefix is refused while the chunk is still being
    // classified -- the all-child one being the shape that would
    // otherwise fall through to a plain AllChild read and be served
    // from the next block's bitmap and payload bytes. A mixed prefix
    // classifies and is refused by the second walk that fills the
    // child's runs. Only the uniform cases are reached if
    // classification ever stops as soon as it has seen both a child run
    // and a parent run.
    #[cfg(feature = "vhd-input")]
    #[test]
    fn vhd_arm_chunk_crossing_a_block_boundary_is_refused() {
        let block_size = 4096u32;
        for (block0, label) in [
            (0xF0u8, "a prefix wholly the parent's"),
            (0x0Au8, "a prefix mixed between child and parent"),
            (0xFFu8, "a prefix wholly the child's"),
        ] {
            let child = build_vhd_differencing_blocks(
                vhd::DISK_TYPE_DIFFERENCING,
                block_size,
                8,
                512,
                &[Some(&[block0]), Some(&[0x0F])],
            );
            let parent = build_vhd_parent_raw(2 * block_size as usize);
            let devices = [
                VhdDevice {
                    bytes: child,
                    format: ImageFormat::Vhd,
                },
                VhdDevice {
                    bytes: parent,
                    format: ImageFormat::Raw,
                },
            ];
            // Starts in block 0's second half and runs into block 1.
            let (ok, _out) = run_vhd_chain_read(&devices, 512, 2048, block_size as u64);
            assert!(
                !ok,
                "a chunk reaching past the end of the block its bitmap describes \
                 must be refused, not served from the next block's sectors: {label}"
            );
        }
    }

    // (q) A chunk wholly inside the second block of a multi-block
    // differencing image. Every fixture above has one block, so the BAT
    // entry read and the block-relative first_sector were only ever
    // resolved for block 0, where a dropped block_idx term is invisible.
    #[cfg(feature = "vhd-input")]
    #[test]
    fn vhd_arm_second_block_resolves_its_own_bat_entry_and_bitmap() {
        let block_size = 4096u32;
        // Block 0's bitmap is all child, block 1's is 0x0F -- sectors
        // 0..4 parent, 4..8 child. Reading block 1 against block 0's
        // bitmap, or against block 0's payload, gives a different
        // answer in both halves.
        let child = build_vhd_differencing_blocks(
            vhd::DISK_TYPE_DIFFERENCING,
            block_size,
            8,
            512,
            &[Some(&[0xFF]), Some(&[0x0F])],
        );
        let parent = build_vhd_parent_raw(2 * block_size as usize);
        let devices = [
            VhdDevice {
                bytes: child,
                format: ImageFormat::Vhd,
            },
            VhdDevice {
                bytes: parent,
                format: ImageFormat::Raw,
            },
        ];
        let (ok, out) = run_vhd_chain_read(&devices, 512, block_size as u64, block_size as u64);
        assert!(ok, "the second block must compose");
        // Block 0 occupies sectors 8..17 (bitmap + 8 payload sectors),
        // so block 1's bitmap is at sector 17 and its payload at 9216.
        let payload1_off = 17u64 * 512 + 512;
        let mut want = std::vec::Vec::with_capacity(block_size as usize);
        for i in 0..2048u64 {
            want.push(vhd_parent_byte(block_size as u64 + i));
        }
        for i in 2048..block_size as u64 {
            want.push(vhd_child_byte(payload1_off + i));
        }
        assert_eq!(
            out, want,
            "the second block must be served from its own BAT entry, bitmap \
             and payload"
        );
    }

    // ========================================================================
    // VHDX chain-reader arm (read_chain_virtual_cluster ImageFormat::Vhdx),
    // differencing composition path.
    //
    // Shaped after the VHD harness above -- a per-device mock dispatched on
    // device_idx, two deliberately different byte patterns, and per-device
    // state built directly with `VhdxState::init`, bypassing the chain
    // config `init_chain_states` wants -- and differing from it wherever
    // the format does.
    //
    // A VHDX payload block and a sector bitmap block are both 1 MiB-aligned
    // regions, because a BAT entry has no room to say anything finer, so a
    // fixture is a run of uniform 1 MiB regions rather than VHD's 512-byte
    // ones and every fixture uses the format's 1 MiB minimum block size. A
    // bitmap block describes a whole chunk group rather than one block, so
    // ownership is given as group-relative logical sector ranges and the
    // builder turns them into bits. Both BAT index formulas and the bit
    // order are spelled out in the builder rather than taken from the vhdx
    // crate, so that a fixture cannot move with the code it is checking.
    //
    // Most fixtures give their virtual disk a whole number of chunk
    // groups, which at a 1 MiB block size is 4 GiB per group for 512-byte
    // logical sectors and 32 GiB for 4096-byte ones. That costs nothing --
    // it is metadata, and the file holds only the blocks a fixture
    // allocates. It is not a requirement, though: `build_vhdx_image_blocks`
    // takes a payload block count instead, for the partial final group a
    // real small differencing image has, where the group's sector bitmap
    // entry still sits at the group's end and so past the last payload
    // block the disk defines.
    // ========================================================================

    #[cfg(feature = "vhdx-input")]
    const VHDX_MAX_DEVS: usize = 3;
    #[cfg(feature = "vhdx-input")]
    static VHDX_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    #[cfg(feature = "vhdx-input")]
    static mut VHDX_IMAGES: [*const u8; VHDX_MAX_DEVS] = [core::ptr::null(); VHDX_MAX_DEVS];
    #[cfg(feature = "vhdx-input")]
    static mut VHDX_LENS: [usize; VHDX_MAX_DEVS] = [0; VHDX_MAX_DEVS];
    #[cfg(feature = "vhdx-input")]
    static mut VHDX_SSZ: usize = 512;
    #[cfg(feature = "vhdx-input")]
    static mut VHDX_ERR_OP: [u8; 32] = [0; 32];
    #[cfg(feature = "vhdx-input")]
    static mut VHDX_ERR_STATUS: u32 = 0;
    #[cfg(feature = "vhdx-input")]
    static mut VHDX_ERR_CALLS: u32 = 0;
    /// The last message the refusal path handed `debug_print`,
    /// null-stripped. The refusal now says whether the child it
    /// refused had a parent behind it in its own chain, which is the
    /// only place that per-chain judgement is observable from outside.
    #[cfg(feature = "vhdx-input")]
    static mut VHDX_DBG_BUF: [u8; 160] = [0u8; 160];
    #[cfg(feature = "vhdx-input")]
    static mut VHDX_DBG_LEN: usize = 0;

    /// The block size every fixture uses: the format's 1 MiB minimum,
    /// which is also the sector bitmap block size.
    #[cfg(feature = "vhdx-input")]
    const VHDX_FIX_BLOCK_SIZE: u32 = 1024 * 1024;
    #[cfg(feature = "vhdx-input")]
    const VHDX_FIX_METADATA_OFFSET: u64 = 0x10_0000;
    #[cfg(feature = "vhdx-input")]
    const VHDX_FIX_METADATA_LENGTH: u32 = 0x10_0000;
    #[cfg(feature = "vhdx-input")]
    const VHDX_FIX_BAT_OFFSET: u64 = 0x20_0000;
    /// 1 MiB of BAT is 131072 entries, which covers the largest BAT any
    /// fixture here declares -- 32769 entries, for an image with
    /// 4096-byte logical sectors.
    #[cfg(feature = "vhdx-input")]
    const VHDX_FIX_BAT_LENGTH: u32 = 0x10_0000;
    /// Where the first payload or sector bitmap block is placed; they
    /// follow one another at the block size from here.
    #[cfg(feature = "vhdx-input")]
    const VHDX_FIX_FIRST_BLOCK: u64 = 0x30_0000;

    /// Differencing child byte at absolute host offset `o`.
    #[cfg(feature = "vhdx-input")]
    fn vhdx_child_byte(o: u64) -> u8 {
        (o % 251) as u8
    }
    /// Parent (backing) device byte at virtual offset `o`; a distinct
    /// period and a +1 bias so a wrong-device read cannot silently match
    /// the child's pattern.
    #[cfg(feature = "vhdx-input")]
    fn vhdx_parent_byte(o: u64) -> u8 {
        ((o % 241) as u8).wrapping_add(1)
    }

    /// Per-device mock: fails any sector at/beyond the device length so a
    /// read the arm fails to clamp surfaces as an error, not fabricated
    /// bytes.
    ///
    /// It also refuses a read at any size but the device's own, for the
    /// same reason the VHD mock above does: without that, the mock
    /// derives its byte offset from `sector * sector_size` and lands on
    /// the right bytes even when told the wrong size, which hides every
    /// sector-size mistake from every test.
    #[cfg(feature = "vhdx-input")]
    unsafe extern "C" fn vhdx_read_sector(
        device_idx: u32,
        sector: u64,
        out_buf: *mut u8,
        sector_size: usize,
    ) -> bool {
        let d = device_idx as usize;
        if d >= VHDX_MAX_DEVS {
            return false;
        }
        if sector_size != VHDX_SSZ {
            return false;
        }
        let imgs = core::ptr::addr_of!(VHDX_IMAGES) as *const *const u8;
        let lens = core::ptr::addr_of!(VHDX_LENS) as *const usize;
        let ptr = *imgs.add(d);
        let len = *lens.add(d);
        if ptr.is_null() {
            return false;
        }
        let start = match (sector as usize).checked_mul(sector_size) {
            Some(s) => s,
            None => return false,
        };
        if start + sector_size > len {
            return false;
        }
        core::ptr::copy_nonoverlapping(ptr.add(start), out_buf, sector_size);
        true
    }

    #[cfg(feature = "vhdx-input")]
    unsafe extern "C" fn vhdx_capacity(device_idx: u32) -> u64 {
        let d = device_idx as usize;
        if d >= VHDX_MAX_DEVS {
            return 0;
        }
        let lens = core::ptr::addr_of!(VHDX_LENS) as *const usize;
        (*lens.add(d) / VHDX_SSZ) as u64
    }

    #[cfg(feature = "vhdx-input")]
    unsafe extern "C" fn vhdx_ssz(_device_idx: u32) -> usize {
        VHDX_SSZ
    }

    /// Record what `send_error` was called with.
    ///
    /// `init_chain_states` returns a bare `bool`, so this channel
    /// carries the only evidence of *why* a device was rejected. A test
    /// that asserts the return value alone passes for any init failure,
    /// including a broken fixture, which is exactly the failure the
    /// differencing refusal must not be confused with.
    ///
    /// Deliberately its own statics rather than the VHD recorder's: the
    /// two harnesses serialise on different mutexes, so a shared
    /// recorder would let a VHD test and a VHDX test race for it.
    #[cfg(feature = "vhdx-input")]
    unsafe extern "C" fn vhdx_send_err(op: *const u8, _sub: *const u8, _off: u64, status: u32) {
        VHDX_ERR_CALLS += 1;
        VHDX_ERR_STATUS = status;
        let dst = core::ptr::addr_of_mut!(VHDX_ERR_OP) as *mut u8;
        core::ptr::write_bytes(dst, 0, 32);
        for i in 0..31 {
            let b = *op.add(i);
            *dst.add(i) = b;
            if b == 0 {
                break;
            }
        }
    }

    #[cfg(feature = "vhdx-input")]
    fn vhdx_reset_errors() {
        unsafe {
            VHDX_ERR_CALLS = 0;
            VHDX_ERR_STATUS = 0;
            let dst = core::ptr::addr_of_mut!(VHDX_ERR_OP) as *mut u8;
            core::ptr::write_bytes(dst, 0, 32);
            let dbg = core::ptr::addr_of_mut!(VHDX_DBG_BUF) as *mut u8;
            core::ptr::write_bytes(dbg, 0, 160);
            VHDX_DBG_LEN = 0;
        }
    }

    /// How many times `send_error` was called since the last reset, the
    /// operation marker of the last call, and its status.
    #[cfg(feature = "vhdx-input")]
    fn vhdx_last_error() -> (u32, std::string::String, u32) {
        unsafe {
            let src = core::ptr::addr_of!(VHDX_ERR_OP) as *const u8;
            let mut n = 0usize;
            while n < 32 && *src.add(n) != 0 {
                n += 1;
            }
            let op =
                core::str::from_utf8(core::slice::from_raw_parts(src, n)).unwrap_or("<not utf-8>");
            (
                VHDX_ERR_CALLS,
                std::string::String::from(op),
                VHDX_ERR_STATUS,
            )
        }
    }

    #[cfg(feature = "vhdx-input")]
    unsafe extern "C" fn vhdx_dbg(msg: *const u8) {
        let mut n = 0usize;
        while n < 159 && *msg.add(n) != 0 {
            n += 1;
        }
        let dst = core::ptr::addr_of_mut!(VHDX_DBG_BUF) as *mut u8;
        core::ptr::write_bytes(dst, 0, 160);
        core::ptr::copy_nonoverlapping(msg, dst, n);
        VHDX_DBG_LEN = n;
    }

    /// The last `debug_print` message since the last reset.
    #[cfg(feature = "vhdx-input")]
    fn vhdx_last_debug() -> std::string::String {
        unsafe {
            let n = VHDX_DBG_LEN;
            let src = core::ptr::addr_of!(VHDX_DBG_BUF) as *const u8;
            let slice = core::slice::from_raw_parts(src, n);
            std::string::String::from_utf8_lossy(slice).into_owned()
        }
    }

    #[cfg(feature = "vhdx-input")]
    fn vhdx_call_table() -> shared::CallTable {
        shared::CallTable {
            read_input_sector: vhdx_read_sector,
            get_input_capacity: vhdx_capacity,
            get_input_sector_size: vhdx_ssz,
            send_error: vhdx_send_err,
            debug_print: vhdx_dbg,
            ..stub_call_table()
        }
    }

    #[cfg(feature = "vhdx-input")]
    fn vhdx_put_u64(img: &mut [u8], off: usize, val: u64) {
        img[off..off + 8].copy_from_slice(&val.to_le_bytes());
    }

    /// What a fixture's BAT says about one payload block.
    #[cfg(feature = "vhdx-input")]
    #[derive(Clone, Copy)]
    enum VhdxBlockState {
        NotPresent,
        Zero,
        FullyPresent,
        PartiallyPresent,
    }

    /// One chunk group's sector bitmap.
    #[cfg(feature = "vhdx-input")]
    struct VhdxGroupBitmap<'a> {
        /// Index of the chunk group the bitmap describes.
        group: u64,
        /// `SB_BLOCK_PRESENT` or `SB_BLOCK_NOT_PRESENT`.
        state: u64,
        /// Logical sectors the child owns, numbered from the group's
        /// first byte rather than the block's. Given as ranges so a
        /// fixture can cross bitmap byte boundaries without
        /// hand-assembling the bytes, which is how every VHDX fixture
        /// here ends up with more than one bitmap byte in play.
        child_sectors: &'a [core::ops::Range<u32>],
    }

    /// A built fixture: its bytes, and where each requested block's
    /// payload landed.
    #[cfg(feature = "vhdx-input")]
    struct VhdxFixture {
        bytes: std::vec::Vec<u8>,
        /// Host byte offset of the payload of each entry of the `blocks`
        /// argument, in order; zero for a block with no payload.
        block_offsets: std::vec::Vec<u64>,
    }

    /// A device in the mock chain: its raw bytes and its detected format.
    #[cfg(feature = "vhdx-input")]
    struct VhdxDevice {
        bytes: std::vec::Vec<u8>,
        format: ImageFormat,
    }

    /// Payload blocks one chunk group holds, from the format's own
    /// definition of `chunk_ratio` at the fixtures' block size.
    #[cfg(feature = "vhdx-input")]
    fn vhdx_chunk_ratio(logical_sector_size: u32) -> u64 {
        (1u64 << 23) * u64::from(logical_sector_size) / u64::from(VHDX_FIX_BLOCK_SIZE)
    }

    /// Build a VHDX whose BAT says `blocks` and whose sector bitmap
    /// blocks say `bitmaps`.
    ///
    /// `group_count` sets the virtual disk size to that many whole chunk
    /// groups. `blocks` names payload blocks by index, so a fixture can
    /// place one anywhere in the disk without materialising the blocks
    /// before it; an allocated one gets a 1 MiB payload region filled
    /// with the child's byte pattern. `bitmaps` names chunk groups the
    /// same way.
    #[cfg(feature = "vhdx-input")]
    fn build_vhdx_image(
        logical_sector_size: u32,
        has_parent: bool,
        group_count: u64,
        blocks: &[(u64, VhdxBlockState)],
        bitmaps: &[VhdxGroupBitmap<'_>],
    ) -> VhdxFixture {
        let payload_blocks = group_count * vhdx_chunk_ratio(logical_sector_size);
        build_vhdx_image_blocks(
            logical_sector_size,
            has_parent,
            payload_blocks,
            blocks,
            bitmaps,
        )
    }

    /// `build_vhdx_image` with the virtual disk given as a payload block
    /// count, so a fixture can stop part way through a chunk group the
    /// way a small real image does.
    #[cfg(feature = "vhdx-input")]
    fn build_vhdx_image_blocks(
        logical_sector_size: u32,
        has_parent: bool,
        payload_blocks: u64,
        blocks: &[(u64, VhdxBlockState)],
        bitmaps: &[VhdxGroupBitmap<'_>],
    ) -> VhdxFixture {
        let chunk_ratio = vhdx_chunk_ratio(logical_sector_size);
        let block_size = u64::from(VHDX_FIX_BLOCK_SIZE);
        let virtual_disk_size = payload_blocks * block_size;
        // A differencing BAT is whole groups of chunk_ratio + 1 entries;
        // one with no parent stops at the last payload entry, so it
        // holds the bitmap entry of every group but the last, as
        // SPEC(VHDX) 2.5 and qemu's `vhdx_calc_bat_entries` count it:
        // n + (n - 1) / chunk_ratio. Spelled out here rather than taken
        // from the crate under test, so the fixture stays an
        // independent oracle for the count the crate computes.
        let total_bat_entries = if has_parent {
            payload_blocks.div_ceil(chunk_ratio) * (chunk_ratio + 1)
        } else {
            payload_blocks + payload_blocks.saturating_sub(1) / chunk_ratio
        };
        assert!(
            total_bat_entries * 8 <= u64::from(VHDX_FIX_BAT_LENGTH),
            "the fixture BAT region cannot hold {total_bat_entries} entries"
        );

        let payload_regions = blocks
            .iter()
            .filter(|(_, s)| {
                matches!(
                    s,
                    VhdxBlockState::FullyPresent | VhdxBlockState::PartiallyPresent
                )
            })
            .count();
        let bitmap_regions = bitmaps
            .iter()
            .filter(|b| b.state == vhdx::SB_BLOCK_PRESENT)
            .count();
        let total_len = VHDX_FIX_FIRST_BLOCK as usize
            + (payload_regions + bitmap_regions) * block_size as usize;
        let mut img = std::vec![0u8; total_len];

        vhdx::build_file_identifier(&mut img[..0x1_0000]);
        vhdx::build_header(&mut img[0x1_0000..0x1_1000], 2);
        vhdx::build_header(&mut img[0x2_0000..0x2_1000], 1);
        vhdx::build_region_table(
            &mut img[0x3_0000..0x4_0000],
            VHDX_FIX_BAT_OFFSET,
            VHDX_FIX_BAT_LENGTH,
            VHDX_FIX_METADATA_OFFSET,
            VHDX_FIX_METADATA_LENGTH,
        );
        vhdx::build_metadata(
            &mut img[VHDX_FIX_METADATA_OFFSET as usize..],
            VHDX_FIX_BLOCK_SIZE,
            virtual_disk_size,
            logical_sector_size,
            logical_sector_size,
            false,
            has_parent,
        );

        let mut next_region = VHDX_FIX_FIRST_BLOCK;
        let mut block_offsets = std::vec::Vec::with_capacity(blocks.len());
        for (block_index, state) in blocks {
            // A payload block's own BAT index is its block index plus
            // the sector bitmap entry that ends each whole group before
            // it.
            let bat_index = block_index + block_index / chunk_ratio;
            let entry = match state {
                VhdxBlockState::NotPresent => {
                    block_offsets.push(0);
                    vhdx::build_bat_entry(vhdx::PAYLOAD_BLOCK_NOT_PRESENT, 0)
                }
                VhdxBlockState::Zero => {
                    block_offsets.push(0);
                    vhdx::build_bat_entry(vhdx::PAYLOAD_BLOCK_ZERO, 0)
                }
                VhdxBlockState::FullyPresent | VhdxBlockState::PartiallyPresent => {
                    let payload = next_region;
                    next_region += block_size;
                    for i in 0..block_size {
                        img[(payload + i) as usize] = vhdx_child_byte(payload + i);
                    }
                    block_offsets.push(payload);
                    let payload_state = match state {
                        VhdxBlockState::FullyPresent => vhdx::PAYLOAD_BLOCK_FULLY_PRESENT,
                        _ => vhdx::PAYLOAD_BLOCK_PARTIALLY_PRESENT,
                    };
                    vhdx::build_bat_entry(payload_state, payload)
                }
            };
            vhdx_put_u64(
                &mut img,
                (VHDX_FIX_BAT_OFFSET + bat_index * 8) as usize,
                entry,
            );
        }

        for bitmap in bitmaps {
            // A group is chunk_ratio payload entries followed by the one
            // sector bitmap entry that covers all of them.
            let sb_index = bitmap.group * (chunk_ratio + 1) + chunk_ratio;
            let entry = if bitmap.state == vhdx::SB_BLOCK_PRESENT {
                let base = next_region;
                next_region += block_size;
                for range in bitmap.child_sectors {
                    for sector in range.clone() {
                        // Least significant bit first, the opposite of
                        // VHD. Written out rather than taken from the
                        // crate's own bit test, which would move with it.
                        img[base as usize + sector as usize / 8] |= 1 << (sector % 8);
                    }
                }
                vhdx::build_bat_entry(vhdx::SB_BLOCK_PRESENT, base)
            } else {
                vhdx::build_bat_entry(bitmap.state, 0)
            };
            vhdx_put_u64(
                &mut img,
                (VHDX_FIX_BAT_OFFSET + sb_index * 8) as usize,
                entry,
            );
        }

        VhdxFixture {
            bytes: img,
            block_offsets,
        }
    }

    /// A raw backing device of `len` bytes, filled with the parent's byte
    /// pattern keyed on virtual (= host, for a raw device) offset.
    #[cfg(feature = "vhdx-input")]
    fn build_vhdx_parent_raw(len: usize) -> std::vec::Vec<u8> {
        let mut img = std::vec![0u8; len];
        for (i, b) in img.iter_mut().enumerate() {
            *b = vhdx_parent_byte(i as u64);
        }
        img
    }

    /// The bytes a composed read must return: the child's payload
    /// wherever the chunk group's bitmap gives the logical sector to the
    /// child, and the backing device's otherwise. Derived from the same
    /// sector ranges the fixture was built from, through the format's
    /// definitions rather than the code under test.
    #[cfg(feature = "vhdx-input")]
    fn vhdx_expected(
        virtual_offset: u64,
        len: u64,
        payload_host_base: u64,
        logical_sector_size: u32,
        child_sectors: &[core::ops::Range<u32>],
    ) -> std::vec::Vec<u8> {
        let lss = u64::from(logical_sector_size);
        // A chunk group covers 2^23 logical sectors whatever the block
        // size, which is what makes bitmap bits group-relative.
        let group_bytes = (1u64 << 23) * lss;
        let block_size = u64::from(VHDX_FIX_BLOCK_SIZE);
        let mut want = std::vec::Vec::with_capacity(len as usize);
        for i in 0..len {
            let v = virtual_offset + i;
            let sector = ((v % group_bytes) / lss) as u32;
            if child_sectors.iter().any(|r| r.contains(&sector)) {
                want.push(vhdx_child_byte(payload_host_base + v % block_size));
            } else {
                want.push(vhdx_parent_byte(v));
            }
        }
        want
    }

    /// Init per-device VHDX state directly (bypassing the chain config
    /// `init_chain_states` requires, which these fixtures do not carry)
    /// and run one span through `read_chain_virtual_cluster`. Returns
    /// whether the read succeeded and the output buffer, sentinel-filled
    /// beforehand so a false return that leaves the buffer untouched is
    /// visibly wrong rather than a coincidental match.
    #[cfg(feature = "vhdx-input")]
    fn run_vhdx_chain_read(
        devices: &[VhdxDevice],
        sector_size: usize,
        virtual_offset: u64,
        chunk_size: u64,
    ) -> (bool, std::vec::Vec<u8>) {
        // The mock's device table is process-wide mutable state, so one
        // test at a time. Recovering the poisoned guard rather than
        // unwrapping it matters because the asserts below run while it
        // is held: unwrapping would turn the first genuine failure into
        // a PoisonError in every later test, hiding the one that
        // actually broke.
        let _guard = VHDX_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        assert!(devices.len() <= VHDX_MAX_DEVS);

        unsafe {
            VHDX_SSZ = sector_size;
            let imgs = core::ptr::addr_of_mut!(VHDX_IMAGES) as *mut *const u8;
            let lens = core::ptr::addr_of_mut!(VHDX_LENS) as *mut usize;
            for i in 0..VHDX_MAX_DEVS {
                if i < devices.len() {
                    *imgs.add(i) = devices[i].bytes.as_ptr();
                    *lens.add(i) = devices[i].bytes.len();
                } else {
                    *imgs.add(i) = core::ptr::null();
                    *lens.add(i) = 0;
                }
            }
        }
        let call_table = vhdx_call_table();

        // Two cache buffers (BAT + data) per device, kept alive for the
        // read.
        let mut caches: std::vec::Vec<std::vec::Vec<u8>> = std::vec::Vec::new();
        for _ in 0..devices.len() {
            caches.push(std::vec![0u8; MAX_SECTOR_SIZE]);
            caches.push(std::vec![0u8; MAX_SECTOR_SIZE]);
        }

        let mut chain_states = ChainStates::default();
        let mut chain_config = ChainConfig::single_chain(devices.len() as u32);

        let mut bytes_read = 0u64;
        for (i, d) in devices.iter().enumerate() {
            chain_config.devices[i].format = d.format as u32;
            chain_config.devices[i].data_device_idx = 0;
            if matches!(d.format, ImageFormat::Vhdx) {
                let cap = unsafe { (call_table.get_input_capacity)(i as u32) };
                let bat_buf = caches[i * 2].as_mut_ptr();
                let data_buf = caches[i * 2 + 1].as_mut_ptr();
                chain_states.vhdx_states[i] = unsafe {
                    VhdxState::init(
                        &call_table,
                        i as u32,
                        sector_size,
                        cap,
                        bat_buf,
                        data_buf,
                        &mut bytes_read,
                    )
                };
                assert!(
                    chain_states.vhdx_states[i].is_some(),
                    "VhdxState::init should succeed for a valid synthetic image (device {i})"
                );
            }
        }

        let mut compressed_buf = std::vec![0u8; COMPRESSED_BUF_SIZE];
        let mut staging_buf = std::vec![0u8; MAX_CLUSTER_SIZE];
        let mut staging_cluster_offset = u64::MAX;

        let mut out = std::vec![0xAAu8; chunk_size as usize];
        let ok = unsafe {
            read_chain_virtual_cluster(
                &call_table,
                0,
                devices.len(),
                virtual_offset,
                out.as_mut_ptr(),
                chunk_size,
                sector_size,
                &chain_config,
                &mut chain_states,
                compressed_buf.as_mut_ptr(),
                staging_buf.as_mut_ptr(),
                &mut staging_cluster_offset,
                None,
                None,
                0,
                &mut bytes_read,
            )
        };
        unsafe {
            let imgs = core::ptr::addr_of_mut!(VHDX_IMAGES) as *mut *const u8;
            for i in 0..VHDX_MAX_DEVS {
                *imgs.add(i) = core::ptr::null();
            }
        }
        (ok, out)
    }

    /// The chunk size every composing test reads: 64 KiB, which is 128
    /// logical sectors and so sixteen bitmap bytes at a 512-byte logical
    /// sector size.
    #[cfg(feature = "vhdx-input")]
    const VHDX_CHUNK: u64 = 64 * 1024;

    /// A differencing child and a raw backing device, the shape most of
    /// the composing tests below drive.
    #[cfg(feature = "vhdx-input")]
    fn vhdx_chain_with_parent(child: std::vec::Vec<u8>, parent_len: usize) -> [VhdxDevice; 2] {
        [
            VhdxDevice {
                bytes: child,
                format: ImageFormat::Vhdx,
            },
            VhdxDevice {
                bytes: build_vhdx_parent_raw(parent_len),
                format: ImageFormat::Raw,
            },
        ]
    }

    /// A lone differencing child with nothing behind it.
    #[cfg(feature = "vhdx-input")]
    fn vhdx_chain_alone(child: std::vec::Vec<u8>) -> [VhdxDevice; 1] {
        [VhdxDevice {
            bytes: child,
            format: ImageFormat::Vhdx,
        }]
    }

    // A partially present block whose bitmap gives every sector to the
    // child reads entirely from the child's payload. Were this to fail,
    // the composition would be serving the parent for sectors the child
    // holds, losing every write the child ever made.
    #[cfg(feature = "vhdx-input")]
    #[test]
    fn vhdx_arm_wholly_child_owned_block_reads_from_the_child() {
        let child_sectors = [0u32..2048];
        let fixture = build_vhdx_image(
            512,
            true,
            1,
            &[(0, VhdxBlockState::PartiallyPresent)],
            &[VhdxGroupBitmap {
                group: 0,
                state: vhdx::SB_BLOCK_PRESENT,
                child_sectors: &child_sectors,
            }],
        );
        let payload = fixture.block_offsets[0];
        let devices = vhdx_chain_with_parent(fixture.bytes, 2 * 1024 * 1024);
        let (ok, out) = run_vhdx_chain_read(&devices, 512, 0, VHDX_CHUNK);
        assert!(ok, "a wholly child-owned chunk must read");
        assert_eq!(
            out,
            vhdx_expected(0, VHDX_CHUNK, payload, 512, &child_sectors),
            "every sector the bitmap gives to the child must come from the \
             child's own payload"
        );
    }

    // The mirror image: a partially present block whose bitmap gives no
    // sector to the child reads entirely from the device behind it. Were
    // this to fail, the child's payload -- which for such a block holds
    // nothing the image ever wrote -- would be served as data.
    #[cfg(feature = "vhdx-input")]
    #[test]
    fn vhdx_arm_wholly_parent_owned_block_reads_from_the_parent() {
        let child_sectors: [core::ops::Range<u32>; 0] = [];
        let fixture = build_vhdx_image(
            512,
            true,
            1,
            &[(0, VhdxBlockState::PartiallyPresent)],
            &[VhdxGroupBitmap {
                group: 0,
                state: vhdx::SB_BLOCK_PRESENT,
                child_sectors: &child_sectors,
            }],
        );
        let payload = fixture.block_offsets[0];
        let devices = vhdx_chain_with_parent(fixture.bytes, 2 * 1024 * 1024);
        let (ok, out) = run_vhdx_chain_read(&devices, 512, 0, VHDX_CHUNK);
        assert!(ok, "a wholly parent-owned chunk must read");
        assert_eq!(
            out,
            vhdx_expected(0, VHDX_CHUNK, payload, 512, &child_sectors),
            "a chunk the bitmap leaves wholly to the parent must come from \
             the device behind the child"
        );
    }

    // A bitmap that changes owner part way through the chunk. The ranges
    // are deliberately asymmetric within their bitmap bytes: a bit order
    // read from the wrong end would select a different set of sectors
    // and the comparison would fail, which is the whole point, because
    // VHDX numbers bitmap bits from the least significant bit and VHD
    // from the most.
    #[cfg(feature = "vhdx-input")]
    #[test]
    fn vhdx_arm_mixed_block_reads_each_sector_from_the_right_device() {
        let child_sectors = [1u32..4, 9..14, 70..133];
        let fixture = build_vhdx_image(
            512,
            true,
            1,
            &[(0, VhdxBlockState::PartiallyPresent)],
            &[VhdxGroupBitmap {
                group: 0,
                state: vhdx::SB_BLOCK_PRESENT,
                child_sectors: &child_sectors,
            }],
        );
        let payload = fixture.block_offsets[0];
        let devices = vhdx_chain_with_parent(fixture.bytes, 2 * 1024 * 1024);
        let (ok, out) = run_vhdx_chain_read(&devices, 512, 0, VHDX_CHUNK);
        assert!(ok, "a mixed chunk must read");
        assert_eq!(
            out,
            vhdx_expected(0, VHDX_CHUNK, payload, 512, &child_sectors),
            "each logical sector of a mixed chunk must be served from the \
             device its bitmap bit names"
        );
    }

    // The shape of a real small differencing image, and of the project's
    // own VHDX differencing fixture: a 16 MiB disk, which at a 1 MiB
    // block size and 512-byte logical sectors is sixteen payload blocks
    // and so a small fraction of one 4096-block chunk group. The group's
    // sector bitmap entry sits at BAT entry 4096 regardless, far past
    // the seventeen entries an image with no parent would need, so a
    // reader that bounds the bitmap lookup by that shorter count cannot
    // resolve the ownership of any block in this image at all.
    #[cfg(feature = "vhdx-input")]
    #[test]
    fn vhdx_arm_mixed_block_in_a_partial_chunk_group() {
        // Block 5 begins at virtual 5 MiB, which is the chunk group's
        // sector 10240; the ranges are asymmetric within their bitmap
        // bytes for the same reason the whole-group mixed case above
        // makes them so.
        let child_sectors = [10241u32..10244, 10249..10254, 10310..10373];
        let fixture = build_vhdx_image_blocks(
            512,
            true,
            16,
            &[(5, VhdxBlockState::PartiallyPresent)],
            &[VhdxGroupBitmap {
                group: 0,
                state: vhdx::SB_BLOCK_PRESENT,
                child_sectors: &child_sectors,
            }],
        );
        let payload = fixture.block_offsets[0];
        let devices = vhdx_chain_with_parent(fixture.bytes, 16 * 1024 * 1024);
        let offset = 5 * u64::from(VHDX_FIX_BLOCK_SIZE);
        let (ok, out) = run_vhdx_chain_read(&devices, 512, offset, VHDX_CHUNK);
        assert!(
            ok,
            "a mixed chunk in a disk shorter than one chunk group must read"
        );
        assert_eq!(
            out,
            vhdx_expected(offset, VHDX_CHUNK, payload, 512, &child_sectors),
            "a partial final chunk group's sector bitmap must still be \
             reachable, so each sector comes from the device its bit names"
        );
    }

    // The same partial-final-group case at 4096-byte logical sectors.
    // Sixteen payload blocks is still a small fraction of one chunk
    // group, but block 5's own bitmap bits now start at a different
    // sector index: 5 * (block_size / logical_sector_size) = 5 * 256 =
    // 1280, against 5 * 2048 = 10240 at 512-byte sectors. The group's
    // sector bitmap entry still sits at BAT entry chunk_ratio(4096) =
    // 32768 regardless, far past this image's seventeen real entries,
    // so this exercises the same far-past-the-declared-count bitmap
    // reach as the 512-byte case above, at the sector size that
    // changes the stride.
    #[cfg(feature = "vhdx-input")]
    #[test]
    fn vhdx_arm_mixed_block_in_a_partial_chunk_group_at_4k_sectors() {
        let child_sectors = [1281u32..1284, 1289..1294, 1350..1373];
        let blocks = [(5, VhdxBlockState::PartiallyPresent)];
        let bitmaps = [VhdxGroupBitmap {
            group: 0,
            state: vhdx::SB_BLOCK_PRESENT,
            child_sectors: &child_sectors,
        }];
        let fixture = build_vhdx_image_blocks(4096, true, 16, &blocks, &bitmaps);
        let payload = fixture.block_offsets[0];
        let devices = vhdx_chain_with_parent(fixture.bytes, 16 * 1024 * 1024);
        let offset = 5 * u64::from(VHDX_FIX_BLOCK_SIZE);
        let (ok, out) = run_vhdx_chain_read(&devices, 512, offset, VHDX_CHUNK);
        assert!(
            ok,
            "a mixed chunk in a disk shorter than one chunk group must read at 4096-byte \
             sectors too"
        );
        assert_eq!(
            out,
            vhdx_expected(offset, VHDX_CHUNK, payload, 4096, &child_sectors),
            "a partial final chunk group's sector bitmap must still be reachable at this \
             sector size too, so each sector comes from the device its bit names"
        );
    }

    // The same mixed case on an image whose logical sectors are 4096
    // bytes, read through a device whose sectors are 512. The bitmap's
    // granule is the image's logical sector and not the device's, so
    // every bit here describes eight times as much data as it does
    // above; measuring the bitmap in device sectors instead would hand
    // back a different set of bytes.
    #[cfg(feature = "vhdx-input")]
    #[test]
    fn vhdx_arm_mixed_block_at_a_four_kilobyte_logical_sector_size() {
        let child_sectors = [1u32..4, 9..14];
        let fixture = build_vhdx_image(
            4096,
            true,
            1,
            &[(0, VhdxBlockState::PartiallyPresent)],
            &[VhdxGroupBitmap {
                group: 0,
                state: vhdx::SB_BLOCK_PRESENT,
                child_sectors: &child_sectors,
            }],
        );
        let payload = fixture.block_offsets[0];
        let devices = vhdx_chain_with_parent(fixture.bytes, 2 * 1024 * 1024);
        let (ok, out) = run_vhdx_chain_read(&devices, 512, 0, VHDX_CHUNK);
        assert!(ok, "a mixed chunk with 4096-byte logical sectors must read");
        assert_eq!(
            out,
            vhdx_expected(0, VHDX_CHUNK, payload, 4096, &child_sectors),
            "ownership must be measured in the image's own logical sectors, \
             not the device's"
        );
    }

    // An ownership run that starts in one bitmap byte and ends in the
    // next. A coalescer that never advances past its first bitmap byte
    // ends the run at sector 8 and serves the rest from the wrong
    // device.
    #[cfg(feature = "vhdx-input")]
    #[test]
    fn vhdx_arm_ownership_run_crossing_a_bitmap_byte_boundary() {
        // Sectors 5..12: bits 5, 6 and 7 of the first bitmap byte and
        // bits 0..4 of the second.
        let child_sectors = [5u32..12];
        let fixture = build_vhdx_image(
            512,
            true,
            1,
            &[(0, VhdxBlockState::PartiallyPresent)],
            &[VhdxGroupBitmap {
                group: 0,
                state: vhdx::SB_BLOCK_PRESENT,
                child_sectors: &child_sectors,
            }],
        );
        let payload = fixture.block_offsets[0];
        let devices = vhdx_chain_with_parent(fixture.bytes, 2 * 1024 * 1024);
        let (ok, out) = run_vhdx_chain_read(&devices, 512, 0, VHDX_CHUNK);
        assert!(
            ok,
            "a chunk whose ownership run spans two bitmap bytes must read"
        );
        assert_eq!(
            out,
            vhdx_expected(0, VHDX_CHUNK, payload, 512, &child_sectors),
            "an ownership run spanning two bitmap bytes must be served as one \
             run from the right device"
        );
    }

    // A block that is not the first of its chunk group. VHDX numbers
    // bitmap bits from the group's first byte rather than the block's,
    // so block 1's sectors are described by bits 2048 onwards. Reading
    // this block against bits 0 onwards would answer with block 0's
    // ownership, which this fixture makes wholly the child's so that the
    // mistake is visible in every byte of the chunk.
    #[cfg(feature = "vhdx-input")]
    #[test]
    fn vhdx_arm_block_later_in_a_chunk_group_uses_its_own_bitmap_bits() {
        let child_sectors = [0u32..2048, 2049..2052, 2057..2062];
        let fixture = build_vhdx_image(
            512,
            true,
            1,
            &[
                (0, VhdxBlockState::PartiallyPresent),
                (1, VhdxBlockState::PartiallyPresent),
            ],
            &[VhdxGroupBitmap {
                group: 0,
                state: vhdx::SB_BLOCK_PRESENT,
                child_sectors: &child_sectors,
            }],
        );
        let payload = fixture.block_offsets[1];
        let devices = vhdx_chain_with_parent(fixture.bytes, 4 * 1024 * 1024);
        let block_size = u64::from(VHDX_FIX_BLOCK_SIZE);
        let (ok, out) = run_vhdx_chain_read(&devices, 512, block_size, VHDX_CHUNK);
        assert!(ok, "a block later in its chunk group must read");
        assert_eq!(
            out,
            vhdx_expected(block_size, VHDX_CHUNK, payload, 512, &child_sectors),
            "a block's ownership must be read from the bitmap bits numbered \
             across its chunk group, not from the group's first bits"
        );
    }

    // A block in the second chunk group. Its sector bitmap entry is not
    // the one the first group's is, and the only thing that distinguishes
    // the two is the group stride of chunk_ratio + 1 entries: without the
    // stride, the lookup lands on a payload entry instead and the read
    // fails. Nothing behind the child, because the block sits 4 GiB into
    // the virtual disk and no mock backing device reaches that far; the
    // chunk is wholly the child's, which needs no parent.
    #[cfg(feature = "vhdx-input")]
    #[test]
    fn vhdx_arm_block_in_the_second_chunk_group_finds_its_own_bitmap() {
        let child_sectors = [0u32..128];
        let chunk_ratio = vhdx_chunk_ratio(512);
        let fixture = build_vhdx_image(
            512,
            true,
            2,
            &[(chunk_ratio, VhdxBlockState::PartiallyPresent)],
            &[VhdxGroupBitmap {
                group: 1,
                state: vhdx::SB_BLOCK_PRESENT,
                child_sectors: &child_sectors,
            }],
        );
        let payload = fixture.block_offsets[0];
        let devices = vhdx_chain_alone(fixture.bytes);
        let group_bytes = chunk_ratio * u64::from(VHDX_FIX_BLOCK_SIZE);
        let (ok, out) = run_vhdx_chain_read(&devices, 512, group_bytes, VHDX_CHUNK);
        assert!(
            ok,
            "a block in the second chunk group must find its sector bitmap"
        );
        assert_eq!(
            out,
            vhdx_expected(group_bytes, VHDX_CHUNK, payload, 512, &child_sectors),
            "a chunk group's sector bitmap entry must be found at the group's \
             own stride through the BAT"
        );
    }

    // The same second-chunk-group case at 4096-byte logical sectors.
    // chunk_ratio(4096) is 32768 against 4096 at 512-byte sectors, so
    // the group's own sector bitmap entry sits eight times further
    // into the BAT and the block this test reads sits 32 GiB rather
    // than 4 GiB into the virtual disk -- still far enough that no
    // mock backing device reaches it, so the chunk is wholly the
    // child's.
    #[cfg(feature = "vhdx-input")]
    #[test]
    fn vhdx_arm_block_in_the_second_chunk_group_finds_its_own_bitmap_at_4k_sectors() {
        let child_sectors = [0u32..128];
        let chunk_ratio = vhdx_chunk_ratio(4096);
        let blocks = [(chunk_ratio, VhdxBlockState::PartiallyPresent)];
        let bitmaps = [VhdxGroupBitmap {
            group: 1,
            state: vhdx::SB_BLOCK_PRESENT,
            child_sectors: &child_sectors,
        }];
        let fixture = build_vhdx_image(4096, true, 2, &blocks, &bitmaps);
        let payload = fixture.block_offsets[0];
        let devices = vhdx_chain_alone(fixture.bytes);
        let group_bytes = chunk_ratio * u64::from(VHDX_FIX_BLOCK_SIZE);
        let (ok, out) = run_vhdx_chain_read(&devices, 512, group_bytes, VHDX_CHUNK);
        assert!(
            ok,
            "a block in the second chunk group must find its sector bitmap at 4096-byte \
             sectors too"
        );
        assert_eq!(
            out,
            vhdx_expected(group_bytes, VHDX_CHUNK, payload, 4096, &child_sectors),
            "a chunk group's sector bitmap entry must be found at the group's own stride \
             through the BAT at this sector size too"
        );
    }

    // "Absent" and "explicitly zero" are opposite answers for a
    // differencing child: an absent block's data lives in the parent, a
    // zeroed one's is zeros and the parent must not be consulted. If
    // these two ever give the same answer again, one of the two kinds of
    // block reads as the other's data.
    #[cfg(feature = "vhdx-input")]
    #[test]
    fn vhdx_arm_zero_and_absent_blocks_differ_for_a_differencing_child() {
        let fixture = build_vhdx_image(
            512,
            true,
            1,
            &[(0, VhdxBlockState::Zero), (1, VhdxBlockState::NotPresent)],
            &[],
        );
        let devices = vhdx_chain_with_parent(fixture.bytes, 4 * 1024 * 1024);
        let block_size = u64::from(VHDX_FIX_BLOCK_SIZE);

        let (ok, out) = run_vhdx_chain_read(&devices, 512, 0, VHDX_CHUNK);
        assert!(ok, "an explicitly zeroed block must read");
        assert_eq!(
            out,
            std::vec![0u8; VHDX_CHUNK as usize],
            "an explicitly zeroed block is an answer about the data: it must \
             read as zeros and not consult the parent"
        );

        let (ok, out) = run_vhdx_chain_read(&devices, 512, block_size, VHDX_CHUNK);
        assert!(ok, "an absent block must read");
        let want: std::vec::Vec<u8> = (0..VHDX_CHUNK)
            .map(|i| vhdx_parent_byte(block_size + i))
            .collect();
        assert_eq!(
            out, want,
            "an absent block of a differencing child holds the parent's data, \
             not zeros"
        );
    }

    // Bottom of a differencing chain, absent block. The walk's shared
    // zero-fill tail would report success on the child's own zeros as
    // though they were the parent's data; a differencing child with
    // nothing behind it is a broken image and must fail instead.
    #[cfg(feature = "vhdx-input")]
    #[test]
    fn vhdx_arm_absent_block_fails_without_a_following_device() {
        let fixture = build_vhdx_image(512, true, 1, &[(0, VhdxBlockState::NotPresent)], &[]);
        let devices = vhdx_chain_alone(fixture.bytes);
        let (ok, _out) = run_vhdx_chain_read(&devices, 512, 0, VHDX_CHUNK);
        assert!(
            !ok,
            "an absent block of a differencing child with nothing behind it \
             has nowhere to read from and must fail, not zero-fill"
        );
    }

    // Bottom of a differencing chain, wholly parent-owned chunk. Same
    // reasoning: zeros here would be wrong data reported as success.
    #[cfg(feature = "vhdx-input")]
    #[test]
    fn vhdx_arm_all_parent_owned_chunk_fails_without_a_following_device() {
        let child_sectors: [core::ops::Range<u32>; 0] = [];
        let fixture = build_vhdx_image(
            512,
            true,
            1,
            &[(0, VhdxBlockState::PartiallyPresent)],
            &[VhdxGroupBitmap {
                group: 0,
                state: vhdx::SB_BLOCK_PRESENT,
                child_sectors: &child_sectors,
            }],
        );
        let devices = vhdx_chain_alone(fixture.bytes);
        let (ok, _out) = run_vhdx_chain_read(&devices, 512, 0, VHDX_CHUNK);
        assert!(
            !ok,
            "a chunk the bitmap leaves wholly to the parent must fail when no \
             device follows the child"
        );
    }

    // Bottom of a differencing chain, mixed chunk. The child's own runs
    // could be served, but the parent's could not, and a partly-filled
    // buffer returned as success is the same wrong read.
    #[cfg(feature = "vhdx-input")]
    #[test]
    fn vhdx_arm_mixed_chunk_fails_without_a_following_device() {
        let child_sectors = [1u32..4, 9..14];
        let fixture = build_vhdx_image(
            512,
            true,
            1,
            &[(0, VhdxBlockState::PartiallyPresent)],
            &[VhdxGroupBitmap {
                group: 0,
                state: vhdx::SB_BLOCK_PRESENT,
                child_sectors: &child_sectors,
            }],
        );
        let devices = vhdx_chain_alone(fixture.bytes);
        let (ok, _out) = run_vhdx_chain_read(&devices, 512, 0, VHDX_CHUNK);
        assert!(
            !ok,
            "a mixed chunk must fail when the parent's share of it has no \
             device to come from"
        );
    }

    // A partially present block whose chunk group's sector bitmap entry
    // says the bitmap is not present. The image has promised a block
    // shared with its parent and then withheld the only thing that says
    // which sectors are whose, so there is no safe guess in either
    // direction. The same fixture with the bitmap present reads, which
    // is what shows the refusal is the bitmap state and not a broken
    // fixture.
    #[cfg(feature = "vhdx-input")]
    #[test]
    fn vhdx_arm_absent_sector_bitmap_fails_the_read() {
        let child_sectors = [1u32..4, 9..14];
        for (state, should_read, label) in [
            (vhdx::SB_BLOCK_NOT_PRESENT, false, "an absent sector bitmap"),
            // 3 is undefined for a sector bitmap entry. The fixture
            // gives it no bitmap region, so this case pins the state
            // check and the absent offset together; the test below
            // separates them.
            (3, false, "an undefined sector bitmap state"),
            (vhdx::SB_BLOCK_PRESENT, true, "a present sector bitmap"),
        ] {
            let fixture = build_vhdx_image(
                512,
                true,
                1,
                &[(0, VhdxBlockState::PartiallyPresent)],
                &[VhdxGroupBitmap {
                    group: 0,
                    state,
                    child_sectors: &child_sectors,
                }],
            );
            let devices = vhdx_chain_with_parent(fixture.bytes, 2 * 1024 * 1024);
            let (ok, _out) = run_vhdx_chain_read(&devices, 512, 0, VHDX_CHUNK);
            assert_eq!(
                ok, should_read,
                "a partially present block is readable only when the bitmap \
                 that says which sectors are whose is present: {label}"
            );
        }
    }

    // Every state but 0 and 6 is undefined for a sector bitmap entry,
    // and an undefined one must refuse the block rather than read
    // whatever lies at the offset it carries. The fixture builder only
    // lays down a bitmap region for SB_BLOCK_PRESENT, so each case here
    // is built present and then has its state rewritten in place: the
    // entry keeps a real, correct, fully child-owned bitmap and differs
    // from the passing control in nothing but the four state bits. That
    // separates the state check from the absent-offset case in the loop
    // above, which an implementation could pass by rejecting offset
    // zero alone.
    #[cfg(feature = "vhdx-input")]
    #[test]
    fn vhdx_arm_sector_bitmap_in_an_undefined_state_fails_the_read() {
        let child_sectors = [0u32..2048];
        let chunk_ratio = vhdx_chunk_ratio(512);
        // A group is chunk_ratio payload entries then its one bitmap
        // entry, spelled out here rather than taken from the crate.
        let sb_byte = (VHDX_FIX_BAT_OFFSET + chunk_ratio * 8) as usize;
        for state in [0u64, 1, 2, 3, 4, 5, 7, 8, 15] {
            let fixture = build_vhdx_image(
                512,
                true,
                1,
                &[(0, VhdxBlockState::PartiallyPresent)],
                &[VhdxGroupBitmap {
                    group: 0,
                    state: vhdx::SB_BLOCK_PRESENT,
                    child_sectors: &child_sectors,
                }],
            );
            let mut bytes = fixture.bytes;
            // The low three bits are the state and bit 3 is reserved;
            // keep the offset and replace all four.
            let entry = u64::from_le_bytes(bytes[sb_byte..sb_byte + 8].try_into().unwrap());
            let rewritten = (entry & !0xFu64) | state;
            bytes[sb_byte..sb_byte + 8].copy_from_slice(&rewritten.to_le_bytes());
            let devices = vhdx_chain_with_parent(bytes, 2 * 1024 * 1024);
            let (ok, _out) = run_vhdx_chain_read(&devices, 512, 0, VHDX_CHUNK);
            assert!(
                !ok,
                "sector bitmap state {state} is not SB_BLOCK_PRESENT, so the \
                 block it describes must be refused even though a usable \
                 bitmap sits at the offset the entry carries"
            );
        }

        // The control, through the same rewrite path: state 6 with the
        // same bitmap reads. Without it, a lookup broken so that no
        // bitmap resolves at all would satisfy every assertion above.
        let fixture = build_vhdx_image(
            512,
            true,
            1,
            &[(0, VhdxBlockState::PartiallyPresent)],
            &[VhdxGroupBitmap {
                group: 0,
                state: vhdx::SB_BLOCK_PRESENT,
                child_sectors: &child_sectors,
            }],
        );
        let mut bytes = fixture.bytes;
        let entry = u64::from_le_bytes(bytes[sb_byte..sb_byte + 8].try_into().unwrap());
        let rewritten = (entry & !0xFu64) | vhdx::SB_BLOCK_PRESENT;
        bytes[sb_byte..sb_byte + 8].copy_from_slice(&rewritten.to_le_bytes());
        let devices = vhdx_chain_with_parent(bytes, 2 * 1024 * 1024);
        let (ok, _out) = run_vhdx_chain_read(&devices, 512, 0, VHDX_CHUNK);
        assert!(
            ok,
            "the same fixture in SB_BLOCK_PRESENT must read, or the \
             refusals above prove only that the fixture is broken"
        );
    }

    // A partially present block in an image that says it has no parent.
    // Nothing upstream stops such an image: the differencing refusal in
    // `init_chain_states` fires on `has_parent`, which is exactly what
    // this image denies having, so the arm is reached and would compose
    // the block against whatever device happens to follow it. There is
    // no parent to compose against and no bitmap the image is entitled
    // to consult, so the state is as undefined for it as a reserved one
    // and the read must fail -- as it did before this format arm
    // existed, when the state fell through to the lookup's catch-all.
    #[cfg(feature = "vhdx-input")]
    #[test]
    fn vhdx_arm_partially_present_without_a_parent_is_refused() {
        let child_sectors = [0u32..2048];
        // HasParent clear, but a bitmap entry written anyway, present
        // and claiming the whole chunk for the child -- the crafted
        // shape, not one a writer produces. Its BAT index is inside the
        // entry count an image with no parent declares, so a bound that
        // is the only thing standing between this image and a composed
        // read would not stop it.
        for (has_parent, should_read, label) in [
            (false, false, "an image claiming no parent"),
            (true, true, "the same image claiming one"),
        ] {
            let fixture = build_vhdx_image(
                512,
                has_parent,
                1,
                &[(0, VhdxBlockState::PartiallyPresent)],
                &[VhdxGroupBitmap {
                    group: 0,
                    state: vhdx::SB_BLOCK_PRESENT,
                    child_sectors: &child_sectors,
                }],
            );
            let devices = vhdx_chain_with_parent(fixture.bytes, 2 * 1024 * 1024);
            let (ok, _out) = run_vhdx_chain_read(&devices, 512, 0, VHDX_CHUNK);
            assert_eq!(
                ok, should_read,
                "only an image that claims a parent may say a block is \
                 partially present: {label}"
            );
        }
    }

    // A mixed chunk read at an offset that is not a multiple of the
    // image's logical sector size. The arm has to subtract the part of
    // the first logical sector that precedes the read before it can ask
    // whose that sector is, and then serve a short leading run; an arm
    // that assumed the read began on a sector boundary would be off by
    // that many bytes for the whole chunk. 4096-byte logical sectors
    // over a 512-byte device make the offset legal for the device and
    // still inside the image's first sector.
    #[cfg(feature = "vhdx-input")]
    #[test]
    fn vhdx_arm_mixed_chunk_at_an_unaligned_virtual_offset() {
        let child_sectors = [1u32..4, 9..14];
        let fixture = build_vhdx_image(
            4096,
            true,
            1,
            &[(0, VhdxBlockState::PartiallyPresent)],
            &[VhdxGroupBitmap {
                group: 0,
                state: vhdx::SB_BLOCK_PRESENT,
                child_sectors: &child_sectors,
            }],
        );
        let payload = fixture.block_offsets[0];
        let devices = vhdx_chain_with_parent(fixture.bytes, 2 * 1024 * 1024);
        // Five device sectors in: logical sector 0, byte 2560 of it.
        let offset = 5 * 512u64;
        let (ok, out) = run_vhdx_chain_read(&devices, 512, offset, VHDX_CHUNK);
        assert!(ok, "a mixed chunk must read from part way into a sector");
        assert_eq!(
            out,
            vhdx_expected(offset, VHDX_CHUNK, payload, 4096, &child_sectors),
            "a read beginning part way through a logical sector must still \
             serve every byte from the device its sector's bit names"
        );
    }

    // The reverse mismatch: 512-byte logical sectors read through a
    // 4096-byte device sector, so a change of owner can fall in the
    // middle of a device sector and a child-owned run can begin and end
    // part way through one. This is the shape the arm needs scratch
    // space for, since it cannot read a device sector straight into the
    // caller's buffer when only part of that sector belongs there.
    #[cfg(feature = "vhdx-input")]
    #[test]
    fn vhdx_arm_mixed_chunk_through_a_four_kilobyte_device_sector() {
        // Each range begins and ends inside a device sector: sectors
        // 1..4 are bytes 512..2048 of device sector 0, and 9..14 are
        // bytes 512..3072 of device sector 1.
        let child_sectors = [1u32..4, 9..14, 70..133];
        let fixture = build_vhdx_image(
            512,
            true,
            1,
            &[(0, VhdxBlockState::PartiallyPresent)],
            &[VhdxGroupBitmap {
                group: 0,
                state: vhdx::SB_BLOCK_PRESENT,
                child_sectors: &child_sectors,
            }],
        );
        let payload = fixture.block_offsets[0];
        let devices = vhdx_chain_with_parent(fixture.bytes, 2 * 1024 * 1024);
        let (ok, out) = run_vhdx_chain_read(&devices, 4096, 0, VHDX_CHUNK);
        assert!(
            ok,
            "a mixed chunk must read through a device whose sectors are \
             larger than the image's"
        );
        assert_eq!(
            out,
            vhdx_expected(0, VHDX_CHUNK, payload, 512, &child_sectors),
            "ownership changing part way through a device sector must not \
             drag the rest of that sector with it"
        );
    }

    // No block of any kind lives in the first megabyte of a VHDX file:
    // that is the file identifier, the two headers and the two region
    // tables. A BAT entry carries its state in the low bits and its
    // offset in the rest, so a zeroed or truncated entry whose state
    // bits still read as present names offset 0 -- and the bytes found
    // there would be served as payload, or read as a statement about
    // which sectors the child owns. All three states that carry an
    // offset are driven, because each reaches the check by its own
    // path and a fix applied to one proves nothing about the others.
    #[cfg(feature = "vhdx-input")]
    #[test]
    fn vhdx_arm_block_at_file_offset_zero_is_refused() {
        let child_sectors = [0u32..2048];
        let chunk_ratio = vhdx_chunk_ratio(512);
        // Payload block 0 is BAT entry 0; the group's bitmap entry is
        // the one after its chunk_ratio payload entries.
        let payload_entry = VHDX_FIX_BAT_OFFSET as usize;
        let sb_entry = (VHDX_FIX_BAT_OFFSET + chunk_ratio * 8) as usize;
        for (block_state, zeroed_entry, label) in [
            (
                VhdxBlockState::FullyPresent,
                payload_entry,
                "a fully present payload block",
            ),
            (
                VhdxBlockState::PartiallyPresent,
                payload_entry,
                "a partially present payload block",
            ),
            (
                VhdxBlockState::PartiallyPresent,
                sb_entry,
                "a present sector bitmap",
            ),
        ] {
            let fixture = build_vhdx_image(
                512,
                true,
                1,
                &[(0, block_state)],
                &[VhdxGroupBitmap {
                    group: 0,
                    state: vhdx::SB_BLOCK_PRESENT,
                    child_sectors: &child_sectors,
                }],
            );
            let mut bytes = fixture.bytes;
            // Keep the state bits, clear the offset. The entry still
            // says "present"; it just says it about offset zero.
            let entry =
                u64::from_le_bytes(bytes[zeroed_entry..zeroed_entry + 8].try_into().unwrap());
            let rewritten = entry & !vhdx::BAT_ENTRY_OFFSET_MASK;
            bytes[zeroed_entry..zeroed_entry + 8].copy_from_slice(&rewritten.to_le_bytes());
            let devices = vhdx_chain_with_parent(bytes, 2 * 1024 * 1024);
            let (ok, _out) = run_vhdx_chain_read(&devices, 512, 0, VHDX_CHUNK);
            assert!(
                !ok,
                "no VHDX block begins inside the headers, so an entry naming \
                 offset zero must fail the read rather than serve what is \
                 there: {label}"
            );
        }

        // The control: the same fixtures, offsets left alone, read.
        for (block_state, label) in [
            (
                VhdxBlockState::FullyPresent,
                "a fully present payload block",
            ),
            (
                VhdxBlockState::PartiallyPresent,
                "a partially present payload block",
            ),
        ] {
            let fixture = build_vhdx_image(
                512,
                true,
                1,
                &[(0, block_state)],
                &[VhdxGroupBitmap {
                    group: 0,
                    state: vhdx::SB_BLOCK_PRESENT,
                    child_sectors: &child_sectors,
                }],
            );
            let devices = vhdx_chain_with_parent(fixture.bytes, 2 * 1024 * 1024);
            let (ok, _out) = run_vhdx_chain_read(&devices, 512, 0, VHDX_CHUNK);
            assert!(
                ok,
                "the same fixture with a real offset must read, or the \
                 refusals above prove only that the fixture is broken: {label}"
            );
        }
    }

    // An offset above the first megabyte is not automatically a real
    // block: the fixture's own BAT region sits at 2 MiB and its
    // metadata region at 1 MiB, both well clear of the headers but
    // still not payload. A floor fixed at 1 MiB cannot tell a block
    // that starts there from one that starts at the file identifier;
    // only the region table the image declares can, which is what
    // `VhdxState::block_overlaps_a_declared_region` tests each block
    // against (issue #625). As above, all three states that carry an
    // offset are driven.
    #[cfg(feature = "vhdx-input")]
    #[test]
    fn vhdx_arm_block_inside_a_declared_region_is_refused() {
        let child_sectors = [0u32..2048];
        let chunk_ratio = vhdx_chunk_ratio(512);
        let payload_entry = VHDX_FIX_BAT_OFFSET as usize;
        let sb_entry = (VHDX_FIX_BAT_OFFSET + chunk_ratio * 8) as usize;

        for (block_state, rewritten_entry, label) in [
            (
                VhdxBlockState::FullyPresent,
                payload_entry,
                "a fully present payload block",
            ),
            (
                VhdxBlockState::PartiallyPresent,
                payload_entry,
                "a partially present payload block",
            ),
            (
                VhdxBlockState::PartiallyPresent,
                sb_entry,
                "a present sector bitmap",
            ),
        ] {
            for (region_offset, region_label) in [
                (VHDX_FIX_METADATA_OFFSET, "the metadata region"),
                (VHDX_FIX_BAT_OFFSET, "the BAT region"),
            ] {
                let fixture = build_vhdx_image(
                    512,
                    true,
                    1,
                    &[(0, block_state)],
                    &[VhdxGroupBitmap {
                        group: 0,
                        state: vhdx::SB_BLOCK_PRESENT,
                        child_sectors: &child_sectors,
                    }],
                );
                let mut bytes = fixture.bytes;
                // Keep the state bits, point the offset at the other
                // region instead.
                let entry = u64::from_le_bytes(
                    bytes[rewritten_entry..rewritten_entry + 8]
                        .try_into()
                        .unwrap(),
                );
                let state = entry & vhdx::BAT_ENTRY_STATE_MASK;
                let rewritten = vhdx::build_bat_entry(state, region_offset);
                bytes[rewritten_entry..rewritten_entry + 8]
                    .copy_from_slice(&rewritten.to_le_bytes());
                let devices = vhdx_chain_with_parent(bytes, 2 * 1024 * 1024);
                let (ok, _out) = run_vhdx_chain_read(&devices, 512, 0, VHDX_CHUNK);
                assert!(
                    !ok,
                    "an entry naming an offset inside {region_label} must fail \
                     the read rather than serve that region's own bytes as \
                     data: {label}"
                );
            }
        }

        // The control: the same fixtures, with the payload entry
        // renamed to the first byte past every declared region --
        // where `build_vhdx_image` already places its first block --
        // must still read.
        for (block_state, label) in [
            (
                VhdxBlockState::FullyPresent,
                "a fully present payload block",
            ),
            (
                VhdxBlockState::PartiallyPresent,
                "a partially present payload block",
            ),
        ] {
            let fixture = build_vhdx_image(
                512,
                true,
                1,
                &[(0, block_state)],
                &[VhdxGroupBitmap {
                    group: 0,
                    state: vhdx::SB_BLOCK_PRESENT,
                    child_sectors: &child_sectors,
                }],
            );
            let mut bytes = fixture.bytes;
            let entry =
                u64::from_le_bytes(bytes[payload_entry..payload_entry + 8].try_into().unwrap());
            let state = entry & vhdx::BAT_ENTRY_STATE_MASK;
            let rewritten = vhdx::build_bat_entry(state, VHDX_FIX_FIRST_BLOCK);
            bytes[payload_entry..payload_entry + 8].copy_from_slice(&rewritten.to_le_bytes());
            let devices = vhdx_chain_with_parent(bytes, 2 * 1024 * 1024);
            let (ok, _out) = run_vhdx_chain_read(&devices, 512, 0, VHDX_CHUNK);
            assert!(
                ok,
                "an offset immediately past every declared region must still \
                 read, or the refusals above prove only that the fixture is \
                 broken: {label}"
            );
        }
    }

    // The overlap test lives in `block_lookup`'s fully present arm,
    // which runs whatever the image says about a parent, so it is not
    // a differencing rule -- it tightens every VHDX read instar does.
    // The cases above all drive a differencing child, which would
    // leave the plain dynamic path free to lose the refusal without
    // a test noticing. This is that path: no parent, no chain behind
    // it, nothing but an ordinary dynamic image whose BAT points at
    // its own structure.
    #[cfg(feature = "vhdx-input")]
    #[test]
    fn vhdx_arm_dynamic_block_inside_a_declared_region_is_refused() {
        let payload_entry = VHDX_FIX_BAT_OFFSET as usize;

        for (region_offset, region_label) in [
            (VHDX_FIX_METADATA_OFFSET, "the metadata region"),
            (VHDX_FIX_BAT_OFFSET, "the BAT region"),
        ] {
            let fixture =
                build_vhdx_image(512, false, 1, &[(0, VhdxBlockState::FullyPresent)], &[]);
            let mut bytes = fixture.bytes;
            let entry =
                u64::from_le_bytes(bytes[payload_entry..payload_entry + 8].try_into().unwrap());
            let state = entry & vhdx::BAT_ENTRY_STATE_MASK;
            let rewritten = vhdx::build_bat_entry(state, region_offset);
            bytes[payload_entry..payload_entry + 8].copy_from_slice(&rewritten.to_le_bytes());
            let lone = vhdx_chain_alone(bytes);
            let (ok, _out) = run_vhdx_chain_read(&lone, 512, 0, VHDX_CHUNK);
            assert!(
                !ok,
                "a dynamic image with no parent whose BAT entry names an \
                 offset inside {region_label} must fail the read rather \
                 than serve that region's own bytes as payload"
            );
        }

        // The control, so the refusals above are the overlap test
        // rather than a fixture a parentless chain cannot read at
        // all: the same image, untouched, reads its own payload.
        let fixture = build_vhdx_image(512, false, 1, &[(0, VhdxBlockState::FullyPresent)], &[]);
        let payload = fixture.block_offsets[0];
        let lone = vhdx_chain_alone(fixture.bytes);
        let (ok, out) = run_vhdx_chain_read(&lone, 512, 0, VHDX_CHUNK);
        assert!(ok, "an untouched dynamic image must still read");
        let want: std::vec::Vec<u8> = (0..VHDX_CHUNK)
            .map(|i| vhdx_child_byte(payload + i))
            .collect();
        assert_eq!(
            out, want,
            "the control must be served from the image's own payload"
        );
    }

    // SPEC(VHDX) does not require a region to precede the blocks it
    // coexists with, so a region table entry naming a byte range
    // entirely *after* every block this image uses must not refuse
    // them. This is the layout a low-water-mark bound gets wrong: it
    // would have raised the mark past both blocks here and refused
    // the read, even though neither block overlaps anything. The
    // fixture declares a third region -- one this reader does not
    // recognise -- immediately past the end of the file the other
    // two tests above never touch, which is also well past both
    // blocks this fixture allocates.
    #[cfg(feature = "vhdx-input")]
    #[test]
    fn vhdx_arm_block_before_a_trailing_region_is_not_refused() {
        let child_sectors = [0u32..2048];
        let fixture = build_vhdx_image(
            512,
            true,
            1,
            &[(0, VhdxBlockState::PartiallyPresent)],
            &[VhdxGroupBitmap {
                group: 0,
                state: vhdx::SB_BLOCK_PRESENT,
                child_sectors: &child_sectors,
            }],
        );
        let payload = fixture.block_offsets[0];
        let mut bytes = fixture.bytes;

        // A third region table entry, past the end of every byte the
        // fixture otherwise writes -- so past the payload block and
        // its sector bitmap block too. Nothing reads an unrecognised
        // region's own bytes, so it needs no backing data, only the
        // declaration.
        let trailing_region_offset = bytes.len() as u64;
        let trailing_region_length: u32 = 0x1000;
        let rt1_base = vhdx::REGION_TABLE1_OFFSET as usize;
        let entry_count_off = rt1_base + vhdx::REGION_TABLE_ENTRY_COUNT_OFFSET;
        bytes[entry_count_off..entry_count_off + 4].copy_from_slice(&3u32.to_le_bytes());
        let entry2_off =
            rt1_base + vhdx::REGION_TABLE_HEADER_SIZE + 2 * vhdx::REGION_TABLE_ENTRY_SIZE;
        bytes[entry2_off..entry2_off + 16].copy_from_slice(&[0xAAu8; 16]);
        bytes[entry2_off + 16..entry2_off + 24]
            .copy_from_slice(&trailing_region_offset.to_le_bytes());
        bytes[entry2_off + 24..entry2_off + 28]
            .copy_from_slice(&trailing_region_length.to_le_bytes());

        let devices = vhdx_chain_with_parent(bytes, 2 * 1024 * 1024);
        let (ok, out) = run_vhdx_chain_read(&devices, 512, 0, VHDX_CHUNK);
        assert!(
            ok,
            "a region declared entirely after every block this image uses \
             must not refuse them"
        );
        assert_eq!(
            out,
            vhdx_expected(0, VHDX_CHUNK, payload, 512, &child_sectors),
            "the read must still compose correctly once the block is accepted"
        );
    }

    // The overlap test covers every entry the region scan reads, not
    // only the BAT and metadata entries every writer emits. The scan
    // stops at eight, which is what the docs now say and what this
    // pins: a region declared in the eighth entry is as real to the
    // check as one declared in the first. Without it, "any entry in
    // the region table" rested on the two entries a fixture always
    // writes, both of which sit at the front.
    //
    // Patching entries in place needs no checksum fixup:
    // `VhdxState::init` deliberately skips the region table's CRC-32C
    // and validates entry contents instead, leaving the full CRC to
    // the `check` operation.
    #[cfg(feature = "vhdx-input")]
    #[test]
    fn vhdx_overlap_check_covers_the_eighth_region_table_entry() {
        let rt1_base = vhdx::REGION_TABLE1_OFFSET as usize;
        let entry_count_off = rt1_base + vhdx::REGION_TABLE_ENTRY_COUNT_OFFSET;
        let eighth = rt1_base + vhdx::REGION_TABLE_HEADER_SIZE + 7 * vhdx::REGION_TABLE_ENTRY_SIZE;

        // Entries 2 to 6 stay as the fixture leaves them: all-zero
        // GUID, offset 0, length 0. A zero-length region intersects
        // nothing, so they neither refuse a block themselves nor stop
        // the scan reaching the eighth entry --
        // `vhdx_zero_length_region_inside_a_block_does_not_refuse_it`
        // below is what holds that, and holds it for an offset inside
        // the block rather than only for offset 0.
        let fixture = build_vhdx_image(512, false, 1, &[(0, VhdxBlockState::FullyPresent)], &[]);
        let payload = fixture.block_offsets[0];
        let mut bytes = fixture.bytes;
        bytes[entry_count_off..entry_count_off + 4].copy_from_slice(&8u32.to_le_bytes());
        bytes[eighth..eighth + 16].copy_from_slice(&[0xBBu8; 16]);
        bytes[eighth + 16..eighth + 24].copy_from_slice(&payload.to_le_bytes());
        bytes[eighth + 24..eighth + 28].copy_from_slice(&VHDX_FIX_BLOCK_SIZE.to_le_bytes());
        let lone = vhdx_chain_alone(bytes);
        let (ok, _out) = run_vhdx_chain_read(&lone, 512, 0, VHDX_CHUNK);
        assert!(
            !ok,
            "a payload block overlapping the region declared in the eighth \
             region table entry must be refused, the same as one overlapping \
             the first"
        );

        // The control, so the refusal above is that entry's range and
        // not the mere presence of six more entries: the same
        // eight-entry table, with the eighth region declared past the
        // end of the file instead of over the payload, still reads.
        let fixture = build_vhdx_image(512, false, 1, &[(0, VhdxBlockState::FullyPresent)], &[]);
        let payload = fixture.block_offsets[0];
        let mut bytes = fixture.bytes;
        let past_the_end = bytes.len() as u64;
        bytes[entry_count_off..entry_count_off + 4].copy_from_slice(&8u32.to_le_bytes());
        bytes[eighth..eighth + 16].copy_from_slice(&[0xBBu8; 16]);
        bytes[eighth + 16..eighth + 24].copy_from_slice(&past_the_end.to_le_bytes());
        bytes[eighth + 24..eighth + 28].copy_from_slice(&VHDX_FIX_BLOCK_SIZE.to_le_bytes());
        let lone = vhdx_chain_alone(bytes);
        let (ok, out) = run_vhdx_chain_read(&lone, 512, 0, VHDX_CHUNK);
        assert!(
            ok,
            "an eight-entry region table whose eighth region clears every \
             block must still read"
        );
        let want: std::vec::Vec<u8> = (0..VHDX_CHUNK)
            .map(|i| vhdx_child_byte(payload + i))
            .collect();
        assert_eq!(
            out, want,
            "the control must be served from the image's own payload"
        );
    }

    // A region entry declaring zero length names no bytes, so it
    // cannot be overlapped. The offset matters: the old predicate
    // reduced to `offset < region_offset < end` for an empty region,
    // which waved through an entry at or below the block's start and
    // refused one whose offset fell strictly inside the block. A
    // region that names nothing can hide nothing, so refusing on it
    // bought no safety and contradicted the documented half-open
    // semantics. `init` does not reject a zero-length entry, so this
    // is reachable from a hostile image rather than hypothetical.
    #[cfg(feature = "vhdx-input")]
    #[test]
    fn vhdx_zero_length_region_inside_a_block_does_not_refuse_it() {
        let fixture = build_vhdx_image(512, false, 1, &[(0, VhdxBlockState::FullyPresent)], &[]);
        let payload = fixture.block_offsets[0];
        let mut bytes = fixture.bytes;

        // A third, unrecognised region entry of length zero, declared
        // strictly inside the payload block this read wants -- the one
        // position the old predicate got wrong.
        let inside = payload + 4096;
        assert!(
            inside > payload && inside < payload + u64::from(VHDX_FIX_BLOCK_SIZE),
            "the probe offset must fall strictly inside the payload block"
        );
        let rt1_base = vhdx::REGION_TABLE1_OFFSET as usize;
        let entry_count_off = rt1_base + vhdx::REGION_TABLE_ENTRY_COUNT_OFFSET;
        bytes[entry_count_off..entry_count_off + 4].copy_from_slice(&3u32.to_le_bytes());
        let third = rt1_base + vhdx::REGION_TABLE_HEADER_SIZE + 2 * vhdx::REGION_TABLE_ENTRY_SIZE;
        bytes[third..third + 16].copy_from_slice(&[0xCCu8; 16]);
        bytes[third + 16..third + 24].copy_from_slice(&inside.to_le_bytes());
        bytes[third + 24..third + 28].copy_from_slice(&0u32.to_le_bytes());

        let lone = vhdx_chain_alone(bytes);
        let (ok, out) = run_vhdx_chain_read(&lone, 512, 0, VHDX_CHUNK);
        assert!(
            ok,
            "a region declaring zero length names no bytes and must not \
             refuse the block its offset falls inside"
        );
        let want: std::vec::Vec<u8> = (0..VHDX_CHUNK)
            .map(|i| vhdx_child_byte(payload + i))
            .collect();
        assert_eq!(
            out, want,
            "the block must still be served from the image's own payload"
        );
    }

    // ---- map and measure: the same overlap test the readers apply ----
    //
    // `map` and `measure` do not read a byte of payload, so they do not
    // go through `block_lookup` or `read_chain_virtual_cluster` at all:
    // each walks the whole BAT once, through `VhdxState::map_extents`
    // and `VhdxState::scan_allocation` respectively. Those two walks
    // used to classify a BAT entry from its state bits alone, which
    // left `map` reporting a block at an offset inside the metadata
    // region as data living at that offset, and `measure` counting its
    // bytes, while `convert` refused to read the very same block
    // (issue #634). Three answers to one question about one image.
    //
    // The fixtures below claim no parent. That is the point: these two
    // walks never see a differencing image -- both operations refuse
    // one before walking -- so a refusal gated on `has_parent` would
    // leave them exactly as wrong as they were, and the tightening
    // these tests pin reaches every VHDX image instar maps or measures.

    /// What the two whole-BAT walks said about one image.
    ///
    /// The `block_table_malformed` flags are part of the outcome
    /// rather than an implementation detail: both walks answer every
    /// failure with `None`, and the flag is the only thing that tells
    /// `map` and `measure` to report a malformed block table instead
    /// of "I/O failure walking the source" and "source image is
    /// unsupported format". A refusal that forgot to set it would
    /// still refuse, and would still describe the image wrongly.
    #[cfg(feature = "vhdx-input")]
    struct VhdxBatWalks {
        /// Every extent `map_extents` emitted, or `None` if it refused.
        extents: Option<std::vec::Vec<MapExtent>>,
        /// `VhdxState::block_table_malformed` after the map walk.
        map_block_table_malformed: bool,
        /// `scan_allocation`'s summary, or `None` if it refused.
        summary: Option<AllocationSummary>,
        /// `VhdxState::block_table_malformed` after the scan walk.
        scan_block_table_malformed: bool,
    }

    /// Init `VhdxState` against a one-device mock -- the same mock
    /// `run_vhdx_chain_read` drives, and the same process-wide device
    /// table, so the same lock and the same deliberate poisoned-guard
    /// recovery -- and run both whole-BAT walks over it.
    ///
    /// Each walk gets its own freshly initialised state and its own
    /// cache buffers, so neither the BAT sector cache one walk
    /// invalidates nor the refusal flag it sets can colour the other's
    /// answer.
    #[cfg(feature = "vhdx-input")]
    fn run_vhdx_bat_walks(bytes: &[u8], sector_size: usize) -> VhdxBatWalks {
        let _guard = VHDX_LOCK.lock().unwrap_or_else(|e| e.into_inner());

        unsafe {
            VHDX_SSZ = sector_size;
            let imgs = core::ptr::addr_of_mut!(VHDX_IMAGES) as *mut *const u8;
            let lens = core::ptr::addr_of_mut!(VHDX_LENS) as *mut usize;
            for i in 0..VHDX_MAX_DEVS {
                *imgs.add(i) = core::ptr::null();
                *lens.add(i) = 0;
            }
            *imgs = bytes.as_ptr();
            *lens = bytes.len();
        }
        let call_table = vhdx_call_table();
        let cap = unsafe { (call_table.get_input_capacity)(0) };
        let mut bytes_read = 0u64;

        let mut map_bat = std::vec![0u8; MAX_SECTOR_SIZE];
        let mut map_data = std::vec![0u8; MAX_SECTOR_SIZE];
        let mut map_state = unsafe {
            VhdxState::init(
                &call_table,
                0,
                sector_size,
                cap,
                map_bat.as_mut_ptr(),
                map_data.as_mut_ptr(),
                &mut bytes_read,
            )
        }
        .expect("VhdxState::init must succeed for a valid synthetic image");
        let mut collected: std::vec::Vec<MapExtent> = std::vec::Vec::new();
        let map_ok = {
            let mut emit = |e: MapExtent| -> bool {
                collected.push(e);
                true
            };
            unsafe {
                map_state.map_extents(&call_table, sector_size, cap, &mut bytes_read, &mut emit)
            }
        };

        let mut scan_bat = std::vec![0u8; MAX_SECTOR_SIZE];
        let mut scan_data = std::vec![0u8; MAX_SECTOR_SIZE];
        let mut scan_state = unsafe {
            VhdxState::init(
                &call_table,
                0,
                sector_size,
                cap,
                scan_bat.as_mut_ptr(),
                scan_data.as_mut_ptr(),
                &mut bytes_read,
            )
        }
        .expect("VhdxState::init must succeed for a valid synthetic image");
        let summary =
            unsafe { scan_state.scan_allocation(&call_table, sector_size, cap, &mut bytes_read) };

        unsafe {
            let imgs = core::ptr::addr_of_mut!(VHDX_IMAGES) as *mut *const u8;
            for i in 0..VHDX_MAX_DEVS {
                *imgs.add(i) = core::ptr::null();
            }
        }

        VhdxBatWalks {
            extents: map_ok.map(|()| collected),
            map_block_table_malformed: map_state.block_table_malformed,
            summary,
            scan_block_table_malformed: scan_state.block_table_malformed,
        }
    }

    /// Whether a `VHDX_FIX_BLOCK_SIZE` block at `offset` intersects
    /// any region the image's own region table declares, recomputed
    /// here from the image bytes.
    ///
    /// Deliberately not routed through the predicate under test: a
    /// premise assertion that leaned on `block_overlaps_a_declared_region`
    /// would keep holding under every mutation of it, which is exactly
    /// the situation it exists to rule out. It reads the same first
    /// eight entries `VhdxState::init` scans, and treats a zero-length
    /// region as naming no bytes, because that is what the format says
    /// rather than what the code says.
    #[cfg(feature = "vhdx-input")]
    fn vhdx_fixture_block_overlaps_a_region(bytes: &[u8], offset: u64) -> bool {
        let rt1_base = vhdx::REGION_TABLE1_OFFSET as usize;
        let count_off = rt1_base + vhdx::REGION_TABLE_ENTRY_COUNT_OFFSET;
        let count = u32::from_le_bytes(bytes[count_off..count_off + 4].try_into().unwrap());
        let end = offset + u64::from(VHDX_FIX_BLOCK_SIZE);
        (0..count.min(8) as usize).any(|i| {
            let e = rt1_base + vhdx::REGION_TABLE_HEADER_SIZE + i * vhdx::REGION_TABLE_ENTRY_SIZE;
            let region_offset = u64::from_le_bytes(bytes[e + 16..e + 24].try_into().unwrap());
            let region_length = u32::from_le_bytes(bytes[e + 24..e + 28].try_into().unwrap());
            region_length != 0
                && offset < region_offset + u64::from(region_length)
                && region_offset < end
        })
    }

    /// Point the payload BAT entry for payload block `payload_index`
    /// at `offset`, keeping its state bits, and hand back the image.
    ///
    /// The BAT interleaves one sector-bitmap entry after every
    /// `chunk_ratio` payload entries, so the global entry index of a
    /// payload block is its own index plus the number of whole groups
    /// before it. That arithmetic is spelled out here rather than
    /// taken from `for_each_payload_bat_entry`: a fixture that located
    /// its entry with the walker under test would keep patching
    /// whatever entry the walker thought was next, and a test for the
    /// walker's group arithmetic would hold under every mutation of
    /// it.
    #[cfg(feature = "vhdx-input")]
    fn vhdx_repoint_payload_block(
        mut bytes: std::vec::Vec<u8>,
        logical_sector_size: u32,
        payload_index: u64,
        offset: u64,
    ) -> std::vec::Vec<u8> {
        let chunk_ratio = vhdx_chunk_ratio(logical_sector_size);
        let entry_index = payload_index + payload_index / chunk_ratio;
        let entry_off = VHDX_FIX_BAT_OFFSET as usize + entry_index as usize * 8;
        let entry = u64::from_le_bytes(bytes[entry_off..entry_off + 8].try_into().unwrap());
        let state = entry & vhdx::BAT_ENTRY_STATE_MASK;
        let rewritten = vhdx::build_bat_entry(state, offset);
        bytes[entry_off..entry_off + 8].copy_from_slice(&rewritten.to_le_bytes());
        bytes
    }

    /// Point the fixture's first payload BAT entry at `offset`,
    /// keeping its state bits, and hand back the image.
    #[cfg(feature = "vhdx-input")]
    fn vhdx_repoint_first_payload_block(
        mut bytes: std::vec::Vec<u8>,
        offset: u64,
    ) -> std::vec::Vec<u8> {
        let entry_off = VHDX_FIX_BAT_OFFSET as usize;
        let entry = u64::from_le_bytes(bytes[entry_off..entry_off + 8].try_into().unwrap());
        let state = entry & vhdx::BAT_ENTRY_STATE_MASK;
        let rewritten = vhdx::build_bat_entry(state, offset);
        bytes[entry_off..entry_off + 8].copy_from_slice(&rewritten.to_le_bytes());
        bytes
    }

    // A payload block declared inside the metadata region. `map` must
    // not report a location `convert` refuses to read, and `measure`
    // must not count bytes that are the image's own metadata. The
    // metadata region is the more pointed of the two cases: it sits
    // above the first megabyte, so a floor fixed at 1 MiB -- the shape
    // this check started as -- cannot tell this block from a real one.
    #[cfg(feature = "vhdx-input")]
    #[test]
    fn vhdx_map_and_measure_refuse_a_block_inside_the_metadata_region() {
        let fixture = build_vhdx_image(512, false, 1, &[(0, VhdxBlockState::FullyPresent)], &[]);
        let bytes = vhdx_repoint_first_payload_block(fixture.bytes, VHDX_FIX_METADATA_OFFSET);
        let walks = run_vhdx_bat_walks(&bytes, 512);
        assert!(
            walks.extents.is_none(),
            "map must refuse an image whose BAT names a block inside the \
             metadata region rather than report that block as data living \
             there: {:?}",
            walks.extents
        );
        assert!(
            walks.map_block_table_malformed,
            "the map walk must record WHY it refused, or the operation \
             reports its refusal as an I/O failure"
        );
        assert!(
            walks.summary.is_none(),
            "measure must refuse the same image rather than count a block \
             the reader will not read: {:?}",
            walks.summary.as_ref().map(|s| s.allocated_bytes)
        );
        assert!(
            walks.scan_block_table_malformed,
            "the scan walk must record WHY it refused, or the operation \
             reports its refusal as an unsupported format"
        );
    }

    // The same, against the BAT region. A block inside the table that
    // describes it is as malformed as one inside the metadata, and
    // keeping both cases means neither region's entry can be the only
    // one the walk consults.
    #[cfg(feature = "vhdx-input")]
    #[test]
    fn vhdx_map_and_measure_refuse_a_block_inside_the_bat_region() {
        let fixture = build_vhdx_image(512, false, 1, &[(0, VhdxBlockState::FullyPresent)], &[]);
        let bytes = vhdx_repoint_first_payload_block(fixture.bytes, VHDX_FIX_BAT_OFFSET);
        let walks = run_vhdx_bat_walks(&bytes, 512);
        assert!(
            walks.extents.is_none(),
            "map must refuse an image whose BAT names a block inside the \
             BAT region: {:?}",
            walks.extents
        );
        assert!(
            walks.map_block_table_malformed,
            "the map walk must record why it refused"
        );
        assert!(
            walks.summary.is_none(),
            "measure must refuse an image whose BAT names a block inside \
             the BAT region: {:?}",
            walks.summary.as_ref().map(|s| s.allocated_bytes)
        );
        assert!(
            walks.scan_block_table_malformed,
            "the scan walk must record why it refused"
        );
    }

    // The other guard the reader arms carry, and the half the overlap
    // test provably cannot cover: a BAT entry marked present whose
    // offset is zero. A BAT entry's offset is always a whole megabyte,
    // so zero is exactly what a zeroed or truncated entry that still
    // reads as present names -- and it names the file identifier and
    // the headers, which are fixed structure rather than region table
    // entries. In this fixture's geometry a 1 MiB block at zero
    // occupies [0, 0x10_0000) and the first declared region starts at
    // 0x10_0000, so the two touch without overlapping and the overlap
    // test returns false. Before this guard reached the walks, `map`
    // reported such a block as data at offset 0 while `convert`
    // refused to read it (issue #547, reached through the other guard
    // of issue #634).
    //
    // Driven once per walk rather than once for both, so that
    // disabling the guard in one walk fails a test naming that walk
    // instead of a test that cannot say which of the two lost it.
    #[cfg(feature = "vhdx-input")]
    #[test]
    fn vhdx_map_refuses_a_present_block_at_file_offset_zero() {
        let fixture = build_vhdx_image(512, false, 1, &[(0, VhdxBlockState::FullyPresent)], &[]);
        let bytes = vhdx_repoint_first_payload_block(fixture.bytes, 0);
        let walks = run_vhdx_bat_walks(&bytes, 512);
        // The premise, measured rather than assumed: the overlap test
        // alone does not catch this, so the refusal below is this
        // guard and not the other one.
        assert!(
            !vhdx_fixture_block_overlaps_a_region(&bytes, 0),
            "a block at offset zero must NOT overlap a declared region \
             in this fixture, or this test is really the overlap test \
             wearing a different name"
        );
        assert!(
            walks.extents.is_none(),
            "map must refuse a present block at offset zero rather than \
             report the file identifier as the location of the user's \
             data: {:?}",
            walks.extents
        );
        assert!(
            walks.map_block_table_malformed,
            "the map walk must record WHY it refused, or the operation \
             reports its refusal as an I/O failure"
        );
    }

    // The same guard in the other walk. `measure` counting a block at
    // offset zero adds a megabyte of headers to the size it predicts,
    // for a block the reader will not read.
    #[cfg(feature = "vhdx-input")]
    #[test]
    fn vhdx_measure_refuses_a_present_block_at_file_offset_zero() {
        let fixture = build_vhdx_image(512, false, 1, &[(0, VhdxBlockState::FullyPresent)], &[]);
        let bytes = vhdx_repoint_first_payload_block(fixture.bytes, 0);
        let walks = run_vhdx_bat_walks(&bytes, 512);
        assert!(
            !vhdx_fixture_block_overlaps_a_region(&bytes, 0),
            "a block at offset zero must NOT overlap a declared region \
             in this fixture, or this test is really the overlap test \
             wearing a different name"
        );
        assert!(
            walks.summary.is_none(),
            "measure must refuse a present block at offset zero rather \
             than count the headers as allocated payload: {:?}",
            walks.summary.as_ref().map(|s| s.allocated_bytes)
        );
        assert!(
            walks.scan_block_table_malformed,
            "the scan walk must record WHY it refused, or the operation \
             reports its refusal as an unsupported format"
        );
    }

    // The control that separates an overlap test from a high-water
    // mark, and the most important of the three: SPEC(VHDX) does not
    // require a region to precede the blocks it coexists with, so a
    // region declared entirely *after* every block must not refuse
    // them. A bound that refused everything below the end of the
    // highest region would pass both cases above -- a block inside a
    // region is also below that mark -- and fail here, refusing a
    // perfectly well-formed image that `convert` reads happily.
    //
    // Patching the region table in place needs no checksum fixup:
    // `VhdxState::init` deliberately skips the region table's CRC-32C
    // and validates entry contents instead, leaving the full CRC to
    // the `check` operation. The trailing region is unrecognised, and
    // nothing reads an unrecognised region's own bytes, so it needs
    // only the declaration and no backing data.
    #[cfg(feature = "vhdx-input")]
    #[test]
    fn vhdx_map_and_measure_accept_a_block_before_a_trailing_region() {
        let fixture = build_vhdx_image(512, false, 1, &[(0, VhdxBlockState::FullyPresent)], &[]);
        let payload = fixture.block_offsets[0];
        let mut bytes = fixture.bytes;
        let trailing_region_offset = bytes.len() as u64;
        assert!(
            trailing_region_offset > payload,
            "the trailing region must be declared past the block under test"
        );
        let rt1_base = vhdx::REGION_TABLE1_OFFSET as usize;
        let entry_count_off = rt1_base + vhdx::REGION_TABLE_ENTRY_COUNT_OFFSET;
        bytes[entry_count_off..entry_count_off + 4].copy_from_slice(&3u32.to_le_bytes());
        let third = rt1_base + vhdx::REGION_TABLE_HEADER_SIZE + 2 * vhdx::REGION_TABLE_ENTRY_SIZE;
        bytes[third..third + 16].copy_from_slice(&[0xADu8; 16]);
        bytes[third + 16..third + 24].copy_from_slice(&trailing_region_offset.to_le_bytes());
        bytes[third + 24..third + 28].copy_from_slice(&0x1000u32.to_le_bytes());

        let walks = run_vhdx_bat_walks(&bytes, 512);

        let extents = walks
            .extents
            .expect("a region declared after every block must not refuse the map walk");
        assert!(
            !walks.map_block_table_malformed,
            "nothing about this image is malformed"
        );
        // The block is still described as data, and still at the
        // offset the image gave: a refusal is not the only wrong
        // answer available here -- reporting it as a hole would also
        // "pass" an is_some() check while telling the user the image
        // is sparse.
        assert_eq!(
            extents.first().map(|e| (e.start, e.length, e.state)),
            Some((
                0,
                u64::from(VHDX_FIX_BLOCK_SIZE),
                MapExtentState::Data {
                    file_offset: payload
                }
            )),
            "the first extent must be the payload block, at its own offset"
        );

        let summary = walks
            .summary
            .expect("a region declared after every block must not refuse the scan walk");
        assert!(
            !walks.scan_block_table_malformed,
            "nothing about this image is malformed"
        );
        assert_eq!(
            summary.allocated_bytes,
            u64::from(VHDX_FIX_BLOCK_SIZE),
            "the one allocated block must still be counted"
        );
    }

    // The malformed block is the last payload entry of the first chunk
    // group, not the first entry of the BAT.
    //
    // Every case above patches payload block 0, which both walks reach
    // on their first cached BAT sector and before any group arithmetic
    // has had to do anything. A guard applied only to the first entry
    // examined -- or a walk whose running indices drift as it refills
    // the sector cache -- would pass all of them. Payload block 4095
    // is 64 cached sectors into the BAT at this sector size, so
    // reaching it at all means the payload/sector-bitmap bookkeeping
    // in `for_each_payload_bat_entry` and `map_extents` held across
    // every refill.
    #[cfg(feature = "vhdx-input")]
    #[test]
    fn vhdx_map_and_measure_refuse_a_late_block_inside_a_region() {
        let chunk_ratio = vhdx_chunk_ratio(512);
        let payload_index = chunk_ratio - 1;
        let fixture = build_vhdx_image(
            512,
            false,
            1,
            &[(payload_index, VhdxBlockState::FullyPresent)],
            &[],
        );
        // The premise: this entry is genuinely past the first BAT
        // sector, so the test is about a walk that had to get there.
        assert!(
            payload_index * 8 > 512,
            "payload block {payload_index} must sit past the first cached BAT sector for this \
             test to say anything"
        );
        let bytes =
            vhdx_repoint_payload_block(fixture.bytes, 512, payload_index, VHDX_FIX_METADATA_OFFSET);
        let walks = run_vhdx_bat_walks(&bytes, 512);
        assert!(
            walks.extents.is_none(),
            "map must refuse a block inside the metadata region wherever in the BAT it is \
             declared, not only in the first entry: {:?}",
            walks.extents.as_ref().map(|e| e.len())
        );
        assert!(
            walks.map_block_table_malformed,
            "the map walk must record WHY it refused a late block"
        );
        assert!(
            walks.summary.is_none(),
            "measure must refuse the same late block rather than count it: {:?}",
            walks.summary.as_ref().map(|s| s.allocated_bytes)
        );
        assert!(
            walks.scan_block_table_malformed,
            "the scan walk must record WHY it refused a late block"
        );
    }

    // The malformed block is in the second chunk group, past a
    // sector-bitmap entry.
    //
    // The walk has to traverse the slot that ends the first group to
    // reach this entry at all, so a guard reachable only within one
    // chunk group fails here. It is deliberately *not* the test for
    // the group arithmetic itself: disabling the bitmap-slot skip in
    // `for_each_payload_bat_entry` leaves this test passing, because a
    // walk that miscounts payload entries still reaches this one and
    // still refuses it. A refusal test cannot see a miscount, only
    // whether something refused -- which is what
    // `vhdx_scan_counts_a_block_in_each_chunk_group` below is for.
    #[cfg(feature = "vhdx-input")]
    #[test]
    fn vhdx_map_and_measure_refuse_a_block_in_the_second_chunk_group() {
        let chunk_ratio = vhdx_chunk_ratio(512);
        let payload_index = chunk_ratio;
        let fixture = build_vhdx_image(
            512,
            false,
            2,
            &[(payload_index, VhdxBlockState::FullyPresent)],
            &[],
        );
        let bytes =
            vhdx_repoint_payload_block(fixture.bytes, 512, payload_index, VHDX_FIX_METADATA_OFFSET);
        let walks = run_vhdx_bat_walks(&bytes, 512);
        assert!(
            walks.extents.is_none(),
            "map must refuse a malformed block in the second chunk group, which it can only \
             find by skipping the first group's sector-bitmap entry: {:?}",
            walks.extents.as_ref().map(|e| e.len())
        );
        assert!(
            walks.map_block_table_malformed,
            "the map walk must record WHY it refused a second-group block"
        );
        assert!(
            walks.summary.is_none(),
            "measure must refuse the same block: {:?}",
            walks.summary.as_ref().map(|s| s.allocated_bytes)
        );
        assert!(
            walks.scan_block_table_malformed,
            "the scan walk must record WHY it refused a second-group block"
        );
    }

    // The same second-chunk-group refusal at 4096-byte logical
    // sectors. chunk_ratio(4096) is 32768, so the malformed entry
    // sits at global BAT index 32769 rather than 4097 -- the walk has
    // to skip eight times as many payload slots to get there, and a
    // bound computed from the cached sector rather than the entry
    // would be exercised differently at this stride.
    #[cfg(feature = "vhdx-input")]
    #[test]
    fn vhdx_map_and_measure_refuse_a_block_in_the_second_chunk_group_at_4k_sectors() {
        let chunk_ratio = vhdx_chunk_ratio(4096);
        let payload_index = chunk_ratio;
        let blocks = [(payload_index, VhdxBlockState::FullyPresent)];
        let fixture = build_vhdx_image(4096, false, 2, &blocks, &[]);
        let bytes = vhdx_repoint_payload_block(
            fixture.bytes,
            4096,
            payload_index,
            VHDX_FIX_METADATA_OFFSET,
        );
        let walks = run_vhdx_bat_walks(&bytes, 4096);
        assert!(
            walks.extents.is_none(),
            "map must refuse a malformed block in the second chunk group at 4096-byte \
             sectors, which it can only find by skipping the first group's sector-bitmap \
             entry: {:?}",
            walks.extents.as_ref().map(|e| e.len())
        );
        assert!(
            walks.map_block_table_malformed,
            "the map walk must record WHY it refused a second-group block at 4096-byte sectors"
        );
        assert!(
            walks.summary.is_none(),
            "measure must refuse the same block at 4096-byte sectors: {:?}",
            walks.summary.as_ref().map(|s| s.allocated_bytes)
        );
        assert!(
            walks.scan_block_table_malformed,
            "the scan walk must record WHY it refused a second-group block at 4096-byte sectors"
        );
    }

    // The group arithmetic itself: one present block in each chunk
    // group, counted.
    //
    // This is the test the refusal cases above cannot be. Every one of
    // them asserts that a malformed image is refused, and a walk whose
    // payload bookkeeping has drifted still refuses it -- it reaches
    // the bad entry by a wrong route and answers correctly anyway.
    // What a drifted count changes is where the walk *stops*: a walk
    // that counted the interleaved sector-bitmap slots as payload
    // entries would hit its `payload_seen >= total_payload_blocks` cap
    // one slot early per group, and the last payload block of a
    // two-group BAT -- which lives at global entry index 8192, past
    // two bitmap slots -- would never be visited. So the allocated
    // count is the observable: two present blocks, declared at the
    // first and last payload index of a two-group image, must both be
    // counted. Measured against that mutation, this test fails and
    // the refusal tests do not.
    #[cfg(feature = "vhdx-input")]
    #[test]
    fn vhdx_scan_counts_a_block_in_each_chunk_group() {
        let chunk_ratio = vhdx_chunk_ratio(512);
        let last = chunk_ratio * 2 - 1;
        let fixture = build_vhdx_image(
            512,
            false,
            2,
            &[
                (0, VhdxBlockState::FullyPresent),
                (last, VhdxBlockState::FullyPresent),
            ],
            &[],
        );
        let walks = run_vhdx_bat_walks(&fixture.bytes, 512);
        assert!(
            !walks.scan_block_table_malformed,
            "nothing about this image is malformed"
        );
        let summary = walks
            .summary
            .expect("a well-formed two-group image must not refuse the scan walk");
        assert_eq!(
            summary.allocated_bytes,
            2 * u64::from(VHDX_FIX_BLOCK_SIZE),
            "both present blocks must be counted; a walk that treats the \
             interleaved sector-bitmap slots as payload entries stops \
             before the last payload index and reports one"
        );

        // The same drift is visible to the map walk as a virtual
        // offset, which keeps its own copy of this arithmetic rather
        // than sharing the helper, so the two have to be pinned apart.
        let extents = walks
            .extents
            .expect("a well-formed two-group image must not refuse the map walk");
        let data: std::vec::Vec<(u64, u64)> = extents
            .iter()
            .filter(|e| matches!(e.state, MapExtentState::Data { .. }))
            .map(|e| (e.start, e.length))
            .collect();
        assert_eq!(
            data,
            std::vec![
                (0, u64::from(VHDX_FIX_BLOCK_SIZE)),
                (
                    last * u64::from(VHDX_FIX_BLOCK_SIZE),
                    u64::from(VHDX_FIX_BLOCK_SIZE)
                ),
            ],
            "each present block must be reported at the virtual offset its \
             payload index gives it"
        );
    }

    // The same group arithmetic at 4096-byte logical sectors: one
    // present block in each of a two-group image's groups, counted
    // and located. chunk_ratio(4096) is 32768, so the last payload
    // index here is 65535 -- global BAT entry 65536, past two
    // sector-bitmap slots -- which a walk that miscounted the
    // interleaved slots at this stride would still never reach, for
    // the same reason the 512-byte case above never reaches entry
    // 8192 under that mutation.
    #[cfg(feature = "vhdx-input")]
    #[test]
    fn vhdx_scan_counts_a_block_in_each_chunk_group_at_4k_sectors() {
        let chunk_ratio = vhdx_chunk_ratio(4096);
        let last = chunk_ratio * 2 - 1;
        let blocks = [
            (0, VhdxBlockState::FullyPresent),
            (last, VhdxBlockState::FullyPresent),
        ];
        let fixture = build_vhdx_image(4096, false, 2, &blocks, &[]);
        let walks = run_vhdx_bat_walks(&fixture.bytes, 4096);
        assert!(
            !walks.scan_block_table_malformed,
            "nothing about this image is malformed"
        );
        let summary = walks.summary.expect(
            "a well-formed two-group image must not refuse the scan walk at 4096-byte sectors",
        );
        assert_eq!(
            summary.allocated_bytes,
            2 * u64::from(VHDX_FIX_BLOCK_SIZE),
            "both present blocks must be counted at 4096-byte sectors too; a walk that \
             treats the interleaved sector-bitmap slots as payload entries stops before \
             the last payload index and reports one"
        );

        let extents = walks.extents.expect(
            "a well-formed two-group image must not refuse the map walk at 4096-byte sectors",
        );
        let data: std::vec::Vec<(u64, u64)> = extents
            .iter()
            .filter(|e| matches!(e.state, MapExtentState::Data { .. }))
            .map(|e| (e.start, e.length))
            .collect();
        assert_eq!(
            data,
            std::vec![
                (0, u64::from(VHDX_FIX_BLOCK_SIZE)),
                (
                    last * u64::from(VHDX_FIX_BLOCK_SIZE),
                    u64::from(VHDX_FIX_BLOCK_SIZE)
                ),
            ],
            "each present block must be reported at the virtual offset its payload index \
             gives it, at 4096-byte sectors too"
        );
    }

    // A partial final chunk group at 4096-byte logical sectors: the
    // virtual disk stops sixteen payload blocks into the second group
    // rather than filling it, so the group this walk reaches is not a
    // whole chunk_ratio of payload entries. One present block in each
    // of the two groups, counted and located exactly as the
    // whole-group case above -- this is the shape
    // `build_vhdx_image_blocks` exists for, rather than
    // `build_vhdx_image`'s whole-group count, and nothing above
    // exercises a group the virtual disk does not fill.
    #[cfg(feature = "vhdx-input")]
    #[test]
    fn vhdx_scan_counts_a_partial_final_chunk_group_at_4k_sectors() {
        let chunk_ratio = vhdx_chunk_ratio(4096);
        let last = chunk_ratio + 15;
        let blocks = [
            (0, VhdxBlockState::FullyPresent),
            (last, VhdxBlockState::FullyPresent),
        ];
        let fixture = build_vhdx_image_blocks(4096, false, chunk_ratio + 16, &blocks, &[]);
        let walks = run_vhdx_bat_walks(&fixture.bytes, 4096);
        assert!(
            !walks.scan_block_table_malformed,
            "nothing about this image is malformed"
        );
        let summary = walks
            .summary
            .expect("a well-formed partial-final-group image must not refuse the scan walk");
        assert_eq!(
            summary.allocated_bytes,
            2 * u64::from(VHDX_FIX_BLOCK_SIZE),
            "both present blocks must be counted even though the virtual disk stops part \
             way through the second group"
        );

        let extents = walks
            .extents
            .expect("a well-formed partial-final-group image must not refuse the map walk");
        let data: std::vec::Vec<(u64, u64)> = extents
            .iter()
            .filter(|e| matches!(e.state, MapExtentState::Data { .. }))
            .map(|e| (e.start, e.length))
            .collect();
        assert_eq!(
            data,
            std::vec![
                (0, u64::from(VHDX_FIX_BLOCK_SIZE)),
                (
                    last * u64::from(VHDX_FIX_BLOCK_SIZE),
                    u64::from(VHDX_FIX_BLOCK_SIZE)
                ),
            ],
            "each present block must be reported at the virtual offset its payload index \
             gives it, even in a group the virtual disk does not fill"
        );
    }

    // The differencing variant of the case above does not exist: read
    // against `VhdxState::init`, `total_bat_entries` -- the field
    // `scan_allocation` and `map_extents` size their walk bounds from
    // -- is the no-parent `vhdx::bat_entry_count` unconditionally,
    // with no `has_parent` branch at all. `has_parent` only changes
    // `sb_bat_entry_bound`, which only `sector_bitmap_lookup` reads --
    // exercised by the block_lookup/sector_bitmap_lookup cases above,
    // which are differencing fixtures for exactly that reason. A
    // `has_parent = true` copy of the case above would build a
    // differently-flagged fixture that walks identically, which is a
    // redundant test rather than a new one.

    // The same refusal on a 4K-logical-sector image.
    //
    // Every other case here uses 512-byte sectors, and the sector size
    // is not a detail these walks are indifferent to: `chunk_ratio` is
    // derived from it, so it sets how many payload entries sit between
    // the interleaved sector-bitmap slots, and it is also the size of
    // the BAT reads the walks cache. A guard that happened to depend on
    // either -- a bound computed from the cached sector rather than the
    // entry, say -- would hold at one sector size and not the other.
    // The assertion below pins that the two geometries really do
    // differ, so this is not the 512-byte case under another name.
    #[cfg(feature = "vhdx-input")]
    #[test]
    fn vhdx_map_and_measure_refuse_a_block_inside_a_region_at_4k_sectors() {
        assert_ne!(
            vhdx_chunk_ratio(4096),
            vhdx_chunk_ratio(512),
            "the point of this case is a different chunk ratio; if the two \
             agree it duplicates the 512-byte test"
        );
        let fixture = build_vhdx_image(4096, false, 1, &[(0, VhdxBlockState::FullyPresent)], &[]);
        let bytes = vhdx_repoint_first_payload_block(fixture.bytes, VHDX_FIX_METADATA_OFFSET);
        let walks = run_vhdx_bat_walks(&bytes, 4096);
        assert!(
            walks.extents.is_none(),
            "map must refuse a block inside the metadata region at 4K \
             sectors too: {:?}",
            walks.extents
        );
        assert!(
            walks.map_block_table_malformed,
            "the map walk must record WHY it refused at 4K sectors"
        );
        assert!(
            walks.summary.is_none(),
            "measure must refuse the same block at 4K sectors: {:?}",
            walks.summary.as_ref().map(|s| s.allocated_bytes)
        );
        assert!(
            walks.scan_block_table_malformed,
            "the scan walk must record WHY it refused at 4K sectors"
        );
    }

    // A PARTIALLY_PRESENT block inside a declared region.
    //
    // Both walks classify a partially present entry exactly as they
    // classify a fully present one -- `classify_vhdx_bat_entry` maps
    // both to `MapExtentState::Data`, and `scan_allocation` counts
    // both -- so both guards are live on that state and nothing above
    // exercises it. The state only occurs in a differencing image,
    // which `map` and `measure` refuse before either walk runs today;
    // the guard has to be in place anyway, because the refusal is what
    // issue #643 is about lifting, and a lift must not be the change
    // that reintroduces this.
    #[cfg(feature = "vhdx-input")]
    #[test]
    fn vhdx_map_and_measure_refuse_a_partially_present_block_inside_a_region() {
        let fixture = build_vhdx_image(512, true, 1, &[(0, VhdxBlockState::PartiallyPresent)], &[]);
        let bytes = vhdx_repoint_first_payload_block(fixture.bytes, VHDX_FIX_METADATA_OFFSET);
        let walks = run_vhdx_bat_walks(&bytes, 512);
        assert!(
            walks.extents.is_none(),
            "map must refuse a partially present block inside the metadata region, which it \
             describes as data just as it does a fully present one: {:?}",
            walks.extents
        );
        assert!(
            walks.map_block_table_malformed,
            "the map walk must record WHY it refused a partially present block"
        );
        assert!(
            walks.summary.is_none(),
            "measure must refuse the same block rather than count it: {:?}",
            walks.summary.as_ref().map(|s| s.allocated_bytes)
        );
        assert!(
            walks.scan_block_table_malformed,
            "the scan walk must record WHY it refused a partially present block"
        );
    }

    // A differencing child over a differencing VHDX parent over a raw
    // device. Every other composing test here puts a raw device behind
    // the child, so the Mixed arm always recursed into a format that is
    // not VHDX and never re-entered this arm one level down. The arm
    // re-borrows `chain_states.vhdx_states[dev_idx]` after that
    // recursion, and with a two-device chain an index pinned to zero is
    // indistinguishable from the right one. The VHD side already pins
    // this; the VHDX side had no evidence for it.
    //
    // The two VHDX devices are built so their payload blocks sit at
    // different host offsets -- the middle one allocates a block ahead
    // of the one under test, which pushes it along -- because the
    // child byte pattern is keyed on absolute host offset. Without
    // that, a read from the wrong device would return the right bytes
    // by coincidence.
    #[cfg(feature = "vhdx-input")]
    #[test]
    fn vhdx_arm_composes_a_differencing_child_over_a_differencing_parent() {
        let top_sectors = [1u32..4, 9..14];
        let mid_sectors = [4u32..9, 20..40];
        let top = build_vhdx_image(
            512,
            true,
            1,
            &[(0, VhdxBlockState::PartiallyPresent)],
            &[VhdxGroupBitmap {
                group: 0,
                state: vhdx::SB_BLOCK_PRESENT,
                child_sectors: &top_sectors,
            }],
        );
        // Block 1 is listed first, so it takes the first payload region
        // and block 0 lands one block further into the file than the
        // top device's does.
        let middle = build_vhdx_image(
            512,
            true,
            1,
            &[
                (1, VhdxBlockState::FullyPresent),
                (0, VhdxBlockState::PartiallyPresent),
            ],
            &[VhdxGroupBitmap {
                group: 0,
                state: vhdx::SB_BLOCK_PRESENT,
                child_sectors: &mid_sectors,
            }],
        );
        let top_payload = top.block_offsets[0];
        let mid_payload = middle.block_offsets[1];
        assert_ne!(
            top_payload, mid_payload,
            "the two devices must hold their block at different host \
             offsets, or a read from the wrong one cannot be seen"
        );
        let devices = [
            VhdxDevice {
                bytes: top.bytes,
                format: ImageFormat::Vhdx,
            },
            VhdxDevice {
                bytes: middle.bytes,
                format: ImageFormat::Vhdx,
            },
            VhdxDevice {
                bytes: build_vhdx_parent_raw(2 * 1024 * 1024),
                format: ImageFormat::Raw,
            },
        ];
        let (ok, out) = run_vhdx_chain_read(&devices, 512, 0, VHDX_CHUNK);
        assert!(ok, "a three-device differencing chain must compose");

        // Derived from the two sector lists, not from the walk: the
        // first device in the chain that claims a sector serves it.
        let mut want = std::vec::Vec::with_capacity(VHDX_CHUNK as usize);
        for v in 0..VHDX_CHUNK {
            let sector = (v / 512) as u32;
            if top_sectors.iter().any(|r| r.contains(&sector)) {
                want.push(vhdx_child_byte(top_payload + v));
            } else if mid_sectors.iter().any(|r| r.contains(&sector)) {
                want.push(vhdx_child_byte(mid_payload + v));
            } else {
                want.push(vhdx_parent_byte(v));
            }
        }
        assert_eq!(
            out, want,
            "each logical sector must come from the first device in the \
             chain whose bitmap claims it"
        );
    }

    // A chunk reaching past the end of the payload block its bitmap bits
    // describe. The next block's payload need not follow this one in the
    // file and its sectors are described by bits this lookup never
    // resolved, so the tail has neither a stated owner nor a contiguous
    // source. The chunk that ends exactly at the block boundary must
    // still read, which is what keeps the cap from being off by one.
    #[cfg(feature = "vhdx-input")]
    #[test]
    fn vhdx_arm_chunk_reaching_past_its_payload_block_is_refused() {
        let child_sectors = [0u32..4096];
        let fixture = build_vhdx_image(
            512,
            true,
            1,
            &[
                (0, VhdxBlockState::PartiallyPresent),
                (1, VhdxBlockState::PartiallyPresent),
            ],
            &[VhdxGroupBitmap {
                group: 0,
                state: vhdx::SB_BLOCK_PRESENT,
                child_sectors: &child_sectors,
            }],
        );
        let payload = fixture.block_offsets[0];
        let devices = vhdx_chain_with_parent(fixture.bytes, 4 * 1024 * 1024);
        let block_size = u64::from(VHDX_FIX_BLOCK_SIZE);

        let flush = block_size - VHDX_CHUNK;
        let (ok, out) = run_vhdx_chain_read(&devices, 512, flush, VHDX_CHUNK);
        assert!(ok, "a chunk ending exactly at the block boundary must read");
        assert_eq!(
            out,
            vhdx_expected(flush, VHDX_CHUNK, payload, 512, &child_sectors),
            "a chunk ending exactly at the block boundary is wholly described \
             by that block's bitmap bits and must be served from it"
        );

        let straddling = block_size - VHDX_CHUNK / 2;
        let (ok, _out) = run_vhdx_chain_read(&devices, 512, straddling, VHDX_CHUNK);
        assert!(
            !ok,
            "a chunk reaching past the end of the payload block its bitmap \
             describes must be refused, not served from the next block"
        );
    }

    /// FNV-1a over a read's bytes, so the regression guard below can
    /// state what it saw in one line rather than in 64 KiB of them.
    #[cfg(feature = "vhdx-input")]
    fn vhdx_fnv1a(bytes: &[u8]) -> u64 {
        let mut h: u64 = 0xcbf2_9ce4_8422_2325;
        for b in bytes {
            h ^= u64::from(*b);
            h = h.wrapping_mul(0x0000_0100_0000_01b3);
        }
        h
    }

    // THE REGRESSION GUARD: an image with no parent must read exactly as
    // it did before "absent" and "explicitly zero" became different
    // answers. For such an image they are the same answer, because it
    // has no parent to consult, and the arm must not have acquired a new
    // opinion about either.
    //
    // The digests are the byte-for-byte record, so that the comparison
    // against a build made before the split is a single line rather than
    // five buffers. Four of the five reads are identical across that
    // change. The third is not: an explicitly zeroed block with a device
    // behind it used to descend to that device and now reads as zeros.
    // No chain a host builds can ask for it -- an image with no parent
    // has no backing file to put behind it -- and it is driven here to
    // pin the new answer rather than leave it untested.
    #[cfg(feature = "vhdx-input")]
    #[test]
    fn vhdx_arm_parentless_image_reads_as_a_plain_dynamic_vhdx() {
        let fixture = build_vhdx_image(
            512,
            false,
            1,
            &[
                (0, VhdxBlockState::FullyPresent),
                (1, VhdxBlockState::NotPresent),
                (2, VhdxBlockState::Zero),
            ],
            &[],
        );
        let payload = fixture.block_offsets[0];
        let block_size = u64::from(VHDX_FIX_BLOCK_SIZE);
        let devices = vhdx_chain_with_parent(fixture.bytes.clone(), 4 * 1024 * 1024);
        let lone = vhdx_chain_alone(fixture.bytes);
        let mut digests = [0u64; 5];

        let (ok, out) = run_vhdx_chain_read(&devices, 512, 0, VHDX_CHUNK);
        assert!(ok, "a fully present block must read");
        let want: std::vec::Vec<u8> = (0..VHDX_CHUNK)
            .map(|i| vhdx_child_byte(payload + i))
            .collect();
        assert_eq!(
            out, want,
            "a fully present block must be served from the image's own payload"
        );
        digests[0] = vhdx_fnv1a(&out);

        let (ok, out) = run_vhdx_chain_read(&devices, 512, block_size, VHDX_CHUNK);
        assert!(ok, "an absent block must descend when a device follows");
        let want: std::vec::Vec<u8> = (0..VHDX_CHUNK)
            .map(|i| vhdx_parent_byte(block_size + i))
            .collect();
        assert_eq!(
            out, want,
            "an absent block must be served from the device behind it"
        );
        digests[1] = vhdx_fnv1a(&out);

        let (ok, out) = run_vhdx_chain_read(&devices, 512, 2 * block_size, VHDX_CHUNK);
        assert!(ok, "an explicitly zeroed block must read");
        assert_eq!(
            out,
            std::vec![0u8; VHDX_CHUNK as usize],
            "an explicitly zeroed block reads as zeros"
        );
        digests[2] = vhdx_fnv1a(&out);

        let (ok, out) = run_vhdx_chain_read(&lone, 512, block_size, VHDX_CHUNK);
        assert!(
            ok,
            "a lone image's absent block must zero-fill rather than fail"
        );
        assert_eq!(
            out,
            std::vec![0u8; VHDX_CHUNK as usize],
            "an image with no parent has nothing behind it, so an absent block \
             is zeros and must not fail the read"
        );
        digests[3] = vhdx_fnv1a(&out);

        let (ok, out) = run_vhdx_chain_read(&lone, 512, 2 * block_size, VHDX_CHUNK);
        assert!(ok, "a lone image's zeroed block must read");
        assert_eq!(
            out,
            std::vec![0u8; VHDX_CHUNK as usize],
            "an explicitly zeroed block of a lone image reads as zeros"
        );
        digests[4] = vhdx_fnv1a(&out);

        assert_eq!(
            digests[..],
            VHDX_PARENTLESS_READS[..],
            "a parentless image's reads must be byte-for-byte what they were \
             before absent and zero became different answers"
        );
    }

    /// FNV-1a digests of the five reads the regression guard above makes,
    /// in order, as captured from a build made before "absent" and
    /// "explicitly zero" became different answers. Only the third --
    /// an explicitly zeroed block with a device behind it -- was
    /// recaptured afterwards; see the test.
    #[cfg(feature = "vhdx-input")]
    const VHDX_PARENTLESS_READS: [u64; 5] = [
        0x401b_a8f1_a2e6_544c,
        0x5959_4483_6920_9f05,
        0xeb05_052e_a5b6_2325,
        0xeb05_052e_a5b6_2325,
        0xeb05_052e_a5b6_2325,
    ];

    // What reaches the composing arm above, and what never does. A
    // differencing VHDX is admitted by `init_chain_states` when a
    // device sits behind it in its own chain and refused when none
    // does, so this is the test that says which operations can reach
    // the arm at all. Nothing else pins it.
    //
    // Three things are asserted of a refusal, because the first alone
    // is worth little. `init_chain_states` returns a bare `bool`, so
    // "it returned false" is satisfied by a mistyped header, a
    // mis-sized cache or a stub call-table entry that happens to fail
    // -- the refusal would read as proven while never having fired.
    // The operation marker and status say it fired, and say which
    // format it named; the dynamic controls say the fixture, the cache
    // and the mock are sound, so the refusal assertions are measuring
    // the refusal and not a broken harness.
    //
    // The segmentation dimension is what the judgement rests on, and
    // the same two devices appear twice below for it: once declared as
    // one chain, where the child has a parent behind it and is
    // admitted, and once as two, which is how `compare diff.vhdx
    // base.raw` lays its arguments out, where it has none and is
    // refused. `device_count` is 2 in both, so a rule derived from it
    // -- `state.has_parent && dev_idx + 1 >= device_count` is the
    // tempting form -- answers them identically and would compose the
    // child against an unrelated image (issue #614). Only the config's
    // declared segmentation separates them, and a single-device test
    // cannot tell the two rules apart at all.
    #[cfg(feature = "vhdx-input")]
    #[test]
    fn vhdx_init_refuses_a_differencing_child_with_no_parent_in_its_own_chain() {
        for (has_parent, device_count, segments, refused, label) in [
            (
                true,
                1u32,
                &[(0u32, 1u32)][..],
                true,
                "a lone differencing device",
            ),
            (
                true,
                2u32,
                &[(0, 2)][..],
                false,
                "a differencing device at index 0 of a one-chain two-device array",
            ),
            (
                true,
                2u32,
                &[(0, 1), (1, 1)][..],
                true,
                "a differencing device at index 0 of a two-chain two-device array",
            ),
            // The controls. One metadata flag differs from the cases
            // above and nothing else does, so an assertion that passes
            // because the synthetic image, the hand-built cache or a
            // stub call-table entry is broken -- rather than because
            // the refusal fired -- cannot pass here.
            (false, 1u32, &[(0, 1)][..], false, "a lone dynamic device"),
            (
                false,
                2u32,
                &[(0, 2)][..],
                false,
                "a dynamic device at index 0 of a two-device array",
            ),
        ] {
            let _guard = VHDX_LOCK.lock().unwrap_or_else(|e| e.into_inner());
            let fixture = build_vhdx_image(
                512,
                has_parent,
                1,
                &[(0, VhdxBlockState::FullyPresent)],
                &[],
            );
            let img = fixture.bytes;
            // The follower is a second raw device, exactly as a
            // two-image operation lays its arguments out. Whether it is
            // this child's parent is the segmentation's to say, which
            // is the whole point.
            let follower = build_vhdx_parent_raw(2 * 1024 * 1024);
            unsafe {
                VHDX_SSZ = 512;
                let imgs = core::ptr::addr_of_mut!(VHDX_IMAGES) as *mut *const u8;
                let lens = core::ptr::addr_of_mut!(VHDX_LENS) as *mut usize;
                *imgs = img.as_ptr();
                *lens = img.len();
                *imgs.add(1) = follower.as_ptr();
                *lens.add(1) = follower.len();
            }
            let call_table = vhdx_call_table();

            let mut chain_states = ChainStates::default();
            // Built by hand rather than with `single_chain`: the
            // segmentation is the variable under test here, so it is
            // spelt out per case.
            let mut chain_config = ChainConfig::new();
            chain_config.device_count = device_count;
            chain_config.segment_count = segments.len() as u32;
            for (i, (first, count)) in segments.iter().enumerate() {
                chain_config.segments[i] = shared::ChainSegment {
                    first: *first,
                    count: *count,
                };
            }
            chain_config.devices[0].format = ImageFormat::Vhdx as u32;
            if device_count > 1 {
                chain_config.devices[1].format = ImageFormat::Raw as u32;
            }

            let mut cache = std::vec![0u8; 4 * MAX_SECTOR_SIZE];
            let dynamic_bufs_start = cache.as_mut_ptr() as usize;
            let mut bytes_read = 0u64;
            vhdx_reset_errors();
            let ok = unsafe {
                init_chain_states(
                    &call_table,
                    &chain_config,
                    &mut chain_states,
                    device_count as usize,
                    512,
                    dynamic_bufs_start,
                    0,
                    0,
                    &mut bytes_read,
                )
            };
            unsafe {
                let imgs = core::ptr::addr_of_mut!(VHDX_IMAGES) as *mut *const u8;
                *imgs = core::ptr::null();
                *imgs.add(1) = core::ptr::null();
            }
            let _ = &cache;
            let (calls, op, status) = vhdx_last_error();
            if refused {
                assert!(!ok, "a differencing VHDX must fail chain init: {label}");
                // Why it failed, not just that it did. `init_chain_states`
                // returns a bare bool, so without this the assertion
                // above is satisfied by any init failure at all.
                assert_eq!(
                    calls, 1,
                    "the refusal must be raised on send_error exactly once: {label}"
                );
                assert_eq!(
                    op,
                    shared::DifferencingRefusal::OPERATION,
                    "init must fail by raising the differencing refusal, not for \
                     some unrelated reason: {label}"
                );
                assert_eq!(
                    status,
                    shared::DifferencingRefusal::STATUS_VHDX,
                    "the refusal must name VHDX rather than VHD: {label}"
                );
                // The reason, which is the whole of the narrowing: a
                // child is refused for having no parent in its own
                // chain and for nothing else.
                let msg = vhdx_last_debug();
                assert!(
                    msg.contains("(no parent in chain)"),
                    "the refusal must say no parent is in the chain for {label}, \
                     said {msg:?}"
                );
            } else {
                assert!(
                    ok,
                    "chain init must succeed, or the refusal assertions prove \
                     nothing: {label}"
                );
                assert_eq!(calls, 0, "an admitted VHDX must raise no refusal: {label}");
                // An admitted differencing child must be admitted *as*
                // one: the state the reader will consult has to still
                // report `has_parent`, or the composing arm it unlocks
                // is never reached and this case would pass while
                // proving nothing about the lift.
                let state = chain_states.vhdx_states[0]
                    .as_ref()
                    .unwrap_or_else(|| panic!("no VHDX state recorded for {label}"));
                assert_eq!(
                    state.has_parent, has_parent,
                    "the recorded state must carry the fixture's parent flag: {label}"
                );
            }
        }
    }

    // ========================================================================
    // DMG chain-reader arm (read_chain_virtual_cluster ImageFormat::Dmg)
    //
    // Synthetic UDIF images ([data fork][xml plist w/ one mish][koly]) are
    // served through a zero-padded mock device (a real virtio device
    // rounds capacity up to a sector, reading zeros past the file tail).
    // data_fork_offset / mish out_offset / data_offset are all 0, so a
    // chunk's effective host offset equals its raw comp_offset.
    // ========================================================================

    #[cfg(feature = "dmg-input")]
    const DMG_MOCK_LEN: usize = 4 * 1024 * 1024;
    #[cfg(feature = "dmg-input")]
    static DMG_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    #[cfg(feature = "dmg-input")]
    static mut DMG_IMAGE: [u8; DMG_MOCK_LEN] = [0u8; DMG_MOCK_LEN];
    #[cfg(feature = "dmg-input")]
    static mut DMG_CAP: u64 = 0;
    #[cfg(feature = "dmg-input")]
    static mut DMG_SSZ: usize = 512;
    // Captured debug_print message (typed refusal string), null-stripped.
    #[cfg(feature = "dmg-input")]
    static mut DMG_DBG_BUF: [u8; 128] = [0u8; 128];
    #[cfg(feature = "dmg-input")]
    static mut DMG_DBG_LEN: usize = 0;

    #[cfg(feature = "dmg-input")]
    unsafe extern "C" fn dmg_read_sector(
        _device_idx: u32,
        sector: u64,
        out_buf: *mut u8,
        sector_size: usize,
    ) -> bool {
        if sector >= DMG_CAP {
            return false;
        }
        let start = match (sector as usize).checked_mul(sector_size) {
            Some(s) => s,
            None => return false,
        };
        if start + sector_size > DMG_MOCK_LEN {
            return false;
        }
        let src = core::ptr::addr_of!(DMG_IMAGE) as *const u8;
        core::ptr::copy_nonoverlapping(src.add(start), out_buf, sector_size);
        true
    }

    #[cfg(feature = "dmg-input")]
    unsafe extern "C" fn dmg_capacity(_device_idx: u32) -> u64 {
        DMG_CAP
    }

    #[cfg(feature = "dmg-input")]
    unsafe extern "C" fn dmg_ssz(_device_idx: u32) -> usize {
        DMG_SSZ
    }

    #[cfg(feature = "dmg-input")]
    unsafe extern "C" fn dmg_dbg(msg: *const u8) {
        let mut n = 0usize;
        while n < 127 && *msg.add(n) != 0 {
            n += 1;
        }
        let dst = core::ptr::addr_of_mut!(DMG_DBG_BUF) as *mut u8;
        core::ptr::copy_nonoverlapping(msg, dst, n);
        DMG_DBG_LEN = n;
    }

    #[cfg(feature = "dmg-input")]
    fn dmg_call_table() -> shared::CallTable {
        shared::CallTable {
            read_input_sector: dmg_read_sector,
            get_input_capacity: dmg_capacity,
            get_input_sector_size: dmg_ssz,
            debug_print: dmg_dbg,
            ..stub_call_table()
        }
    }

    /// Install an image into the zero-padded mock; return its capacity in
    /// sectors. Caller holds DMG_LOCK.
    #[cfg(feature = "dmg-input")]
    fn install_dmg(image: &[u8], sector_size: usize) -> u64 {
        assert!(image.len() <= DMG_MOCK_LEN, "image too big for mock");
        unsafe {
            let img = core::ptr::addr_of_mut!(DMG_IMAGE) as *mut u8;
            core::ptr::write_bytes(img, 0, DMG_MOCK_LEN);
            core::ptr::copy_nonoverlapping(image.as_ptr(), img, image.len());
            DMG_CAP = image.len().div_ceil(sector_size) as u64;
            DMG_SSZ = sector_size;
            DMG_CAP
        }
    }

    #[cfg(feature = "dmg-input")]
    fn dmg_b64(data: &[u8]) -> std::string::String {
        const A: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = std::string::String::new();
        for c in data.chunks(3) {
            let b0 = c[0] as u32;
            let b1 = if c.len() > 1 { c[1] as u32 } else { 0 };
            let b2 = if c.len() > 2 { c[2] as u32 } else { 0 };
            let n = (b0 << 16) | (b1 << 8) | b2;
            out.push(A[((n >> 18) & 63) as usize] as char);
            out.push(A[((n >> 12) & 63) as usize] as char);
            out.push(if c.len() > 1 {
                A[((n >> 6) & 63) as usize] as char
            } else {
                '='
            });
            out.push(if c.len() > 2 {
                A[(n & 63) as usize] as char
            } else {
                '='
            });
        }
        out
    }

    /// One synthetic mish chunk entry.
    #[cfg(feature = "dmg-input")]
    #[derive(Clone, Copy)]
    struct DChunk {
        ctype: u32,
        sector: u64,
        sector_count: u64,
        comp_offset: u64,
        comp_len: u64,
    }

    #[cfg(feature = "dmg-input")]
    fn build_mish(chunks: &[DChunk]) -> std::vec::Vec<u8> {
        use shared::{write_be_u32, write_be_u64};
        let mut b = std::vec![0u8; dmg::MISH_HEADER_LEN + chunks.len() * dmg::MISH_ENTRY_LEN];
        write_be_u32(&mut b, 0, dmg::MISH_MAGIC);
        // out_offset @8 and data_offset @0x18 both left 0.
        let mut off = dmg::MISH_HEADER_LEN;
        for c in chunks {
            write_be_u32(&mut b, off, c.ctype);
            write_be_u64(&mut b, off + 8, c.sector);
            write_be_u64(&mut b, off + 0x10, c.sector_count);
            write_be_u64(&mut b, off + 0x18, c.comp_offset);
            write_be_u64(&mut b, off + 0x20, c.comp_len);
            off += dmg::MISH_ENTRY_LEN;
        }
        b
    }

    #[cfg(feature = "dmg-input")]
    fn build_koly(xml_offset: u64, xml_length: u64, sector_count: u64) -> [u8; 512] {
        use shared::write_be_u64;
        let mut b = [0u8; 512];
        b[0..4].copy_from_slice(b"koly");
        // data_fork_offset @0x18 = 0; rsrc @0x28/0x30 = 0.
        write_be_u64(&mut b, 0xd8, xml_offset);
        write_be_u64(&mut b, 0xe0, xml_length);
        write_be_u64(&mut b, 0x1ec, sector_count);
        b
    }

    /// Assemble `[data_fork][<data>base64(mish)</data> plist][koly]`.
    #[cfg(feature = "dmg-input")]
    fn assemble_dmg(data_fork: &[u8], mish: &[u8], koly_sector_count: u64) -> std::vec::Vec<u8> {
        let mut xml = std::string::String::from("<plist><dict><key>blkx</key><array><data>");
        xml.push_str(&dmg_b64(mish));
        xml.push_str("</data></array></dict></plist>");
        let xb = xml.as_bytes();
        let xml_offset = data_fork.len();
        let koly_offset = xml_offset + xb.len();
        let total = koly_offset + 512;
        let mut img = std::vec![0u8; total];
        img[..data_fork.len()].copy_from_slice(data_fork);
        img[xml_offset..xml_offset + xb.len()].copy_from_slice(xb);
        let koly = build_koly(xml_offset as u64, xb.len() as u64, koly_sector_count);
        img[koly_offset..koly_offset + 512].copy_from_slice(&koly);
        img
    }

    /// Init a `DmgState` from `image`, wire a one-device chain, and read one
    /// span through `read_chain_virtual_cluster`. Returns (ok, produced,
    /// bytes_read). The output buffer is pre-poisoned with 0xAA so EIO-parity
    /// tests can assert the arm did NOT zero-fill on failure.
    #[cfg(feature = "dmg-input")]
    fn run_dmg_read(
        image: &[u8],
        sector_size: usize,
        voff: u64,
        chunk: u64,
    ) -> (bool, std::vec::Vec<u8>) {
        let _g = DMG_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let cap = install_dmg(image, sector_size);
        let ct = dmg_call_table();
        let mut scratch = std::vec![0u8; dmg::DMG_REQUIRED_SCRATCH];
        let mut br = 0u64;
        let state = unsafe {
            dmg::DmgState::init(
                &ct,
                0,
                sector_size,
                cap,
                scratch.as_mut_ptr(),
                scratch.len(),
                &mut br,
            )
        }
        .expect("DmgState::init should succeed for a valid image");
        let mut cs = ChainStates::default();
        cs.dmg_states[0] = Some(state);
        let mut cc = ChainConfig::single_chain(1);
        cc.devices[0].format = ImageFormat::Dmg as u32;
        let mut comp = std::vec![0u8; COMPRESSED_BUF_SIZE];
        let mut stg = std::vec![0u8; MAX_CLUSTER_SIZE];
        let mut sco = u64::MAX;
        let mut out = std::vec![0xAAu8; chunk as usize];
        let ok = unsafe {
            read_chain_virtual_cluster(
                &ct,
                0,
                1,
                voff,
                out.as_mut_ptr(),
                chunk,
                sector_size,
                &cc,
                &mut cs,
                comp.as_mut_ptr(),
                stg.as_mut_ptr(),
                &mut sco,
                None,
                None,
                0,
                &mut br,
            )
        };
        // `scratch` must outlive the read (state.table_ptr borrows it).
        let _ = &scratch;
        (ok, out)
    }

    // (a) A single chunk-spanning read walks zero + raw + zlib chunks.
    #[cfg(feature = "dmg-input")]
    #[test]
    fn dmg_arm_mixed_zero_raw_zlib_walk() {
        // Data fork: raw bytes at 0x1000, a zlib blob at 0x2000.
        let raw: std::vec::Vec<u8> = (0..512u32).map(|i| (i * 7 + 3) as u8).collect();
        let plain: std::vec::Vec<u8> = (0..1024u32).map(|i| (i ^ 0x5a) as u8).collect();
        let blob = miniz_oxide::deflate::compress_to_vec_zlib(&plain, 6);
        let mut fork = std::vec![0u8; 0x4000];
        fork[0x1000..0x1000 + raw.len()].copy_from_slice(&raw);
        fork[0x2000..0x2000 + blob.len()].copy_from_slice(&blob);
        // sector0: zero (1 sector); sector1: raw (1); sectors 2-3: zlib (2).
        let mish = build_mish(&[
            DChunk {
                ctype: dmg::CHUNK_ZERO,
                sector: 0,
                sector_count: 1,
                comp_offset: 0,
                comp_len: 0,
            },
            DChunk {
                ctype: dmg::CHUNK_RAW,
                sector: 1,
                sector_count: 1,
                comp_offset: 0x1000,
                comp_len: 512,
            },
            DChunk {
                ctype: dmg::CHUNK_ZLIB,
                sector: 2,
                sector_count: 2,
                comp_offset: 0x2000,
                comp_len: blob.len() as u64,
            },
        ]);
        let img = assemble_dmg(&fork, &mish, 4);
        let (ok, out) = run_dmg_read(&img, 512, 0, 4 * 512);
        assert!(ok, "mixed walk read must succeed");
        assert!(out[..512].iter().all(|&b| b == 0), "sector 0 zero chunk");
        assert_eq!(out[512..1024], raw[..], "sector 1 raw chunk");
        assert_eq!(out[1024..2048], plain[..], "sectors 2-3 zlib chunk");
    }

    // (b) A large zlib chunk is inflated ONCE and cached across two reads.
    #[cfg(feature = "dmg-input")]
    #[test]
    fn dmg_arm_zlib_chunk_cached_across_reads() {
        let plain: std::vec::Vec<u8> = (0..4096u32).map(|i| ((i >> 1) ^ i) as u8).collect();
        let blob = miniz_oxide::deflate::compress_to_vec_zlib(&plain, 6);
        let mut fork = std::vec![0u8; 0x4000];
        fork[0x1000..0x1000 + blob.len()].copy_from_slice(&blob);
        // One 8-sector (4096-byte) zlib chunk.
        let mish = build_mish(&[DChunk {
            ctype: dmg::CHUNK_ZLIB,
            sector: 0,
            sector_count: 8,
            comp_offset: 0x1000,
            comp_len: blob.len() as u64,
        }]);
        let img = assemble_dmg(&fork, &mish, 8);

        let _g = DMG_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let cap = install_dmg(&img, 512);
        let ct = dmg_call_table();
        let mut scratch = std::vec![0u8; dmg::DMG_REQUIRED_SCRATCH];
        let mut br = 0u64;
        let state = unsafe {
            dmg::DmgState::init(
                &ct,
                0,
                512,
                cap,
                scratch.as_mut_ptr(),
                scratch.len(),
                &mut br,
            )
        }
        .expect("init");
        let mut cs = ChainStates::default();
        cs.dmg_states[0] = Some(state);
        let mut cc = ChainConfig::single_chain(1);
        cc.devices[0].format = ImageFormat::Dmg as u32;
        let mut comp = std::vec![0u8; COMPRESSED_BUF_SIZE];
        let mut stg = std::vec![0u8; MAX_CLUSTER_SIZE];
        let mut sco = u64::MAX;

        // First read: sectors 0-1 (bytes 0..1024). Inflates the chunk.
        let mut o1 = std::vec![0u8; 1024];
        let br_before_1 = br;
        let ok1 = unsafe {
            read_chain_virtual_cluster(
                &ct,
                0,
                1,
                0,
                o1.as_mut_ptr(),
                1024,
                512,
                &cc,
                &mut cs,
                comp.as_mut_ptr(),
                stg.as_mut_ptr(),
                &mut sco,
                None,
                None,
                0,
                &mut br,
            )
        };
        let first_read_bytes = br - br_before_1;
        // Second read: sectors 4-5 (bytes 2048..3072) of the SAME chunk. Cache
        // hit => NO further device reads (no re-inflation).
        let mut o2 = std::vec![0u8; 1024];
        let br_before_2 = br;
        let ok2 = unsafe {
            read_chain_virtual_cluster(
                &ct,
                0,
                1,
                2048,
                o2.as_mut_ptr(),
                1024,
                512,
                &cc,
                &mut cs,
                comp.as_mut_ptr(),
                stg.as_mut_ptr(),
                &mut sco,
                None,
                None,
                0,
                &mut br,
            )
        };
        let second_read_bytes = br - br_before_2;
        let _ = &scratch;

        assert!(ok1 && ok2, "both cached reads must succeed");
        assert_eq!(o1[..], plain[0..1024], "first window");
        assert_eq!(o2[..], plain[2048..3072], "second window");
        assert!(
            first_read_bytes > 0,
            "first read must fetch the compressed bytes"
        );
        assert_eq!(
            second_read_bytes, 0,
            "second read within the cached chunk must NOT re-fetch/re-inflate"
        );
    }

    // (c) A raw span whose bytes lie past capacity FAILS (EIO parity) — it
    // must NOT zero-fill (the poisoned 0xAA buffer must survive).
    #[cfg(feature = "dmg-input")]
    #[test]
    fn dmg_arm_raw_truncated_is_eio_not_zerofill() {
        let fork = std::vec![0u8; 0x1000];
        // Raw chunk whose comp_offset points far past the file/capacity.
        let mish = build_mish(&[DChunk {
            ctype: dmg::CHUNK_RAW,
            sector: 0,
            sector_count: 1,
            comp_offset: 8 * 1024 * 1024, // well past cap
            comp_len: 512,
        }]);
        let img = assemble_dmg(&fork, &mish, 1);
        let (ok, out) = run_dmg_read(&img, 512, 0, 512);
        assert!(!ok, "raw span past capacity must return false (EIO parity)");
        assert!(
            out.iter().all(|&b| b == 0xAA),
            "EIO parity: buffer must NOT be zero-filled on a truncated raw read"
        );
    }

    // (d) A gap between chunks FAILS (EIO parity), never zero-fills.
    #[cfg(feature = "dmg-input")]
    #[test]
    fn dmg_arm_interior_gap_is_eio() {
        let fork = std::vec![0u8; 0x2000];
        // Chunks at sector 0 and sector 3 leave sectors 1-2 uncovered.
        let mish = build_mish(&[
            DChunk {
                ctype: dmg::CHUNK_ZERO,
                sector: 0,
                sector_count: 1,
                comp_offset: 0,
                comp_len: 0,
            },
            DChunk {
                ctype: dmg::CHUNK_ZERO,
                sector: 3,
                sector_count: 1,
                comp_offset: 0,
                comp_len: 0,
            },
        ]);
        let img = assemble_dmg(&fork, &mish, 4);
        let (ok, out) = run_dmg_read(&img, 512, 0, 4 * 512);
        assert!(!ok, "a gap between chunks must return false (EIO parity)");
        // The pre-gap sector 0 zero chunk may have been written; the gap
        // sector triggers the failure. The key invariant is `ok == false`.
        let _ = out;
    }

    // (e) The koly-SectorCount tail (virtual size > mish coverage) FAILS.
    #[cfg(feature = "dmg-input")]
    #[test]
    fn dmg_arm_tail_gap_is_eio() {
        let fork = std::vec![0u8; 0x2000];
        // Coverage is sectors 0-1, but the koly claims 4 sectors.
        let mish = build_mish(&[DChunk {
            ctype: dmg::CHUNK_ZERO,
            sector: 0,
            sector_count: 2,
            comp_offset: 0,
            comp_len: 0,
        }]);
        let img = assemble_dmg(&fork, &mish, 4);
        // Read sectors 2-3 (the koly-wins tail beyond coverage).
        let (ok, _out) = run_dmg_read(&img, 512, 2 * 512, 2 * 512);
        assert!(
            !ok,
            "the koly-SectorCount tail must return false (EIO parity)"
        );
    }

    /// Run `init_chain_states` over `formats` and capture the last typed
    /// refusal message. Returns (ok, captured_message).
    #[cfg(feature = "dmg-input")]
    fn run_dmg_init(
        images: &[&[u8]],
        formats: &[ImageFormat],
        dmg_scratch_len: usize,
    ) -> (bool, std::string::String) {
        // For a single-image chain the mock serves device 0; multi-device
        // init tests below reuse one image for every DMG slot.
        let _g = DMG_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let cap = install_dmg(images[0], 512);
        let ct = dmg_call_table();
        unsafe { DMG_DBG_LEN = 0 };

        let mut cs = ChainStates::default();
        let mut cc = ChainConfig::single_chain(formats.len() as u32);
        for (i, f) in formats.iter().enumerate() {
            cc.devices[i].format = *f as u32;
        }
        // Caches for any non-DMG device (unused by the DMG arm).
        let mut caches = std::vec![0u8; 2 * MAX_SECTOR_SIZE * MAX_CHAIN_DEVICES];
        // DMG scratch, sized by the caller to exercise the slot cap.
        let mut dmg_scratch = std::vec![0u8; dmg_scratch_len.max(1)];
        let _ = cap;
        let mut br = 0u64;
        let ok = unsafe {
            init_chain_states(
                &ct,
                &cc,
                &mut cs,
                formats.len(),
                512,
                caches.as_mut_ptr() as usize,
                dmg_scratch.as_mut_ptr() as usize,
                dmg_scratch_len,
                &mut br,
            )
        };
        let msg = unsafe {
            let n = DMG_DBG_LEN;
            let src = core::ptr::addr_of!(DMG_DBG_BUF) as *const u8;
            let slice = core::slice::from_raw_parts(src, n);
            std::string::String::from_utf8_lossy(slice).into_owned()
        };
        let _ = (&caches, &dmg_scratch);
        (ok, msg)
    }

    // (f) An empty parsed chunk table refuses at init with the typed message.
    #[cfg(feature = "dmg-input")]
    #[test]
    fn dmg_arm_empty_table_refusal_propagates() {
        // A well-formed <data> block whose mish magic is corrupt => zero
        // parsed chunks => EmptyChunkTable (the qemu-segfault case).
        let mut mish = build_mish(&[DChunk {
            ctype: dmg::CHUNK_ZERO,
            sector: 0,
            sector_count: 1,
            comp_offset: 0,
            comp_len: 0,
        }]);
        mish[0] ^= 0xff; // break the mish magic
        let img = assemble_dmg(&std::vec![0u8; 0x1000], &mish, 1);
        let (ok, msg) = run_dmg_init(&[&img], &[ImageFormat::Dmg], dmg::DMG_REQUIRED_SCRATCH);
        assert!(!ok, "empty chunk table must refuse at init");
        assert_eq!(msg, "dmg: empty chunk table\n");
    }

    // (g) An unsupported codec refuses at init with the code-naming message.
    #[cfg(feature = "dmg-input")]
    #[test]
    fn dmg_arm_codec_refusal_propagates() {
        let mish = build_mish(&[DChunk {
            ctype: dmg::CHUNK_BZIP2, // 0x80000006
            sector: 0,
            sector_count: 1,
            comp_offset: 0x1000,
            comp_len: 16,
        }]);
        let img = assemble_dmg(&std::vec![0u8; 0x2000], &mish, 1);
        let (ok, msg) = run_dmg_init(&[&img], &[ImageFormat::Dmg], dmg::DMG_REQUIRED_SCRATCH);
        assert!(!ok, "unsupported codec must refuse at init");
        assert_eq!(msg, "dmg: unsupported chunk codec 0x80000006\n");
    }

    // (h) Two DMG devices both init when the reserved region holds two slots
    // (the compare dmg-vs-dmg case); a single-slot region refuses the second
    // with the typed over-cap message.
    #[cfg(feature = "dmg-input")]
    #[test]
    fn dmg_arm_multi_device_slots_and_overcap() {
        let mish = build_mish(&[DChunk {
            ctype: dmg::CHUNK_ZERO,
            sector: 0,
            sector_count: 1,
            comp_offset: 0,
            comp_len: 0,
        }]);
        let img = assemble_dmg(&std::vec![0u8; 0x1000], &mish, 1);

        // Two slots reserved => both DMG devices init successfully.
        let two_slots = dmg::DMG_TABLE_REGION + dmg::DMG_REQUIRED_SCRATCH;
        let (ok2, _m2) = run_dmg_init(&[&img], &[ImageFormat::Dmg, ImageFormat::Dmg], two_slots);
        assert!(ok2, "two DMG devices must init with a two-slot region");

        // One slot reserved => the second DMG device refuses, typed.
        let (ok1, m1) = run_dmg_init(
            &[&img],
            &[ImageFormat::Dmg, ImageFormat::Dmg],
            dmg::DMG_REQUIRED_SCRATCH,
        );
        assert!(
            !ok1,
            "a second DMG must refuse when only one slot is reserved"
        );
        assert_eq!(m1, "dmg: too many dmg devices for scratch\n");
    }

    // ========================================================================
    // The chain config's segmentation gate in init_chain_states
    //
    // Raw devices need no per-device state, so the only thing that can
    // decide these cases is the segmentation check itself. They are
    // deliberately not feature-gated: the gate runs before the first
    // format arm, so it is the one part of chain init every build has.
    // ========================================================================

    static SEG_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    static mut SEG_DBG_BUF: [u8; 160] = [0u8; 160];
    static mut SEG_DBG_LEN: usize = 0;
    static mut SEG_ERR_CALLS: u32 = 0;

    unsafe extern "C" fn seg_dbg(msg: *const u8) {
        let mut n = 0usize;
        while n < 159 && *msg.add(n) != 0 {
            n += 1;
        }
        let dst = core::ptr::addr_of_mut!(SEG_DBG_BUF) as *mut u8;
        core::ptr::write_bytes(dst, 0, 160);
        core::ptr::copy_nonoverlapping(msg, dst, n);
        SEG_DBG_LEN = n;
    }

    unsafe extern "C" fn seg_send_err(_: *const u8, _: *const u8, _: u64, _: u32) {
        SEG_ERR_CALLS += 1;
    }

    /// Every device serves a valid qcow2 header in sector 0 and zeros
    /// after it, over a capacity that covers the header's L1 table, so
    /// a qcow2 device initialises and a refusal can only come from the
    /// config.
    unsafe extern "C" fn seg_read_sector(
        _device_idx: u32,
        sector: u64,
        out_buf: *mut u8,
        sector_size: usize,
    ) -> bool {
        if sector >= SEG_CAPACITY {
            return false;
        }
        core::ptr::write_bytes(out_buf, 0, sector_size);
        if sector == 0 {
            let header = make_qcow2_header();
            core::ptr::copy_nonoverlapping(header.as_ptr(), out_buf, header.len().min(sector_size));
        }
        true
    }

    /// 512 KiB of 512-byte sectors: past make_qcow2_header's L1 table.
    const SEG_CAPACITY: u64 = 1024;

    unsafe extern "C" fn seg_capacity(_device_idx: u32) -> u64 {
        SEG_CAPACITY
    }

    /// One device as the host describes it to chain init: its format,
    /// whether it carries `FLAG_DATA_DEVICE`, and its `data_device_idx`.
    #[derive(Clone, Copy)]
    struct InitDev(ImageFormat, bool, u32);

    /// A layer: an image with no data device of its own.
    fn layer(format: ImageFormat) -> InitDev {
        InitDev(format, false, 0)
    }

    /// An image whose data device, or first extent, is `data_device_idx`.
    fn owner(format: ImageFormat, data_device_idx: u32) -> InitDev {
        InitDev(format, false, data_device_idx)
    }

    /// A data device, written as the host writes one: raw and marked.
    fn data_dev() -> InitDev {
        InitDev(ImageFormat::Raw, true, 0)
    }

    /// Run chain init over `device_count` raw devices with the given
    /// segmentation, and report whether it succeeded, how many typed
    /// errors it raised, and what it said.
    fn run_seg_init(
        device_count: u32,
        segment_count: u32,
        segments: &[(u32, u32)],
    ) -> (bool, u32, std::string::String) {
        let devices = std::vec![layer(ImageFormat::Raw); device_count as usize];
        run_chain_init(&devices, segment_count, segments)
    }

    /// Run chain init over `devices` with the given segmentation, and
    /// report as `run_seg_init` does.
    fn run_chain_init(
        devices: &[InitDev],
        segment_count: u32,
        segments: &[(u32, u32)],
    ) -> (bool, u32, std::string::String) {
        run_chain_init_with(devices, segment_count, segments, |_| {})
    }

    /// As `run_chain_init`, with `adjust` given the config to finish
    /// before chain init sees it: the extent table, which `InitDev`
    /// does not describe.
    fn run_chain_init_with(
        devices: &[InitDev],
        segment_count: u32,
        segments: &[(u32, u32)],
        adjust: impl FnOnce(&mut ChainConfig),
    ) -> (bool, u32, std::string::String) {
        let _guard = SEG_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let call_table = shared::CallTable {
            send_error: seg_send_err,
            debug_print: seg_dbg,
            read_input_sector: seg_read_sector,
            get_input_capacity: seg_capacity,
            ..stub_call_table()
        };
        let device_count = devices.len() as u32;

        let mut chain_config = ChainConfig::new();
        chain_config.device_count = device_count;
        chain_config.segment_count = segment_count;
        for (i, (first, count)) in segments.iter().enumerate() {
            chain_config.segments[i] = shared::ChainSegment {
                first: *first,
                count: *count,
            };
        }
        for (dev_idx, &InitDev(format, marked, data_device_idx)) in devices.iter().enumerate() {
            let info = &mut chain_config.devices[dev_idx];
            info.format = format as u32;
            if marked {
                info.flags = shared::ChainDeviceInfo::FLAG_DATA_DEVICE;
            }
            info.data_device_idx = data_device_idx;
        }
        adjust(&mut chain_config);

        let mut chain_states = ChainStates::default();
        let mut cache = std::vec![0u8; 2 * MAX_SECTOR_SIZE * MAX_CHAIN_DEVICES];
        let dynamic_bufs_start = cache.as_mut_ptr() as usize;
        let mut bytes_read = 0u64;
        unsafe {
            SEG_ERR_CALLS = 0;
            SEG_DBG_LEN = 0;
        }
        let ok = unsafe {
            init_chain_states(
                &call_table,
                &chain_config,
                &mut chain_states,
                device_count as usize,
                512,
                dynamic_bufs_start,
                0,
                0,
                &mut bytes_read,
            )
        };
        let _ = &cache;
        let (calls, msg) = unsafe {
            let n = SEG_DBG_LEN;
            let src = core::ptr::addr_of!(SEG_DBG_BUF) as *const u8;
            let slice = core::slice::from_raw_parts(src, n);
            (
                SEG_ERR_CALLS,
                std::string::String::from_utf8_lossy(slice).into_owned(),
            )
        };
        (ok, calls, msg)
    }

    #[test]
    fn init_chain_states_refuses_a_config_whose_segments_do_not_cover_the_devices() {
        // The control: a sound segmentation over the same devices, so a
        // refusal below cannot be the harness failing for some other
        // reason.
        let (ok, calls, msg) = run_seg_init(2, 1, &[(0, 2)]);
        assert!(
            ok,
            "a sound one-chain segmentation must initialise: {msg:?}"
        );
        assert_eq!(calls, 0);
        let (ok, calls, msg) = run_seg_init(2, 2, &[(0, 1), (1, 1)]);
        assert!(
            ok,
            "a sound two-chain segmentation must initialise: {msg:?}"
        );
        assert_eq!(calls, 0);

        // An unstated segmentation. This is the all-zero state a host
        // that does not know about segments leaves behind, and it is
        // the reason the field cannot have a default meaning: read as
        // "one chain spanning everything" it would quietly make every
        // device a parent of the one before it.
        let (ok, calls, msg) = run_seg_init(2, 0, &[]);
        assert!(!ok, "segment_count 0 must not initialise");
        assert!(
            msg.contains("segments do not cover"),
            "the refusal must say why, said {msg:?}"
        );
        // Not a typed differencing refusal: this is instar disagreeing
        // with itself about the config, not a property of the image,
        // and those status codes mean the source is differencing.
        assert_eq!(
            calls, 0,
            "a malformed config must not raise the differencing refusal"
        );

        // Short of the devices, past them, overlapping, out of order.
        for (segment_count, segments, label) in [
            (
                1u32,
                &[(0u32, 1u32)][..],
                "a segmentation short of the devices",
            ),
            (1, &[(0, 3)][..], "a segmentation past the devices"),
            (2, &[(0, 1), (0, 1)][..], "an overlapping segmentation"),
            (2, &[(1, 1), (0, 1)][..], "an out-of-order segmentation"),
        ] {
            let (ok, calls, msg) = run_seg_init(2, segment_count, segments);
            assert!(!ok, "{label} must not initialise");
            assert!(
                msg.contains("segments do not cover"),
                "{label} must say why, said {msg:?}"
            );
            assert_eq!(calls, 0, "{label} must not raise the differencing refusal");
        }
    }

    // ========================================================================
    // Where external data devices may sit (#792)
    //
    // The host marks each data device and puts it in the slots after its
    // owner. The chain reader steps over marked devices and reaches them
    // only through `data_device_idx`, so chain init checks the layout
    // with `ChainConfig::data_devices_are_owned` before any read. Each
    // refusal test holds at least one config that breaks exactly one of
    // that rule's clauses and keeps the others, so dropping any clause
    // lets a config through and fails the test that names it.
    // ========================================================================

    /// Assert chain init refuses `devices` over `segments`, says the
    /// data device layout is why, and raises no typed refusal.
    fn assert_data_device_layout_refused(
        devices: &[InitDev],
        segments: &[(u32, u32)],
        label: &str,
    ) {
        let (ok, calls, msg) = run_chain_init(devices, segments.len() as u32, segments);
        assert!(!ok, "{label} must not initialise");
        assert!(
            msg.contains("data devices are not where the host puts them"),
            "{label} must say why, said {msg:?}"
        );
        // Not a typed refusal: those describe the user's image, and this
        // is instar disagreeing with itself about the config.
        assert_eq!(calls, 0, "{label} must not raise a typed refusal");
    }

    #[test]
    fn init_chain_states_accepts_every_data_device_layout_the_host_writes() {
        use ImageFormat::{Qcow2, Raw};
        for (devices, segments, label) in [
            (
                &[owner(Qcow2, 1), data_dev()][..],
                &[(0u32, 2u32)][..],
                "a data-file image",
            ),
            (
                &[owner(Qcow2, 1), data_dev(), layer(Raw)][..],
                &[(0, 3)][..],
                "a data-file image over a raw backing file",
            ),
            (
                &[owner(Qcow2, 1), data_dev(), layer(Qcow2)][..],
                &[(0, 3)][..],
                "a data-file image over a qcow2 backing file",
            ),
            (
                &[
                    owner(Qcow2, 1),
                    data_dev(),
                    layer(Raw),
                    owner(Qcow2, 4),
                    data_dev(),
                ][..],
                &[(0, 3), (3, 2)][..],
                "compare of two data-file images",
            ),
        ] {
            let (ok, calls, msg) = run_chain_init(devices, segments.len() as u32, segments);
            assert!(ok, "{label} must initialise, said {msg:?}");
            assert_eq!(calls, 0, "{label} must raise nothing");
        }
    }

    /// Give the descriptor at `dev` in `config` the next `count` entries
    /// of the extent table, each a 4096-byte flat file covering 4096
    /// bytes, laid end to end from the start of the device.
    fn give_flat_extents(config: &mut ChainConfig, dev: usize, count: u32) {
        let first = config.extent_count;
        config.devices[dev].first_extent = first;
        config.devices[dev].extent_count = count;
        for i in 0..count {
            config.extents[(first + i) as usize] = ChainExtent {
                device_offset: i as u64 * 4096,
                file_length: 4096,
                virtual_span: 4096,
                kind: ChainExtent::KIND_FLAT,
                _reserved: 0,
            };
        }
        config.extent_count = first + count;
    }

    #[test]
    fn init_chain_states_accepts_a_descriptor_attached_with_its_extents() {
        use ImageFormat::{Qcow2, Raw, VmdkDescriptor};
        // A descriptor is one device however many extents it has, so
        // none of these has a slot per extent.
        for (devices, segments, descriptors, label) in [
            (
                &[layer(VmdkDescriptor)][..],
                &[(0u32, 1u32)][..],
                &[(0usize, 2u32)][..],
                "a descriptor with two extents",
            ),
            (
                &[layer(VmdkDescriptor), layer(Raw)][..],
                &[(0, 2)][..],
                &[(0, 3)][..],
                "a descriptor over a parent",
            ),
            (
                &[owner(Qcow2, 1), data_dev(), layer(VmdkDescriptor)][..],
                &[(0, 3)][..],
                &[(2, 1)][..],
                "a data-file image over a descriptor",
            ),
            (
                &[layer(VmdkDescriptor), owner(Qcow2, 2), data_dev()][..],
                &[(0, 1), (1, 2)][..],
                &[(0, 2)][..],
                "compare of a descriptor and a data-file image",
            ),
            (
                &[layer(VmdkDescriptor), layer(VmdkDescriptor)][..],
                &[(0, 1), (1, 1)][..],
                &[(0, 2), (1, 3)][..],
                "compare of two descriptors",
            ),
        ] {
            let (ok, calls, msg) =
                run_chain_init_with(devices, segments.len() as u32, segments, |config| {
                    for &(dev, count) in descriptors {
                        give_flat_extents(config, dev, count);
                    }
                });
            assert!(ok, "{label} must initialise, said {msg:?}");
            assert_eq!(calls, 0, "{label} must raise nothing");
        }
    }

    /// Assert chain init refuses the config `adjust` finishes, says the
    /// extent table is why, and raises no typed refusal.
    fn assert_extent_table_refused(
        devices: &[InitDev],
        segments: &[(u32, u32)],
        adjust: impl FnOnce(&mut ChainConfig),
        label: &str,
    ) {
        let (ok, calls, msg) =
            run_chain_init_with(devices, segments.len() as u32, segments, adjust);
        assert!(!ok, "{label} must not initialise");
        assert!(
            msg.contains("extent table is not what the host lays out"),
            "{label} must say why, said {msg:?}"
        );
        // Not a typed refusal, for the reason the data device layout is
        // not one: the host writes the table.
        assert_eq!(calls, 0, "{label} must not raise a typed refusal");
    }

    #[test]
    fn init_chain_states_refuses_a_descriptor_attached_without_its_extents() {
        use ImageFormat::{Raw, VmdkDescriptor};
        // The reader finds a descriptor's content through the extent
        // table and nowhere else, so a descriptor the table gives no
        // entry has nothing of its content to read: its own bytes are
        // its text, and serving them would hand the descriptor's source
        // over as the disk.
        for (devices, segments, label) in [
            (
                &[layer(VmdkDescriptor)][..],
                &[(0u32, 1u32)][..],
                "a descriptor on its own",
            ),
            (
                &[layer(VmdkDescriptor), layer(Raw)][..],
                &[(0, 2)][..],
                "a descriptor with nothing but a parent",
            ),
        ] {
            assert_extent_table_refused(devices, segments, |_| {}, label);
        }
    }

    #[test]
    fn init_chain_states_refuses_a_descriptor_that_owns_data_devices() {
        use ImageFormat::{Qcow2, VmdkDescriptor};
        // A descriptor's extents share its own device, so a descriptor
        // naming a data device is the host and the guest disagreeing
        // about how the image was attached. Only a qcow2's external
        // data file is a device of its own.
        for (devices, segments, label) in [
            (
                &[owner(VmdkDescriptor, 1), data_dev(), data_dev()][..],
                &[(0u32, 3u32)][..],
                "a descriptor with an extent per data device",
            ),
            (
                &[
                    owner(Qcow2, 1),
                    data_dev(),
                    owner(VmdkDescriptor, 3),
                    data_dev(),
                ][..],
                &[(0, 4)][..],
                "a data-file image over such a descriptor",
            ),
        ] {
            assert_data_device_layout_refused(devices, segments, label);
        }
    }

    #[test]
    fn init_chain_states_refuses_an_extent_table_the_host_would_not_write() {
        use ImageFormat::{Raw, VmdkDescriptor};
        // One config for each way a table can send a read to the wrong
        // bytes. `ChainConfig::extents_are_sound` has a test per clause;
        // these show chain init asks it.
        assert_extent_table_refused(
            &[layer(VmdkDescriptor), layer(VmdkDescriptor)],
            &[(0, 1), (1, 1)],
            |config| {
                give_flat_extents(config, 0, 2);
                give_flat_extents(config, 1, 2);
                config.devices[1].first_extent = 0;
            },
            "two descriptors naming the same extents",
        );
        assert_extent_table_refused(
            &[layer(VmdkDescriptor)],
            &[(0, 1)],
            |config| {
                give_flat_extents(config, 0, 2);
                config.extents[1].kind = 0;
            },
            "an extent that does not say whether it is flat or sparse",
        );
        assert_extent_table_refused(
            &[layer(VmdkDescriptor)],
            &[(0, 1)],
            |config| {
                give_flat_extents(config, 0, 2);
                config.extents[1].device_offset = 2048;
            },
            "an extent whose file starts inside the one before",
        );
        assert_extent_table_refused(
            &[layer(Raw)],
            &[(0, 1)],
            |config| give_flat_extents(config, 0, 1),
            "a raw image with extents",
        );
    }

    #[cfg(not(feature = "vmdk-input"))]
    #[test]
    fn init_chain_states_refuses_a_sparse_extent_it_cannot_read() {
        use ImageFormat::VmdkDescriptor;
        // An operation built without sparse VMDK input says so at init,
        // rather than starting and failing its first read.
        let (ok, calls, msg) =
            run_chain_init_with(&[layer(VmdkDescriptor)], 1, &[(0, 1)], |config| {
                give_flat_extents(config, 0, 2);
                config.extents[1].kind = ChainExtent::KIND_SPARSE;
            });
        assert!(!ok);
        assert!(
            msg.contains("sparse VMDK extent refused"),
            "must say why, said {msg:?}"
        );
        assert_eq!(calls, 0);
    }

    #[test]
    fn init_chain_states_refuses_a_data_device_at_the_top_of_a_chain() {
        use ImageFormat::{Qcow2, Raw, VmdkDescriptor};
        // compare's layout with the second chain's top image marked and
        // named by the last device of the first chain, so it is claimed
        // and only the clause about a chain's top device refuses it. Read
        // with the mark, the second chain would have no layer at all.
        assert_data_device_layout_refused(
            &[owner(Qcow2, 1), data_dev(), layer(Raw)],
            &[(0, 1), (1, 2)],
            "a qcow2's data device at the top of the next chain",
        );
        // The same through a descriptor's run of extents, which would
        // otherwise run on into the next chain.
        assert_data_device_layout_refused(
            &[owner(VmdkDescriptor, 1), data_dev(), data_dev(), layer(Raw)],
            &[(0, 2), (2, 2)],
            "a descriptor's extent run reaching the top of the next chain",
        );
        assert_data_device_layout_refused(&[data_dev()], &[(0, 1)], "a marked device 0");
    }

    #[test]
    fn init_chain_states_refuses_a_data_device_index_on_a_device_that_cannot_own_one() {
        use ImageFormat::{Qcow2, Raw};
        // Only a qcow2's header names a data file. A VMDK descriptor's
        // extents are not devices -- they share the descriptor's own
        // and are named by the extent table -- so a descriptor naming a
        // data device is refused here too.
        assert_data_device_layout_refused(
            &[owner(Raw, 1), data_dev()],
            &[(0, 2)],
            "a raw image naming a data device",
        );
        // A data device has no metadata, so it names nothing, even when
        // the host has written it with a qcow2's format.
        assert_data_device_layout_refused(
            &[owner(Qcow2, 1), InitDev(Qcow2, true, 2), data_dev()],
            &[(0, 3)],
            "a data device naming another",
        );
    }

    #[test]
    fn init_chain_states_refuses_a_data_device_index_that_misses_the_next_slot() {
        use ImageFormat::{Qcow2, Raw};
        // The slot named is a layer: the reader would serve a backing
        // file's bytes as the image's data file.
        assert_data_device_layout_refused(
            &[owner(Qcow2, 1), layer(Raw)],
            &[(0, 2)],
            "a data device index naming an unmarked device",
        );
        // A marked device, but not in the slot after its owner, which is
        // the only place the host puts one. The device in between is a
        // layer the walk would reach before the data file, behind an
        // image that has a data file of its own.
        assert_data_device_layout_refused(
            &[owner(Qcow2, 2), layer(Raw), data_dev()],
            &[(0, 3)],
            "a data device two slots after its owner",
        );
        // A slot outside the devices being walked.
        assert_data_device_layout_refused(
            &[layer(Raw), owner(Qcow2, 2)],
            &[(0, 2)],
            "a data device index past the last device",
        );
        // A slot before the owner.
        assert_data_device_layout_refused(
            &[owner(Qcow2, 1), data_dev(), owner(Qcow2, 1)],
            &[(0, 3)],
            "a data device index naming an earlier slot",
        );
    }

    #[test]
    fn init_chain_states_refuses_a_data_device_no_image_claims() {
        use ImageFormat::{Qcow2, Raw};
        // A marked backing slot that nothing names: the reader would
        // step over the base of the chain and read zeros in its place.
        assert_data_device_layout_refused(
            &[layer(Qcow2), layer(Raw), data_dev()],
            &[(0, 3)],
            "an unclaimed marked device",
        );
    }

    #[test]
    fn init_chain_states_refuses_a_second_data_device_after_a_qcow2() {
        use ImageFormat::{Qcow2, Raw};
        // A qcow2 has one data file, so a second marked device after it
        // is claimed by nobody. Nothing claims a run of them: a
        // descriptor's extents share its own device and are named by
        // the extent table.
        assert_data_device_layout_refused(
            &[owner(Qcow2, 1), data_dev(), data_dev()],
            &[(0, 3)],
            "two marked devices after a qcow2",
        );
        assert_data_device_layout_refused(
            &[owner(Qcow2, 1), data_dev(), data_dev(), layer(Raw)],
            &[(0, 4)],
            "two marked devices after a qcow2, over a backing file",
        );
    }

    // ========================================================================
    // A VMDK descriptor's extents
    //
    // A descriptor's content is its extents. The host attaches the
    // descriptor and all of them as one device, the extent files laid one
    // after another, and the config's extent table says where each file
    // begins, how long it is, how much of the virtual disk it covers and
    // whether it is flat or sparse. A read past the last extent must stop
    // there and read zeros, as qemu does, rather than take whatever comes
    // next -- the descriptor's parent, or under `compare` the other input
    // -- as one more extent.
    // ========================================================================

    /// Bytes for a test extent or image: `tag` in the high nibble, the
    /// 512-byte sector number in the low one, so a read at the wrong
    /// device or the wrong offset shows.
    fn desc_bytes(tag: u8, len: usize) -> std::vec::Vec<u8> {
        (0..len).map(|i| tag | ((i / 512) % 16) as u8).collect()
    }

    /// What the harness fills a descriptor's device with around its
    /// extents' files. No extent holds it and it is not zero, so a read
    /// that strays outside the file it should be in shows.
    const DESC_PAD: u8 = 0xEE;

    /// One extent of a descriptor under test.
    struct DescExtent {
        kind: u32,
        /// The span the descriptor declares for the extent.
        span: u64,
        /// The extent's file.
        file: std::vec::Vec<u8>,
        /// Where the file begins in the device. `None` puts it where the
        /// file before it ended, as a host that does not pad would.
        at: Option<u64>,
        /// What the extent's span reads as, with `None` for a byte the
        /// extent does not hold and leaves to the chain behind it.
        content: std::vec::Vec<Option<u8>>,
    }

    /// A flat extent whose file is exactly its span.
    fn flat(file: &[u8]) -> DescExtent {
        flat_spanning(file, file.len() as u64)
    }

    /// A flat extent declaring `span` bytes over a file that need not
    /// be that long: what the file does not hold reads as zeros, and
    /// what it holds past the span is not the extent's.
    fn flat_spanning(file: &[u8], span: u64) -> DescExtent {
        let mut content: std::vec::Vec<Option<u8>> =
            file.iter().take(span as usize).map(|&b| Some(b)).collect();
        content.resize(span as usize, Some(0));
        DescExtent {
            kind: ChainExtent::KIND_FLAT,
            span,
            file: file.to_vec(),
            at: None,
            content,
        }
    }

    /// One device of a test chain.
    enum DescDev<'a> {
        /// A VMDK descriptor attached with these extents.
        Descriptor(&'a [DescExtent]),
        /// A raw image.
        Raw(&'a [u8]),
    }

    /// Test devices laid out and described as the host does it, and
    /// what the chain that starts at device 0 should read as.
    struct DescImage {
        config: ChainConfig,
        /// Each device's bytes. A descriptor's are its extents' files at
        /// their offsets, with `DESC_PAD` everywhere else.
        devices: std::vec::Vec<std::vec::Vec<u8>>,
        /// The content of device 0 through its chain, as far as device
        /// 0's own size.
        model: std::vec::Vec<u8>,
    }

    impl DescImage {
        /// What `len` bytes at `virt_off` should read as: the model,
        /// and zeros past the end of it.
        fn expect(&self, virt_off: u64, len: u64) -> std::vec::Vec<u8> {
            (virt_off..virt_off + len)
                .map(|v| self.model.get(v as usize).copied().unwrap_or(0))
                .collect()
        }
    }

    /// Lay `devices` out and describe them in a config: descriptors get
    /// their slice of the extent table in device order, and `segments`
    /// are the chains.
    fn desc_image(devices: &[DescDev], segments: &[(u32, u32)]) -> DescImage {
        assert!(devices.len() <= SC_MAX_DEVS);
        let mut config = ChainConfig::new();
        config.device_count = devices.len() as u32;
        config.segment_count = segments.len() as u32;
        for (i, &(first, count)) in segments.iter().enumerate() {
            config.segments[i] = shared::ChainSegment { first, count };
        }

        let mut images = std::vec::Vec::new();
        // What each device holds of its own content, `None` where it
        // leaves a byte to the device behind it.
        let mut contents: std::vec::Vec<std::vec::Vec<Option<u8>>> = std::vec::Vec::new();
        for (dev, device) in devices.iter().enumerate() {
            let info = &mut config.devices[dev];
            match device {
                DescDev::Raw(bytes) => {
                    info.format = ImageFormat::Raw as u32;
                    info.virtual_size = bytes.len() as u64;
                    images.push(bytes.to_vec());
                    contents.push(bytes.iter().map(|&b| Some(b)).collect());
                }
                DescDev::Descriptor(extents) => {
                    info.format = ImageFormat::VmdkDescriptor as u32;
                    info.first_extent = config.extent_count;
                    info.extent_count = extents.len() as u32;
                    let mut image = std::vec::Vec::new();
                    let mut content = std::vec::Vec::new();
                    for extent in extents.iter() {
                        let at = extent.at.unwrap_or(image.len() as u64) as usize;
                        assert!(at >= image.len(), "extent files must not overlap");
                        image.resize(at, DESC_PAD);
                        image.extend_from_slice(&extent.file);
                        config.extents[config.extent_count as usize] = ChainExtent {
                            device_offset: at as u64,
                            file_length: extent.file.len() as u64,
                            virtual_span: extent.span,
                            kind: extent.kind,
                            _reserved: 0,
                        };
                        config.extent_count += 1;
                        assert_eq!(extent.content.len() as u64, extent.span);
                        content.extend_from_slice(&extent.content);
                    }
                    config.devices[dev].virtual_size = content.len() as u64;
                    // The mock serves whole sectors only, whatever the
                    // sector size, and a spare sector of padding after
                    // the last file gives a read that runs off the end
                    // of it something to find.
                    let padded = (image.len() / MAX_SECTOR_SIZE + 2) * MAX_SECTOR_SIZE;
                    image.resize(padded, DESC_PAD);
                    images.push(image);
                    contents.push(content);
                }
            }
        }

        // Device 0 through its chain: each byte from the first device
        // of the chain that holds it, zeros if none does, and nothing
        // past the end of device 0.
        let chain = &contents[..segments[0].1 as usize];
        let model = (0..chain[0].len())
            .map(|v| {
                chain
                    .iter()
                    .find_map(|content| content.get(v).copied().unwrap_or(Some(0)))
                    .unwrap_or(0)
            })
            .collect();

        DescImage {
            config,
            devices: images,
            model,
        }
    }

    /// Test devices attached and initialised, for a run of reads
    /// through one set of chain states, as an operation makes them.
    struct DescSession<'a> {
        call_table: shared::CallTable,
        config: &'a ChainConfig,
        chain_states: ChainStates,
        /// Whether chain init accepted the config and the images.
        init_ok: bool,
        sector_size: usize,
        compressed_buf: std::vec::Vec<u8>,
        staging_buf: std::vec::Vec<u8>,
        staging_cluster_offset: u64,
        /// Bytes read from the devices so far, chain init's included.
        bytes_read: u64,
        /// The devices' cache slots, which the chain states point into.
        _cache: std::vec::Vec<u8>,
    }

    impl DescSession<'_> {
        /// Read `len` bytes at `virt_off` through the chain that starts
        /// at device 0. The buffer starts as 0x33, a byte no device
        /// serves, so a byte the reader never wrote shows, and it is
        /// longer than `len`, so one written past the end does too.
        fn read(&mut self, virt_off: u64, len: u64) -> (bool, std::vec::Vec<u8>) {
            const GUARD: usize = 4096;
            let mut buf = std::vec![0x33u8; len as usize + GUARD];
            let ok = unsafe {
                read_chain_virtual_cluster(
                    &self.call_table,
                    0,
                    self.config.segments[0].count as usize,
                    virt_off,
                    buf.as_mut_ptr(),
                    len,
                    self.sector_size,
                    self.config,
                    &mut self.chain_states,
                    self.compressed_buf.as_mut_ptr(),
                    self.staging_buf.as_mut_ptr(),
                    &mut self.staging_cluster_offset,
                    None,
                    None,
                    0,
                    &mut self.bytes_read,
                )
            };
            assert!(
                buf[len as usize..].iter().all(|&b| b == 0x33),
                "a read of {len} bytes at {virt_off} wrote past its buffer"
            );
            buf.truncate(len as usize);
            (ok, buf)
        }

        /// The bytes a successful read of `len` at `virt_off` took from
        /// the devices.
        #[cfg(feature = "vmdk-input")]
        fn cost_of(&mut self, virt_off: u64, len: u64) -> u64 {
            let before = self.bytes_read;
            let (ok, _) = self.read(virt_off, len);
            assert!(ok, "a read of {len} bytes at {virt_off} must succeed");
            self.bytes_read - before
        }
    }

    /// Attach `image`'s devices with `sector_size` sectors, run chain
    /// init over them, and hand `body` the session.
    fn desc_run<R>(
        image: &DescImage,
        sector_size: usize,
        body: impl FnOnce(&mut DescSession) -> R,
    ) -> R {
        let _guard = SC_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        unsafe {
            let imgs = core::ptr::addr_of_mut!(SC_IMAGES) as *mut *const u8;
            let lens = core::ptr::addr_of_mut!(SC_LENS) as *mut usize;
            for i in 0..SC_MAX_DEVS {
                *imgs.add(i) = core::ptr::null();
                *lens.add(i) = 0;
            }
            for (i, bytes) in image.devices.iter().enumerate() {
                assert_eq!(
                    bytes.len() % sector_size,
                    0,
                    "the mock serves whole sectors"
                );
                *imgs.add(i) = bytes.as_ptr();
                *lens.add(i) = bytes.len();
            }
            SC_SSZ = sector_size;
        }
        let call_table = sc_call_table();
        let mut cache = std::vec![0u8; 2 * MAX_SECTOR_SIZE * MAX_CHAIN_DEVICES];
        let mut chain_states = ChainStates::default();
        let mut bytes_read = 0u64;
        let init_ok = unsafe {
            init_chain_states(
                &call_table,
                &image.config,
                &mut chain_states,
                image.config.device_count as usize,
                sector_size,
                cache.as_mut_ptr() as usize,
                0,
                0,
                &mut bytes_read,
            )
        };
        let mut session = DescSession {
            call_table,
            config: &image.config,
            chain_states,
            init_ok,
            sector_size,
            compressed_buf: std::vec![0u8; MAX_SECTOR_SIZE],
            staging_buf: std::vec![0u8; MAX_SECTOR_SIZE],
            staging_cluster_offset: u64::MAX,
            bytes_read,
            _cache: cache,
        };
        let out = body(&mut session);
        unsafe { sc_detach() };
        out
    }

    /// Read the whole of device 0's chain, and a little past it, in
    /// pieces of several sizes from every 1536th byte, and check each
    /// against the model. The step is three 512-byte sectors, so the
    /// reads start on and off every boundary a larger sector, a grain or
    /// an extent has.
    fn desc_sweep(image: &DescImage, sector_size: usize, label: &str) {
        desc_run(image, sector_size, |session| {
            assert!(session.init_ok, "{label}: chain init must accept the image");
            let end = image.model.len() as u64 + 8192;
            for virt_off in (0..end).step_by(1536) {
                for len in [1u64, 512, 4096, 6000, 20000] {
                    let (ok, got) = session.read(virt_off, len);
                    assert!(
                        ok,
                        "{label}: {len} bytes at {virt_off} with {sector_size}-byte sectors"
                    );
                    assert!(
                        got == image.expect(virt_off, len),
                        "{label}: {len} bytes at {virt_off} with {sector_size}-byte sectors \
                         read the wrong bytes"
                    );
                }
            }
        });
    }

    /// The sector sizes the read tests run at: the VMDK sector, one a
    /// test extent's file is a multiple of, and the default.
    const DESC_SECTOR_SIZES: [usize; 3] = [512, 4096, MAX_SECTOR_SIZE];

    #[test]
    fn vmdk_descriptor_extent_walk_stops_at_its_last_extent() {
        let extent = desc_bytes(0xA0, 65536);
        let next = desc_bytes(0x50, 131072);
        let extents = [flat(&extent)];
        let next_extents = [flat(&next)];
        for (devices, segments, label) in [
            // compare's layout: the descriptor is one input's chain and
            // the next device is the other input's top image. A qcow2
            // overlay larger than the descriptor it sits on reads here,
            // so `compare` said the two inputs differed in one argument
            // order and were identical in the other.
            (
                [DescDev::Descriptor(&extents), DescDev::Raw(&next)],
                &[(0u32, 1u32), (1, 1)][..],
                "the next device in another chain",
            ),
            // The same with the other input a descriptor too, so that
            // what follows the descriptor's last extent in the table is
            // an entry as well, the other input's.
            (
                [
                    DescDev::Descriptor(&extents),
                    DescDev::Descriptor(&next_extents),
                ],
                &[(0, 1), (1, 1)][..],
                "the next descriptor's extent in another chain",
            ),
            // The descriptor's parent, which the host follows a parent
            // hint to.
            (
                [DescDev::Descriptor(&extents), DescDev::Raw(&next)],
                &[(0, 2)][..],
                "the descriptor's parent",
            ),
        ] {
            let image = desc_image(&devices, segments);
            desc_run(&image, 512, |session| {
                assert!(session.init_ok, "{label}: chain init must accept the image");

                let (ok, got) = session.read(0, 4096);
                assert!(ok, "{label}: a read inside the extent must succeed");
                assert_eq!(got, extent[..4096], "{label}: inside the extent");

                let (ok, got) = session.read(65536, 4096);
                assert!(ok, "{label}: a read past the last extent must succeed");
                assert!(
                    got.iter().all(|&b| b == 0),
                    "{label}: past the last extent is zeros, not the bytes of what follows"
                );

                // A chunk that starts inside the extent and runs off
                // the end of it stops there too.
                let (ok, got) = session.read(65536 - 2048, 4096);
                assert!(ok, "{label}: a read across the end must succeed");
                assert_eq!(
                    got[..2048],
                    extent[65536 - 2048..],
                    "{label}: up to the end"
                );
                assert!(
                    got[2048..].iter().all(|&b| b == 0),
                    "{label}: and zeros after it"
                );
            });
        }
    }

    #[test]
    fn vmdk_descriptor_reads_each_of_its_extents() {
        // Two extents of different spans: the walk crosses the first
        // into the second, at the second's own offset, and stops after
        // it.
        let first = desc_bytes(0xA0, 16384);
        let second = desc_bytes(0xB0, 8192);
        let extents = [flat(&first), flat(&second)];
        let image = desc_image(&[DescDev::Descriptor(&extents)], &[(0, 1)]);
        desc_run(&image, 512, |session| {
            assert!(session.init_ok);
            let (ok, got) = session.read(4096, 4096);
            assert!(ok);
            assert_eq!(got, first[4096..8192], "inside the first extent");
            let (ok, got) = session.read(16384 + 1024, 2048);
            assert!(ok);
            assert_eq!(got, second[1024..3072], "inside the second extent");
            let (ok, got) = session.read(24576, 4096);
            assert!(ok);
            assert!(got.iter().all(|&b| b == 0), "past both extents");

            // One chunk over the boundary between them is read from
            // both, each part from its own extent.
            let (ok, got) = session.read(16384 - 1024, 2048);
            assert!(ok);
            assert_eq!(
                got[..1024],
                first[16384 - 1024..],
                "the first extent's tail"
            );
            assert_eq!(got[1024..], second[..1024], "the second extent's head");

            // And one chunk over everything: both extents, then zeros.
            let (ok, got) = session.read(0, 32768);
            assert!(ok);
            assert_eq!(got[..16384], first[..]);
            assert_eq!(got[16384..24576], second[..]);
            assert!(got[24576..].iter().all(|&b| b == 0));
        });
        for sector_size in DESC_SECTOR_SIZES {
            desc_sweep(&image, sector_size, "two flat extents");
        }
    }

    #[test]
    fn vmdk_descriptor_honours_the_span_each_extent_declares() {
        // An extent covers what its descriptor line says, which is not
        // the length of its file and not the same for every extent.
        //
        // The first file stops halfway through its span. The rest of
        // the span is zeros, though what the device holds at that
        // offset is the second extent's file.
        let short = desc_bytes(0xA0, 8192);
        let second = desc_bytes(0xB0, 8192);
        let extents = [flat_spanning(&short, 16384), flat(&second)];
        let image = desc_image(&[DescDev::Descriptor(&extents)], &[(0, 1)]);
        desc_run(&image, 512, |session| {
            assert!(session.init_ok);
            let (ok, got) = session.read(8192, 4096);
            assert!(ok);
            assert!(
                got.iter().all(|&b| b == 0),
                "past the end of a short file is zeros, not the next extent's file"
            );
            let (ok, got) = session.read(6144, 4096);
            assert!(ok);
            assert_eq!(got[..2048], short[6144..], "what the file holds");
            assert!(got[2048..].iter().all(|&b| b == 0), "then zeros");
            let (ok, got) = session.read(16384, 4096);
            assert!(ok);
            assert_eq!(
                got,
                second[..4096],
                "the second extent starts after the span"
            );
        });
        for sector_size in DESC_SECTOR_SIZES {
            desc_sweep(&image, sector_size, "a file shorter than its span");
        }

        // The first file runs on past its span. The second extent
        // starts where the span ends, not where the file does.
        let long = desc_bytes(0xA0, 8192);
        let extents = [flat_spanning(&long, 4096), flat(&second)];
        let image = desc_image(&[DescDev::Descriptor(&extents)], &[(0, 1)]);
        desc_run(&image, 512, |session| {
            assert!(session.init_ok);
            let (ok, got) = session.read(4096, 4096);
            assert!(ok);
            assert_eq!(
                got,
                second[..4096],
                "the second extent, not the first file's tail"
            );
        });
        for sector_size in DESC_SECTOR_SIZES {
            desc_sweep(&image, sector_size, "a file longer than its span");
        }
    }

    #[test]
    fn vmdk_descriptor_reads_each_extents_file_where_the_table_puts_it() {
        // The host says where each file begins. Files need not touch,
        // and need not start on a device sector.
        let first = desc_bytes(0xA0, 1536);
        let second = desc_bytes(0xB0, 8192);
        let third = desc_bytes(0xC0, 4096);
        let extents = [
            flat(&first),
            DescExtent {
                at: Some(32768 + 512),
                ..flat(&second)
            },
            flat(&third),
        ];
        let image = desc_image(&[DescDev::Descriptor(&extents)], &[(0, 1)]);
        desc_run(&image, 512, |session| {
            assert!(session.init_ok);
            let (ok, got) = session.read(1536, 4096);
            assert!(ok);
            assert_eq!(
                got,
                second[..4096],
                "from the second file, not the gap before it"
            );
            let (ok, got) = session.read(1536 + 8192, 4096);
            assert!(ok);
            assert_eq!(got, third[..], "the third file follows the second");
        });
        for sector_size in DESC_SECTOR_SIZES {
            desc_sweep(&image, sector_size, "files with a gap between them");
        }
    }

    #[test]
    fn vmdk_descriptor_is_read_wherever_it_sits_in_its_chain() {
        // A descriptor behind another image is read through its own
        // slice of the extent table, at its own device.
        let top = desc_bytes(0xA0, 4096);
        let lower_first = desc_bytes(0xB0, 8192);
        let lower_second = desc_bytes(0xC0, 8192);
        let top_extents = [flat(&top)];
        let lower_extents = [flat(&lower_first), flat(&lower_second)];
        let image = desc_image(
            &[
                DescDev::Descriptor(&top_extents),
                DescDev::Descriptor(&lower_extents),
            ],
            &[(0, 1), (1, 1)],
        );
        desc_run(&image, 512, |session| {
            assert!(session.init_ok);
            let mut buf = std::vec![0x33u8; 4096];
            let mut bytes_read = 0u64;
            let ok = unsafe {
                read_chain_virtual_cluster(
                    &session.call_table,
                    1,
                    1,
                    8192 + 512,
                    buf.as_mut_ptr(),
                    4096,
                    512,
                    session.config,
                    &mut session.chain_states,
                    session.compressed_buf.as_mut_ptr(),
                    session.staging_buf.as_mut_ptr(),
                    &mut session.staging_cluster_offset,
                    None,
                    None,
                    0,
                    &mut bytes_read,
                )
            };
            assert!(ok);
            assert_eq!(buf, lower_second[512..512 + 4096]);
        });
    }

    #[test]
    fn vmdk_descriptor_without_its_extents_is_not_read_at_all() {
        // Chain init refuses these, and the reader does not lean on
        // that: it fails the read itself rather than serve the device's
        // own bytes, which for a descriptor are its text.
        let extent = desc_bytes(0xA0, 8192);
        let extents = [flat(&extent)];
        let mut image = desc_image(&[DescDev::Descriptor(&extents)], &[(0, 1)]);
        image.config.devices[0].extent_count = 0;
        desc_run(&image, 512, |session| {
            assert!(!session.init_ok, "chain init must refuse it too");
            let (ok, got) = session.read(0, 4096);
            assert!(!ok, "a descriptor with no extents must not read");
            assert!(got.iter().all(|&b| b == 0x33), "and must serve nothing");
        });

        // An extent whose kind the table's writer never stated is not
        // guessed at either.
        for kind in [0u32, 3] {
            let mut image = desc_image(&[DescDev::Descriptor(&extents)], &[(0, 1)]);
            image.config.extents[0].kind = kind;
            desc_run(&image, 512, |session| {
                assert!(
                    !session.init_ok,
                    "kind {kind}: chain init must refuse it too"
                );
                let (ok, _) = session.read(0, 4096);
                assert!(!ok, "kind {kind} must not read");
            });
        }
    }

    // ------------------------------------------------------------------------
    // Sparse extents
    //
    // Each sparse extent is a sparse image of its own: a header, a grain
    // directory and grain tables covering only that extent's span, with
    // every offset in them counted from the start of the extent's file.
    // The test extents differ in which grains they hold and in what the
    // grains contain, so tables or data read from the wrong extent, or
    // from the right one at the wrong base, read as the wrong bytes
    // rather than failing.
    // ------------------------------------------------------------------------

    /// One grain of a test sparse extent.
    #[cfg(feature = "vmdk-input")]
    #[derive(Clone, Copy)]
    enum Grain {
        /// Not in the extent: the chain behind it, or zeros.
        Hole,
        /// A zero-grain entry: zeros, whatever is behind the extent.
        Zero,
        /// Allocated, holding `sx_bytes`.
        Data,
    }

    /// 4096-byte grains, four to a grain table: small enough that a
    /// handful of grains spans several tables.
    #[cfg(feature = "vmdk-input")]
    const SX_GRAIN: u64 = 4096;
    #[cfg(feature = "vmdk-input")]
    const SX_GTES: usize = 4;
    /// The 512-byte sector of a test extent's file where grain data
    /// starts: after the header, the grain directory and room for six
    /// grain tables.
    #[cfg(feature = "vmdk-input")]
    const SX_DATA_SECTOR: usize = 8;

    /// The bytes of data grain `grain` of the extent tagged `tag`: the
    /// tag in the high nibble, and a low nibble that differs from grain
    /// to grain and from sector to sector within one.
    #[cfg(feature = "vmdk-input")]
    fn sx_bytes(tag: u8, grain: usize) -> std::vec::Vec<u8> {
        (0..SX_GRAIN as usize)
            .map(|i| tag | ((grain * 5 + i / 512) % 16) as u8)
            .collect()
    }

    /// A sparse extent of `grains`, the last of them covering `short_by`
    /// bytes less than a whole grain. Data grains are stored one after
    /// another in the order given, so a grain's place in the file is not
    /// its place in the extent's span and differs between extents.
    #[cfg(feature = "vmdk-input")]
    fn sparse(tag: u8, grains: &[Grain], short_by: u64) -> DescExtent {
        assert!(!grains.is_empty() && grains.len() <= 6 * SX_GTES);
        assert!(short_by < SX_GRAIN && short_by % 512 == 0);
        let span = grains.len() as u64 * SX_GRAIN - short_by;

        let mut file = std::vec![0u8; SX_DATA_SECTOR * 512];
        vmdk::build_sparse_header(
            &mut file,
            span / 512,
            SX_GRAIN / 512,
            SX_GTES as u32,
            1,
            SX_DATA_SECTOR as u64,
            0,
        );
        shared::write_le_u32(
            &mut file,
            vmdk::FLAGS_OFFSET,
            vmdk::FLAG_VALID_NEW_LINE | vmdk::FLAG_ZERO_GRAIN,
        );
        for table in 0..grains.len().div_ceil(SX_GTES) {
            shared::write_le_u32(&mut file, 512 + table * 4, 2 + table as u32);
        }

        let mut content = std::vec::Vec::new();
        for (i, grain) in grains.iter().enumerate() {
            let entry_at = (2 + i / SX_GTES) * 512 + (i % SX_GTES) * 4;
            let held = content.len() + SX_GRAIN as usize;
            match grain {
                Grain::Hole => content.resize(held, None),
                Grain::Zero => {
                    shared::write_le_u32(&mut file, entry_at, vmdk::GTE_ZEROED);
                    content.resize(held, Some(0));
                }
                Grain::Data => {
                    let sector = (file.len() / 512) as u32;
                    shared::write_le_u32(&mut file, entry_at, sector);
                    let bytes = sx_bytes(tag, i);
                    content.extend(bytes.iter().map(|&b| Some(b)));
                    file.extend_from_slice(&bytes);
                }
            }
        }
        content.truncate(span as usize);

        DescExtent {
            kind: ChainExtent::KIND_SPARSE,
            span,
            file,
            at: None,
            content,
        }
    }

    #[cfg(feature = "vmdk-input")]
    #[test]
    fn vmdk_descriptor_reads_each_sparse_extent_through_its_own_tables() {
        use Grain::{Data, Hole, Zero};
        // Two extents with different grains allocated, in different
        // places in their files, across two grain tables each.
        let extents = [
            sparse(0xA0, &[Data, Hole, Data, Zero, Data, Data, Hole, Data], 0),
            sparse(0xB0, &[Hole, Data, Data, Hole, Data, Zero, Data], 0),
        ];
        let image = desc_image(&[DescDev::Descriptor(&extents)], &[(0, 1)]);
        let second_base = extents[0].span;

        desc_run(&image, 512, |session| {
            assert!(session.init_ok);
            // The second extent's first data grain is its grain 1, the
            // first grain stored in its file. The first extent's grain 1
            // is a hole, and the first grain stored in its file is its
            // grain 0, so neither the first extent's tables nor its data
            // give these bytes.
            let (ok, got) = session.read(second_base + SX_GRAIN, SX_GRAIN);
            assert!(ok);
            assert_eq!(got, sx_bytes(0xB0, 1), "the second extent's own grain");
            // And back in the first.
            let (ok, got) = session.read(2 * SX_GRAIN, SX_GRAIN);
            assert!(ok);
            assert_eq!(got, sx_bytes(0xA0, 2), "the first extent's own grain");
            // A chunk over the boundary between the two is read from
            // both, through each one's tables.
            let (ok, got) = session.read(second_base - SX_GRAIN, 3 * SX_GRAIN);
            assert!(ok);
            assert_eq!(
                got[..4096],
                sx_bytes(0xA0, 7),
                "the first extent's last grain"
            );
            assert!(got[4096..8192].iter().all(|&b| b == 0), "the second's hole");
            assert_eq!(
                got[8192..],
                sx_bytes(0xB0, 1),
                "the second's first data grain"
            );
        });
        for sector_size in DESC_SECTOR_SIZES {
            desc_sweep(&image, sector_size, "two sparse extents");
        }
    }

    #[cfg(feature = "vmdk-input")]
    #[test]
    fn vmdk_descriptor_counts_a_sparse_extents_grains_from_its_own_start() {
        use Grain::{Data, Hole};
        // The first extent's span is not a whole number of grains, so
        // the second extent's grains do not start on a multiple of the
        // grain size in the virtual disk. Each extent's grains are
        // counted from where its own span starts.
        let extents = [
            sparse(0xA0, &[Data, Data, Data], 2048),
            sparse(0xB0, &[Data, Hole, Data, Data, Data], 1024),
            sparse(0xC0, &[Data, Data], 0),
        ];
        let image = desc_image(&[DescDev::Descriptor(&extents)], &[(0, 1)]);
        let second_base = extents[0].span;
        assert_ne!(second_base % SX_GRAIN, 0, "the harness must misalign");

        desc_run(&image, 512, |session| {
            assert!(session.init_ok);
            let (ok, got) = session.read(second_base, SX_GRAIN);
            assert!(ok);
            assert_eq!(
                got,
                sx_bytes(0xB0, 0),
                "the second extent's first grain, whole"
            );
            // The first extent's last grain is cut short by its span.
            let (ok, got) = session.read(2 * SX_GRAIN, SX_GRAIN);
            assert!(ok);
            assert_eq!(got[..2048], sx_bytes(0xA0, 2)[..2048], "half a grain");
            assert_eq!(
                got[2048..],
                sx_bytes(0xB0, 0)[..2048],
                "then the next extent"
            );
        });
        for sector_size in DESC_SECTOR_SIZES {
            desc_sweep(&image, sector_size, "extents that are not whole grains");
        }
    }

    #[cfg(feature = "vmdk-input")]
    #[test]
    fn vmdk_descriptor_reads_flat_and_sparse_extents_together() {
        use Grain::{Data, Hole, Zero};
        // A descriptor's extents need not be of one kind. The flat
        // files here are whole VMDK sectors but not whole grains or
        // device sectors, so the sparse extents after them start partway
        // into a device sector at every size but the smallest.
        let lead = desc_bytes(0x10, 1536);
        let middle = desc_bytes(0x20, 2560);
        let extents = [
            flat(&lead),
            sparse(0xA0, &[Hole, Data, Zero, Data, Data], 0),
            flat_spanning(&middle, 8192),
            sparse(0xB0, &[Data, Data, Hole], 512),
        ];
        let image = desc_image(&[DescDev::Descriptor(&extents)], &[(0, 1)]);
        for sector_size in DESC_SECTOR_SIZES {
            desc_sweep(&image, sector_size, "flat and sparse extents");
        }
    }

    #[cfg(feature = "vmdk-input")]
    #[test]
    fn vmdk_descriptor_believes_the_table_about_what_an_extent_is() {
        use Grain::{Data, Hole};
        // One file, a well-formed sparse image exactly as long as the
        // span it covers, attached once as a sparse extent and once as
        // a flat one. The descriptor's extent line says which it is and
        // the table carries that; nothing about the file can. Parsed
        // when the line said flat, a guest's data that happens to look
        // like a sparse header would be read as one; read raw when the
        // line said sparse, the header and tables would be served as
        // the disk.
        let as_sparse = sparse(0xA0, &[Data, Hole, Data, Data], 0);
        let file = as_sparse.file.clone();
        assert_eq!(file.len() as u64, as_sparse.span, "the harness must match");

        let image = desc_image(&[DescDev::Descriptor(&[as_sparse])], &[(0, 1)]);
        desc_run(&image, 512, |session| {
            assert!(session.init_ok);
            let (ok, got) = session.read(0, SX_GRAIN);
            assert!(ok);
            assert_eq!(got, sx_bytes(0xA0, 0), "sparse: the first grain's data");
            let (ok, got) = session.read(SX_GRAIN, SX_GRAIN);
            assert!(ok);
            assert!(got.iter().all(|&b| b == 0), "sparse: a hole");
        });

        let image = desc_image(&[DescDev::Descriptor(&[flat(&file)])], &[(0, 1)]);
        desc_run(&image, 512, |session| {
            assert!(session.init_ok);
            let (ok, got) = session.read(0, file.len() as u64);
            assert!(ok);
            assert_eq!(got, file, "flat: the file's own bytes, header and all");
        });
    }

    #[cfg(feature = "vmdk-input")]
    #[test]
    fn vmdk_descriptor_holds_one_sparse_extents_state_at_a_time() {
        use Grain::Data;
        // The descriptor's device has one parser state and one pair of
        // cache sectors for however many sparse extents it has. Reading
        // from a different extent re-reads that extent's header and
        // starts its caches cold; reading on in the same extent does
        // not. Counted in bytes read from the device, with 512-byte
        // sectors: a header is one sector, and so is the part of the
        // grain directory or of a grain table a lookup reads.
        let extents = [
            sparse(0xA0, &[Data, Data, Data, Data, Data], 0),
            sparse(0xB0, &[Data, Data, Data], 0),
        ];
        let image = desc_image(&[DescDev::Descriptor(&extents)], &[(0, 1)]);
        let second_base = extents[0].span;
        const SECTOR: u64 = 512;
        const HEADER: u64 = SECTOR;
        const TABLES: u64 = 2 * SECTOR;

        desc_run(&image, 512, |session| {
            assert!(session.init_ok);
            assert_eq!(
                session.bytes_read, HEADER,
                "chain init reads the first sparse extent's header and no more"
            );
            assert_eq!(
                session.cost_of(0, SX_GRAIN),
                TABLES + SX_GRAIN,
                "the first read in the extent chain init left loaded"
            );
            assert_eq!(
                session.cost_of(SX_GRAIN, SX_GRAIN),
                SX_GRAIN,
                "reading on in the same extent costs the data alone"
            );
            assert_eq!(
                session.cost_of(second_base, SX_GRAIN),
                HEADER + TABLES + SX_GRAIN,
                "moving to the next extent reads its header"
            );
            assert_eq!(
                session.cost_of(second_base + SX_GRAIN, SX_GRAIN),
                SX_GRAIN,
                "once"
            );
            assert_eq!(
                session.cost_of(0, SX_GRAIN),
                HEADER + TABLES + SX_GRAIN,
                "and moving back reads the first one's again"
            );
            // One chunk over the boundary pays for one crossing. The
            // first extent's last grain is in its second grain table,
            // whose sector is the only one not already cached.
            assert_eq!(
                session.cost_of(second_base - SX_GRAIN, 2 * SX_GRAIN),
                SECTOR + SX_GRAIN + HEADER + TABLES + SX_GRAIN,
                "a chunk across the boundary changes extent once"
            );

            // What the reads returned is the point of the state being
            // the right extent's: each of these follows a read in the
            // other extent.
            let (ok, got) = session.read(SX_GRAIN, SX_GRAIN);
            assert!(ok);
            assert_eq!(got, sx_bytes(0xA0, 1));
            let (ok, got) = session.read(second_base + 2 * SX_GRAIN, SX_GRAIN);
            assert!(ok);
            assert_eq!(got, sx_bytes(0xB0, 2));
            let (ok, got) = session.read(4 * SX_GRAIN, SX_GRAIN);
            assert!(ok);
            assert_eq!(got, sx_bytes(0xA0, 4));
        });
    }

    #[cfg(feature = "vmdk-input")]
    #[test]
    fn vmdk_descriptor_leaves_an_unallocated_grain_to_its_own_chain() {
        use Grain::{Data, Hole, Zero};
        let extents = [sparse(0xA0, &[Data, Hole, Zero, Hole], 0)];
        let end = extents[0].span;
        let next = desc_bytes(0x50, 131072);
        let lower = [flat(&desc_bytes(0x60, 8192))];

        // Behind the descriptor in its own chain: a hole reads the
        // parent at the same virtual offset. A zero grain does not, and
        // nor does anything past the last extent.
        let image = desc_image(
            &[DescDev::Descriptor(&extents), DescDev::Raw(&next)],
            &[(0, 2)],
        );
        desc_run(&image, 512, |session| {
            assert!(session.init_ok);
            let (ok, got) = session.read(0, SX_GRAIN);
            assert!(ok);
            assert_eq!(got, sx_bytes(0xA0, 0), "a data grain is the extent's");
            let (ok, got) = session.read(SX_GRAIN, SX_GRAIN);
            assert!(ok);
            assert_eq!(got, next[4096..8192], "a hole is the parent's");
            let (ok, got) = session.read(2 * SX_GRAIN, SX_GRAIN);
            assert!(ok);
            assert!(got.iter().all(|&b| b == 0), "a zero grain is zeros");
            let (ok, got) = session.read(end, SX_GRAIN);
            assert!(ok);
            assert!(
                got.iter().all(|&b| b == 0),
                "past the last extent is zeros, not the parent's bytes"
            );
        });
        for sector_size in DESC_SECTOR_SIZES {
            desc_sweep(&image, sector_size, "a sparse extent over a parent");
        }

        // The parent a descriptor itself, shorter than the image over
        // it: a hole reads through to it, and to zeros past its end.
        let image = desc_image(
            &[DescDev::Descriptor(&extents), DescDev::Descriptor(&lower)],
            &[(0, 2)],
        );
        for sector_size in DESC_SECTOR_SIZES {
            desc_sweep(&image, sector_size, "a sparse extent over a descriptor");
        }

        // The same device after the descriptor, but in another chain,
        // as `compare` lays its two inputs out: a hole is zeros.
        let image = desc_image(
            &[DescDev::Descriptor(&extents), DescDev::Raw(&next)],
            &[(0, 1), (1, 1)],
        );
        desc_run(&image, 512, |session| {
            assert!(session.init_ok);
            let (ok, got) = session.read(SX_GRAIN, SX_GRAIN);
            assert!(ok);
            assert!(
                got.iter().all(|&b| b == 0),
                "a hole with nothing behind it in its own chain is zeros"
            );
        });
        for sector_size in DESC_SECTOR_SIZES {
            desc_sweep(&image, sector_size, "a sparse extent beside another chain");
        }
    }

    /// Chain init's verdict on a descriptor of `extents`, and whether a
    /// read of `len` bytes at `virt_off` then succeeds.
    #[cfg(feature = "vmdk-input")]
    fn desc_verdict(extents: &[DescExtent], virt_off: u64, len: u64) -> (bool, bool) {
        let image = desc_image(&[DescDev::Descriptor(extents)], &[(0, 1)]);
        desc_run(&image, 512, |session| {
            (session.init_ok, session.read(virt_off, len).0)
        })
    }

    #[cfg(feature = "vmdk-input")]
    #[test]
    fn vmdk_descriptor_refuses_a_sparse_extent_that_is_not_one() {
        use Grain::Data;
        let good = || sparse(0xA0, &[Data, Data], 0);
        assert_eq!(
            desc_verdict(&[good()], 0, 4096),
            (true, true),
            "the control"
        );

        // Raw data where the descriptor promised a sparse image.
        let raw = desc_bytes(0x70, 8192);
        let not_sparse = || DescExtent {
            kind: ChainExtent::KIND_SPARSE,
            ..flat(&raw)
        };
        assert_eq!(
            desc_verdict(&[not_sparse()], 0, 4096),
            (false, false),
            "the first sparse extent is read at chain init"
        );

        // Behind a sound extent, the bad one is met when a read
        // reaches it. The reads before it succeed, the one into it
        // fails, and the sound extent is still readable afterwards: the
        // state held was left alone.
        let extents = [good(), not_sparse()];
        let image = desc_image(&[DescDev::Descriptor(&extents)], &[(0, 1)]);
        desc_run(&image, 512, |session| {
            assert!(session.init_ok);
            let (ok, got) = session.read(0, SX_GRAIN);
            assert!(ok);
            assert_eq!(got, sx_bytes(0xA0, 0));
            let (ok, _) = session.read(extents[0].span, 4096);
            assert!(!ok, "a read into the extent that is not sparse must fail");
            let (ok, got) = session.read(SX_GRAIN, SX_GRAIN);
            assert!(ok, "the sound extent must still read");
            assert_eq!(got, sx_bytes(0xA0, 1));
        });
    }

    #[cfg(feature = "vmdk-input")]
    #[test]
    fn vmdk_descriptor_refuses_a_sparse_extent_whose_capacity_is_not_its_span() {
        use Grain::Data;
        // qemu takes a sparse extent's span from the extent's header
        // and the host takes it from the descriptor. Where they differ
        // the two would lay the later extents out differently.
        for (span_delta, label) in [(4096i64, "a longer span"), (-4096, "a shorter span")] {
            let mut extent = sparse(0xA0, &[Data, Data, Data], 0);
            extent.span = (extent.span as i64 + span_delta) as u64;
            extent.content.resize(extent.span as usize, Some(0));
            assert_eq!(desc_verdict(&[extent], 0, 4096), (false, false), "{label}");
        }
    }

    #[cfg(feature = "vmdk-input")]
    #[test]
    fn vmdk_descriptor_refuses_a_compressed_sparse_extent() {
        use Grain::Data;
        let mut extent = sparse(0xA0, &[Data, Data], 0);
        shared::write_le_u32(
            &mut extent.file,
            vmdk::FLAGS_OFFSET,
            vmdk::FLAG_VALID_NEW_LINE | vmdk::FLAG_COMPRESSED | vmdk::FLAG_MARKER,
        );
        assert_eq!(desc_verdict(&[extent], 0, 4096), (false, false));
    }

    #[cfg(feature = "vmdk-input")]
    #[test]
    fn vmdk_descriptor_refuses_a_sparse_extent_off_a_vmdk_sector() {
        use Grain::Data;
        // A flat file that is not a whole number of 512-byte sectors
        // leaves the sparse extent after it where one cannot be read.
        let odd = desc_bytes(0x10, 1000);
        let extents = [flat(&odd), sparse(0xA0, &[Data, Data], 0)];
        assert_eq!(desc_verdict(&extents, 1000, 4096), (false, false));
        // The control: the same pair with the flat file whole sectors.
        let even = desc_bytes(0x10, 1024);
        let extents = [flat(&even), sparse(0xA0, &[Data, Data], 0)];
        assert_eq!(desc_verdict(&extents, 1024, 4096), (true, true));
    }

    #[cfg(feature = "vmdk-input")]
    #[test]
    fn vmdk_descriptor_holds_a_sparse_extents_pointers_to_its_own_file() {
        use Grain::Data;
        // In the device, an extent's file is followed by the next
        // extent's. An entry in the first that points past its own file
        // points into the second, and is refused rather than served the
        // second's bytes as the first's data.
        let second = || sparse(0xB0, &[Data, Data], 0);
        let entry_at = |grain: usize| (2 + grain / SX_GTES) * 512 + (grain % SX_GTES) * 4;

        // A grain one sector past the last whole grain of the file.
        let mut first = sparse(0xA0, &[Data, Data, Data], 0);
        let last_whole = (first.file.len() as u64 - SX_GRAIN) / 512;
        shared::write_le_u32(&mut first.file, entry_at(1), last_whole as u32 + 1);
        let extents = [first, second()];
        let image = desc_image(&[DescDev::Descriptor(&extents)], &[(0, 1)]);
        desc_run(&image, 512, |session| {
            assert!(session.init_ok);
            let (ok, _) = session.read(0, SX_GRAIN);
            assert!(ok, "the control: a grain inside the file");
            let (ok, got) = session.read(SX_GRAIN, SX_GRAIN);
            assert!(
                !ok,
                "a grain running into the next extent's file must not read"
            );
            assert!(got.iter().all(|&b| b == 0x33), "and must serve nothing");
        });

        // A grain table in the sector after the file's last, which in
        // the device is the start of the next extent's file. That file
        // is flat here and starts with bytes that read as a grain table
        // entry naming the first extent's own first grain, so a lookup
        // that followed the pointer would succeed with the wrong data.
        let mut first = sparse(0xA0, &[Data, Data, Data, Data, Data], 0);
        let past_end = (first.file.len() / 512) as u32;
        shared::write_le_u32(&mut first.file, 512 + 4, past_end);
        let mut decoy = std::vec![0u8; 4096];
        shared::write_le_u32(&mut decoy, 0, SX_DATA_SECTOR as u32);
        let extents = [first, flat(&decoy)];
        let image = desc_image(&[DescDev::Descriptor(&extents)], &[(0, 1)]);
        desc_run(&image, 512, |session| {
            assert!(session.init_ok);
            let (ok, _) = session.read(0, SX_GRAIN);
            assert!(ok, "the control: a grain through the first table");
            let (ok, got) = session.read(4 * SX_GRAIN, SX_GRAIN);
            assert!(
                !ok,
                "a grain table in the next extent's file must not be read"
            );
            assert!(got.iter().all(|&b| b == 0x33), "and must serve nothing");
        });
    }

    #[cfg(feature = "vmdk-input")]
    #[test]
    fn vmdk_descriptor_sparse_read_needs_the_state_chain_init_reads() {
        use Grain::Data;
        // The device's cache sectors are found through the state chain
        // init leaves. Without it there is nowhere to read tables into,
        // and the read fails rather than using memory it was not given.
        let extents = [sparse(0xA0, &[Data, Data], 0)];
        let image = desc_image(&[DescDev::Descriptor(&extents)], &[(0, 1)]);
        desc_run(&image, 512, |session| {
            assert!(session.init_ok);
            session.chain_states = ChainStates::default();
            let (ok, got) = session.read(0, SX_GRAIN);
            assert!(!ok);
            assert!(got.iter().all(|&b| b == 0x33));
        });
    }
}

/// Look up the refcount for a host cluster via two-level table indirection.
///
/// Returns `Some(refcount)` on success, `None` on I/O error or unsupported
/// refcount width. A refcount of 0 means the cluster is not allocated.
///
/// Supports all standard QCOW2 refcount widths: 1, 2, 4, 8, 16, 32,
/// and 64 bits. Sub-byte widths (1, 2, 4) use little-endian bit
/// ordering within each byte, matching QEMU's implementation.
///
/// # Safety
///
/// Cache buffers must each point to at least `MAX_SECTOR_SIZE` writable bytes.
/// `call_table` must be valid.
pub unsafe fn lookup_refcount(
    call_table: &CallTable,
    device_idx: u32,
    refcount_table_offset: u64,
    refcount_bits: u32,
    cluster_size: u64,
    sector_size: usize,
    input_capacity: u64,
    host_offset: u64,
    reftable_cached_sector: &mut u64,
    reftable_cache_buf: *mut u8,
    refblock_cached_sector: &mut u64,
    refblock_cache_buf: *mut u8,
    bytes_read: &mut u64,
) -> Option<u64> {
    let cluster_index = host_offset / cluster_size;
    let entries_per_block = (cluster_size * 8) / refcount_bits as u64;
    let refblock_index = cluster_index / entries_per_block;

    // Read refcount table entry (big-endian u64 pointer to refcount block)
    let reftable_byte_off = refblock_index
        .checked_mul(8)
        .and_then(|v| refcount_table_offset.checked_add(v))?;
    let refblock_offset = read_u64_be_cached(
        call_table,
        device_idx,
        reftable_byte_off,
        sector_size,
        input_capacity,
        reftable_cached_sector,
        reftable_cache_buf,
        bytes_read,
    )?;

    if refblock_offset == 0 {
        return Some(0); // Block not allocated = refcount 0
    }

    // Read the individual refcount entry from the block.
    // Sub-byte widths use little-endian bit order within each byte
    // (entry 0 occupies the LSB), matching QEMU's get_refcount_ro*
    // functions.
    let entry_in_block = cluster_index % entries_per_block;
    match refcount_bits {
        1 | 2 | 4 => {
            // Sub-byte: multiple entries packed per byte
            let entries_per_byte = 8 / refcount_bits as u64;
            let byte_in_block = entry_in_block / entries_per_byte;
            let entry_byte_off = refblock_offset.checked_add(byte_in_block)?;
            let raw_byte = read_u8_cached(
                call_table,
                device_idx,
                entry_byte_off,
                sector_size,
                input_capacity,
                refblock_cached_sector,
                refblock_cache_buf,
                bytes_read,
            )?;
            // Little-endian bit order: entry 0 at LSB
            let bit_pos = (entry_in_block % entries_per_byte) * refcount_bits as u64;
            let mask = (1u64 << refcount_bits) - 1;
            Some((raw_byte as u64 >> bit_pos) & mask)
        }
        8 => {
            let entry_byte_off = refblock_offset.checked_add(entry_in_block)?;
            let rc = read_u8_cached(
                call_table,
                device_idx,
                entry_byte_off,
                sector_size,
                input_capacity,
                refblock_cached_sector,
                refblock_cache_buf,
                bytes_read,
            )?;
            Some(rc as u64)
        }
        16 => {
            let entry_byte_off = entry_in_block
                .checked_mul(2)
                .and_then(|v| refblock_offset.checked_add(v))?;
            let rc = read_u16_be_cached(
                call_table,
                device_idx,
                entry_byte_off,
                sector_size,
                input_capacity,
                refblock_cached_sector,
                refblock_cache_buf,
                bytes_read,
            )?;
            Some(rc as u64)
        }
        32 => {
            let entry_byte_off = entry_in_block
                .checked_mul(4)
                .and_then(|v| refblock_offset.checked_add(v))?;
            let rc = read_u32_be_cached(
                call_table,
                device_idx,
                entry_byte_off,
                sector_size,
                input_capacity,
                refblock_cached_sector,
                refblock_cache_buf,
                bytes_read,
            )?;
            Some(rc as u64)
        }
        64 => {
            let entry_byte_off = entry_in_block
                .checked_mul(8)
                .and_then(|v| refblock_offset.checked_add(v))?;
            let rc = read_u64_be_cached(
                call_table,
                device_idx,
                entry_byte_off,
                sector_size,
                input_capacity,
                refblock_cached_sector,
                refblock_cache_buf,
                bytes_read,
            )?;
            Some(rc)
        }
        _ => None, // Unsupported refcount width
    }
}

// ============================================================================
// Chain-walking cluster reading
// ============================================================================

/// Read exactly `[virtual_offset, virtual_offset + chunk_size)` bytes from a
/// device into `buf`, byte-accurately.
///
/// `virtual_offset` and `chunk_size` need not be multiples of `sector_size`.
/// The device is read in whole `sector_size` units (the only granularity the
/// call table exposes); when the requested range starts partway into a sector
/// or ends partway into one, the covering boundary sectors are read into a
/// stack scratch and only the requested bytes are copied out, so callers may
/// pass an arbitrary sub-sector window (as `dd skip=`/`count=` does). Any part
/// of the range at or beyond the device capacity is zero-filled.
///
/// Aligned reads (sector-aligned `virtual_offset`, `chunk_size` a multiple of
/// `sector_size`) take the original whole-sector-into-`buf` fast path and are
/// byte-identical to before, so whole-image convert is unaffected.
///
/// # Safety
///
/// `buf` must point to at least `max(chunk_size, sector_size)` writable bytes.
/// `call_table` must be valid.
pub unsafe fn read_raw_sectors(
    call_table: &CallTable,
    device_idx: u32,
    virtual_offset: u64,
    buf: *mut u8,
    chunk_size: u64,
    sector_size: usize,
    input_capacity: u64,
    bytes_read: &mut u64,
) -> bool {
    let ssz = sector_size as u64;
    let offset_in_sector = (virtual_offset % ssz) as usize;

    // Fast path: the requested range is sector-aligned at both ends, so every
    // sector can be read straight into `buf`. This is the whole-image convert
    // path and must stay byte-identical to the original implementation.
    if offset_in_sector == 0 && chunk_size.is_multiple_of(ssz) {
        let first_sector = virtual_offset / ssz;
        // Ensure at least one sector is read when chunk_size < sector_size.
        // The caller's buffer is always >= MAX_SECTOR_SIZE.
        let read_size = if chunk_size < ssz { ssz } else { chunk_size };
        let sectors_per_chunk = read_size / ssz;

        for i in 0..sectors_per_chunk {
            let sector = first_sector + i;
            if sector >= input_capacity {
                // Beyond file: fill remainder with zeros
                let remaining = ((sectors_per_chunk - i) as usize) * sector_size;
                let dest = buf.add((i as usize) * sector_size);
                core::ptr::write_bytes(dest, 0, remaining);
                break;
            }
            let buf_offset = (i as usize) * sector_size;
            if !(call_table.read_input_sector)(device_idx, sector, buf.add(buf_offset), sector_size)
            {
                return false;
            }
            *bytes_read += ssz;
        }
        return true;
    }

    // Byte-accurate path for a sub-sector window. Walk the covering sectors,
    // reading boundary (partial) sectors through a scratch and copying only
    // the requested bytes, and full interior sectors straight into `buf`.
    let mut sector = virtual_offset / ssz;
    let mut produced: u64 = 0; // bytes written into buf so far
    let mut sector_off = offset_in_sector as u64; // offset into the current sector
    let mut scratch = [0u8; MAX_SECTOR_SIZE];

    while produced < chunk_size {
        // Number of bytes this sector contributes to the output range.
        let avail = ssz - sector_off;
        let want = core::cmp::min(avail, chunk_size - produced);

        if sector >= input_capacity {
            // Past the end of the device: zero-fill the rest of the range.
            core::ptr::write_bytes(
                buf.add(produced as usize),
                0,
                (chunk_size - produced) as usize,
            );
            break;
        }

        if sector_off == 0 && want == ssz {
            // Whole sector lands entirely in the output; read straight in.
            if !(call_table.read_input_sector)(
                device_idx,
                sector,
                buf.add(produced as usize),
                sector_size,
            ) {
                return false;
            }
        } else {
            // Partial sector: read into scratch, copy the wanted byte run.
            if !(call_table.read_input_sector)(
                device_idx,
                sector,
                scratch.as_mut_ptr(),
                sector_size,
            ) {
                return false;
            }
            core::ptr::copy_nonoverlapping(
                scratch.as_ptr().add(sector_off as usize),
                buf.add(produced as usize),
                want as usize,
            );
        }

        *bytes_read += ssz;
        produced += want;
        sector += 1;
        sector_off = 0;
    }
    true
}

/// Decrypt a buffer of QCOW2 data encrypted with legacy AES-128-CBC
/// (crypt_method=1).
///
/// Each 512-byte sector is encrypted independently with AES-128-CBC.
/// The IV for each sector is the virtual sector number (virtual byte
/// offset / 512) as a little-endian u64, zero-padded to 16 bytes.
///
/// # Safety
///
/// `buf` must point to at least `len` writable bytes. `len` must be
/// a multiple of 512. `virtual_offset` is the guest-visible byte offset
/// of the start of the data (used to compute sector-based IVs).
#[cfg(feature = "aes-decrypt")]
pub unsafe fn decrypt_cluster_aes_cbc(
    buf: *mut u8,
    len: u64,
    virtual_offset: u64,
    aes_key: &[u8; 16],
) {
    use aes::cipher::{Array, BlockCipherDecrypt, KeyInit};
    use aes::Aes128;

    let cipher = Aes128::new(aes_key.into());
    let sector_size: u64 = 512;
    let block_size: usize = 16;
    let num_sectors = len / sector_size;

    for i in 0..num_sectors {
        let sector_offset = (i * sector_size) as usize;

        // IV: virtual sector number as LE u64, zero-padded to 16 bytes
        let virt_sector = (virtual_offset + i * sector_size) / sector_size;
        let mut prev = [0u8; 16];
        prev[..8].copy_from_slice(&virt_sector.to_le_bytes());

        // CBC decryption: for each 16-byte block, decrypt then XOR with
        // the previous ciphertext block (or IV for the first block).
        let blocks_per_sector = sector_size as usize / block_size;
        for j in 0..blocks_per_sector {
            let block_off = sector_offset + j * block_size;
            let block_ptr = buf.add(block_off);

            // Save ciphertext before decryption (needed for next block's XOR)
            let mut ct = [0u8; 16];
            core::ptr::copy_nonoverlapping(block_ptr, ct.as_mut_ptr(), 16);

            // Decrypt the block in-place
            let block = &mut *(block_ptr as *mut Array<u8, aes::cipher::consts::U16>);
            cipher.decrypt_block(block);

            // XOR with previous ciphertext (or IV)
            for k in 0..16 {
                *block_ptr.add(k) ^= prev[k];
            }
            prev = ct;
        }
    }
}

/// Decrypt a buffer of QCOW2 data encrypted with LUKS AES-XTS
/// (crypt_method=2).
///
/// Each sector (default 512 bytes) is encrypted independently with AES-XTS.
/// The tweak for each sector is its virtual sector number (PLAIN64 IV mode):
/// sector_num = virtual_byte_offset / luks_sector_size.
///
/// # Safety
///
/// `buf` must point to at least `len` writable bytes. `len` must be
/// a multiple of `luks_sector_size`. `virtual_offset` is the guest-visible
/// byte offset of the start of the data.
/// `luks_key` must be 32 bytes (AES-128-XTS) or 64 bytes (AES-256-XTS).
#[cfg(feature = "luks-decrypt")]
pub unsafe fn decrypt_cluster_aes_xts(
    buf: *mut u8,
    len: u64,
    virtual_offset: u64,
    luks_key: &[u8],
    luks_sector_size: u64,
) {
    use aes::cipher::{Array, KeyInit};
    use aes::{Aes128, Aes256};

    let data = core::slice::from_raw_parts_mut(buf, len as usize);
    let first_sector = virtual_offset / luks_sector_size;
    let half = luks_key.len() / 2;

    if half == 16 {
        let c1 = Aes128::new(<&Array<u8, _>>::try_from(&luks_key[..16]).unwrap());
        let c2 = Aes128::new(<&Array<u8, _>>::try_from(&luks_key[16..32]).unwrap());
        let xts = xts_mode::Xts128::<Aes128>::new(c1, c2);
        xts.decrypt_area(
            data,
            luks_sector_size as usize,
            first_sector as u128,
            xts_mode::get_tweak_default,
        );
    } else if half == 32 {
        let c1 = Aes256::new(<&Array<u8, _>>::try_from(&luks_key[..32]).unwrap());
        let c2 = Aes256::new(<&Array<u8, _>>::try_from(&luks_key[32..64]).unwrap());
        let xts = xts_mode::Xts128::<Aes256>::new(c1, c2);
        xts.decrypt_area(
            data,
            luks_sector_size as usize,
            first_sector as u128,
            xts_mode::get_tweak_default,
        );
    }
}

/// What a differencing VHD chunk's sector bitmap says about the chunk as
/// a whole, decided before any payload byte is read.
#[cfg(feature = "vhd-input")]
enum VhdChunkOwnership {
    /// Every sector the chunk touches belongs to this file, so the chunk
    /// is served exactly as a plain dynamic VHD's would be.
    AllChild,
    /// No sector the chunk touches belongs to this file.
    AllParent,
    /// Ownership changes part way through the chunk.
    Mixed,
}

/// One run of equally-owned sectors, clipped to the part of a chunk that
/// is still to be served.
#[cfg(feature = "vhd-input")]
struct VhdOwnershipRun {
    /// `true` when the run's data lives in this file, `false` when it
    /// must come from the parent image.
    child_owned: bool,
    /// Bytes of the chunk this run covers.
    bytes: u64,
    /// 512-byte sectors to advance the walk by.
    sectors: u32,
}

/// Read the next run of equally-owned sectors covering a differencing
/// VHD chunk.
///
/// `sector` is the block-relative index of the 512-byte sector the
/// unserved span starts in, `sector_byte` the offset within that sector
/// (non-zero only for a chunk that does not start on a 512-byte
/// boundary), and `remaining` the chunk's unserved bytes.
///
/// Returns `None` when the block's bitmap cannot describe the span --
/// including a block whose bitmap is zero bytes long, and a chunk
/// reaching past the end of the block the bitmap belongs to. A caller
/// must treat that as a failed read: an undescribed sector has no owner,
/// and inventing one is how a differencing image comes to read as
/// silently wrong data.
///
/// # Safety
///
/// `call_table` must be valid, and `state`'s cache buffers must still be
/// valid.
#[cfg(feature = "vhd-input")]
unsafe fn next_vhd_ownership_run(
    call_table: &CallTable,
    state: &mut VhdState,
    bitmap_host_offset: u64,
    sector: u32,
    sector_byte: u64,
    remaining: u64,
    sector_size: usize,
    input_capacity: u64,
    bytes_read: &mut u64,
) -> Option<VhdOwnershipRun> {
    // Ownership bits count 512-byte sectors, which is the unit VHD
    // addresses bitmaps in whatever the device's own sector size is.
    // Converting between the two belongs to the VHD state, and is
    // deliberately not repeated here.
    let wanted = u32::try_from(sector_byte.checked_add(remaining)?.div_ceil(512)).ok()?;
    let run = state.read_sector_bitmap_run(
        call_table,
        bitmap_host_offset,
        sector,
        wanted,
        sector_size,
        input_capacity,
        bytes_read,
    )?;
    // The run begins `sector_byte` into its first sector, so it covers
    // that much less of the chunk than its sector count suggests.
    let run_bytes = (run.sectors as u64)
        .checked_mul(512)?
        .checked_sub(sector_byte)?;
    Some(VhdOwnershipRun {
        child_owned: run.child_owned,
        bytes: run_bytes.min(remaining),
        sectors: run.sectors,
    })
}

/// Decide whether a differencing VHD chunk is wholly this file's,
/// wholly its parent's, or a mixture of the two.
///
/// Classifying before any payload I/O is what keeps the two whole-block
/// cases -- which is what a real differencing image is almost entirely
/// made of -- down to a single read each.
///
/// # Safety
///
/// As [`next_vhd_ownership_run`].
#[cfg(feature = "vhd-input")]
unsafe fn classify_vhd_chunk_ownership(
    call_table: &CallTable,
    state: &mut VhdState,
    bitmap_host_offset: u64,
    first_sector: u32,
    first_sector_byte: u64,
    chunk_size: u64,
    sector_size: usize,
    input_capacity: u64,
    bytes_read: &mut u64,
) -> Option<VhdChunkOwnership> {
    let mut sector = first_sector;
    let mut sector_byte = first_sector_byte;
    let mut served: u64 = 0;
    let mut any_child = false;
    let mut any_parent = false;

    // The walk runs to the end of the chunk even once both answers are
    // in, because it is not only a classification. A stretch of the
    // chunk the bitmap cannot describe -- a chunk reaching past the
    // block its bitmap covers -- makes `next_vhd_ownership_run` fail,
    // and that failure is what refuses the read instead of inventing an
    // owner for those sectors. `read_vhd_child_runs` walks the same
    // runs again and would refuse such a chunk by itself, so stopping
    // here once `any_child && any_parent` would not change an answer
    // today; it would leave one check where there are two, to save work
    // bounded by the chunk's bitmap bytes -- 16 per 64 KiB chunk, all
    // served from the per-device sector cache rather than a device read.
    while served < chunk_size {
        let run = next_vhd_ownership_run(
            call_table,
            state,
            bitmap_host_offset,
            sector,
            sector_byte,
            chunk_size.checked_sub(served)?,
            sector_size,
            input_capacity,
            bytes_read,
        )?;
        if run.child_owned {
            any_child = true;
        } else {
            any_parent = true;
        }
        served = served.checked_add(run.bytes)?;
        sector = sector.checked_add(run.sectors)?;
        sector_byte = 0;
    }

    Some(if any_child && any_parent {
        VhdChunkOwnership::Mixed
    } else if any_parent {
        VhdChunkOwnership::AllParent
    } else {
        // A zero-length chunk describes no sector and lands here too,
        // which is right: the unchanged path it falls through to serves
        // such a chunk exactly as it always has.
        VhdChunkOwnership::AllChild
    })
}

/// Overwrite the runs of a chunk this file owns, in a buffer already
/// filled from the parent image.
///
/// `host_byte_offset` is the payload offset the chunk's first byte lives
/// at, as `block_lookup` reports it. A block's payload is contiguous, so
/// a run sits as far into the payload as it does into the chunk.
///
/// # Safety
///
/// As [`next_vhd_ownership_run`]. `buf` must point to at least
/// `chunk_size` writable bytes, and `scratch` to at least `sector_size`.
#[cfg(feature = "vhd-input")]
unsafe fn read_vhd_child_runs(
    call_table: &CallTable,
    state: &mut VhdState,
    device_idx: u32,
    bitmap_host_offset: u64,
    host_byte_offset: u64,
    first_sector: u32,
    first_sector_byte: u64,
    buf: *mut u8,
    chunk_size: u64,
    sector_size: usize,
    scratch: *mut u8,
    input_capacity: u64,
    bytes_read: &mut u64,
) -> bool {
    let mut sector = first_sector;
    let mut sector_byte = first_sector_byte;
    let mut served: u64 = 0;

    while served < chunk_size {
        let remaining = match chunk_size.checked_sub(served) {
            Some(r) => r,
            None => return false,
        };
        let run = match next_vhd_ownership_run(
            call_table,
            state,
            bitmap_host_offset,
            sector,
            sector_byte,
            remaining,
            sector_size,
            input_capacity,
            bytes_read,
        ) {
            Some(r) => r,
            None => return false,
        };

        if run.child_owned {
            let run_host = match host_byte_offset.checked_add(served) {
                Some(o) => o,
                None => return false,
            };
            // Sub-sector handling, applied per run: VHD payload starts on
            // a 512-byte boundary, which is part way into a sector when
            // the device's sectors are larger, and a run can start or end
            // part way into one again, aligned or not.
            //
            // Always read_offset_sectors, never read_cluster_sectors,
            // even for an aligned run. Both are byte-accurate at any
            // offset; the difference is where the partial-sector scratch
            // lives. read_cluster_sectors puts a MAX_SECTOR_SIZE (64 KiB)
            // buffer on the stack whenever a run is not a whole number of
            // sectors -- an aligned 2 KiB run on a 4 KiB-sector device,
            // say -- and this is a per-run call inside a chain walker
            // that recurses once per device, on a 4 MiB guest stack.
            // read_offset_sectors takes the caller's scratch instead. No
            // host test can tell the two apart, so the reason is recorded
            // here rather than left to a reader to rediscover.
            if !read_offset_sectors(
                call_table,
                device_idx,
                run_host,
                buf.add(served as usize),
                run.bytes,
                sector_size,
                scratch,
                bytes_read,
            ) {
                return false;
            }
        }

        served = match served.checked_add(run.bytes) {
            Some(s) => s,
            None => return false,
        };
        sector = match sector.checked_add(run.sectors) {
            Some(s) => s,
            None => return false,
        };
        sector_byte = 0;
    }
    true
}

/// What a differencing VHDX chunk's sector bitmap says about the chunk
/// as a whole, decided before any payload byte is read.
#[cfg(feature = "vhdx-input")]
enum VhdxChunkOwnership {
    /// Every sector the chunk touches belongs to this file, so the
    /// chunk is served exactly as a fully present block's would be.
    AllChild,
    /// No sector the chunk touches belongs to this file.
    AllParent,
    /// Ownership changes part way through the chunk.
    Mixed,
}

/// One run of equally-owned sectors, clipped to the part of a chunk
/// that is still to be served.
#[cfg(feature = "vhdx-input")]
struct VhdxOwnershipRun {
    /// `true` when the run's data lives in this file, `false` when it
    /// must come from the parent image.
    child_owned: bool,
    /// Bytes of the chunk this run covers.
    bytes: u64,
    /// Logical sectors to advance the walk by.
    sectors: u32,
}

/// Read the next run of equally-owned sectors covering a differencing
/// VHDX chunk.
///
/// `sector` is the index, within the chunk group the bitmap describes,
/// of the logical sector the unserved span starts in; `sector_byte` is
/// the offset within that sector, non-zero only for a chunk that does
/// not start on a logical sector boundary; and `remaining` is the
/// chunk's unserved bytes.
///
/// Returns `None` when the sector bitmap cannot describe the span,
/// including a chunk reaching past the sectors the bitmap block
/// covers. A caller must treat that as a failed read: an undescribed
/// sector has no owner, and inventing one is how a differencing image
/// comes to read as silently wrong data.
///
/// # Safety
///
/// `call_table` must be valid, and `state`'s cache buffers must still
/// be valid.
#[cfg(feature = "vhdx-input")]
unsafe fn next_vhdx_ownership_run(
    call_table: &CallTable,
    state: &mut VhdxState,
    bitmap_host_offset: u64,
    sector: u32,
    sector_byte: u64,
    remaining: u64,
    sector_size: usize,
    input_capacity: u64,
    bytes_read: &mut u64,
) -> Option<VhdxOwnershipRun> {
    // Ownership bits count the image's own logical sectors -- 512 or
    // 4096 bytes, a property of the image and not of the device it is
    // read from, which is where VHDX parts company with VHD's fixed
    // 512. That size lives on the VHDX state and is read from there
    // rather than repeated here.
    let logical_sector_size = u64::from(state.logical_sector_size);
    // Round the span up to whole sectors. A zero sector size makes
    // the subtraction fail rather than the division trap.
    let wanted = u32::try_from(
        sector_byte
            .checked_add(remaining)?
            .checked_add(logical_sector_size.checked_sub(1)?)?
            .checked_div(logical_sector_size)?,
    )
    .ok()?;
    let run = state.read_sector_bitmap_run(
        call_table,
        bitmap_host_offset,
        sector,
        wanted,
        sector_size,
        input_capacity,
        bytes_read,
    )?;
    // The run begins `sector_byte` into its first sector, so it covers
    // that much less of the chunk than its sector count suggests.
    let run_bytes = u64::from(run.sectors)
        .checked_mul(logical_sector_size)?
        .checked_sub(sector_byte)?;
    Some(VhdxOwnershipRun {
        child_owned: run.child_owned,
        bytes: run_bytes.min(remaining),
        sectors: run.sectors,
    })
}

/// Decide whether a differencing VHDX chunk is wholly this file's,
/// wholly its parent's, or a mixture of the two.
///
/// Classifying before any payload I/O is what keeps the two whole-chunk
/// cases -- which is what a real differencing image is almost entirely
/// made of -- down to a single read each.
///
/// # Safety
///
/// As [`next_vhdx_ownership_run`].
#[cfg(feature = "vhdx-input")]
unsafe fn classify_vhdx_chunk_ownership(
    call_table: &CallTable,
    state: &mut VhdxState,
    bitmap_host_offset: u64,
    first_sector: u32,
    first_sector_byte: u64,
    chunk_size: u64,
    sector_size: usize,
    input_capacity: u64,
    bytes_read: &mut u64,
) -> Option<VhdxChunkOwnership> {
    let mut sector = first_sector;
    let mut sector_byte = first_sector_byte;
    let mut served: u64 = 0;
    let mut any_child = false;
    let mut any_parent = false;

    // The walk runs to the end of the chunk even once both answers are
    // in, because it is not only a classification. A stretch of the
    // chunk the bitmap cannot describe makes `next_vhdx_ownership_run`
    // fail, and that failure is what refuses the read instead of
    // inventing an owner for those sectors. `read_vhdx_child_runs`
    // walks the same runs again and would refuse such a chunk by
    // itself, so stopping here once `any_child && any_parent` would
    // not change an answer today; it would leave one check where there
    // are two, to save work bounded by the chunk's bitmap bytes -- 16
    // per 64 KiB chunk of 512-byte sectors, all served from the
    // per-device sector cache rather than a device read.
    while served < chunk_size {
        let run = next_vhdx_ownership_run(
            call_table,
            state,
            bitmap_host_offset,
            sector,
            sector_byte,
            chunk_size.checked_sub(served)?,
            sector_size,
            input_capacity,
            bytes_read,
        )?;
        if run.child_owned {
            any_child = true;
        } else {
            any_parent = true;
        }
        served = served.checked_add(run.bytes)?;
        sector = sector.checked_add(run.sectors)?;
        sector_byte = 0;
    }

    Some(if any_child && any_parent {
        VhdxChunkOwnership::Mixed
    } else if any_parent {
        VhdxChunkOwnership::AllParent
    } else {
        // A zero-length chunk describes no sector and lands here too,
        // which is right: the unchanged path it falls through to
        // serves such a chunk exactly as it always has.
        VhdxChunkOwnership::AllChild
    })
}

/// Overwrite the runs of a chunk this file owns, in a buffer already
/// filled from the parent image.
///
/// `host_byte_offset` is the payload offset the chunk's first byte
/// lives at, as `block_lookup` reports it. A payload block is
/// contiguous, and the caller has already refused a chunk that reaches
/// past the end of one, so a run sits as far into the payload as it
/// does into the chunk.
///
/// # Safety
///
/// As [`next_vhdx_ownership_run`]. `buf` must point to at least
/// `chunk_size` writable bytes, and `scratch` to at least
/// `sector_size`.
#[cfg(feature = "vhdx-input")]
unsafe fn read_vhdx_child_runs(
    call_table: &CallTable,
    state: &mut VhdxState,
    device_idx: u32,
    bitmap_host_offset: u64,
    host_byte_offset: u64,
    first_sector: u32,
    first_sector_byte: u64,
    buf: *mut u8,
    chunk_size: u64,
    sector_size: usize,
    scratch: *mut u8,
    input_capacity: u64,
    bytes_read: &mut u64,
) -> bool {
    let mut sector = first_sector;
    let mut sector_byte = first_sector_byte;
    let mut served: u64 = 0;

    while served < chunk_size {
        let remaining = match chunk_size.checked_sub(served) {
            Some(r) => r,
            None => return false,
        };
        let run = match next_vhdx_ownership_run(
            call_table,
            state,
            bitmap_host_offset,
            sector,
            sector_byte,
            remaining,
            sector_size,
            input_capacity,
            bytes_read,
        ) {
            Some(r) => r,
            None => return false,
        };

        if run.child_owned {
            let run_host = match host_byte_offset.checked_add(served) {
                Some(o) => o,
                None => return false,
            };
            // Sub-sector handling, applied per run: a VHDX payload
            // block starts on a 1 MiB boundary, but a run inside it
            // can start or end part way into a device sector whenever
            // the image's logical sectors are smaller than the
            // device's.
            //
            // Always read_offset_sectors, never read_cluster_sectors,
            // even for an aligned run. Both are byte-accurate at any
            // offset; the difference is where the partial-sector
            // scratch lives. read_cluster_sectors puts a
            // MAX_SECTOR_SIZE (64 KiB) buffer on the stack whenever a
            // run is not a whole number of device sectors -- an
            // aligned 2 KiB run on a 4 KiB-sector device, say -- and
            // this is a per-run call inside a chain walker that
            // recurses once per device, on a 4 MiB guest stack.
            // read_offset_sectors takes the caller's scratch instead,
            // and writes no more than `run.bytes`. No host test can
            // tell the two apart, so the reason is recorded here
            // rather than left to a reader to rediscover.
            if !read_offset_sectors(
                call_table,
                device_idx,
                run_host,
                buf.add(served as usize),
                run.bytes,
                sector_size,
                scratch,
                bytes_read,
            ) {
                return false;
            }
        }

        served = match served.checked_add(run.bytes) {
            Some(s) => s,
            None => return false,
        };
        sector = match sector.checked_add(run.sectors) {
            Some(s) => s,
            None => return false,
        };
        sector_byte = 0;
    }
    true
}

/// How many devices sit behind `chain_start + dev_offset` in a chain of
/// `chain_len`.
///
/// `None` means the caller's device offset was not inside the chain,
/// which the walk's own loop bound makes impossible. It is returned
/// rather than asserted because every caller uses the answer to decide
/// whether a sector the current device does not hold has anywhere to
/// come from, and every one of them runs in guest binaries built in
/// release, where a `debug_assert` is absent and a wrapping subtraction
/// would hand back a chain length of nearly `usize::MAX` and recurse
/// into devices that do not exist.
#[inline]
fn devices_behind(chain_len: usize, dev_offset: usize) -> Option<usize> {
    chain_len.checked_sub(dev_offset)?.checked_sub(1)
}

/// Whether a chunk at `virtual_offset` runs past the end of the
/// `granule`-sized unit (a qcow2 cluster, a VMDK grain) it starts in.
#[inline]
fn chunk_crosses_granule(virtual_offset: u64, chunk_size: u64, granule: u64) -> bool {
    granule != 0 && virtual_offset % granule + chunk_size > granule
}

/// Read a chunk that crosses a device's cluster or grain boundaries as
/// one read per unit, each starting again at that device.
///
/// A device's arm maps one unit through one table entry, and adjacent
/// units are not adjacent on the host, so a chunk that spans several of
/// them has to be resolved one at a time. The top device's caller sizes
/// chunks to the top device's own clusters, but a lower device in the
/// chain can have smaller ones (a 64K child over a 16K backing file),
/// a descent for an unallocated run hands down whatever span the run
/// covers, and `compare` reads in the larger of its two inputs' cluster
/// sizes. Splitting here, rather than in each caller, keeps the
/// function's contract -- every byte of `chunk_size` is filled -- true
/// at every depth.
///
/// Each piece re-enters the reader at the same device but cannot split
/// there again, so a split adds at most one reader frame per device.
/// The frame is about 10.7KB in the convert build, so a chain of
/// `MAX_CHAIN_DEVICES` stays under 350KB of the guest's 4MB stack.
///
/// # Safety
///
/// The same requirements as [`read_chain_virtual_cluster`], which every
/// piece is passed to with these arguments: `buf` must point to at least
/// `chunk_size` writable bytes, since each piece is written at its offset
/// into it; `compressed_buf`, `staging_buf` and `staging_cluster_offset`
/// must be as that function describes; and `call_table` must be valid.
/// `granule` must be non-zero, which [`chunk_crosses_granule`] returning
/// true guarantees, so only call this when it does.
#[allow(clippy::too_many_arguments)]
unsafe fn read_chain_split_at_granule(
    granule: u64,
    call_table: &CallTable,
    chain_start: usize,
    chain_len: usize,
    virtual_offset: u64,
    buf: *mut u8,
    chunk_size: u64,
    sector_size: usize,
    chain_config: &ChainConfig,
    chain_states: &mut ChainStates,
    compressed_buf: *mut u8,
    staging_buf: *mut u8,
    staging_cluster_offset: &mut u64,
    aes_key: Option<&[u8; 16]>,
    luks_key: Option<&[u8]>,
    luks_sector_size: u64,
    bytes_read: &mut u64,
) -> bool {
    let mut done = 0u64;
    while done < chunk_size {
        let cur = virtual_offset + done;
        let span = (chunk_size - done).min(granule - cur % granule);
        if !read_chain_virtual_cluster(
            call_table,
            chain_start,
            chain_len,
            cur,
            buf.add(done as usize),
            span,
            sector_size,
            chain_config,
            chain_states,
            compressed_buf,
            staging_buf,
            staging_cluster_offset,
            aes_key,
            luks_key,
            luks_sector_size,
            bytes_read,
        ) {
            return false;
        }
        done += span;
    }
    true
}

/// The device a qcow2 cluster's host offset is read from: the external
/// data file when the header declares one (`has_data_file`), else the
/// image itself. The header decides, as it does in qemu, which refuses
/// to open an image whose data-file extension and feature bit disagree.
///
/// `None` when the header declares a data file but no data device is
/// attached (`data_device_idx == 0`, never a data device because device
/// 0 is the top of the chain). The caller fails any read that needs it:
/// a host offset in a data-file image addresses the data file, and
/// reading it from the image instead would serve the image's own header
/// and tables as guest data, since qemu puts virtual cluster 0 at
/// data-file offset 0. The host opens the data file before the guest
/// starts, so this is reached only by a host-side defect.
///
/// Compressed clusters are not read through this: they are in the
/// image, and a data-file image has none, so `cluster_lookup` refuses a
/// compressed entry in one (#803).
#[inline]
fn data_read_device(
    chain_config: &ChainConfig,
    dev_idx: usize,
    has_data_file: bool,
) -> Option<u32> {
    if !has_data_file {
        return Some(dev_idx as u32);
    }
    match chain_config.devices[dev_idx].data_device_idx {
        0 => None,
        data_dev => Some(data_dev),
    }
}

/// Whether any subcluster in `[sc_from, sc_to)` of an extended-L2 entry
/// is `Normal`: whether a read of that range has bytes to take from the
/// host cluster at all.
fn subclusters_include_normal(
    l2_entry: u64,
    bitmap: u64,
    sc_from: u32,
    sc_to: u32,
    has_data_file: bool,
) -> bool {
    let mut sc = sc_from;
    while sc < sc_to {
        let (ty, run) = subcluster_range(l2_entry, bitmap, sc, true, has_data_file);
        if run == 0 {
            return false;
        }
        if ty == SubclusterType::Normal {
            return true;
        }
        sc += run;
    }
    false
}

/// Whether the device at `dev_idx` has at least one device behind it
/// *in its own chain*, according to the config's declared
/// segmentation.
///
/// The question is put to [`devices_behind`] through a chain-relative
/// offset, which is exactly how `read_chain_virtual_cluster` puts it,
/// so a device this reports a parent for is one the reader would
/// actually descend into. A device no segment covers has no parent:
/// the walk cannot name one.
#[cfg(any(feature = "vhd-input", feature = "vhdx-input"))]
fn parent_in_chain(chain_config: &ChainConfig, dev_idx: usize) -> bool {
    match chain_config.segment_of(dev_idx) {
        Some(seg) => {
            devices_behind(seg.count as usize, dev_idx - seg.first as usize).unwrap_or(0) > 0
        }
        None => false,
    }
}

/// The extent of a VMDK descriptor that covers `virtual_offset`, and
/// how far into that extent's span the offset is.
///
/// `extents` is the descriptor's own slice of the config's extent
/// table, in descriptor order, which is virtual-offset order: the first
/// extent's span starts at virtual offset zero and each later one
/// starts where the one before it ended. An extent covers the span its
/// descriptor line declares, which is not the length of its file and
/// need not be the same from one extent to the next.
///
/// `None` when the offset is past the last extent's span. The walk is
/// over this descriptor's slice and nothing else, so it cannot run on
/// into whatever the table or the device array holds next. Under
/// `compare` that is the other input, and for a descriptor with a
/// parent it is the parent; either one taken as a further extent would
/// be served under success where qemu reads zeros.
fn vmdk_extent_at(extents: &[ChainExtent], virtual_offset: u64) -> Option<(&ChainExtent, u64)> {
    let mut within = virtual_offset;
    for extent in extents {
        if within < extent.virtual_span {
            return Some((extent, within));
        }
        within -= extent.virtual_span;
    }
    None
}

/// Read `len` bytes starting `within` bytes into a flat extent's span.
///
/// A flat extent's file is its sectors, so the bytes are `within` on
/// from where the file begins in the device. The span is what the
/// descriptor declares, and the file may stop short of it: what the
/// file does not hold reads as zeros, as it does in qemu, rather than
/// being read from the device at that offset, where the next extent's
/// file begins.
///
/// # Safety
///
/// `buf` must point to at least `len` writable bytes, `len` must not be
/// zero or run past the end of the extent's span, and `call_table` must
/// be valid.
unsafe fn read_vmdk_flat_extent(
    call_table: &CallTable,
    dev: u32,
    extent: &ChainExtent,
    within: u64,
    buf: *mut u8,
    len: u64,
    sector_size: usize,
    cap: u64,
    bytes_read: &mut u64,
) -> bool {
    let in_file = extent.file_length.saturating_sub(within).min(len);
    if in_file > 0 {
        let device_offset = match extent.device_offset.checked_add(within) {
            Some(offset) => offset,
            None => return false,
        };
        if !read_raw_sectors(
            call_table,
            dev,
            device_offset,
            buf,
            in_file,
            sector_size,
            cap,
            bytes_read,
        ) {
            return false;
        }
    }
    core::ptr::write_bytes(buf.add(in_file as usize), 0, (len - in_file) as usize);
    true
}

/// Read the header of one sparse extent of a VMDK descriptor device
/// into a parser state that uses the device's cache buffers.
///
/// `None` if the header is unreadable or refused, or if the capacity it
/// states is not the span the extent table gives the extent. qemu takes
/// a sparse extent's span from the capacity in the extent's own header
/// and ignores the sector count on the descriptor line; the host has
/// only the line. qemu writes the same number in both places when it
/// creates a split image, so for those it makes no difference which is
/// used. Where the two differ, every later extent sits at a different
/// virtual offset for qemu than in the host's table, so the image is
/// refused rather than read in a layout qemu does not see.
///
/// # Safety
///
/// As [`VmdkState::init_at`].
#[cfg(feature = "vmdk-input")]
unsafe fn open_vmdk_extent(
    call_table: &CallTable,
    dev: u32,
    extent: &ChainExtent,
    gd_cache_buf: *mut u8,
    gt_cache_buf: *mut u8,
    sector_size: usize,
    cap: u64,
    bytes_read: &mut u64,
) -> Option<VmdkState> {
    let state = VmdkState::init_at(
        call_table,
        dev,
        sector_size,
        cap,
        extent.device_offset,
        extent.file_length,
        gd_cache_buf,
        gt_cache_buf,
        bytes_read,
    )?;
    if state.capacity_sectors.checked_mul(512) != Some(extent.virtual_span) {
        return None;
    }
    Some(state)
}

/// Make the one parser state a VMDK descriptor device holds that of
/// `extent`, and return it.
///
/// Format state is kept per device, and so are the grain directory and
/// grain table caches it reads through, sized for the device slots
/// there are. A descriptor's extents all share its device, however many
/// of them there are, so the device holds the state of one sparse
/// extent at a time: the one last read from. A read that lands in a
/// different extent reads that extent's header here, and the new state
/// takes the old one's place and its two cache buffers. That costs a
/// header read per crossing, and a grain directory sector on the lookup
/// that follows, so reading an image through in order pays it once per
/// extent and a read that seeks pays it each time it changes extent.
///
/// `None` if the extent's header cannot be read or is refused, and then
/// the state held is left as it was, still good for the extent it came
/// from. `None` as well if the device holds no state at all:
/// [`init_chain_states`] reads one for every descriptor that has a
/// sparse extent, and that state is where the device's cache buffers
/// are found, so without it there is nowhere to read into.
///
/// Never inlined: reading a header takes far more stack than the read
/// loop that calls this, and the loop's frame is live across a descent
/// into the rest of the chain.
///
/// # Safety
///
/// `call_table` must be valid, and a state in `held` must have been
/// initialised with cache buffers that are still valid.
#[cfg(feature = "vmdk-input")]
#[inline(never)]
unsafe fn hold_vmdk_extent_state<'a>(
    call_table: &CallTable,
    dev: u32,
    extent: &ChainExtent,
    held: &'a mut Option<VmdkState>,
    sector_size: usize,
    cap: u64,
    bytes_read: &mut u64,
) -> Option<&'a mut VmdkState> {
    let (gd_cache_buf, gt_cache_buf) = {
        let state = held.as_ref()?;
        if state.is_image_at(extent.device_offset, extent.file_length) {
            return held.as_mut();
        }
        (state.gd_cache_buf, state.gt_cache_buf)
    };
    let state = open_vmdk_extent(
        call_table,
        dev,
        extent,
        gd_cache_buf,
        gt_cache_buf,
        sector_size,
        cap,
        bytes_read,
    )?;
    *held = Some(state);
    held.as_mut()
}

/// Read a chunk of a VMDK descriptor device's content from its extents.
///
/// The descriptor and its extents are one device, whose bytes are the
/// extent files laid end to end, and the config's extent table says
/// where each file begins, how long it is, how much of the virtual disk
/// it covers and whether it is flat or sparse. The chunk is read a
/// piece at a time, each piece inside one extent:
///
/// * a flat extent's piece is read straight from its file;
/// * a sparse extent's piece is further held to one grain and looked up
///   in that extent's own grain directory and grain tables, which cover
///   only its span and are found relative to where its file begins. A
///   grain the extent does not hold is read from the rest of the chain,
///   as an unallocated grain of a single-file sparse image is, and is
///   zeros when nothing is behind the descriptor;
/// * past the last extent the rest of the chunk is zeros, and the read
///   stops there: see [`vmdk_extent_at`].
///
/// Everything is done in this one loop, without re-entering the chain
/// reader to split the chunk, so an extent boundary costs no reader
/// frame however many of them a chunk crosses. The reader is entered
/// again only to read an unallocated grain from the device behind this
/// one, which is the descent every format's arm makes.
///
/// `chain_len` counts the devices of the chain from the descriptor on,
/// the descriptor included.
///
/// # Safety
///
/// As [`read_chain_virtual_cluster`], which this is one arm of.
#[cfg_attr(not(feature = "vmdk-input"), allow(unused_variables))]
#[inline(never)]
unsafe fn read_vmdk_descriptor_chunk(
    call_table: &CallTable,
    dev_idx: usize,
    chain_len: usize,
    virtual_offset: u64,
    buf: *mut u8,
    chunk_size: u64,
    sector_size: usize,
    cap: u64,
    chain_config: &ChainConfig,
    chain_states: &mut ChainStates,
    compressed_buf: *mut u8,
    staging_buf: *mut u8,
    staging_cluster_offset: &mut u64,
    aes_key: Option<&[u8; 16]>,
    luks_key: Option<&[u8]>,
    luks_sector_size: u64,
    bytes_read: &mut u64,
) -> bool {
    // A descriptor attached without its extents has nothing to read:
    // its own bytes are the descriptor's text, not the disk's content.
    let extents = chain_config.device_extents(dev_idx);
    if extents.is_empty() {
        return false;
    }
    let dev = dev_idx as u32;

    let mut done = 0u64;
    while done < chunk_size {
        let cur = match virtual_offset.checked_add(done) {
            Some(cur) => cur,
            None => return false,
        };
        let dst = buf.add(done as usize);
        let left = chunk_size - done;

        let Some((extent, within)) = vmdk_extent_at(extents, cur) else {
            core::ptr::write_bytes(dst, 0, left as usize);
            return true;
        };
        // A piece ends where its extent's span does. What follows is
        // the next extent's, at the start of a different file.
        let in_extent = left.min(extent.virtual_span - within);

        let served = match extent.kind {
            ChainExtent::KIND_FLAT => {
                if !read_vmdk_flat_extent(
                    call_table,
                    dev,
                    extent,
                    within,
                    dst,
                    in_extent,
                    sector_size,
                    cap,
                    bytes_read,
                ) {
                    return false;
                }
                in_extent
            }
            #[cfg(feature = "vmdk-input")]
            ChainExtent::KIND_SPARSE => {
                let state = match hold_vmdk_extent_state(
                    call_table,
                    dev,
                    extent,
                    &mut chain_states.vmdk_states[dev_idx],
                    sector_size,
                    cap,
                    bytes_read,
                ) {
                    Some(state) => state,
                    None => return false,
                };

                // One grain at a time: a grain table entry maps one
                // grain, and adjacent grains are not adjacent in the
                // file. Grains are counted from the start of the
                // extent's own span, not of the virtual disk, so the
                // boundary is found from `within`.
                let grain_size_bytes = state.grain_size_bytes;
                let in_grain = within % grain_size_bytes;
                let piece = in_extent.min(grain_size_bytes - in_grain);

                match state.grain_lookup(call_table, within, sector_size, cap, bytes_read) {
                    Some(GrainLookup::Unallocated) => {
                        // The piece is offered to the rest of the
                        // descriptor's own chain at its virtual offset.
                        // `chain_len` bounds that chain, so the device
                        // after the descriptor is read only when it is
                        // the descriptor's parent.
                        if chain_len > 1 {
                            if !read_chain_virtual_cluster(
                                call_table,
                                dev_idx + 1,
                                chain_len - 1,
                                cur,
                                dst,
                                piece,
                                sector_size,
                                chain_config,
                                chain_states,
                                compressed_buf,
                                staging_buf,
                                staging_cluster_offset,
                                aes_key,
                                luks_key,
                                luks_sector_size,
                                bytes_read,
                            ) {
                                return false;
                            }
                        } else {
                            core::ptr::write_bytes(dst, 0, piece as usize);
                        }
                    }
                    Some(GrainLookup::Zeroed) => {
                        core::ptr::write_bytes(dst, 0, piece as usize);
                    }
                    Some(GrainLookup::Standard(host_offset)) => {
                        // `host_offset` is the grain's place in the
                        // device, the extent's base already added, and
                        // the lookup has held the whole grain to the
                        // extent's own file.
                        if !read_cluster_sectors(
                            call_table,
                            dev,
                            host_offset + in_grain,
                            dst,
                            piece,
                            sector_size,
                            bytes_read,
                        ) {
                            return false;
                        }
                    }
                    // A compressed extent is refused when its header is
                    // read, so no lookup of one reaches here.
                    Some(GrainLookup::Compressed(_)) | None => return false,
                }
                piece
            }
            // A kind this build cannot read: one the table's writer
            // never stated, or a sparse extent in an operation built
            // without sparse VMDK input.
            _ => return false,
        };
        done += served;
    }
    true
}

/// Read one cluster's worth of virtual data by walking a backing chain.
///
/// For each device in the chain (starting from the top):
/// - QCOW2: perform L1/L2 lookup. If unallocated, try next device. An
///   extended-L2 entry whose subclusters differ in type is read one run
///   of equal type at a time, as [`subcluster_range`] classifies them:
///   `Normal` from the host cluster (in the external data file, if the
///   header declares one), zero types as zeros, unallocated types from
///   the next device. An entry qemu calls invalid fails the read and
///   raises [`shared::InvalidL2EntryRefusal`] on `send_error`, and an
///   entry of a data-file image that is compressed, or whose host
///   cluster offset is not its guest cluster offset, fails it and raises
///   [`shared::DataFileEntryRefusal`] (#803).
/// - VMDK (with `vmdk-input` feature): perform GD/GT grain lookup.
///   If unallocated, try next device.
/// - VMDK descriptor: read from the extents the config's extent table
///   gives the device, flat ones directly and (with `vmdk-input`) sparse
///   ones through each extent's own grain tables; zeros past the last
///   extent. See [`read_vmdk_descriptor_chunk`].
/// - VHD (with `vhd-input` feature): perform BAT block lookup. If
///   unallocated, try next device. A differencing child also consults the
///   block's sector bitmap, and descends for the runs of 512-byte sectors
///   the bitmap leaves to the parent image.
/// - VHDX (with `vhdx-input` feature): perform BAT block lookup. An
///   absent block tries the next device; an explicitly zeroed one does
///   not, because that is an answer about the data. A differencing
///   child also consults the chunk's sector bitmap for a partially
///   present block, and descends for the runs of logical sectors the
///   bitmap leaves to the parent image.
/// - Raw/other: read sectors directly (base of chain).
/// - A device marked [`shared::ChainDeviceInfo::FLAG_DATA_DEVICE`] is
///   skipped: it is an owner's data file or extent, not a layer (#792).
///
/// If all devices have the cluster unallocated, fills with zeros.
///
/// A chunk that crosses a qcow2 cluster or VMDK grain boundary of the
/// device being read is split there, so every byte of `chunk_size` is
/// filled whatever the cluster sizes further down the chain.
///
/// # Safety
///
/// `buf` must point to at least `chunk_size` writable bytes.
/// `compressed_buf` must point to at least `COMPRESSED_BUF_SIZE` writable
/// bytes (used as scratch for decompressing compressed clusters).
/// `staging_buf` must point to at least `MAX_CLUSTER_SIZE` writable bytes
/// (used for decompressing clusters larger than `chunk_size`).
/// `staging_cluster_offset` tracks which cluster is cached in `staging_buf`
/// (set to `u64::MAX` to invalidate).
/// `aes_key` is `Some(&key)` to decrypt AES-128-CBC encrypted clusters
/// (crypt_method=1), or `None` for unencrypted images.
/// `luks_key` is `Some(key_bytes)` to decrypt LUKS AES-XTS encrypted
/// clusters (crypt_method=2). Key length determines cipher:
/// 32 bytes = AES-128-XTS, 64 bytes = AES-256-XTS.
/// `luks_sector_size` is the LUKS sector size for XTS (typically 512).
/// `call_table` must be valid.
#[allow(unused_variables)]
#[allow(clippy::only_used_in_recursion)]
#[expect(
    clippy::too_many_lines,
    reason = "one flat arm per input format, each gated by its own build feature"
)]
pub unsafe fn read_chain_virtual_cluster(
    call_table: &CallTable,
    chain_start: usize,
    chain_len: usize,
    virtual_offset: u64,
    buf: *mut u8,
    chunk_size: u64,
    sector_size: usize,
    chain_config: &ChainConfig,
    chain_states: &mut ChainStates,
    compressed_buf: *mut u8,
    staging_buf: *mut u8,
    staging_cluster_offset: &mut u64,
    aes_key: Option<&[u8; 16]>,
    luks_key: Option<&[u8]>,
    luks_sector_size: u64,
    bytes_read: &mut u64,
) -> bool {
    for dev_offset in 0..chain_len {
        let dev_idx = chain_start + dev_offset;
        // An external data device sits in its owner's segment, in the
        // slot after the owner, but it is not a layer: its bytes are the
        // owner's clusters at the owner's host offsets, reached through
        // the owner's `data_device_idx`, never a lower image at the
        // virtual offset. It falls to the raw arm below, so without this
        // a cluster the owner leaves unallocated read the data file
        // instead of the backing file or zeros, under success (#792).
        //
        // Every layer advance in this function passes through this loop
        // head: a `continue` reaches the next iteration, and a descent
        // re-enters the function at the next device. So one check here
        // covers every format arm, and nothing below needs to know that
        // data devices exist. A descent into a run of nothing but data
        // devices skips them all and reaches the zero fill at the
        // bottom, which is the right answer at the bottom of a qcow2
        // chain. The arms whose bottom-of-chain answer is a refusal
        // instead (a differencing VHD or VHDX) never have a data device
        // behind them: `init_chain_states` refuses a config in which a
        // data device follows anything but its owner or the owner's
        // other data devices (`ChainConfig::data_devices_are_owned`).
        if chain_config.devices[dev_idx].is_data_device() {
            continue;
        }
        let format = chain_config.devices[dev_idx].detected_format();
        let cap = (call_table.get_input_capacity)(dev_idx as u32);

        match format {
            ImageFormat::Qcow2 => {
                let state = match &mut chain_states.qcow2_states[dev_idx] {
                    Some(s) => s,
                    None => return false,
                };

                let qcow2_cluster_size = state.cluster_size;

                // Capture fields before mutable borrow in cluster_lookup
                let compression_type = state.compression_type;
                let cluster_bits = state.cluster_bits;
                let crypt_method = state.crypt_method;
                let has_data_file = state.has_data_file();

                if chunk_crosses_granule(virtual_offset, chunk_size, qcow2_cluster_size) {
                    return read_chain_split_at_granule(
                        qcow2_cluster_size,
                        call_table,
                        dev_idx,
                        chain_len - dev_offset,
                        virtual_offset,
                        buf,
                        chunk_size,
                        sector_size,
                        chain_config,
                        chain_states,
                        compressed_buf,
                        staging_buf,
                        staging_cluster_offset,
                        aes_key,
                        luks_key,
                        luks_sector_size,
                        bytes_read,
                    );
                }

                match state.cluster_lookup(call_table, virtual_offset, sector_size, cap, bytes_read)
                {
                    Some(ClusterLookup::Unallocated) => {
                        continue;
                    }
                    Some(ClusterLookup::Zero) => {
                        // Classic qcow2 v3 all-zeroes cluster (L2 bit 0):
                        // reads as zeros regardless of host offset. Zero-fill
                        // this chunk and stop — do NOT fall through to a
                        // backing layer, and do NOT read the host offset.
                        core::ptr::write_bytes(buf, 0, chunk_size as usize);
                        return true;
                    }
                    Some(ClusterLookup::StandardSubclusters(l2_entry, bitmap)) => {
                        // An extended-L2 entry whose subclusters differ in
                        // type. Each run of one type is decided once, by
                        // subcluster_range (qemu's
                        // qcow2_get_subcluster_range_type), and the two I/O
                        // paths below differ only in how a Normal run's
                        // bytes reach the buffer. The host offset is read
                        // for Normal runs alone, and whether it is zero
                        // means nothing here: with an external data file it
                        // is a real offset into that file, and without one
                        // the classifier never calls such a run Normal.
                        let host_offset = l2_entry & L2_OFFSET_MASK;
                        let intra_offset = virtual_offset % qcow2_cluster_size;
                        let read_size = if chunk_size < qcow2_cluster_size {
                            chunk_size
                        } else {
                            qcow2_cluster_size
                        };
                        let chunk_end = intra_offset + read_size;
                        let sc_size =
                            qcow2_cluster_size / QCOW_EXTL2_SUBCLUSTERS_PER_CLUSTER as u64;
                        // Resolved only when a Normal run is read, so a
                        // data-file image whose data device is missing
                        // fails exactly the reads that need it.
                        let read_dev = data_read_device(chain_config, dev_idx, has_data_file);

                        // A sector larger than a subcluster cannot be read
                        // one run at a time without reading a whole sector
                        // for each sub-sector run, so the wide path reads
                        // the chunk from the host cluster once, decrypts
                        // it, and then overwrites every run that is not
                        // Normal. A sector no larger than a subcluster
                        // reads only the Normal runs. The chunk read is
                        // skipped when no run in the chunk is Normal: the
                        // host cluster then holds nothing this read needs.
                        let wide = sector_size as u64 > sc_size;
                        if wide
                            && subclusters_include_normal(
                                l2_entry,
                                bitmap,
                                (intra_offset / sc_size) as u32,
                                chunk_end.div_ceil(sc_size) as u32,
                                has_data_file,
                            )
                        {
                            let Some(read_dev) = read_dev else {
                                return false;
                            };
                            let read_offset = host_offset + intra_offset;
                            if !read_cluster_sectors(
                                call_table,
                                read_dev,
                                read_offset,
                                buf,
                                read_size,
                                sector_size,
                                bytes_read,
                            ) {
                                return false;
                            }
                            #[cfg(feature = "aes-decrypt")]
                            if crypt_method == 1 {
                                if let Some(key) = aes_key {
                                    decrypt_cluster_aes_cbc(buf, read_size, virtual_offset, key);
                                }
                            }
                            #[cfg(feature = "luks-decrypt")]
                            if crypt_method == 2 {
                                if let Some(key) = luks_key {
                                    decrypt_cluster_aes_xts(
                                        buf,
                                        read_size,
                                        read_offset,
                                        key,
                                        luks_sector_size,
                                    );
                                }
                            }
                        }

                        let mut pos = intra_offset;
                        while pos < chunk_end {
                            let sc = (pos / sc_size) as u32;
                            let (ty, run) =
                                subcluster_range(l2_entry, bitmap, sc, true, has_data_file);
                            // The run is clipped to the chunk, so a read
                            // that starts or ends inside a subcluster (a
                            // dd window) fills exactly the bytes asked for.
                            let run_end = ((sc + run) as u64 * sc_size).min(chunk_end);
                            if run_end <= pos {
                                // Only an Invalid entry has no run, and
                                // cluster_lookup refused that before this
                                // arm. Fail closed rather than loop.
                                return false;
                            }
                            let len = run_end - pos;
                            let buf_off = (pos - intra_offset) as usize;
                            let dst = buf.add(buf_off);
                            match ty {
                                SubclusterType::Normal => {
                                    // The wide path's chunk read above
                                    // already holds these bytes. The
                                    // decryptors need a run that starts on
                                    // a 512-byte boundary. Only convert and
                                    // compare take a key, and their chunks
                                    // are cluster-aligned; dd, the one
                                    // caller with byte windows, cannot open
                                    // encrypted images. That leaves the
                                    // subcluster size, which qemu refuses
                                    // below 512 bytes and instar does not
                                    // yet (#805).
                                    if !wide {
                                        let Some(read_dev) = read_dev else {
                                            return false;
                                        };
                                        let run_host = host_offset + pos;
                                        if !read_cluster_sectors(
                                            call_table,
                                            read_dev,
                                            run_host,
                                            dst,
                                            len,
                                            sector_size,
                                            bytes_read,
                                        ) {
                                            return false;
                                        }
                                        #[cfg(feature = "aes-decrypt")]
                                        if crypt_method == 1 {
                                            if let Some(key) = aes_key {
                                                decrypt_cluster_aes_cbc(
                                                    dst,
                                                    len,
                                                    virtual_offset + buf_off as u64,
                                                    key,
                                                );
                                            }
                                        }
                                        #[cfg(feature = "luks-decrypt")]
                                        if crypt_method == 2 {
                                            if let Some(key) = luks_key {
                                                decrypt_cluster_aes_xts(
                                                    dst,
                                                    len,
                                                    run_host,
                                                    key,
                                                    luks_sector_size,
                                                );
                                            }
                                        }
                                    }
                                }
                                SubclusterType::ZeroAlloc | SubclusterType::ZeroPlain => {
                                    core::ptr::write_bytes(dst, 0, len as usize);
                                }
                                SubclusterType::UnallocatedAlloc
                                | SubclusterType::UnallocatedPlain => {
                                    // The backing chain's bytes, or zeros at
                                    // the bottom of the chain.
                                    let remaining = match devices_behind(chain_len, dev_offset) {
                                        Some(r) => r,
                                        None => return false,
                                    };
                                    if remaining > 0 {
                                        if !read_chain_virtual_cluster(
                                            call_table,
                                            chain_start + dev_offset + 1,
                                            remaining,
                                            virtual_offset + buf_off as u64,
                                            dst,
                                            len,
                                            sector_size,
                                            chain_config,
                                            chain_states,
                                            compressed_buf,
                                            staging_buf,
                                            staging_cluster_offset,
                                            aes_key,
                                            luks_key,
                                            luks_sector_size,
                                            bytes_read,
                                        ) {
                                            return false;
                                        }
                                    } else {
                                        core::ptr::write_bytes(dst, 0, len as usize);
                                    }
                                }
                                // cluster_lookup routes compressed and
                                // invalid entries to their own arms, so
                                // neither type reaches a mixed cluster.
                                SubclusterType::Compressed | SubclusterType::Invalid => {
                                    return false;
                                }
                            }
                            pos = run_end;
                        }
                        return true;
                    }
                    Some(ClusterLookup::Standard(host_offset)) => {
                        // For large clusters (> chunk_size), calculate
                        // the intra-cluster offset to read only the
                        // requested chunk rather than the full cluster.
                        let intra_offset = virtual_offset % qcow2_cluster_size;
                        let read_offset = host_offset + intra_offset;
                        let read_size = if chunk_size < qcow2_cluster_size {
                            chunk_size
                        } else {
                            qcow2_cluster_size
                        };
                        // With an external data file the host offset is an
                        // offset into that file, including offset 0, which
                        // is where qemu puts virtual cluster 0, and
                        // cluster_lookup has checked that it is the guest
                        // offset (#803).
                        let read_dev = match data_read_device(chain_config, dev_idx, has_data_file)
                        {
                            Some(d) => d,
                            None => return false,
                        };
                        if !read_cluster_sectors(
                            call_table,
                            read_dev,
                            read_offset,
                            buf,
                            read_size,
                            sector_size,
                            bytes_read,
                        ) {
                            return false;
                        }
                        // Decrypt AES-128-CBC encrypted clusters
                        #[cfg(feature = "aes-decrypt")]
                        if crypt_method == 1 {
                            if let Some(key) = aes_key {
                                decrypt_cluster_aes_cbc(buf, read_size, virtual_offset, key);
                            }
                        }
                        // Decrypt LUKS AES-XTS encrypted clusters.
                        // IV is based on the physical byte offset within
                        // the QCOW2 file (host offset), not the virtual
                        // guest offset. Each sector's IV = physical_byte_offset / sector_size.
                        #[cfg(feature = "luks-decrypt")]
                        if crypt_method == 2 {
                            if let Some(key) = luks_key {
                                decrypt_cluster_aes_xts(
                                    buf,
                                    read_size,
                                    read_offset,
                                    key,
                                    luks_sector_size,
                                );
                            }
                        }
                        return true;
                    }
                    #[cfg(feature = "decompress")]
                    Some(ClusterLookup::Compressed(l2_entry)) => {
                        // For clusters that fit in the output buffer,
                        // decompress directly (fast path).
                        if qcow2_cluster_size <= chunk_size {
                            #[cfg(feature = "decompress-zstd")]
                            if compression_type == 1 {
                                return read_compressed_cluster_zstd(
                                    call_table,
                                    dev_idx as u32,
                                    l2_entry,
                                    cluster_bits,
                                    buf,
                                    qcow2_cluster_size,
                                    sector_size,
                                    compressed_buf,
                                    cap,
                                    bytes_read,
                                );
                            }
                            if compression_type != 0 {
                                return false;
                            }
                            return read_compressed_cluster(
                                call_table,
                                dev_idx as u32,
                                l2_entry,
                                cluster_bits,
                                buf,
                                qcow2_cluster_size,
                                sector_size,
                                compressed_buf,
                                cap,
                                bytes_read,
                            );
                        }

                        // Large cluster: decompress into staging buffer,
                        // then copy the requested chunk.
                        if qcow2_cluster_size > MAX_CLUSTER_SIZE as u64 {
                            return false;
                        }
                        let cluster_base = virtual_offset & !(qcow2_cluster_size - 1);
                        if *staging_cluster_offset != cluster_base {
                            // Decompress full cluster into staging buffer
                            #[cfg(feature = "decompress-zstd")]
                            if compression_type == 1 {
                                if !read_compressed_cluster_zstd(
                                    call_table,
                                    dev_idx as u32,
                                    l2_entry,
                                    cluster_bits,
                                    staging_buf,
                                    qcow2_cluster_size,
                                    sector_size,
                                    compressed_buf,
                                    cap,
                                    bytes_read,
                                ) {
                                    return false;
                                }
                                *staging_cluster_offset = cluster_base;
                                let intra = (virtual_offset - cluster_base) as usize;
                                core::ptr::copy_nonoverlapping(
                                    staging_buf.add(intra),
                                    buf,
                                    chunk_size as usize,
                                );
                                return true;
                            }
                            if compression_type != 0 {
                                return false;
                            }
                            if !read_compressed_cluster(
                                call_table,
                                dev_idx as u32,
                                l2_entry,
                                cluster_bits,
                                staging_buf,
                                qcow2_cluster_size,
                                sector_size,
                                compressed_buf,
                                cap,
                                bytes_read,
                            ) {
                                return false;
                            }
                            *staging_cluster_offset = cluster_base;
                        }
                        let intra = (virtual_offset - cluster_base) as usize;
                        core::ptr::copy_nonoverlapping(
                            staging_buf.add(intra),
                            buf,
                            chunk_size as usize,
                        );
                        return true;
                    }
                    #[cfg(not(feature = "decompress"))]
                    Some(ClusterLookup::Compressed(_)) => {
                        return false;
                    }
                    // Both refusals name the virtual offset of the
                    // cluster whose entry is refused, not of this chunk,
                    // so a read that starts mid-cluster names the same
                    // offset as map's and measure's walkers do for the
                    // same entry. The refusal is raised by name because
                    // this function's bool cannot carry the reason.
                    Some(ClusterLookup::Invalid) => {
                        // qemu fails the read with EIO and "Invalid cluster
                        // entry found" (block/qcow2-cluster.c:712-718 at
                        // v10.0.0). Reading this entry's host offset 0
                        // would serve the image's own header as guest
                        // data (#653).
                        let virtual_offset = virtual_offset - virtual_offset % qcow2_cluster_size;
                        send_refused_l2_entry(
                            call_table,
                            dev_idx as u32,
                            RefusedL2Entry::Invalid { virtual_offset },
                        );
                        return false;
                    }
                    Some(ClusterLookup::Malformed(violation)) => {
                        // qemu fails the read with EIO on both rules
                        // (block/qcow2-cluster.c:657-694 at v10.0.0).
                        // Reading on would serve the bytes at an
                        // offset qemu calls invalid, or zero-fill a
                        // pre-v3 cluster whose host offset holds data
                        // (#812).
                        let virtual_offset = virtual_offset - virtual_offset % qcow2_cluster_size;
                        send_refused_l2_entry(
                            call_table,
                            dev_idx as u32,
                            RefusedL2Entry::Malformed {
                                virtual_offset,
                                violation,
                            },
                        );
                        return false;
                    }
                    Some(ClusterLookup::DataFileRefused(violation)) => {
                        // qemu fails the read with EIO before it reads
                        // anything (block/qcow2-cluster.c:668-675 and
                        // :696-704 at v10.0.0). Reading on would inflate a
                        // compressed entry from the image, or read the
                        // data file at a moved host offset, and return the
                        // wrong bytes under success (#803).
                        let virtual_offset = virtual_offset - virtual_offset % qcow2_cluster_size;
                        send_refused_l2_entry(
                            call_table,
                            dev_idx as u32,
                            RefusedL2Entry::DataFile {
                                virtual_offset,
                                violation,
                            },
                        );
                        return false;
                    }
                    None => return false,
                }
            }
            #[cfg(feature = "vmdk-input")]
            ImageFormat::Vmdk4 => {
                let state = match &mut chain_states.vmdk_states[dev_idx] {
                    Some(s) => s,
                    None => return false,
                };

                let grain_size_bytes = state.grain_size_bytes;

                if chunk_crosses_granule(virtual_offset, chunk_size, grain_size_bytes) {
                    return read_chain_split_at_granule(
                        grain_size_bytes,
                        call_table,
                        dev_idx,
                        chain_len - dev_offset,
                        virtual_offset,
                        buf,
                        chunk_size,
                        sector_size,
                        chain_config,
                        chain_states,
                        compressed_buf,
                        staging_buf,
                        staging_cluster_offset,
                        aes_key,
                        luks_key,
                        luks_sector_size,
                        bytes_read,
                    );
                }

                match state.grain_lookup(call_table, virtual_offset, sector_size, cap, bytes_read) {
                    Some(GrainLookup::Unallocated) => {
                        continue;
                    }
                    Some(GrainLookup::Zeroed) => {
                        core::ptr::write_bytes(buf, 0, chunk_size as usize);
                        return true;
                    }
                    Some(GrainLookup::Standard(host_offset)) => {
                        // Handle intra-grain offset for large grains
                        let intra_offset = virtual_offset % grain_size_bytes;
                        let read_offset = host_offset + intra_offset;
                        let grain_remaining = grain_size_bytes - intra_offset;
                        let read_size = if chunk_size < grain_remaining {
                            chunk_size
                        } else {
                            grain_remaining
                        };
                        return read_cluster_sectors(
                            call_table,
                            dev_idx as u32,
                            read_offset,
                            buf,
                            read_size,
                            sector_size,
                            bytes_read,
                        );
                    }
                    #[cfg(feature = "vmdk-decompress")]
                    Some(GrainLookup::Compressed(marker_offset)) => {
                        // For grains that fit in the output buffer,
                        // decompress directly (fast path).
                        if grain_size_bytes <= chunk_size {
                            return vmdk::read_compressed_grain(
                                call_table,
                                dev_idx as u32,
                                marker_offset,
                                grain_size_bytes,
                                buf,
                                sector_size,
                                compressed_buf,
                                COMPRESSED_BUF_SIZE,
                                cap,
                                bytes_read,
                            );
                        }

                        // Large grain: decompress into staging buffer,
                        // then copy the requested chunk.
                        if grain_size_bytes > MAX_CLUSTER_SIZE as u64 {
                            return false;
                        }
                        let grain_base = virtual_offset & !(grain_size_bytes - 1);
                        if *staging_cluster_offset != grain_base {
                            if !vmdk::read_compressed_grain(
                                call_table,
                                dev_idx as u32,
                                marker_offset,
                                grain_size_bytes,
                                staging_buf,
                                sector_size,
                                compressed_buf,
                                COMPRESSED_BUF_SIZE,
                                cap,
                                bytes_read,
                            ) {
                                return false;
                            }
                            *staging_cluster_offset = grain_base;
                        }
                        let intra = (virtual_offset - grain_base) as usize;
                        core::ptr::copy_nonoverlapping(
                            staging_buf.add(intra),
                            buf,
                            chunk_size as usize,
                        );
                        return true;
                    }
                    #[cfg(not(feature = "vmdk-decompress"))]
                    Some(GrainLookup::Compressed(_)) => {
                        return false;
                    }
                    None => return false,
                }
            }
            #[cfg(feature = "vhd-input")]
            ImageFormat::Vhd => {
                let state = match &mut chain_states.vhd_states[dev_idx] {
                    Some(s) => s,
                    None => return false,
                };

                if state.is_fixed() {
                    // Fixed VHD: raw data from offset 0, read directly
                    return read_raw_sectors(
                        call_table,
                        dev_idx as u32,
                        virtual_offset,
                        buf,
                        chunk_size,
                        sector_size,
                        cap,
                        bytes_read,
                    );
                }

                // A differencing child's *allocated* block is only
                // partly its own: the block's leading sector bitmap
                // decides, per 512-byte sector, whether the data is here
                // or in the parent image. Nothing else about this arm
                // differs between the two disk types, so the flag is
                // captured here and consulted in both of the block cases
                // below.
                let is_differencing = state.disk_type == vhd::DISK_TYPE_DIFFERENCING;

                match state.block_lookup(call_table, virtual_offset, sector_size, cap, bytes_read) {
                    Some(BlockLookup::Unallocated) => {
                        // An absent block is wholly the parent's for a
                        // differencing child, so descending is right
                        // while a device still follows. At the bottom of
                        // the chain the loop's zero-fill tail would
                        // report success on the child's own zeros, which
                        // is the same wrong read the parent-owned cases
                        // below refuse, so fail here too.
                        if is_differencing && dev_offset + 1 >= chain_len {
                            return false;
                        }
                        continue;
                    }
                    Some(BlockLookup::Allocated { host_byte_offset }) => {
                        if is_differencing {
                            // Where the block's sector bitmap lives, and
                            // which of the block's 512-byte sectors this
                            // chunk starts in.
                            let (bitmap_host_offset, first_sector) = {
                                let state = match &mut chain_states.vhd_states[dev_idx] {
                                    Some(s) => s,
                                    None => return false,
                                };
                                match state.differencing_block_lookup(
                                    call_table,
                                    virtual_offset,
                                    sector_size,
                                    cap,
                                    bytes_read,
                                ) {
                                    Some(vhd::DifferencingBlockLookup::Allocated {
                                        bitmap_host_offset,
                                        sector_in_block,
                                        ..
                                    }) => (bitmap_host_offset, sector_in_block),
                                    // The BAT said allocated a moment
                                    // ago, so Unallocated here would mean
                                    // two reads of one entry disagreed,
                                    // and None means the block carries no
                                    // bitmap to consult. Neither answer
                                    // names an owner, so neither may be
                                    // read as one.
                                    _ => return false,
                                }
                            };
                            // Offset within the chunk's first 512-byte
                            // sector. Those sectors are the bitmap's own
                            // granule, not the device's.
                            let first_sector_byte = virtual_offset % 512;

                            let ownership = {
                                let state = match &mut chain_states.vhd_states[dev_idx] {
                                    Some(s) => s,
                                    None => return false,
                                };
                                match classify_vhd_chunk_ownership(
                                    call_table,
                                    state,
                                    bitmap_host_offset,
                                    first_sector,
                                    first_sector_byte,
                                    chunk_size,
                                    sector_size,
                                    cap,
                                    bytes_read,
                                ) {
                                    Some(o) => o,
                                    None => return false,
                                }
                            };

                            // Devices still behind this one. The value
                            // decides whether a parent-owned sector has
                            // anywhere to come from, so it fails closed
                            // rather than wrapping if the loop bound
                            // ever stops holding.
                            let remaining = match devices_behind(chain_len, dev_offset) {
                                Some(r) => r,
                                None => return false,
                            };
                            match ownership {
                                // Wholly this file's, which is the common
                                // case: fall through to the read a plain
                                // dynamic VHD performs, unchanged.
                                VhdChunkOwnership::AllChild => {}
                                VhdChunkOwnership::AllParent => {
                                    if remaining > 0 {
                                        return read_chain_virtual_cluster(
                                            call_table,
                                            chain_start + dev_offset + 1,
                                            remaining,
                                            virtual_offset,
                                            buf,
                                            chunk_size,
                                            sector_size,
                                            chain_config,
                                            chain_states,
                                            compressed_buf,
                                            staging_buf,
                                            staging_cluster_offset,
                                            aes_key,
                                            luks_key,
                                            luks_sector_size,
                                            bytes_read,
                                        );
                                    }
                                    // No device behind the child, so a
                                    // parent-owned chunk has nowhere to
                                    // come from. Zero-filling here would
                                    // hand the child's own zeros back as
                                    // though they were the parent's data
                                    // and report success on it (issue
                                    // #547), so the read fails instead.
                                    // The bottom of a differencing chain
                                    // is a broken image, not the implied
                                    // zero layer a qcow2 chain ends in.
                                    return false;
                                }
                                VhdChunkOwnership::Mixed => {
                                    // Fill the whole chunk from the
                                    // parent first, then overwrite the
                                    // runs this file owns. That descends
                                    // once per chunk rather than once per
                                    // run, and it leaves the chain below
                                    // to decide -- including to zero-fill
                                    // -- whatever it cannot serve.
                                    if remaining > 0 {
                                        if !read_chain_virtual_cluster(
                                            call_table,
                                            chain_start + dev_offset + 1,
                                            remaining,
                                            virtual_offset,
                                            buf,
                                            chunk_size,
                                            sector_size,
                                            chain_config,
                                            chain_states,
                                            compressed_buf,
                                            staging_buf,
                                            staging_cluster_offset,
                                            aes_key,
                                            luks_key,
                                            luks_sector_size,
                                            bytes_read,
                                        ) {
                                            return false;
                                        }
                                    } else {
                                        // Same as the wholly parent-owned
                                        // case above: the parent's share
                                        // of a mixed chunk cannot be
                                        // served, and zeros would be
                                        // wrong data reported as success.
                                        return false;
                                    }
                                    let state = match &mut chain_states.vhd_states[dev_idx] {
                                        Some(s) => s,
                                        None => return false,
                                    };
                                    // compressed_buf becomes the
                                    // sub-sector scratch here. The parent
                                    // fill above has finished with it --
                                    // its output is already in buf -- so
                                    // the reuse is safe only in this
                                    // order. Filling from the parent
                                    // after this call would both undo the
                                    // child's runs and clobber the
                                    // scratch mid-read.
                                    return read_vhd_child_runs(
                                        call_table,
                                        state,
                                        dev_idx as u32,
                                        bitmap_host_offset,
                                        host_byte_offset,
                                        first_sector,
                                        first_sector_byte,
                                        buf,
                                        chunk_size,
                                        sector_size,
                                        compressed_buf,
                                        cap,
                                        bytes_read,
                                    );
                                }
                            }
                        }

                        // host_byte_offset already includes the
                        // intra-block offset from block_lookup().
                        // VHD data may start mid-sector when the
                        // device sector size is larger than 512
                        // bytes (the bitmap + data layout uses
                        // 512-byte sector addressing).
                        let intra_sector = (host_byte_offset % sector_size as u64) as usize;
                        if intra_sector == 0 {
                            return read_cluster_sectors(
                                call_table,
                                dev_idx as u32,
                                host_byte_offset,
                                buf,
                                chunk_size,
                                sector_size,
                                bytes_read,
                            );
                        }
                        // Sub-sector offset: read each sector and
                        // copy the relevant portion into buf.
                        return read_offset_sectors(
                            call_table,
                            dev_idx as u32,
                            host_byte_offset,
                            buf,
                            chunk_size,
                            sector_size,
                            compressed_buf,
                            bytes_read,
                        );
                    }
                    None => return false,
                }
            }
            #[cfg(feature = "vhdx-input")]
            ImageFormat::Vhdx => {
                let state = match &mut chain_states.vhdx_states[dev_idx] {
                    Some(s) => s,
                    None => return false,
                };

                // "Not present" and "zero" are the same answer for an
                // image with no parent, and opposite answers for a
                // differencing child, so the flag that tells the two
                // kinds of image apart is captured here and consulted
                // below.
                let has_parent = state.has_parent;
                // The bitmap's granule is the image's logical sector,
                // 512 or 4096 bytes, and not the device's.
                let logical_sector_size = u64::from(state.logical_sector_size);

                let lookup =
                    state.block_lookup(call_table, virtual_offset, sector_size, cap, bytes_read);
                // A partially present block is shared with the parent
                // and must be composed before anything is read;
                // `None` here is a block that is wholly this file's.
                let (host_byte_offset, partial_block_bytes) = match lookup {
                    Some(VhdxBlockLookup::NotPresent) => {
                        // Absent, not zero: a differencing child means
                        // the block's data lives in its parent, so
                        // descending is right while a device still
                        // follows. At the bottom of such a chain the
                        // loop's zero-fill tail would hand back the
                        // child's own zeros as though they were the
                        // parent's data and report success on it
                        // (issue #547), so the read fails instead. An
                        // image with no parent never has a device
                        // behind it and so always descends to that
                        // tail, exactly as it did before.
                        if has_parent {
                            let remaining = match devices_behind(chain_len, dev_offset) {
                                Some(r) => r,
                                None => return false,
                            };
                            if remaining == 0 {
                                return false;
                            }
                        }
                        continue;
                    }
                    Some(VhdxBlockLookup::Zero) => {
                        // An answer about the data rather than about
                        // this file: the block is zeros, and a parent
                        // that holds something else at this offset
                        // must not be consulted. For an image with no
                        // parent this is the same zero-fill the walk's
                        // tail would have produced.
                        core::ptr::write_bytes(buf, 0, chunk_size as usize);
                        return true;
                    }
                    Some(VhdxBlockLookup::Present { host_byte_offset }) => (host_byte_offset, None),
                    Some(VhdxBlockLookup::PartiallyPresent {
                        host_byte_offset,
                        block_bytes_remaining,
                    }) => (host_byte_offset, Some(block_bytes_remaining)),
                    None => return false,
                };

                if let Some(block_bytes_remaining) = partial_block_bytes {
                    // The bitmap bits resolved below describe sectors
                    // of the one payload block this chunk starts in,
                    // and the next block's payload need not follow it
                    // in the file. A chunk reaching past the block
                    // end therefore has neither a stated owner nor a
                    // contiguous source for its tail, so refuse it
                    // rather than read whatever happens to sit there.
                    // The wholly present path below is not capped the
                    // same way; issue #613 tracks that, and fixing it
                    // is that issue's work rather than this path's.
                    if chunk_size > block_bytes_remaining {
                        return false;
                    }

                    // Where the chunk's sector bitmap lives, and which
                    // of the chunk group's logical sectors this chunk
                    // starts in. VHDX numbers bitmap bits across the
                    // whole chunk group rather than from the block.
                    let (bitmap_host_offset, first_sector) = {
                        let state = match &mut chain_states.vhdx_states[dev_idx] {
                            Some(s) => s,
                            None => return false,
                        };
                        match state.sector_bitmap_lookup(
                            call_table,
                            virtual_offset,
                            sector_size,
                            cap,
                            bytes_read,
                        ) {
                            Some(l) => (l.bitmap_host_offset, l.sector_in_group),
                            // The BAT promised a partially present
                            // block and then withheld, or malformed,
                            // the bitmap that says which of its
                            // sectors are this file's. Nothing names
                            // an owner, so nothing may be read as
                            // one.
                            None => return false,
                        }
                    };
                    // Offset within the chunk's first logical sector.
                    let first_sector_byte = match virtual_offset.checked_rem(logical_sector_size) {
                        Some(b) => b,
                        None => return false,
                    };

                    let ownership = {
                        let state = match &mut chain_states.vhdx_states[dev_idx] {
                            Some(s) => s,
                            None => return false,
                        };
                        match classify_vhdx_chunk_ownership(
                            call_table,
                            state,
                            bitmap_host_offset,
                            first_sector,
                            first_sector_byte,
                            chunk_size,
                            sector_size,
                            cap,
                            bytes_read,
                        ) {
                            Some(o) => o,
                            None => return false,
                        }
                    };

                    // Devices still behind this one. The value decides
                    // whether a parent-owned sector has anywhere to
                    // come from, so it fails closed rather than
                    // wrapping if the loop bound ever stops holding.
                    let remaining = match devices_behind(chain_len, dev_offset) {
                        Some(r) => r,
                        None => return false,
                    };
                    match ownership {
                        // Wholly this file's: fall through to the read
                        // a fully present block performs, unchanged.
                        VhdxChunkOwnership::AllChild => {}
                        VhdxChunkOwnership::AllParent => {
                            if remaining > 0 {
                                return read_chain_virtual_cluster(
                                    call_table,
                                    chain_start + dev_offset + 1,
                                    remaining,
                                    virtual_offset,
                                    buf,
                                    chunk_size,
                                    sector_size,
                                    chain_config,
                                    chain_states,
                                    compressed_buf,
                                    staging_buf,
                                    staging_cluster_offset,
                                    aes_key,
                                    luks_key,
                                    luks_sector_size,
                                    bytes_read,
                                );
                            }
                            // No device behind the child, so a
                            // parent-owned chunk has nowhere to come
                            // from. Zero-filling here would hand the
                            // child's own zeros back as though they
                            // were the parent's data and report
                            // success on it (issue #547), so the read
                            // fails instead. The bottom of a
                            // differencing chain is a broken image,
                            // not the implied zero layer a qcow2 chain
                            // ends in.
                            return false;
                        }
                        VhdxChunkOwnership::Mixed => {
                            // Fill the whole chunk from the parent
                            // first, then overwrite the runs this file
                            // owns. That descends once per chunk
                            // rather than once per run, and it leaves
                            // the chain below to decide -- including
                            // to zero-fill -- whatever it cannot
                            // serve.
                            if remaining > 0 {
                                if !read_chain_virtual_cluster(
                                    call_table,
                                    chain_start + dev_offset + 1,
                                    remaining,
                                    virtual_offset,
                                    buf,
                                    chunk_size,
                                    sector_size,
                                    chain_config,
                                    chain_states,
                                    compressed_buf,
                                    staging_buf,
                                    staging_cluster_offset,
                                    aes_key,
                                    luks_key,
                                    luks_sector_size,
                                    bytes_read,
                                ) {
                                    return false;
                                }
                            } else {
                                // Same as the wholly parent-owned case
                                // above: the parent's share of a mixed
                                // chunk cannot be served, and zeros
                                // would be wrong data reported as
                                // success.
                                return false;
                            }
                            let state = match &mut chain_states.vhdx_states[dev_idx] {
                                Some(s) => s,
                                None => return false,
                            };
                            // compressed_buf becomes the sub-sector
                            // scratch here. The parent fill above has
                            // finished with it -- its output is
                            // already in buf -- so the reuse is safe
                            // only in this order. Filling from the
                            // parent after this call would both undo
                            // the child's runs and clobber the scratch
                            // mid-read.
                            return read_vhdx_child_runs(
                                call_table,
                                state,
                                dev_idx as u32,
                                bitmap_host_offset,
                                host_byte_offset,
                                first_sector,
                                first_sector_byte,
                                buf,
                                chunk_size,
                                sector_size,
                                compressed_buf,
                                cap,
                                bytes_read,
                            );
                        }
                    }
                }

                return read_cluster_sectors(
                    call_table,
                    dev_idx as u32,
                    host_byte_offset,
                    buf,
                    chunk_size,
                    sector_size,
                    bytes_read,
                );
            }
            #[cfg(feature = "vdi-input")]
            ImageFormat::Vdi => {
                let state = match &mut chain_states.vdi_states[dev_idx] {
                    Some(s) => s,
                    None => return false,
                };

                match state.block_lookup(call_table, virtual_offset, sector_size, cap, bytes_read) {
                    Some(vdi::VdiBlockLookup::Unallocated) => {
                        // A VDI can never have a lower device (non-null
                        // link/parent UUIDs are refused at parse), so fall
                        // through to the chain loop's zero-fill tail.
                        continue;
                    }
                    Some(vdi::VdiBlockLookup::Allocated { host_byte_offset }) => {
                        // qemu never validates VDI file length: any portion
                        // of an allocated read at or past the device
                        // capacity zero-fills rather than erroring, including
                        // the straddle case (block starts in-file, data
                        // truncated mid-read). `cap` is in sectors.
                        let cap_bytes = cap.saturating_mul(sector_size as u64);
                        if host_byte_offset >= cap_bytes {
                            core::ptr::write_bytes(buf, 0, chunk_size as usize);
                            return true;
                        }
                        let avail = cap_bytes - host_byte_offset;
                        let read_len = if chunk_size < avail {
                            chunk_size
                        } else {
                            avail
                        };
                        // Zero the past-capacity tail first so a straddling
                        // read leaves only the in-file prefix populated.
                        if read_len < chunk_size {
                            core::ptr::write_bytes(
                                buf.add(read_len as usize),
                                0,
                                (chunk_size - read_len) as usize,
                            );
                        }
                        // offset_data is typically 1024 — NOT sector-aligned
                        // to the guest's virtio sector — so the unaligned
                        // path is the common case.
                        let intra_sector = (host_byte_offset % sector_size as u64) as usize;
                        if intra_sector == 0 {
                            return read_cluster_sectors(
                                call_table,
                                dev_idx as u32,
                                host_byte_offset,
                                buf,
                                read_len,
                                sector_size,
                                bytes_read,
                            );
                        }
                        return read_offset_sectors(
                            call_table,
                            dev_idx as u32,
                            host_byte_offset,
                            buf,
                            read_len,
                            sector_size,
                            compressed_buf,
                            bytes_read,
                        );
                    }
                    None => return false,
                }
            }
            #[cfg(feature = "parallels-input")]
            ImageFormat::Parallels => {
                let state = match &mut chain_states.parallels_states[dev_idx] {
                    Some(s) => s,
                    None => return false,
                };

                // Unlike the VDI/VHD arms, this chunk is NOT guaranteed to lie
                // within a single device cluster. `convert`/`dd` clamp each
                // chunk to the top device's own cluster boundary, but `compare`
                // uses the LARGER of the two chains' cluster sizes (capped at
                // MAX_SECTOR_SIZE) and `bench`/`rebase` use their qcow2 cluster
                // size — so a small (e.g. 4 KiB) parallels cluster can be
                // spanned by a chunk up to 65536 bytes. Adjacent parallels
                // clusters are non-contiguous on the host, so we walk the chunk
                // one parallels cluster at a time and resolve each sub-span
                // through its own BAT lookup. This also stays correct if
                // ChainDeviceInfo.cluster_size is 0 (as it is before the info
                // op is taught to report it), since the boundary comes from the
                // header-derived `state.cluster_size`, never from the chunk.
                //
                // A parallels image can never have a lower device in the chain
                // (instar builds 1-device chains for parallels), so an
                // unallocated cluster reads as zeros directly here rather than
                // `continue`-ing to a lower layer; a fully-unallocated chunk is
                // byte-identical to what the chain's zero-fill tail would emit.
                let cluster_size = state.cluster_size;
                let cap_bytes = cap.saturating_mul(sector_size as u64);
                let mut done = 0u64;
                while done < chunk_size {
                    let cur_virtual = virtual_offset + done;
                    let offset_in_cluster = cur_virtual % cluster_size;
                    let to_cluster_end = cluster_size - offset_in_cluster;
                    let remaining = chunk_size - done;
                    let span = if remaining < to_cluster_end {
                        remaining
                    } else {
                        to_cluster_end
                    };
                    let dst = buf.add(done as usize);

                    match state.block_lookup(call_table, cur_virtual, sector_size, cap, bytes_read)
                    {
                        Some(parallels::ParallelsBlockLookup::Unallocated) => {
                            // BAT value 0 or beyond BAT coverage: zeros.
                            core::ptr::write_bytes(dst, 0, span as usize);
                        }
                        Some(parallels::ParallelsBlockLookup::Allocated { host_byte_offset }) => {
                            // qemu never validates parallels file length: any
                            // portion of an allocated read at or past the device
                            // capacity zero-fills rather than erroring,
                            // including the straddle case (cluster starts
                            // in-file, data truncated mid-read). `cap` is in
                            // sectors.
                            if host_byte_offset >= cap_bytes {
                                core::ptr::write_bytes(dst, 0, span as usize);
                            } else {
                                let avail = cap_bytes - host_byte_offset;
                                let read_len = if span < avail { span } else { avail };
                                // Zero the past-capacity tail first so a
                                // straddling read leaves only the in-file
                                // prefix populated.
                                if read_len < span {
                                    core::ptr::write_bytes(
                                        dst.add(read_len as usize),
                                        0,
                                        (span - read_len) as usize,
                                    );
                                }
                                // Parallels data offsets are 512-aligned (BAT
                                // values scale by 512) but not necessarily
                                // aligned to the guest's virtio sector, so the
                                // unaligned path is reachable just as for VDI.
                                let intra_sector = (host_byte_offset % sector_size as u64) as usize;
                                let ok = if intra_sector == 0 {
                                    read_cluster_sectors(
                                        call_table,
                                        dev_idx as u32,
                                        host_byte_offset,
                                        dst,
                                        read_len,
                                        sector_size,
                                        bytes_read,
                                    )
                                } else {
                                    read_offset_sectors(
                                        call_table,
                                        dev_idx as u32,
                                        host_byte_offset,
                                        dst,
                                        read_len,
                                        sector_size,
                                        compressed_buf,
                                        bytes_read,
                                    )
                                };
                                if !ok {
                                    return false;
                                }
                            }
                        }
                        None => return false,
                    }

                    done += span;
                }
                return true;
            }
            #[cfg(feature = "qcow1-input")]
            ImageFormat::Qcow1 => {
                // QCOW1 combines three precedents:
                //   * a PER-CLUSTER WALK (like the Parallels arm): qcow1
                //     clusters go down to 512 bytes, far smaller than a chunk,
                //     and adjacent clusters are non-contiguous on the host, so
                //     the chunk is resolved one header-derived cluster at a
                //     time (never from ChainDeviceInfo.cluster_size).
                //   * BACKING FALL-THROUGH (like the Qcow2 arm): an
                //     unallocated qcow1 cluster must descend to the next chain
                //     device, NOT zero-fill. The Qcow2 arm signals a
                //     whole-chunk hole with `continue` (retry the same span on
                //     the next device) and a sub-span hole (mixed
                //     subclusters) by RECURSING into
                //     `read_chain_virtual_cluster` at `chain_start +
                //     dev_offset + 1` for just that sub-span, zero-filling only
                //     at the bottom of the chain. Because this walk resolves
                //     one cluster at a time inside a single chunk — where
                //     allocated and unallocated clusters can be interleaved —
                //     we mirror the Qcow2 sub-span mechanism: each unallocated
                //     cluster recurses into the remaining lower chain for its
                //     own span while allocated/compressed clusters are served
                //     from this device. A `continue` would wrongly re-resolve
                //     the whole chunk (including already-filled allocated
                //     clusters) on the next device, so it is not used here.
                //   * CAPACITY-CLAMPED ZERO-FILL (like the Vdi/Parallels arms)
                //     for allocated-but-past-EOF and straddling reads (qemu
                //     never validates qcow1 file length and zero-fills every
                //     truncation shape on every version).
                let cluster_size = match &chain_states.qcow1_states[dev_idx] {
                    Some(s) => s.cluster_size,
                    None => return false,
                };
                let cap_bytes = cap.saturating_mul(sector_size as u64);
                let mut done = 0u64;
                while done < chunk_size {
                    let cur_virtual = virtual_offset + done;
                    let offset_in_cluster = cur_virtual % cluster_size;
                    let to_cluster_end = cluster_size - offset_in_cluster;
                    let remaining = chunk_size - done;
                    let span = if remaining < to_cluster_end {
                        remaining
                    } else {
                        to_cluster_end
                    };
                    let dst = buf.add(done as usize);

                    // Look up this cluster with a short-lived borrow so the
                    // Unallocated arm below can re-borrow `chain_states` for
                    // the backing recursion (block_lookup returns a Copy enum,
                    // ending the borrow before the match body runs).
                    let lookup = match &mut chain_states.qcow1_states[dev_idx] {
                        Some(s) => {
                            s.block_lookup(call_table, cur_virtual, sector_size, cap, bytes_read)
                        }
                        None => return false,
                    };

                    match lookup {
                        Some(qcow1::Qcow1BlockLookup::Unallocated) => {
                            // Defer this sub-span to the next device in the
                            // chain; zeros only if this is the bottom device.
                            let lower = chain_len - dev_offset - 1;
                            if lower > 0 {
                                if !read_chain_virtual_cluster(
                                    call_table,
                                    chain_start + dev_offset + 1,
                                    lower,
                                    cur_virtual,
                                    dst,
                                    span,
                                    sector_size,
                                    chain_config,
                                    chain_states,
                                    compressed_buf,
                                    staging_buf,
                                    staging_cluster_offset,
                                    aes_key,
                                    luks_key,
                                    luks_sector_size,
                                    bytes_read,
                                ) {
                                    return false;
                                }
                            } else {
                                core::ptr::write_bytes(dst, 0, span as usize);
                            }
                        }
                        Some(qcow1::Qcow1BlockLookup::Allocated(host_byte_offset)) => {
                            // Uncompressed L2 entries are absolute host byte
                            // offsets. qemu never validates file length: a read
                            // at or past capacity zero-fills, and a straddling
                            // read returns the in-file prefix then zero-fills
                            // the truncated tail. `cap` is in sectors.
                            if host_byte_offset >= cap_bytes {
                                core::ptr::write_bytes(dst, 0, span as usize);
                            } else {
                                let avail = cap_bytes - host_byte_offset;
                                let read_len = if span < avail { span } else { avail };
                                if read_len < span {
                                    core::ptr::write_bytes(
                                        dst.add(read_len as usize),
                                        0,
                                        (span - read_len) as usize,
                                    );
                                }
                                // qcow1 cluster offsets are not necessarily
                                // aligned to the guest's virtio sector, so the
                                // unaligned path is reachable just as for VDI.
                                let intra_sector = (host_byte_offset % sector_size as u64) as usize;
                                let ok = if intra_sector == 0 {
                                    read_cluster_sectors(
                                        call_table,
                                        dev_idx as u32,
                                        host_byte_offset,
                                        dst,
                                        read_len,
                                        sector_size,
                                        bytes_read,
                                    )
                                } else {
                                    read_offset_sectors(
                                        call_table,
                                        dev_idx as u32,
                                        host_byte_offset,
                                        dst,
                                        read_len,
                                        sector_size,
                                        compressed_buf,
                                        bytes_read,
                                    )
                                };
                                if !ok {
                                    return false;
                                }
                            }
                        }
                        Some(qcow1::Qcow1BlockLookup::Compressed { host_offset, csize }) => {
                            // Read `csize` bytes of raw-DEFLATE data from the
                            // possibly-unaligned host offset into compressed_buf
                            // (COMPRESSED_BUF_SIZE >> qcow1's 64 KiB max
                            // cluster), zero-filling any tail past capacity like
                            // qemu (it reads what's there and inflates the rest
                            // from zeroes). read_cluster_sectors' byte-accurate
                            // path handles the unaligned start.
                            if host_offset >= cap_bytes {
                                core::ptr::write_bytes(compressed_buf, 0, csize);
                            } else {
                                let avail = cap_bytes - host_offset;
                                let read_len = if (csize as u64) < avail {
                                    csize as u64
                                } else {
                                    avail
                                };
                                if (read_len as usize) < csize {
                                    core::ptr::write_bytes(
                                        compressed_buf.add(read_len as usize),
                                        0,
                                        csize - read_len as usize,
                                    );
                                }
                                if read_len > 0
                                    && !read_cluster_sectors(
                                        call_table,
                                        dev_idx as u32,
                                        host_offset,
                                        compressed_buf,
                                        read_len,
                                        sector_size,
                                        bytes_read,
                                    )
                                {
                                    return false;
                                }
                            }

                            // Inflate exactly cluster_size bytes into
                            // staging_buf (MAX_CLUSTER_SIZE), then copy the
                            // requested span. qcow1 clusters are RAW DEFLATE:
                            // miniz WITHOUT TINFL_FLAG_PARSE_ZLIB_HEADER (no
                            // qcow2 zlib-first two-try). We clobber staging_buf,
                            // so invalidate the qcow2/vmdk large-cluster staging
                            // cache to keep a later backing read honest.
                            let comp_slice =
                                core::slice::from_raw_parts(compressed_buf as *const u8, csize);
                            let out_slice =
                                core::slice::from_raw_parts_mut(staging_buf, cluster_size as usize);
                            use miniz_oxide::inflate::core::inflate_flags;
                            use miniz_oxide::inflate::TINFLStatus;
                            let mut decomp = miniz_oxide::inflate::core::DecompressorOxide::new();
                            let (status, _in_consumed, out_produced) =
                                miniz_oxide::inflate::core::decompress(
                                    &mut decomp,
                                    comp_slice,
                                    out_slice,
                                    0,
                                    inflate_flags::TINFL_FLAG_USING_NON_WRAPPING_OUTPUT_BUF,
                                );
                            *staging_cluster_offset = u64::MAX;
                            if status != TINFLStatus::Done || out_produced != cluster_size as usize
                            {
                                return false;
                            }
                            core::ptr::copy_nonoverlapping(
                                staging_buf.add(offset_in_cluster as usize),
                                dst,
                                span as usize,
                            );
                        }
                        None => return false,
                    }

                    done += span;
                }
                return true;
            }
            #[cfg(feature = "dmg-input")]
            ImageFormat::Dmg => {
                // ================= EIO PARITY (READ THIS) =================
                // This arm INVERTS the other read-only arms' zero-fill
                // posture. Unlike the VDI / Parallels / VHD / qcow1 arms,
                // DMG reads ERROR where those formats zero-fill. qemu's
                // block/dmg.c short-preads a truncated data fork and
                // treats a gap (a sector covered by no chunk: a hole
                // between chunks, a dropped unsupported-codec chunk, or
                // the koly-SectorCount tail beyond mish coverage) as a
                // hard I/O error — convert exits non-zero. We mirror that
                // exactly: any span whose bytes the device cannot supply,
                // and any Gap, returns `false` here — NEVER a zero-fill.
                // Only genuine zero/ignore chunks write zeros. DMG has no
                // backing file, so there is no chain descent from this
                // arm.
                let state = match &chain_states.dmg_states[dev_idx] {
                    Some(s) => s,
                    None => return false,
                };
                let cap_bytes = cap.saturating_mul(sector_size as u64);
                let mut done = 0u64;
                while done < chunk_size {
                    let cur_virtual = virtual_offset + done;
                    // DMG virtual sectors are always 512 bytes; the koly
                    // SectorCount and every chunk boundary are in those
                    // units. `intra` is a sub-512 remainder (virtually
                    // always 0, since chunk reads are >= sector_size).
                    let cur_sector = cur_virtual / dmg::SECTOR_BYTES;
                    let intra = cur_virtual % dmg::SECTOR_BYTES;
                    let dst = buf.add(done as usize);
                    let remaining = chunk_size - done;

                    match state.chunk_lookup(cur_sector) {
                        dmg::DmgLookup::Zero { span_sectors } => {
                            let span_bytes = span_sectors
                                .saturating_mul(dmg::SECTOR_BYTES)
                                .saturating_sub(intra);
                            let span = if remaining < span_bytes {
                                remaining
                            } else {
                                span_bytes
                            };
                            core::ptr::write_bytes(dst, 0, span as usize);
                            done += span;
                        }
                        dmg::DmgLookup::Raw {
                            host_offset,
                            span_sectors,
                        } => {
                            let span_bytes = span_sectors
                                .saturating_mul(dmg::SECTOR_BYTES)
                                .saturating_sub(intra);
                            let span = if remaining < span_bytes {
                                remaining
                            } else {
                                span_bytes
                            };
                            // `host_offset` is already advanced to
                            // cur_sector's start; add the sub-512 remainder
                            // for a (rare) unaligned start.
                            let read_at = host_offset.saturating_add(intra);
                            // EIO PARITY: any needed byte at/past capacity
                            // fails the read (qemu short-pread -> EIO). NOT
                            // a zero-fill.
                            let end = read_at.saturating_add(span);
                            if read_at >= cap_bytes || end > cap_bytes {
                                return false;
                            }
                            let intra_sector = (read_at % sector_size as u64) as usize;
                            let ok = if intra_sector == 0 {
                                read_cluster_sectors(
                                    call_table,
                                    dev_idx as u32,
                                    read_at,
                                    dst,
                                    span,
                                    sector_size,
                                    bytes_read,
                                )
                            } else {
                                read_offset_sectors(
                                    call_table,
                                    dev_idx as u32,
                                    read_at,
                                    dst,
                                    span,
                                    sector_size,
                                    compressed_buf,
                                    bytes_read,
                                )
                            };
                            if !ok {
                                return false;
                            }
                            done += span;
                        }
                        dmg::DmgLookup::Zlib {
                            host_offset,
                            comp_len,
                            chunk_first_sector,
                            chunk_sector_count,
                        } => {
                            // Staging cache key: the chunk's host comp
                            // offset, TAGGED with bit 63. The qcow2/vmdk
                            // arms key `staging_cluster_offset` by a
                            // *virtual* cluster/grain base, which is always
                            // < 2^63 (bit 63 clear); file offsets are also
                            // < 2^63, so OR-ing bit 63 yields a key that can
                            // never alias a qcow2/vmdk key. This makes a
                            // DMG-backing-under-qcow2 chain share the one
                            // staging buffer safely, and lets consecutive
                            // read calls landing in the same (large) DMG
                            // chunk skip re-inflation — qemu caches exactly
                            // one decompressed chunk the same way.
                            let cache_key = host_offset | (1u64 << 63);
                            if *staging_cluster_offset != cache_key {
                                let uncompressed = match chunk_sector_count
                                    .checked_mul(dmg::SECTOR_BYTES)
                                    .filter(|&n| n as usize <= MAX_CLUSTER_SIZE)
                                {
                                    Some(n) => n,
                                    None => return false,
                                };
                                // EIO PARITY: the whole compressed chunk
                                // must lie in-file. A truncated data fork
                                // fails — we do NOT inflate from fabricated
                                // zero bytes (the qcow1 arm's posture).
                                let comp_end = host_offset.saturating_add(comp_len);
                                if comp_len as usize > COMPRESSED_BUF_SIZE
                                    || host_offset >= cap_bytes
                                    || comp_end > cap_bytes
                                {
                                    return false;
                                }
                                // Byte-accurate read of comp_len bytes (the
                                // comp offset may be unaligned) into
                                // compressed_buf.
                                if comp_len > 0
                                    && !read_cluster_sectors(
                                        call_table,
                                        dev_idx as u32,
                                        host_offset,
                                        compressed_buf,
                                        comp_len,
                                        sector_size,
                                        bytes_read,
                                    )
                                {
                                    return false;
                                }
                                // Inflate ZLIB-WRAPPED: UDZO chunks carry
                                // the 0x78 zlib header, so we use the
                                // qcow2-style first-try flags
                                // (TINFL_FLAG_PARSE_ZLIB_HEADER), NOT
                                // qcow1's raw-DEFLATE-only call. Require
                                // Done status AND an exactly-sized output.
                                let comp_slice = core::slice::from_raw_parts(
                                    compressed_buf as *const u8,
                                    comp_len as usize,
                                );
                                let out_slice = core::slice::from_raw_parts_mut(
                                    staging_buf,
                                    uncompressed as usize,
                                );
                                use miniz_oxide::inflate::core::inflate_flags;
                                use miniz_oxide::inflate::TINFLStatus;
                                let mut decomp =
                                    miniz_oxide::inflate::core::DecompressorOxide::new();
                                let (status, _in_consumed, out_produced) =
                                    miniz_oxide::inflate::core::decompress(
                                        &mut decomp,
                                        comp_slice,
                                        out_slice,
                                        0,
                                        inflate_flags::TINFL_FLAG_PARSE_ZLIB_HEADER
                                            | inflate_flags::TINFL_FLAG_USING_NON_WRAPPING_OUTPUT_BUF,
                                    );
                                if status != TINFLStatus::Done
                                    || out_produced != uncompressed as usize
                                {
                                    // staging_buf is now clobbered; drop the
                                    // stale cache marker.
                                    *staging_cluster_offset = u64::MAX;
                                    return false;
                                }
                                *staging_cluster_offset = cache_key;
                            }
                            // Serve from the offset within the cached
                            // inflated chunk.
                            let chunk_base_bytes =
                                chunk_first_sector.saturating_mul(dmg::SECTOR_BYTES);
                            let within = cur_virtual.saturating_sub(chunk_base_bytes);
                            let chunk_bytes = chunk_sector_count.saturating_mul(dmg::SECTOR_BYTES);
                            let span_bytes = chunk_bytes.saturating_sub(within);
                            let span = if remaining < span_bytes {
                                remaining
                            } else {
                                span_bytes
                            };
                            core::ptr::copy_nonoverlapping(
                                staging_buf.add(within as usize),
                                dst,
                                span as usize,
                            );
                            done += span;
                        }
                        dmg::DmgLookup::Gap { span_sectors } => {
                            // EIO PARITY: a hole between chunks, a dropped
                            // (unsupported-codec) chunk, or the
                            // koly-SectorCount tail is a hard I/O error in
                            // qemu — NOT a zero-fill.
                            let _ = span_sectors;
                            return false;
                        }
                    }
                }
                return true;
            }
            ImageFormat::VmdkDescriptor => {
                // A VMDK descriptor holds no content of its own. Its
                // content is its extents, which the host attaches with
                // it as this one device and describes in the config's
                // extent table. The read is a call rather than more of
                // this arm so that what it needs stays out of this
                // function's frame, which every device in a chain can
                // hold twice over.
                let chain_left = match chain_len.checked_sub(dev_offset) {
                    Some(left) => left,
                    None => return false,
                };
                return read_vmdk_descriptor_chunk(
                    call_table,
                    dev_idx,
                    chain_left,
                    virtual_offset,
                    buf,
                    chunk_size,
                    sector_size,
                    cap,
                    chain_config,
                    chain_states,
                    compressed_buf,
                    staging_buf,
                    staging_cluster_offset,
                    aes_key,
                    luks_key,
                    luks_sector_size,
                    bytes_read,
                );
            }
            _ => {
                return read_raw_sectors(
                    call_table,
                    dev_idx as u32,
                    virtual_offset,
                    buf,
                    chunk_size,
                    sector_size,
                    cap,
                    bytes_read,
                );
            }
        }
    }
    // All devices in chain had unallocated: fill with zeros
    core::ptr::write_bytes(buf, 0, chunk_size as usize);
    true
}

/// Read an arbitrary virtual byte range, filling the FULL `len` bytes.
///
/// [`read_chain_virtual_cluster`] splits a chunk that crosses a qcow2
/// cluster or VMDK grain boundary itself, at every depth of the chain.
/// This wrapper predates that and still bounds each call to one top
/// device cluster, which keeps each call's span within the sizes the
/// reader's scratch buffers were chosen for, so the VMDK/VHD/VHDX
/// writers can request a whole grain or block and get every byte.
///
/// # Safety
///
/// `len` may be any size; it is filled exactly. `buf` must point to at
/// least `len` writable bytes. All other arguments match
/// [`read_chain_virtual_cluster`]; see its `# Safety` notes for the
/// `compressed_buf`/`staging_buf` sizing and `call_table` validity
/// requirements.
#[allow(clippy::too_many_arguments)]
pub unsafe fn read_chain_virtual_range(
    call_table: &CallTable,
    chain_start: usize,
    chain_len: usize,
    virtual_offset: u64,
    buf: *mut u8,
    len: u64,
    sector_size: usize,
    chain_config: &ChainConfig,
    chain_states: &mut ChainStates,
    compressed_buf: *mut u8,
    staging_buf: *mut u8,
    staging_cluster_offset: &mut u64,
    aes_key: Option<&[u8; 16]>,
    luks_key: Option<&[u8]>,
    luks_sector_size: u64,
    bytes_read: &mut u64,
) -> bool {
    // Per-call read granularity: the top device's cluster size bounds how
    // much read_chain_virtual_cluster fills in one call. Raw inputs report
    // cluster_size 0 and read the full span in one go, so fall back to
    // `len` in that case (a single iteration).
    let input_cluster_size = {
        let top = &chain_config.devices[chain_start];
        if top.cluster_size > 0 {
            top.cluster_size as u64
        } else {
            len
        }
    };
    let step = core::cmp::min(input_cluster_size, len).max(1);

    let mut filled: u64 = 0;
    while filled < len {
        // read_chain_virtual_cluster reads from `intra = vo % cluster` up to
        // `min(piece, cluster)` bytes, so a piece must never straddle a
        // cluster boundary or the tail of the cluster would be skipped. Cap
        // each piece at the remainder of the current input cluster.
        let abs = virtual_offset + filled;
        let to_cluster_end = input_cluster_size - (abs % input_cluster_size);
        let piece = core::cmp::min(core::cmp::min(step, len - filled), to_cluster_end);
        if !read_chain_virtual_cluster(
            call_table,
            chain_start,
            chain_len,
            virtual_offset + filled,
            buf.add(filled as usize),
            piece,
            sector_size,
            chain_config,
            chain_states,
            compressed_buf,
            staging_buf,
            staging_cluster_offset,
            aes_key,
            luks_key,
            luks_sector_size,
            bytes_read,
        ) {
            return false;
        }
        filled += piece;
    }
    true
}

// ============================================================================
// ChainStates: unified state container for multi-format chain reading
// ============================================================================

/// Bundled state for all format-specific chain readers.
///
/// Holds per-device state arrays for each supported input format.
/// VMDK and VHD state is feature-gated to avoid binary bloat when
/// not needed. Each device in a chain uses at most one format's
/// state slot.
#[derive(Default)]
pub struct ChainStates {
    pub qcow2_states: [Option<Qcow2State>; MAX_CHAIN_DEVICES],
    /// A sparse VMDK device's state. For a VMDK descriptor device, the
    /// state of whichever of its sparse extents was last read from:
    /// the extents share the device's one slot, and the reader re-reads
    /// it as reads move between them.
    #[cfg(feature = "vmdk-input")]
    pub vmdk_states: [Option<VmdkState>; MAX_CHAIN_DEVICES],
    #[cfg(feature = "vhd-input")]
    pub vhd_states: [Option<VhdState>; MAX_CHAIN_DEVICES],
    #[cfg(feature = "vhdx-input")]
    pub vhdx_states: [Option<VhdxState>; MAX_CHAIN_DEVICES],
    #[cfg(feature = "vdi-input")]
    pub vdi_states: [Option<vdi::VdiState>; MAX_CHAIN_DEVICES],
    #[cfg(feature = "parallels-input")]
    pub parallels_states: [Option<parallels::ParallelsState>; MAX_CHAIN_DEVICES],
    #[cfg(feature = "qcow1-input")]
    pub qcow1_states: [Option<qcow1::Qcow1State>; MAX_CHAIN_DEVICES],
    #[cfg(feature = "dmg-input")]
    pub dmg_states: [Option<dmg::DmgState>; MAX_CHAIN_DEVICES],
}

/// Raise the differencing-image read refusal on the call table's
/// `send_error` channel.
///
/// `init_chain_states` returns a bare `bool`, so it cannot say *why* a
/// device failed to initialise. Rather than change its signature and
/// all five callers, the refusal is raised from inside the function on
/// the channel the host already watches: the host's `SerialDecoder`
/// captures an `error` message whose operation is
/// `DifferencingRefusal::OPERATION` and renders it in place of the
/// operation's generic failure text.
///
/// `status` is one of `DifferencingRefusal::STATUS_VHD` /
/// `STATUS_VHDX`.
///
/// # Safety
///
/// `call_table` must be a valid initialised [`CallTable`].
// The call table's string arguments are `*const u8`, so a NUL-terminated
// byte string is the exact type they take. A `c"..."` literal yields
// `*const c_char` and would need an `as *const u8` cast at every call
// site, which is why every guest operation passes `b"...\0".as_ptr()`.
#[allow(clippy::manual_c_str_literals)]
#[cfg(any(feature = "vhd-input", feature = "vhdx-input"))]
unsafe fn send_differencing_refusal(call_table: &CallTable, status: u32) {
    (call_table.send_error)(
        shared::DifferencingRefusal::OPERATION_C.as_ptr(),
        b"input\0".as_ptr(),
        0,
        status,
    );
}

/// Raise the invalid-L2-entry read refusal on the call table's
/// `send_error` channel.
///
/// `read_chain_virtual_cluster` returns a bare `bool` to convert, dd,
/// compare, bench and rebase, none of which has a result code for "the
/// image is corrupt", so the reason is raised from inside the reader on
/// the channel the host already watches, as `send_differencing_refusal`
/// does. `virtual_offset`, the virtual offset of the cluster whose entry
/// is refused, travels in the `sector` argument as a byte offset and
/// `dev_idx` in `status`; see [`shared::InvalidL2EntryRefusal`].
///
/// # Safety
///
/// `call_table` must be a valid initialised [`CallTable`].
// Same reason as `send_differencing_refusal` above: the call table's
// string arguments are `*const u8`.
#[allow(clippy::manual_c_str_literals)]
unsafe fn send_invalid_l2_entry_refusal(call_table: &CallTable, dev_idx: u32, virtual_offset: u64) {
    (call_table.send_error)(
        shared::InvalidL2EntryRefusal::OPERATION_C.as_ptr(),
        b"input\0".as_ptr(),
        virtual_offset,
        dev_idx,
    );
}

/// Report that a read or metadata walk refused a data-file image's L2
/// entry under one of qemu's data-file rules (#803), on the
/// `send_error` channel, as [`send_invalid_l2_entry_refusal`] does for an
/// invalid entry. `guest_cluster_offset` travels in the `sector`
/// argument as a byte offset and the rule's status code in `status`;
/// see [`shared::DataFileEntryRefusal`].
///
/// # Safety
///
/// `call_table` must be a valid initialised [`CallTable`].
#[allow(clippy::manual_c_str_literals)]
unsafe fn send_data_file_entry_refusal(
    call_table: &CallTable,
    guest_cluster_offset: u64,
    violation: DataFileEntryViolation,
) {
    (call_table.send_error)(
        shared::DataFileEntryRefusal::OPERATION_C.as_ptr(),
        b"input\0".as_ptr(),
        guest_cluster_offset,
        violation.status(),
    );
}

/// Report that a read or metadata walk refused an L2 entry under one of
/// qemu's two host-offset corruption rules (#812), on the `send_error`
/// channel, as [`send_data_file_entry_refusal`] does for the data-file
/// rules. `guest_cluster_offset` travels in the `sector` argument as a
/// byte offset and the rule's status code in `status`; see
/// [`shared::MalformedL2EntryRefusal`].
///
/// # Safety
///
/// `call_table` must be a valid initialised [`CallTable`].
#[allow(clippy::manual_c_str_literals)]
unsafe fn send_malformed_l2_entry_refusal(
    call_table: &CallTable,
    guest_cluster_offset: u64,
    violation: MalformedEntryViolation,
) {
    (call_table.send_error)(
        shared::MalformedL2EntryRefusal::OPERATION_C.as_ptr(),
        b"input\0".as_ptr(),
        guest_cluster_offset,
        violation.status(),
    );
}

/// Raise the named refusal a metadata walk or the chain reader found.
///
/// # Safety
///
/// `call_table` must be a valid initialised [`CallTable`].
unsafe fn send_refused_l2_entry(call_table: &CallTable, dev_idx: u32, refused: RefusedL2Entry) {
    match refused {
        RefusedL2Entry::Invalid { virtual_offset } => {
            send_invalid_l2_entry_refusal(call_table, dev_idx, virtual_offset)
        }
        RefusedL2Entry::DataFile {
            virtual_offset,
            violation,
        } => send_data_file_entry_refusal(call_table, virtual_offset, violation),
        RefusedL2Entry::Malformed {
            virtual_offset,
            violation,
        } => send_malformed_l2_entry_refusal(call_table, virtual_offset, violation),
    }
}

/// Initialize format-specific state for all devices in a chain.
///
/// Initializes QCOW2 state for QCOW2 devices, and (when the
/// respective features are enabled) VMDK state for VMDK4 devices
/// and VHD state for VHD devices. Each device reuses the same
/// per-device cache memory region (2 × MAX_SECTOR_SIZE), since a
/// device is never more than one format.
///
/// Returns `true` on success, `false` if any device fails to
/// initialize.
///
/// # Safety
///
/// Caller must ensure `call_table` is a valid initialized `CallTable`,
/// `chain_config` describes the attached devices, `device_count` does not
/// exceed `MAX_CHAIN_DEVICES`, and the memory regions at
/// `dynamic_bufs_start` are large enough for every device's caches.
// Same reason as `send_differencing_refusal` above: `debug_print` takes a
// `*const u8`.
#[allow(clippy::manual_c_str_literals)]
pub unsafe fn init_chain_states(
    call_table: &CallTable,
    chain_config: &ChainConfig,
    chain_states: &mut ChainStates,
    device_count: usize,
    sector_size: usize,
    dynamic_bufs_start: usize,
    dmg_scratch_base: usize,
    dmg_scratch_len: usize,
    bytes_read: &mut u64,
) -> bool {
    // The DMG chunk table needs a persistent, per-device home in guest
    // scratch (unlike every other format, whose per-device state is a
    // fixed-size cache that fits in the shared L1/L2 cache slots). The
    // caller hands us a `[dmg_scratch_base, +dmg_scratch_len)` region it
    // has reserved; we carve one `DMG_REQUIRED_SCRATCH`-sized slot per DMG
    // device out of it, contiguously. Only the first `DMG_TABLE_REGION`
    // bytes of each slot must survive `DmgState::init`; the 2 MiB staging
    // suffix is transient (see the crate's scratch-layout docs and the
    // per-consumer memory maps). A chain can legitimately hold more than
    // one DMG (e.g. `compare` reads two independent chains, each possibly
    // a DMG), so we allocate slots sequentially and refuse cleanly if the
    // reserved region cannot hold another.
    #[cfg(not(feature = "dmg-input"))]
    let _ = (dmg_scratch_base, dmg_scratch_len);
    #[cfg(feature = "dmg-input")]
    let mut dmg_slot: usize = 0;
    // The segmentation is the only thing in the config that says
    // which devices form a chain. `device_count` bounds a flat array
    // that an operation reading two images packs both chains into, so
    // a device's parent is the next slot in its own segment and not
    // simply the next slot. Refuse a config whose segments do not
    // tile `[0, device_count)` exactly: there is no legal encoding
    // meaning "the host did not say", so an unstated segmentation is
    // detectable here instead of being guessed at by every device
    // arm below.
    //
    // This is a plain failure rather than one of the typed
    // differencing refusal codes. Those say something about the
    // user's image; this says the host and the guest disagree about
    // the config, which is ours to fix.
    if !chain_config.segmentation_covers(device_count) {
        (call_table.debug_print)(
            b"init_chain_states: chain config segments do not cover the devices\n\0".as_ptr(),
        );
        return false;
    }
    // The chain reader steps over every device marked as an external
    // data device, and reaches one only through its owner's
    // `data_device_idx`. Both only work if the marks are where the host
    // puts data devices: a mark anywhere else drops a layer from the
    // walk, and a `data_device_idx` naming an unmarked device reads a
    // layer as an owner's data file or extent. Check the layout here,
    // once, so the reader can trust it (#792).
    //
    // A plain failure, for the same reason as the segmentation check
    // above: the host writes both fields, so a config that breaks the
    // rule is instar disagreeing with itself, not a property of the
    // user's image.
    if !chain_config.data_devices_are_owned(device_count) {
        (call_table.debug_print)(
            b"init_chain_states: chain config data devices are not where the host puts them\n\0"
                .as_ptr(),
        );
        return false;
    }
    // A VMDK descriptor is attached as one device with all its extents,
    // and the reader finds each extent's file, span and kind in the
    // config's extent table. A table that leaves a descriptor without
    // extents, shares entries between devices, or lists files that
    // overlap reads the wrong bytes without any read failing, so it is
    // checked here, once, with the other two layout rules.
    //
    // A plain failure for the same reason as those: the host writes
    // the table, so one that breaks the rule is instar disagreeing with
    // itself and says nothing about the user's image.
    if !chain_config.extents_are_sound(device_count) {
        (call_table.debug_print)(
            b"init_chain_states: chain config extent table is not what the host lays out\n\0"
                .as_ptr(),
        );
        return false;
    }
    for dev_idx in 0..device_count {
        let dev_info = &chain_config.devices[dev_idx];
        let format = dev_info.detected_format();
        let cap = (call_table.get_input_capacity)(dev_idx as u32);

        match format {
            ImageFormat::Qcow2 => {
                chain_states.qcow2_states[dev_idx] = Qcow2State::init(
                    call_table,
                    dev_idx as u32,
                    sector_size,
                    cap,
                    l1_cache_addr(dynamic_bufs_start, dev_idx),
                    l2_cache_addr(dynamic_bufs_start, dev_idx),
                    bytes_read,
                );
                if chain_states.qcow2_states[dev_idx].is_none() {
                    return false;
                }
            }
            #[cfg(feature = "vmdk-input")]
            ImageFormat::Vmdk4 => {
                // Reuse the same cache slots: L1→GD, L2→GT
                chain_states.vmdk_states[dev_idx] = VmdkState::init(
                    call_table,
                    dev_idx as u32,
                    sector_size,
                    cap,
                    dev_info.actual_size,
                    l1_cache_addr(dynamic_bufs_start, dev_idx),
                    l2_cache_addr(dynamic_bufs_start, dev_idx),
                    bytes_read,
                );
                if chain_states.vmdk_states[dev_idx].is_none() {
                    return false;
                }
            }
            ImageFormat::VmdkDescriptor => {
                // A flat extent needs no state. A sparse one is a
                // sparse image of its own, and the descriptor's device
                // has state and cache slots for one of them at a time,
                // which the reader re-reads as reads move between
                // extents. The first sparse extent's is read here: it
                // is the one a read from the start of the image wants,
                // a broken one is refused at init as a broken
                // single-file sparse image is, and it is where the
                // reader finds the device's cache slots (L1→GD, L2→GT)
                // from then on.
                let first_sparse = chain_config
                    .device_extents(dev_idx)
                    .iter()
                    .find(|extent| extent.kind == ChainExtent::KIND_SPARSE);
                if let Some(extent) = first_sparse {
                    #[cfg(feature = "vmdk-input")]
                    {
                        chain_states.vmdk_states[dev_idx] = open_vmdk_extent(
                            call_table,
                            dev_idx as u32,
                            extent,
                            l1_cache_addr(dynamic_bufs_start, dev_idx),
                            l2_cache_addr(dynamic_bufs_start, dev_idx),
                            sector_size,
                            cap,
                            bytes_read,
                        );
                        if chain_states.vmdk_states[dev_idx].is_none() {
                            return false;
                        }
                    }
                    // An operation built without sparse VMDK input
                    // cannot read the extent at all. Said here rather
                    // than left to the first read to fail without a
                    // reason.
                    #[cfg(not(feature = "vmdk-input"))]
                    {
                        let _ = extent;
                        (call_table.debug_print)(
                            b"init_chain_states: sparse VMDK extent refused (not readable by this operation)\n\0"
                                .as_ptr(),
                        );
                        return false;
                    }
                }
            }
            #[cfg(feature = "vhd-input")]
            ImageFormat::Vhd => {
                // Reuse the same cache slots: L1→BAT, L2→data
                chain_states.vhd_states[dev_idx] = VhdState::init(
                    call_table,
                    dev_idx as u32,
                    sector_size,
                    cap,
                    l1_cache_addr(dynamic_bufs_start, dev_idx),
                    l2_cache_addr(dynamic_bufs_start, dev_idx),
                    bytes_read,
                );
                let Some(state) = chain_states.vhd_states[dev_idx].as_ref() else {
                    return false;
                };
                // A differencing child's content is split between it
                // and its parent, and the chain reader composes the
                // two: it consults each block's sector bitmap and
                // descends for the runs of sectors the bitmap leaves
                // to the parent. That needs a device behind the child
                // *in its own chain*, and the config's segmentation is
                // what says whether there is one -- `segment_of` gives
                // this device's chain and `devices_behind` counts what
                // follows it there, asked with the chain-relative
                // offset the reader itself uses so the two cannot
                // answer differently. `device_count` cannot answer it:
                // it bounds a flat array an operation reading two
                // images packs both chains into, so the slot after a
                // child can be an unrelated image, and composing
                // against that is a wrong read reported as success
                // (issue #614).
                //
                // With nothing behind it in its own chain the child is
                // still refused, which is the narrower refusal this
                // check now is. Every sector its bitmap assigns to the
                // parent would have to come from somewhere, and
                // serving the child's own zeros for them is wrong data
                // the caller reports success on (issue #547).
                //
                // The check cannot live in `VhdState::init`, which
                // deliberately accepts `DISK_TYPE_DIFFERENCING`: map
                // reads `disk_type` back off the state, and the chain
                // reader needs the state to consult a block's sector
                // bitmap.
                if state.disk_type == vhd::DISK_TYPE_DIFFERENCING
                    && !parent_in_chain(chain_config, dev_idx)
                {
                    (call_table.debug_print)(
                        b"init_chain_states: differencing VHD source refused (no parent in chain)\n\0"
                            .as_ptr(),
                    );
                    send_differencing_refusal(call_table, shared::DifferencingRefusal::STATUS_VHD);
                    return false;
                }
            }
            #[cfg(feature = "vhdx-input")]
            ImageFormat::Vhdx => {
                // Reuse the same cache slots: L1→BAT, L2→data
                chain_states.vhdx_states[dev_idx] = VhdxState::init(
                    call_table,
                    dev_idx as u32,
                    sector_size,
                    cap,
                    l1_cache_addr(dynamic_bufs_start, dev_idx),
                    l2_cache_addr(dynamic_bufs_start, dev_idx),
                    bytes_read,
                );
                let Some(state) = chain_states.vhdx_states[dev_idx].as_ref() else {
                    return false;
                };
                // Same policy as the VHD arm above: composed when a
                // device sits behind the child in its own chain,
                // refused when none does. `VhdxState::init` used to
                // refuse a differencing image itself, which made every
                // failure look identical to a corrupt header (issue
                // #548); it now reports `has_parent` and the judgement
                // happens here, where it can say which format and why.
                if state.has_parent && !parent_in_chain(chain_config, dev_idx) {
                    (call_table.debug_print)(
                        b"init_chain_states: differencing VHDX source refused (no parent in chain)\n\0"
                            .as_ptr(),
                    );
                    send_differencing_refusal(call_table, shared::DifferencingRefusal::STATUS_VHDX);
                    return false;
                }
            }
            #[cfg(feature = "vdi-input")]
            ImageFormat::Vdi => {
                // Reuse the same cache slots: L1→block map, L2→data
                chain_states.vdi_states[dev_idx] = vdi::VdiState::init(
                    call_table,
                    dev_idx as u32,
                    sector_size,
                    cap,
                    l1_cache_addr(dynamic_bufs_start, dev_idx),
                    l2_cache_addr(dynamic_bufs_start, dev_idx),
                    bytes_read,
                );
                if chain_states.vdi_states[dev_idx].is_none() {
                    return false;
                }
            }
            #[cfg(feature = "parallels-input")]
            ImageFormat::Parallels => {
                // Reuse the same cache slots: L1→BAT, L2→(unused parity buf)
                chain_states.parallels_states[dev_idx] = parallels::ParallelsState::init(
                    call_table,
                    dev_idx as u32,
                    sector_size,
                    cap,
                    l1_cache_addr(dynamic_bufs_start, dev_idx),
                    l2_cache_addr(dynamic_bufs_start, dev_idx),
                    bytes_read,
                );
                if chain_states.parallels_states[dev_idx].is_none() {
                    return false;
                }
            }
            #[cfg(feature = "qcow1-input")]
            ImageFormat::Qcow1 => {
                // Reuse the same cache slots: L1→L1 table, L2→L2 table. Init
                // failure — a malformed header, a failed header-sector read,
                // or the reader-level encryption refusal (crypt_method != 0) —
                // propagates as `false` exactly like the Vdi/Parallels arms.
                chain_states.qcow1_states[dev_idx] = qcow1::Qcow1State::init(
                    call_table,
                    dev_idx as u32,
                    sector_size,
                    cap,
                    l1_cache_addr(dynamic_bufs_start, dev_idx),
                    l2_cache_addr(dynamic_bufs_start, dev_idx),
                    bytes_read,
                );
                if chain_states.qcow1_states[dev_idx].is_none() {
                    return false;
                }
            }
            #[cfg(feature = "dmg-input")]
            ImageFormat::Dmg => {
                // Carve the next contiguous DMG slot out of the caller's
                // reserved region. `DmgState::init` stages the full
                // DMG_REQUIRED_SCRATCH (~3.25 MiB: 1.25 MiB persistent
                // table + 2 MiB transient plist/decode) at `slot_base`,
                // and retains only the first DMG_TABLE_REGION bytes. Slots
                // are laid out `DMG_TABLE_REGION` apart, so slot N+1's
                // table reuses slot N's transient — safe because init runs
                // sequentially (slot N has returned before slot N+1
                // begins), and every earlier slot's persistent table sits
                // below where the current slot writes.
                let slot_base = dmg_scratch_base + dmg_slot * dmg::DMG_TABLE_REGION;
                if slot_base
                    .checked_add(dmg::DMG_REQUIRED_SCRATCH)
                    .map(|end| end > dmg_scratch_base + dmg_scratch_len)
                    .unwrap_or(true)
                {
                    // More DMG devices than the reserved region can hold.
                    let msg: &[u8] = b"dmg: too many dmg devices for scratch\n\0";
                    (call_table.debug_print)(msg.as_ptr());
                    return false;
                }
                match dmg::DmgState::init(
                    call_table,
                    dev_idx as u32,
                    sector_size,
                    cap,
                    slot_base as *mut u8,
                    dmg::DMG_REQUIRED_SCRATCH,
                    bytes_read,
                ) {
                    Ok(state) => {
                        chain_states.dmg_states[dev_idx] = Some(state);
                        dmg_slot += 1;
                    }
                    Err(refusal) => {
                        // Emit the typed, stable message so malformed
                        // fixtures can pin the exact reason (5c/5d rely on
                        // these strings verbatim).
                        dmg_debug_print_refusal(call_table, refusal);
                        return false;
                    }
                }
            }
            _ => {} // Raw and other formats need no per-device state
        }
    }
    true
}

/// Emit the stable, typed `dmg:`-prefixed refusal string for a
/// [`dmg::DmgRefusal`] via the call table's `debug_print`. These strings
/// are the `expected_error` contract for the malformed DMG fixtures, so
/// they must stay stable. [`dmg::DmgRefusal::UnsupportedCodec`] carries the
/// raw chunk-type code, which is rendered as `0x`-prefixed lowercase hex
/// into a fixed stack buffer.
#[cfg(feature = "dmg-input")]
fn dmg_debug_print_refusal(call_table: &CallTable, refusal: dmg::DmgRefusal) {
    use dmg::DmgRefusal;
    let msg: &[u8] = match refusal {
        DmgRefusal::ScratchTooSmall => b"dmg: scratch region too small\n\0",
        DmgRefusal::TrailerNotFound => b"dmg: koly trailer not found\n\0",
        DmgRefusal::KolyRead => b"dmg: koly trailer read failed\n\0",
        DmgRefusal::KolyFieldOutOfRange => b"dmg: koly field out of range\n\0",
        DmgRefusal::BadDataForkOffset => b"dmg: bad data fork offset\n\0",
        DmgRefusal::BadRsrcForkRegion => b"dmg: bad resource fork region\n\0",
        DmgRefusal::BadXmlRegion => b"dmg: bad xml region\n\0",
        DmgRefusal::NegativeSectorCount => b"dmg: negative sector count\n\0",
        DmgRefusal::NoChunkSource => b"dmg: no chunk source\n\0",
        DmgRefusal::RegionTooLarge => b"dmg: metadata region too large\n\0",
        DmgRefusal::RegionReadFailed => b"dmg: metadata region read failed\n\0",
        DmgRefusal::MalformedXml => b"dmg: malformed xml\n\0",
        DmgRefusal::RsrcForkMalformed => b"dmg: malformed resource fork\n\0",
        DmgRefusal::QemuSectorCountTooLarge => b"dmg: chunk sector count exceeds max (131072)\n\0",
        DmgRefusal::QemuChunkLengthTooLarge => b"dmg: chunk length exceeds max (67108864)\n\0",
        DmgRefusal::ChunkTableTooLarge => b"dmg: chunk table too large\n\0",
        DmgRefusal::StagedSectorCountTooLarge => b"dmg: chunk exceeds staging cap\n\0",
        DmgRefusal::StagedChunkLengthTooLarge => b"dmg: compressed chunk exceeds buffer\n\0",
        DmgRefusal::EmptyChunkTable => b"dmg: empty chunk table\n\0",
        DmgRefusal::UnsortedOrOverlapping => b"dmg: unsorted or overlapping chunk table\n\0",
        DmgRefusal::ArithmeticOverflow => b"dmg: arithmetic overflow\n\0",
        DmgRefusal::UnsupportedCodec(code) => {
            // "dmg: unsupported chunk codec 0x________\n\0"
            let mut buf = *b"dmg: unsupported chunk codec 0x00000000\n\0";
            const HEX: &[u8; 16] = b"0123456789abcdef";
            // The eight hex digits start right after the "0x" (index 31).
            for i in 0..8 {
                let nibble = ((code >> ((7 - i) * 4)) & 0xf) as usize;
                buf[31 + i] = HEX[nibble];
            }
            unsafe { (call_table.debug_print)(buf.as_ptr()) };
            return;
        }
    };
    unsafe { (call_table.debug_print)(msg.as_ptr()) };
}
