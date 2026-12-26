//! Build empty disk image metadata layouts.
//!
//! Given `(target_format, virtual_size, options, optional backing
//! reference)`, the `plan_*` functions in this crate return a
//! [`MetadataPlan`] — a bounded sequence of `(byte_offset, &[u8])`
//! writes that constitute a valid empty image in the requested
//! format.
//!
//! There is a planner for qcow2 ([`plan_qcow2`]), VMDK
//! monolithicSparse and streamOptimized ([`plan_vmdk`]), VHD fixed and
//! dynamic, including differencing children ([`plan_vhd`]), and VHDX
//! ([`plan_vhdx`]). Raw output has no metadata, so it has no planner.
//!
//! A [`MetadataPlan`] describes one file, so a VMDK subformat whose
//! image is several files has no planner in that list.
//! [`plan_vmdk_sparse_extent`] plans one extent of a
//! `twoGbMaxExtentSparse` image per call instead, and its caller walks
//! the extent table the host published to it.
//!
//! This crate is `no_std` and performs no I/O. Scratch buffers are
//! caller-supplied; the returned [`MetadataPlan`] borrows from the
//! scratch buffer.

#![no_std]

use shared::ImageFormat;

// One extent of a split sparse VMDK is planned on its own, by its own
// entry point, and the arithmetic and the measured geometries behind
// it are self-contained. It lives in a module of its own for the same
// reason `vmdk::geometry` does: this file is already one the source
// ratchet tracks, and a per-extent planner is not part of the
// single-file planners above.
mod vmdk_sparse;

pub use vmdk_sparse::{plan_vmdk_sparse_extent, VmdkSparseExtentOpts};

/// Maximum length, in bytes, of a backing file path accepted by any
/// `plan_*` function. Matches the call-table struct's
/// `backing_file` field size so the host CLI and guest planner agree.
pub const MAX_BACKING_FILE_LEN: usize = 1024;

// Worst-case scratch sizes for each format: the library's upper
// bounds, which host-side callers (tests, fuzzers) use to size their
// buffers. The guest enforces the smaller
// `shared::GUEST_CREATE_SCRATCH_LIMIT` instead. The VMDK, VHD and VHDX
// bounds were set generously before their planners were written and
// have not yet been tightened to the planners' real requirements.

/// Worst-case scratch buffer size required by [`plan_qcow2`].
///
/// The dominant term is the L1 table for sparse layouts: at
/// `cluster_size=512` with `extended_l2=true` (16-byte L2 entries),
/// L2 coverage drops to 16 KiB and L1 grows toward 16 MiB long
/// before hitting the `QCOW2_MAX_L1_SIZE` cap. 32 MiB covers every
/// option combination within the supported virtual-size range. The
/// guest cannot afford that inside its scratch budget, so it plans
/// within `shared::GUEST_CREATE_SCRATCH_LIMIT` and rejects the
/// combinations that need more.
pub const QCOW2_MAX_METADATA_SCRATCH: usize = 32 * 1024 * 1024;

/// Worst-case scratch buffer size required by [`plan_vmdk`].
// TODO: tighten to the planner's real requirement.
pub const VMDK_MAX_METADATA_SCRATCH: usize = 4 * 1024 * 1024;

/// Worst-case scratch buffer size required by [`plan_vhd`].
// TODO: tighten to the planner's real requirement.
pub const VHD_MAX_METADATA_SCRATCH: usize = 4 * 1024 * 1024;

/// Worst-case scratch buffer size required by [`plan_vhdx`].
// TODO: tighten to the planner's real requirement.
pub const VHDX_MAX_METADATA_SCRATCH: usize = 4 * 1024 * 1024;

/// Errors returned by the `plan_*` family of functions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CreateError {
    /// Virtual size is zero, misaligned, or exceeds the format's
    /// maximum.
    InvalidVirtualSize,
    /// Cluster size is out of range or not a power of two.
    InvalidClusterSize,
    /// Block size is out of range or not a power of two.
    InvalidBlockSize,
    /// Grain size is out of range or not a power of two.
    InvalidGrainSize,
    /// Subformat is unknown, or known but not yet supported.
    InvalidSubformat,
    /// Backing-file path exceeds [`MAX_BACKING_FILE_LEN`].
    BackingFileTooLong,
    /// The target format does not support backing files.
    BackingFileUnsupported,
    /// The parent path does not fit the target format's parent-name
    /// field. VHD's parent unicode name is 512 bytes of UTF-16 and
    /// instar caps it at 255 code units so the field keeps a
    /// terminating NUL (`vhd::VhdBuildError::ParentNameTooLong`).
    /// Distinct from [`CreateError::BackingFileTooLong`], whose limit
    /// is the generic [`MAX_BACKING_FILE_LEN`] of 1024 *bytes*: a
    /// 300-byte ASCII path passes that check and still overflows this
    /// field, and reporting it as the 1024-byte limit would be a false
    /// diagnostic.
    ParentNameTooLong,
    /// A **relative** parent path cannot be rendered into the Windows
    /// convention a parent locator is defined in without changing
    /// which file it names: it already contains a literal `\`, which
    /// is a legal POSIX filename character but is also the separator
    /// the rendering itself produces from `/`. See
    /// [`windows_relative_parent_path`].
    ParentPathNotRepresentable,
    /// An internal size computation overflowed.
    Overflow,
    /// The caller-supplied scratch buffer is too small for the
    /// requested layout. The required size is bounded above by the
    /// per-format `*_MAX_METADATA_SCRATCH` constant.
    ScratchTooSmall,
    /// The requested preallocation mode isn't supported for this
    /// option combination (e.g. metadata-mode + extended_l2; or
    /// any preallocation other than `Off` for a target format
    /// whose emitter doesn't yet populate metadata for the data
    /// region).
    PreallocationUnsupported,
    /// The extent layout asked of a per-extent planner cannot be
    /// expressed: an extent whose file does not begin on a whole
    /// 512-byte VMDK sector, a geometry whose metadata regions are not
    /// in the order the format puts them in, or a grain table whose
    /// entry count does not fill a whole sector.
    ///
    /// Deliberately not reported as [`Self::InvalidVirtualSize`] or
    /// [`Self::InvalidClusterSize`], which name something the user
    /// passed. Nothing a user can pass causes this one: a multi-extent
    /// output's extent table is laid out by instar itself, so a
    /// rendered "virtual size out of range" would send them to vary
    /// the one thing that is not at fault. The guest maps it to
    /// `shared::CreateResult::ERROR_OUTPUT_CONFIG_UNSOUND`, whose
    /// message says in so many words that no size or option they
    /// passed can cause it.
    InvalidExtentLayout,
}

/// A reference to a backing image that the new image should chain to.
///
/// `path` holds the bytes the user typed (e.g. on the command line);
/// they are written verbatim into the new image's metadata. `format`
/// is an optional hint that some formats (qcow2) embed alongside the
/// path.
#[derive(Debug, Clone, Copy)]
pub struct BackingRef<'a> {
    /// Backing file path, as bytes; written verbatim.
    pub path: &'a [u8],
    /// Optional format hint for the backing file.
    pub format: Option<ImageFormat>,
}

/// One contiguous write of metadata bytes at a known file offset.
#[derive(Debug, Clone, Copy)]
pub struct MetadataWrite<'a> {
    /// Absolute byte offset within the new image file.
    pub byte_offset: u64,
    /// Bytes to write at `byte_offset`.
    pub bytes: &'a [u8],
}

impl<'a> MetadataWrite<'a> {
    /// An empty write at offset 0. Used as the default array element
    /// when building a [`MetadataPlan`] with inline storage.
    pub const EMPTY: MetadataWrite<'static> = MetadataWrite {
        byte_offset: 0,
        bytes: &[],
    };
}

/// Maximum number of write entries any [`MetadataPlan`] can hold.
///
/// Empty-image layouts decompose into at most a handful of regions
/// (header, L1, refcount/BAT/metadata tables, plus per-block entries).
/// 96 leaves comfortable headroom for the most write-heavy format
/// (qcow2 with many refcount blocks at small cluster sizes).
pub const MAX_METADATA_WRITES: usize = 96;

/// A complete empty-image metadata layout.
///
/// The plan stores its writes inline as a fixed-size array so the
/// whole value is `Copy` and the orchestrator does not need to pass a
/// separate writes buffer alongside the byte scratch. Only the first
/// [`MetadataPlan::writes`]`().len()` entries are populated.
///
/// `total_metadata_bytes` is the sum of `writes()[*].bytes.len()`.
/// `minimum_file_size` is the smallest file size that contains every
/// write's byte range (the maximum of `byte_offset + bytes.len()`
/// across all writes); the host extends the file past this when
/// `falloc` or `full` preallocation is requested.
#[derive(Debug, Clone, Copy)]
pub struct MetadataPlan<'a> {
    /// Sum of all `writes()[*].bytes.len()`.
    pub total_metadata_bytes: u64,
    /// Smallest file size that contains every write.
    pub minimum_file_size: u64,
    /// Number of populated entries in `writes_storage`.
    write_count: u16,
    /// Inline storage for the writes; only `..write_count` is valid.
    writes_storage: [MetadataWrite<'a>; MAX_METADATA_WRITES],
}

impl<'a> MetadataPlan<'a> {
    /// Construct an empty plan ready to be populated.
    pub const fn new() -> Self {
        MetadataPlan {
            total_metadata_bytes: 0,
            minimum_file_size: 0,
            write_count: 0,
            writes_storage: [MetadataWrite::EMPTY; MAX_METADATA_WRITES],
        }
    }

    /// Ordered list of writes that, applied together, form a valid
    /// empty image in the requested format.
    pub fn writes(&self) -> &[MetadataWrite<'a>] {
        &self.writes_storage[..self.write_count as usize]
    }

    /// Append a write to the plan, updating bookkeeping. Returns
    /// `Err(CreateError::ScratchTooSmall)` if the storage is full
    /// (the plan is small by design; running out indicates an
    /// orchestrator bug or a format pathologically large).
    pub fn push(&mut self, write: MetadataWrite<'a>) -> Result<(), CreateError> {
        let idx = self.write_count as usize;
        if idx >= MAX_METADATA_WRITES {
            return Err(CreateError::ScratchTooSmall);
        }
        let len = write.bytes.len() as u64;
        let end = write
            .byte_offset
            .checked_add(len)
            .ok_or(CreateError::Overflow)?;
        self.writes_storage[idx] = write;
        self.write_count += 1;
        self.total_metadata_bytes = self
            .total_metadata_bytes
            .checked_add(len)
            .ok_or(CreateError::Overflow)?;
        if end > self.minimum_file_size {
            self.minimum_file_size = end;
        }
        Ok(())
    }
}

impl Default for MetadataPlan<'_> {
    fn default() -> Self {
        Self::new()
    }
}

/// Options for [`plan_qcow2`].
#[derive(Debug, Clone, Copy)]
pub struct Qcow2CreateOpts<'a> {
    /// Logical (virtual) size of the resulting image, in bytes.
    pub virtual_size: u64,
    /// Cluster size in bytes. Must be a power of two in
    /// `512..=2 MiB`.
    pub cluster_size: u32,
    /// Refcount entry width in bits. Must be one of
    /// `{1, 2, 4, 8, 16, 32, 64}`.
    pub refcount_bits: u8,
    /// Whether to enable extended L2 entries (qcow2 v3 feature).
    pub extended_l2: bool,
    /// Whether to enable the lazy-refcounts feature.
    pub lazy_refcounts: bool,
    /// Emit a v3-compat header (vs. the newest supported version).
    pub compat_v3: bool,
    /// Optional backing image to chain to.
    pub backing: Option<BackingRef<'a>>,
    /// Preallocation mode. `Off` (default) emits header +
    /// L1 (empty) + refcount only. `Metadata` / `Falloc` / `Full`
    /// populate L1 + L2 + refcount for the full virtual range; the
    /// host applies the matching post-pass (truncate / fallocate /
    /// zero-write) after `plan_qcow2`'s metadata bytes have been
    /// written.
    pub preallocation: qcow2::create::Preallocation,
}

/// VMDK subformat selector.
///
/// [`plan_vmdk`] emits
/// [`MonolithicSparse`](VmdkSubformat::MonolithicSparse) and
/// [`StreamOptimized`](VmdkSubformat::StreamOptimized), and refuses
/// the rest. What stands in the way of the others is not the call
/// table: a multi-extent output is one device whose address space is
/// the extent files laid end to end, and the guest learns where the
/// boundaries are from the output extent table the host publishes.
/// What a single [`MetadataPlan`] cannot do is describe several files
/// at once. So
/// [`TwoGbMaxExtentSparse`](VmdkSubformat::TwoGbMaxExtentSparse) is
/// planned one extent at a time, by [`plan_vmdk_sparse_extent`], and
/// the flat subformats have no sparse metadata to plan at all. Every
/// variant is listed so the `-o subformat=...` option parser can
/// return a clear "not supported" error instead of an "unknown
/// subformat" one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VmdkSubformat {
    /// Single sparse extent, planned by [`plan_vmdk`].
    MonolithicSparse,
    /// Single stream-optimised extent, planned by [`plan_vmdk`].
    StreamOptimized,
    /// Single flat extent: the disk's bytes, with the descriptor in a
    /// file of its own, so there is no metadata for [`plan_vmdk`] to
    /// emit and it refuses the subformat.
    MonolithicFlat,
    /// Multi-extent sparse, 2 GiB cap: planned per extent by
    /// [`plan_vmdk_sparse_extent`], and refused by [`plan_vmdk`],
    /// which returns one plan and describes one file.
    TwoGbMaxExtentSparse,
    /// Multi-extent flat, 2 GiB cap: flat extents, so as with
    /// [`MonolithicFlat`](VmdkSubformat::MonolithicFlat) there is no
    /// metadata to plan.
    TwoGbMaxExtentFlat,
}

/// Options for [`plan_vmdk`].
#[derive(Debug, Clone, Copy)]
pub struct VmdkCreateOpts<'a> {
    /// Logical (virtual) size of the resulting image, in bytes.
    pub virtual_size: u64,
    /// Subformat to emit.
    pub subformat: VmdkSubformat,
    /// Grain size in bytes. Must be a power of two in `4 KiB..=64 KiB`.
    pub grain_size: u32,
    /// Optional backing image to chain to.
    pub backing: Option<BackingRef<'a>>,
    /// When the backing is a VMDK, the parent's `CID` value to write
    /// into the new descriptor's `parentCID=` line. `None` falls back
    /// to a fixed sentinel (`0xdeadbeef`) — used when the backing
    /// isn't a VMDK or the caller couldn't extract the CID (e.g.
    /// parent descriptor unreadable). The create guest fills it from
    /// its `read_vmdk_parent_cid` helper, which calls
    /// [`vmdk::read_and_parse_descriptor`] on the parent.
    pub parent_cid: Option<u32>,
}

/// VHD subformat selector.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VhdSubformat {
    /// Dynamic (sparse) VHD.
    Dynamic,
    /// Fixed (fully-allocated) VHD.
    Fixed,
}

/// Options for [`plan_vhd`].
#[derive(Debug, Clone, Copy)]
pub struct VhdCreateOpts<'a> {
    /// Logical (virtual) size of the resulting image, in bytes.
    pub virtual_size: u64,
    /// Subformat to emit.
    pub subformat: VhdSubformat,
    /// Block size in bytes. Must be a power of two in
    /// `512 KiB..=256 MiB`.
    pub block_size: u32,
    /// Optional backing image to chain to. A `Dynamic` VHD with a
    /// backing reference is emitted as a differencing child; a `Fixed`
    /// one is refused (a differencing disk needs the BAT and dynamic
    /// header a fixed VHD does not have).
    pub backing: Option<BackingRef<'a>>,
    /// The parent footer's unique id, copied verbatim into the child's
    /// dynamic header. Only read when `backing` is `Some` and the
    /// subformat is `Dynamic`.
    ///
    /// The planner cannot derive this — it is the parent footer's bytes
    /// `68..84` and the caller must have read them. Follows the
    /// precedent of [`VmdkCreateOpts::parent_cid`], which carries the
    /// same kind of parent-derived value into a planner. An all-zero id
    /// is written as given and not second-guessed: every VHD instar
    /// creates has an all-zero footer id (#566), so all-zero is what a
    /// faithful child of an instar-created parent carries.
    pub parent_unique_id: [u8; 16],
    /// The parent footer's timestamp (seconds since 2000-01-01
    /// 00:00:00 UTC), copied into the child's dynamic header. Read
    /// under the same conditions as `parent_unique_id`, and equally
    /// underivable: it is the *parent's* creation time, not the
    /// child's.
    pub parent_timestamp: u32,
}

/// VHDX subformat selector.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VhdxSubformat {
    /// Dynamic (sparse) VHDX: every BAT entry is
    /// `PAYLOAD_BLOCK_NOT_PRESENT`, and a block gets a place in the
    /// file when it is first written.
    Dynamic,
    /// Fixed VHDX: every payload block has a BAT entry from the start,
    /// placed where qemu-img places it, and the File Parameters
    /// `LeaveBlocksAllocated` bit is set so that a writer keeps it that
    /// way.
    Fixed,
}

/// Options for [`plan_vhdx`].
#[derive(Debug, Clone, Copy)]
pub struct VhdxCreateOpts<'a> {
    /// Logical (virtual) size of the resulting image, in bytes. The
    /// image records it rounded up to 512 bytes, and above
    /// [`vhdx::MAX_VIRTUAL_SIZE`] (64 TiB) it is refused.
    pub virtual_size: u64,
    /// Block size in bytes: a power of two in `1 MiB..=256 MiB`, or 0
    /// for qemu's default for the size ([`vhdx::default_block_size`]).
    pub block_size: u32,
    /// Subformat to emit.
    pub subformat: VhdxSubformat,
    /// qemu-img's `block_state_zero` option: a fixed image's payload
    /// entries are all `PAYLOAD_BLOCK_ZERO` when it is set and all
    /// `PAYLOAD_BLOCK_FULLY_PRESENT` when it is not. qemu turns it on
    /// when the option is not given (`vhdx_co_create`) and applies it
    /// in `vhdx_create_bat` (`block/vhdx.c`, qemu 7.0.0).
    ///
    /// Read only for [`VhdxSubformat::Fixed`]. Dynamic output ignores
    /// it and keeps its BAT `PAYLOAD_BLOCK_NOT_PRESENT` either way,
    /// where qemu-img writes `PAYLOAD_BLOCK_ZERO` entries by default.
    /// A reader treats the two alike for an image with no parent: both
    /// read as zeros.
    pub block_state_zero: bool,
    /// Optional backing image to chain to. A backing reference makes
    /// the image a differencing child: the File Parameters `HasParent`
    /// bit is set and a parent locator metadata item is written. A
    /// [`VhdxSubformat::Fixed`] image with one is refused with
    /// [`CreateError::BackingFileUnsupported`], as qemu-img refuses
    /// every VHDX backing file.
    pub backing: Option<BackingRef<'a>>,
    /// The parent's active-header `DataWriteGuid`, rendered into the
    /// child's `parent_linkage` locator entry. Only read when `backing`
    /// is `Some`.
    ///
    /// The planner cannot derive this — it is sixteen bytes of the
    /// parent's own active header and the caller must have read them.
    /// Follows [`VhdCreateOpts::parent_unique_id`], which carries the
    /// same kind of parent-derived value into a planner for VHD. The
    /// bytes are stored (and rendered) `bytes_le`, exactly as they sit
    /// in the parent's header; see [`vhdx::render_guid_braced`]. An
    /// all-zero GUID is written as given and not second-guessed.
    pub parent_data_write_guid: [u8; 16],
}

/// What [`plan_vhdx`] returns: the structure writes every VHDX needs,
/// and for a fixed image what the caller must add to them.
#[derive(Debug, Clone, Copy)]
pub struct VhdxPlan<'a> {
    /// The file identifier, headers, region tables and metadata region.
    /// The same writes for both subformats apart from the File
    /// Parameters `LeaveBlocksAllocated` bit, so
    /// `metadata.minimum_file_size` is the end of the metadata region
    /// for both. A fixed image's file is longer than that; see
    /// [`FixedVhdxPlan::file_length`].
    pub metadata: MetadataPlan<'a>,
    /// `Some` exactly when the subformat is [`VhdxSubformat::Fixed`].
    pub fixed: Option<FixedVhdxPlan>,
}

/// The rest of a fixed VHDX: a BAT to stream and a length to reach.
///
/// The BAT is not among the metadata writes because it is not bounded
/// by anything the planner can hold: at 64 TiB with 1 MiB blocks it is
/// 513 MiB. The caller fills it a buffer at a time with
/// [`vhdx::fill_fixed_bat`], passing [`FixedVhdxPlan::layout`] and
/// [`FixedVhdxPlan::state`], and writes each buffer at
/// `layout.bat_offset` plus the first entry's index times 8.
#[derive(Debug, Clone, Copy)]
pub struct FixedVhdxPlan {
    /// The layout the metadata writes were built from. The BAT must be
    /// filled from this one value, so that the BAT and the region table
    /// that declares it cannot describe different geometries.
    pub layout: vhdx::VhdxLayout,
    /// The state every payload entry is written in, from
    /// [`VhdxCreateOpts::block_state_zero`].
    pub state: vhdx::FixedBlockState,
    /// Bytes of BAT that hold entries: `layout.bat_entries * 8`. The
    /// rest of the region is padding, zero, and may stay a hole.
    pub bat_bytes: u64,
    /// The length the file must reach: `layout.fixed_file_length`,
    /// qemu-img's data start plus the virtual size. Not
    /// `layout.data_start`, which is where the metadata region ends.
    pub file_length: u64,
}

/// Build a metadata plan for a qcow2 image.
///
/// Layout written into `scratch`:
///
/// 1. Header cluster (1 × cluster_size).
/// 2. L1 table (`l1_clusters` × cluster_size, zero-filled).
/// 3. Refcount table (`refcount_table_clusters` × cluster_size).
/// 4. Refcount blocks (`refcount_block_count` × cluster_size, each
///    populated with refcount=1 for every used cluster).
///
/// The returned plan's writes reference these regions of `scratch`
/// directly, so the scratch buffer must outlive the plan.
pub fn plan_qcow2<'a>(
    opts: &Qcow2CreateOpts<'_>,
    scratch: &'a mut [u8],
) -> Result<MetadataPlan<'a>, CreateError> {
    // Validate the cluster_size up front so we can convert to bits,
    // then defer the rest of validation to qcow2::create.
    if opts.cluster_size == 0
        || !opts.cluster_size.is_power_of_two()
        || opts.cluster_size < 512
        || opts.cluster_size > (2 << 20)
    {
        return Err(CreateError::InvalidClusterSize);
    }
    let cluster_bits = opts.cluster_size.trailing_zeros();

    let layout = qcow2::create::compute_layout(
        opts.virtual_size,
        cluster_bits,
        opts.refcount_bits as u32,
        opts.extended_l2,
        opts.preallocation,
    )
    .map_err(map_qcow2_error)?;

    // Backing-file validation.
    let backing_path = match &opts.backing {
        Some(b) => {
            if b.path.len() > MAX_BACKING_FILE_LEN {
                return Err(CreateError::BackingFileTooLong);
            }
            Some(b.path)
        }
        None => None,
    };
    let backing_format_bytes: Option<&[u8]> = match &opts.backing {
        Some(b) => b.format.map(|f| f.qemu_driver_name().as_bytes()),
        None => None,
    };

    let cluster_size = layout.cluster_size as usize;
    let header_bytes = cluster_size;
    let l1_bytes = (layout.l1_clusters as usize) * cluster_size;
    let reftable_bytes = (layout.refcount_table_clusters as usize) * cluster_size;
    let refblock_bytes_total = (layout.refcount_block_count as usize) * cluster_size;
    let total_needed = header_bytes + l1_bytes + reftable_bytes + refblock_bytes_total;
    if scratch.len() < total_needed {
        return Err(CreateError::ScratchTooSmall);
    }

    // Carve scratch into named regions. Each split returns the rest
    // for the next slice, keeping the lifetimes lined up to 'a.
    let (header_region, rest) = scratch.split_at_mut(header_bytes);
    let (l1_region, rest) = rest.split_at_mut(l1_bytes);
    let (reftable_region, refblocks_region) = rest.split_at_mut(reftable_bytes);

    // Header.
    let header_opts = qcow2::create::BuildHeaderOptions {
        layout: &layout,
        // A fresh image has no snapshot table.
        snapshots: None,
        // create writes v3 whatever `-o compat=` asked for, which
        // `tests/test_create.py:KNOWN_WRITER_DIVERGENCES` records as
        // a create-side divergence of its own.
        version: qcow2::create::Qcow2Version::V3,
        backing_file: backing_path,
        backing_format: backing_format_bytes,
        lazy_refcounts: opts.lazy_refcounts,
        luks_header: None,
    };
    let header_slice =
        qcow2::create::build_header(header_region, &header_opts).map_err(map_qcow2_error)?;

    // L1 table.
    let l1_slice = qcow2::create::build_l1_table(l1_region, &layout).map_err(map_qcow2_error)?;

    // Refcount table.
    let reftable_slice =
        qcow2::create::build_refcount_table(reftable_region, &layout).map_err(map_qcow2_error)?;

    // Refcount blocks: split the refblocks_region into per-block
    // slices in a loop and populate each.
    let mut plan = MetadataPlan::new();
    plan.push(MetadataWrite {
        byte_offset: 0,
        bytes: header_slice,
    })?;
    plan.push(MetadataWrite {
        byte_offset: layout.l1_offset,
        bytes: l1_slice,
    })?;
    plan.push(MetadataWrite {
        byte_offset: layout.refcount_table_offset,
        bytes: reftable_slice,
    })?;

    // Refcount blocks are laid out back-to-back at
    // `refcount_blocks_base_offset` and each is one cluster long.
    // Build each in place and emit a single coalesced write covering
    // all of them — keeping them as one entry stops MetadataPlan's
    // inline write storage from filling up on sparse images with
    // many refcount blocks (the contiguous-region count can reach
    // 100+ at small cluster sizes with extended_l2).
    let refblocks_total_bytes = (layout.refcount_block_count as usize) * cluster_size;
    let refblocks_combined = &mut refblocks_region[..refblocks_total_bytes];
    for block_index in 0..layout.refcount_block_count {
        let start = (block_index as usize) * cluster_size;
        let end = start + cluster_size;
        qcow2::create::build_refcount_block(
            &mut refblocks_combined[start..end],
            &layout,
            block_index,
        )
        .map_err(map_qcow2_error)?;
    }
    plan.push(MetadataWrite {
        byte_offset: layout.refcount_blocks_base_offset,
        bytes: refblocks_combined,
    })?;

    // In Off mode the pushes above reach total_file_size already.
    // In non-Off modes L2 tables + the data region come after the
    // refcount blocks but are *not* emitted in the plan (the guest
    // streams L2 tables outside the inline-writes array because
    // they can sum to far more than the plan's storage; the host
    // then extends the file via fill_zeros / posix_fallocate to
    // cover the data region). Override minimum_file_size so the
    // host sees the eventual on-disk size.
    if opts.preallocation.populates_data_metadata() {
        plan.minimum_file_size = layout.total_file_size;
    } else {
        debug_assert_eq!(plan.minimum_file_size, layout.total_file_size);
    }
    Ok(plan)
}

fn map_qcow2_error(e: qcow2::create::Qcow2CreateError) -> CreateError {
    match e {
        qcow2::create::Qcow2CreateError::InvalidVirtualSize => CreateError::InvalidVirtualSize,
        qcow2::create::Qcow2CreateError::InvalidClusterBits => CreateError::InvalidClusterSize,
        qcow2::create::Qcow2CreateError::InvalidRefcountBits => CreateError::InvalidVirtualSize,
        qcow2::create::Qcow2CreateError::Overflow => CreateError::Overflow,
        qcow2::create::Qcow2CreateError::BufferTooSmall => CreateError::ScratchTooSmall,
        qcow2::create::Qcow2CreateError::BackingMetadataTooLarge => CreateError::BackingFileTooLong,
        qcow2::create::Qcow2CreateError::PreallocationUnsupported => {
            CreateError::PreallocationUnsupported
        }
        // Unreachable from create, which always asks for v3. Mapped
        // rather than unwrapped so the combination stays a refusal if
        // create ever honours `-o compat=0.10`. `InvalidSubformat` is
        // the "known but not yet supported" variant, and is the only
        // one that is not a false diagnostic: the refusal is about an
        // option combination the target version cannot express and
        // has nothing to do with preallocation modes, whose variant
        // documents itself as being about those (see the
        // ParentNameTooLong rationale above for the same reasoning).
        qcow2::create::Qcow2CreateError::V2CannotExpressFeature => CreateError::InvalidSubformat,
    }
}

/// Map a `crates/vhd` parent-emitter error onto this crate's error type.
fn map_vhd_build_error(e: vhd::VhdBuildError) -> CreateError {
    match e {
        // The one variant a user can actually provoke: a path that fits
        // MAX_BACKING_FILE_LEN's 1024 bytes but not the 512-byte parent
        // unicode name field. It gets its own CreateError rather than
        // reusing BackingFileTooLong, whose host message names 1024
        // bytes and would be a false diagnostic here.
        vhd::VhdBuildError::ParentNameTooLong => CreateError::ParentNameTooLong,
        // The header region is always DYNAMIC_HEADER_SIZE, so through
        // this mapping — which is `build_dynamic_header_parent`'s and
        // `build_parent_locator_entry`'s — it is a planner bug rather
        // than a user input; report it as the scratch problem it would
        // be. `build_parent_locator_data` is the exception and does not
        // come through here: its destination is one sector and its
        // input is a user path, so `plan_vhd` maps that call's
        // `BufferTooSmall` to `ParentNameTooLong` at the call site.
        vhd::VhdBuildError::BufferTooSmall => CreateError::ScratchTooSmall,
        // An empty backing path. The generic length check above bounds
        // the top end and nothing bounded the bottom, so `-b ""` reached
        // the emitter and produced a locator this crate's own parser
        // calls EmptyData. It is a bad option rather than a bad size,
        // and the host renders BackingFileUnsupported as "invalid option
        // for target format", which is what an empty path is.
        vhd::VhdBuildError::ParentNameEmpty => CreateError::BackingFileUnsupported,
        // Unreachable from this crate: the slot is the literal 0, and
        // the platform data length is whatever fit in the 512-byte
        // locator region, against a 512-byte space. Mapped rather than
        // unwrapped because `crates/create` is panic-free.
        vhd::VhdBuildError::LocatorSlotOutOfRange
        | vhd::VhdBuildError::LocatorLengthExceedsSpace => CreateError::Overflow,
    }
}

/// Map a `crates/vhdx` parent-locator emitter error onto this crate's
/// error type.
fn map_vhdx_build_error(e: vhdx::VhdxBuildError) -> CreateError {
    match e {
        // A path that fits MAX_BACKING_FILE_LEN's 1024 bytes but not
        // the 260 UTF-16 code units this crate's own VHDX parser will
        // decode. Shares `ParentNameTooLong` with VHD rather than
        // taking a thirteenth ABI code: "the backing path does not fit
        // the target format's parent name field" is one condition with
        // two limits, and the host message names both.
        vhdx::VhdxBuildError::PathTooLong => CreateError::ParentNameTooLong,
        // An empty backing path, and a key this emitter does not
        // write. Both are unreachable from `plan_vhdx` — it picks one
        // of the two keys the builder accepts, and an empty path is
        // refused by `windows_relative_parent_path` before it can
        // reach the builder as a bare `.\` prefix. Kept as defence in
        // depth for callers that build a locator directly: both are
        // bad options rather than bad sizes, and the host renders
        // BackingFileUnsupported as "invalid option for target
        // format", which is what an empty path is.
        vhdx::VhdxBuildError::PathEmpty | vhdx::VhdxBuildError::UnknownKey => {
            CreateError::BackingFileUnsupported
        }
        // The metadata region is always `vhdx::METADATA_REGION_LENGTH`
        // (1 MiB) and the largest locator item is 706 bytes, so this is a
        // planner bug rather than a user input; report it as the
        // scratch problem it would be. Mapped rather than unwrapped
        // because `crates/create` is panic-free.
        vhdx::VhdxBuildError::BufferTooSmall => CreateError::ScratchTooSmall,
    }
}

/// Map a `vhdx::layout` refusal onto this crate's error type.
fn map_vhdx_layout_error(e: vhdx::LayoutError) -> CreateError {
    match e {
        vhdx::LayoutError::InvalidBlockSize => CreateError::InvalidBlockSize,
        // Above the 64 TiB ceiling: a size the format cannot hold,
        // which is what `InvalidVirtualSize` means.
        vhdx::LayoutError::TooLarge => CreateError::InvalidVirtualSize,
        vhdx::LayoutError::Overflow => CreateError::Overflow,
    }
}

/// The prefix a relative parent path carries in a Windows-side parent
/// locator: `.\`, as the measured Hyper-V fixtures write it.
const WINDOWS_RELATIVE_PREFIX: &[u8] = br".\";

/// Render a **relative** parent path into the Windows convention a
/// parent locator is defined in: `/` becomes `\`, and the result is
/// prefixed `.\`.
///
/// `parent.vhd` and `./parent.vhd` both become `.\parent.vhd` — a
/// leading `./` is *replaced* by the prefix rather than doubled — and
/// `sub/dir/parent.vhd` becomes `.\sub\dir\parent.vhd`.
///
/// # Why the emitters normalise at all
///
/// VHD's `W2ru` and VHDX's `relative_path` are Windows-defined keys, so
/// a POSIX path written under them does not mean what the key says it
/// means. A relative path is the case that *can* be written honestly:
/// `.\parent.vhd` names the same file on both platforms and is what the
/// Hyper-V fixtures instar's parsers were pinned against actually
/// contain, so the writer emits the dialect the reader already has to
/// understand rather than inventing a third one. A POSIX-*absolute*
/// path has no honest Windows rendering — fabricating a drive letter
/// would be worse than the divergence — so absolute paths keep their
/// bytes and the emitters do not call this. See
/// `docs/quirks/differencing.md`.
///
/// # Buffer sizing, and the `None` arm
///
/// The crate is `no_std` with no allocator, so the caller supplies the
/// destination. The worst case is `path.len() + 2`; callers pass the
/// per-format worst-case UTF-8 buffer for the field being written
/// (`vhd::MAX_PARENT_NAME_UTF8`, `vhdx::MAX_PARENT_LOCATOR_VALUE_UTF8`),
/// each of which is three bytes per code unit the field can hold. A
/// normalised path longer than that cannot encode into the field under
/// any mix of characters, so a buffer too small for the result is
/// [`CreateError::ParentNameTooLong`]. Callers propagate whichever
/// error comes back rather than mapping one themselves.
///
/// The `from_utf8` arm is unreachable by construction: the prefix and
/// the substituted separator are ASCII, ASCII bytes never occur inside
/// a multi-byte UTF-8 sequence, and a leading `./` is a two-byte ASCII
/// prefix so the tail after it starts on a character boundary. It is
/// still checked rather than assumed because this crate is panic-free.
///
/// # Why a literal backslash is refused
///
/// The rendering is what gives `\` its meaning here, so a `\` the user
/// typed is indistinguishable from one the rendering produced:
/// `a\b.vhd` (one file, a legal POSIX name) and `a/b.vhd` (`b.vhd`
/// inside `a/`) both render to `.\a\b.vhd`. A reader resolving that
/// locator opens the wrong file in exactly one of those two cases and
/// cannot tell which one it is in. VHD would survive it -- the parent
/// unicode name field keeps the typed bytes, and that is the field
/// qemu's `block/vpc.c` and libvhdi resolve a parent through -- but
/// VHDX has no equivalent field, so the locator is its only record of
/// the path. Both formats refuse, so this is one rule rather than two.
///
/// `\` is the only character with that property: every other byte is
/// copied through unchanged, so nothing else can be mistaken for
/// something the rendering introduced, and `/` is consumed *into* the
/// rendering rather than surviving it. An absolute path keeps its
/// POSIX bytes and never reaches this function, so it is unconstrained.
fn windows_relative_parent_path<'b>(path: &str, buf: &'b mut [u8]) -> Result<&'b str, CreateError> {
    let bytes = path.as_bytes();
    if bytes.contains(&b'\\') {
        return Err(CreateError::ParentPathNotRepresentable);
    }
    // Consume every leading `./`, and any separator run one of them
    // exposes. `.//parent.vhd` and `././parent.vhd` are legal POSIX
    // spellings of `./parent.vhd`, and consuming only the first two
    // bytes left the remainder starting with `/` -- which the
    // substitution below turned into a second backslash, so the
    // locator read back on Windows as the UNC-ish `.\\parent.vhd`
    // rather than a sibling file.
    //
    // A separator is only consumed once a `./` has been, so a path that
    // begins with one keeps it. Both callers already refuse to reach
    // here with a POSIX-absolute path -- they pick the `W2ku` /
    // `absolute_win32_path` key for those instead -- but the function
    // does not depend on their doing so.
    let mut rest: &[u8] = bytes;
    let mut consumed_dot_slash = false;
    loop {
        if let Some(tail) = rest.strip_prefix(b"./") {
            rest = tail;
            consumed_dot_slash = true;
        } else if consumed_dot_slash {
            match rest.strip_prefix(b"/") {
                Some(tail) => rest = tail,
                None => break,
            }
        } else {
            break;
        }
    }
    // A path with nothing left to name would come out as a bare `.\`,
    // naming the containing directory rather than any file -- and
    // because that is no longer empty,
    // `vhdx::build_parent_locator`'s own `path_value.is_empty()` guard
    // would not fire on it. Checked on `rest` rather than on the input
    // so `./` is caught as well as `""`. VHD never had the hole:
    // `build_dynamic_header_parent` sees the typed path before any
    // normalisation and refuses it as `ParentNameEmpty`. Refused with
    // the same `BackingFileUnsupported` that maps to, so both formats
    // report an empty parent path identically.
    if rest.is_empty() {
        return Err(CreateError::BackingFileUnsupported);
    }

    let prefix_len = WINDOWS_RELATIVE_PREFIX.len();
    // An upper bound: collapsing separators below can only shorten the
    // result, so a buffer that fits this fits whatever is written.
    let longest_possible = prefix_len
        .checked_add(rest.len())
        .ok_or(CreateError::ParentNameTooLong)?;
    if buf.len() < longest_possible {
        return Err(CreateError::ParentNameTooLong);
    }
    // `buf.len() >= longest_possible >= prefix_len` is established
    // above, so neither split can be out of range.
    let (head, body) = buf.split_at_mut(prefix_len);
    head.copy_from_slice(WINDOWS_RELATIVE_PREFIX);
    let tail = body
        .get_mut(..rest.len())
        .ok_or(CreateError::ParentNameTooLong)?;
    // Substitute, collapsing interior separator runs as the leading one
    // was collapsed above: `sub//parent.vhd` is `sub/parent.vhd` on
    // POSIX and must not read back as `sub\\parent.vhd` on Windows.
    // Collapsing only shortens, so the cap checked against `total`
    // above still holds and `written` is the real length.
    let mut written = 0usize;
    let mut previous_was_separator = false;
    for byte in rest.iter() {
        let is_separator = *byte == b'/';
        if is_separator && previous_was_separator {
            continue;
        }
        previous_was_separator = is_separator;
        let slot = tail
            .get_mut(written)
            .ok_or(CreateError::ParentNameTooLong)?;
        *slot = if is_separator { b'\\' } else { *byte };
        written += 1;
    }

    let total = prefix_len
        .checked_add(written)
        .ok_or(CreateError::ParentNameTooLong)?;
    core::str::from_utf8(buf.get(..total).ok_or(CreateError::ParentNameTooLong)?)
        .map_err(|_| CreateError::ParentNameTooLong)
}

/// Build a metadata plan for a VMDK image (monolithicSparse or
/// streamOptimized).
///
/// Layout written into `scratch`:
///
/// 1. Binary header (1 sector).
/// 2. Descriptor text (DESC_SECTORS sectors, zero-padded).
/// 3. Grain directory (rounded up to a sector, all zero entries for
///    an empty image).
/// 4. For `StreamOptimized` only: an end-of-stream marker (1 sector).
pub fn plan_vmdk<'a>(
    opts: &VmdkCreateOpts<'_>,
    scratch: &'a mut [u8],
) -> Result<MetadataPlan<'a>, CreateError> {
    // Subformat support check.
    let stream_optimized = match opts.subformat {
        VmdkSubformat::MonolithicSparse => false,
        VmdkSubformat::StreamOptimized => true,
        VmdkSubformat::MonolithicFlat
        | VmdkSubformat::TwoGbMaxExtentSparse
        | VmdkSubformat::TwoGbMaxExtentFlat => return Err(CreateError::InvalidSubformat),
    };

    if opts.virtual_size == 0 {
        return Err(CreateError::InvalidVirtualSize);
    }
    if opts.grain_size == 0
        || !opts.grain_size.is_power_of_two()
        || u64::from(opts.grain_size) < vmdk::MIN_GRAIN_SIZE
        || u64::from(opts.grain_size) > vmdk::MAX_GRAIN_SIZE
    {
        return Err(CreateError::InvalidGrainSize);
    }

    let backing_path = match &opts.backing {
        Some(b) => {
            if b.path.len() > MAX_BACKING_FILE_LEN {
                return Err(CreateError::BackingFileTooLong);
            }
            Some(b.path)
        }
        None => None,
    };

    const SECTOR: u64 = 512;
    let grain_size_sectors: u64 = opts.grain_size as u64 / SECTOR;
    let gtes_per_gt: u32 = vmdk::DEFAULT_NUM_GTES_PER_GT;

    // The capacity the image declares, in sectors: the size asked for,
    // rounded up to a whole 512-byte sector and no further. qemu-img
    // records the size it was given -- `qemu-img create -f vmdk q.vmdk
    // 16777728` writes capacity 32769 in both the header and the extent
    // line -- and rounding on to the next grain recorded up to a grain
    // less a sector of address space the caller never asked for (issue
    // #904).
    //
    // The grain directory is still sized to cover whole grains, by the
    // `div_ceil` below: the capacity is what the image says it holds, and
    // the directory is how much metadata stands behind it. The two are not
    // the same number.
    let capacity_sectors = opts.virtual_size.div_ceil(SECTOR);

    // GD entries cover the full virtual size. The GD is a flat u32 array
    // in the on-disk header, so the entry count must fit in u32; reject
    // pathological virtual_size values rather than silently truncating
    // (which would produce a smaller GD than the address space requires
    // and corrupt the emitted image).
    let sectors_per_gt = gtes_per_gt as u64 * grain_size_sectors;
    let num_gd_entries: u32 = u32::try_from(capacity_sectors.div_ceil(sectors_per_gt))
        .map_err(|_| CreateError::Overflow)?;
    let gd_bytes: usize = num_gd_entries as usize * 4;
    let gd_sectors: u64 = (gd_bytes as u64).div_ceil(SECTOR);

    // Layout:
    //   sector 0:                              header (1)
    //   sector 1..=DESC_SECTORS:               descriptor
    //   sector DESC_SECTORS+1 ..:              GD (gd_sectors)
    //   sector DESC_SECTORS+1+gd_sectors ..:   EOS marker (StreamOptimized only)
    let header_sector: u64 = 0;
    let desc_sector: u64 = 1;
    let gd_sector: u64 = 1 + vmdk::DESC_SECTORS;
    let eos_sector: u64 = gd_sector + gd_sectors;

    let total_sectors: u64 = if stream_optimized {
        eos_sector + 1
    } else {
        gd_sector + gd_sectors
    };
    let total_bytes: usize = (total_sectors * SECTOR) as usize;
    if scratch.len() < total_bytes {
        return Err(CreateError::ScratchTooSmall);
    }

    let (header_region, rest) = scratch.split_at_mut(SECTOR as usize);
    let (desc_region, rest) = rest.split_at_mut((vmdk::DESC_SECTORS * SECTOR) as usize);
    let (gd_region, rest) = rest.split_at_mut((gd_sectors * SECTOR) as usize);

    // Header.
    header_region.fill(0);
    if stream_optimized {
        vmdk::build_streamoptimized_header(
            header_region,
            capacity_sectors,
            grain_size_sectors,
            gtes_per_gt,
            gd_sector,
            gd_sector + gd_sectors,
        );
    } else {
        vmdk::build_sparse_header(
            header_region,
            capacity_sectors,
            grain_size_sectors,
            gtes_per_gt,
            gd_sector,
            gd_sector + gd_sectors,
            0,
        );
    }

    // Descriptor: vmdk::build_descriptor for no-backing case, or a
    // locally-built variant for the backing case (the stock builder
    // hardcodes parentCID=ffffffff and has no slot for
    // parentFileNameHint).
    desc_region.fill(0);
    let _desc_len = if let Some(path) = backing_path {
        build_vmdk_descriptor_with_backing(
            desc_region,
            capacity_sectors,
            stream_optimized,
            path,
            opts.parent_cid,
        )
    } else if stream_optimized {
        vmdk::build_streamoptimized_descriptor(desc_region, 0, capacity_sectors)
    } else {
        vmdk::build_descriptor(desc_region, 0, capacity_sectors)
    };

    // Grain directory (all zero entries — no GTs allocated yet).
    gd_region.fill(0);

    let mut plan = MetadataPlan::new();
    plan.push(MetadataWrite {
        byte_offset: header_sector * SECTOR,
        bytes: &header_region[..SECTOR as usize],
    })?;
    plan.push(MetadataWrite {
        byte_offset: desc_sector * SECTOR,
        bytes: desc_region,
    })?;
    plan.push(MetadataWrite {
        byte_offset: gd_sector * SECTOR,
        bytes: gd_region,
    })?;

    if stream_optimized {
        let (eos_region, _) = rest.split_at_mut(SECTOR as usize);
        eos_region.fill(0);
        vmdk::build_metadata_marker(eos_region, 0, vmdk::MARKER_EOS);
        plan.push(MetadataWrite {
            byte_offset: eos_sector * SECTOR,
            bytes: eos_region,
        })?;
    }

    Ok(plan)
}

/// Build a monolithicSparse or streamOptimized descriptor with a
/// `parentFileNameHint` line populated. Returns the byte length
/// written. We re-implement rather than call `vmdk::build_descriptor`
/// because the stock builder hardcodes parentCID=FFFFFFFF and has no
/// hook for the parent filename.
///
/// `parent_cid` carries the parent's `CID` value when the caller
/// could extract it (vmdk-from-vmdk path, via
/// `vmdk::read_and_parse_descriptor`). `None` falls back to the
/// fixed sentinel `0xdeadbeef` — used when the backing is non-vmdk
/// (no CID concept) or descriptor extraction fails.
fn build_vmdk_descriptor_with_backing(
    buf: &mut [u8],
    capacity_sectors: u64,
    stream_optimized: bool,
    parent_path: &[u8],
    parent_cid: Option<u32>,
) -> usize {
    let mut pos: usize = 0;
    let mut put = |bytes: &[u8], pos: &mut usize| {
        let end = *pos + bytes.len();
        if end <= buf.len() {
            buf[*pos..end].copy_from_slice(bytes);
        }
        *pos = end;
    };

    put(b"# Disk DescriptorFile\n", &mut pos);
    put(b"version=1\n", &mut pos);
    put(b"CID=fffffffe\n", &mut pos);
    // parentCID line: use the real value when supplied, fall back
    // to a fixed sentinel otherwise.
    let parent_cid_val = parent_cid.unwrap_or(0xdead_beef);
    let mut cid_buf = [0u8; 16];
    let cid_hex = format_u32_hex8(parent_cid_val, &mut cid_buf);
    put(b"parentCID=", &mut pos);
    put(cid_hex, &mut pos);
    put(b"\n", &mut pos);
    if stream_optimized {
        put(b"createType=\"streamOptimized\"\n", &mut pos);
    } else {
        put(b"createType=\"monolithicSparse\"\n", &mut pos);
    }
    put(b"parentFileNameHint=\"", &mut pos);
    put(parent_path, &mut pos);
    put(b"\"\n\n", &mut pos);
    put(b"# Extent description\n", &mut pos);
    put(b"RW ", &mut pos);

    // Decimal capacity_sectors.
    let mut num_buf = [0u8; 20];
    let num_str = format_u64_decimal(capacity_sectors, &mut num_buf);
    put(num_str, &mut pos);

    put(b" SPARSE \"output.vmdk\"\n\n", &mut pos);
    put(b"# The Disk Data Base\n", &mut pos);
    put(b"#DDB\n", &mut pos);

    pos
}

/// Format a u32 as a fixed-width 8-character lowercase hex string
/// (matches qemu-img's parentCID format). The output buffer must
/// be at least 8 bytes.
fn format_u32_hex8(val: u32, buf: &mut [u8; 16]) -> &[u8] {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    for (i, slot) in buf.iter_mut().take(8).enumerate() {
        let nibble = (val >> ((7 - i) * 4)) & 0xf;
        *slot = HEX[nibble as usize];
    }
    &buf[..8]
}

fn format_u64_decimal(mut val: u64, buf: &mut [u8; 20]) -> &[u8] {
    if val == 0 {
        buf[19] = b'0';
        return &buf[19..20];
    }
    let mut pos = 20;
    while val > 0 {
        pos -= 1;
        buf[pos] = b'0' + (val % 10) as u8;
        val /= 10;
    }
    &buf[pos..20]
}

/// Build a metadata plan for a VHD image (Dynamic or Fixed).
///
/// Dynamic layout, no backing:
///
///   bytes 0..512:                  head footer copy
///   bytes 512..1536:               dynamic header
///   bytes 1536..1536+bat_padded:   BAT (entries = 0xFFFF_FFFF)
///   bytes total-512..total:        tail footer
///
/// Dynamic layout, differencing child (`backing` is `Some`):
///
///   bytes 0..512:                  head footer copy (disk_type = 4)
///   bytes 512..1536:               dynamic header, parent fields and
///                                  one parent locator entry populated
///   bytes 1536..2048:              parent locator platform data
///                                  (one sector, UTF-16LE path)
///   bytes 2048..2048+bat_padded:   BAT (entries = 0xFFFF_FFFF)
///   bytes total-512..total:        tail footer (disk_type = 4)
///
/// The locator data sits *between* the dynamic header and the BAT so
/// every metadata structure stays in one contiguous prefix, and because
/// that is where both measured Hyper-V images put it. It is one sector
/// because the most platform data this emitter can produce is a
/// 255-code-unit path, 510 bytes of UTF-16. `vhd::locator_defect`
/// rejects platform data overlapping the head footer (`0..512`) or the
/// dynamic header (`512..1536`), which is what rules out the two
/// cheaper placements.
///
/// **The BAT moves only for a differencing child.** A non-differencing
/// dynamic VHD keeps its BAT at 1536 and is byte-identical to what
/// instar wrote before differencing support existed; moving it
/// unconditionally would change the bytes of every `create -f vpc`.
///
/// Fixed layout: only the footer is emitted, at byte `virtual_size`.
/// The data region is left as a sparse hole. Preallocation for vpc is
/// not yet implemented; the host refuses any mode but `off` before
/// planning. A `Fixed` subformat
/// with a backing reference is refused with
/// [`CreateError::BackingFileUnsupported`].
pub fn plan_vhd<'a>(
    opts: &VhdCreateOpts<'_>,
    scratch: &'a mut [u8],
) -> Result<MetadataPlan<'a>, CreateError> {
    // The largest virtual size VHD can represent, matching qemu's
    // `block/vpc.c` `VHD_MAX_SECTORS` (0xFF000000 sectors = 2040 GiB):
    // `qemu-img create -f vpc` accepts exactly this size and rejects one
    // sector more. The check sits before the subformat split so it covers
    // both Fixed and Dynamic. Without it the Fixed branch places the footer
    // at byte_offset == virtual_size, so a virtual_size near u64::MAX makes
    // `total_metadata_bytes + minimum_file_size` overflow u64 (the Dynamic
    // branch was already protected, incidentally, by its u32 BAT-entry count
    // overflowing first).
    const VHD_MAX_VIRTUAL_SIZE: u64 = 0xFF00_0000 * 512;

    if opts.virtual_size == 0 || opts.virtual_size > VHD_MAX_VIRTUAL_SIZE {
        return Err(CreateError::InvalidVirtualSize);
    }
    const SECTOR: u64 = 512;
    const FOOTER_BYTES: usize = vhd::FOOTER_SIZE;
    const DYN_HEADER_BYTES: usize = vhd::DYNAMIC_HEADER_SIZE;
    const UUID_ZERO: [u8; 16] = [0; 16];
    /// Bytes reserved for the parent locator platform data of a
    /// differencing child: one sector (512), which is what instar
    /// writes as `platform_data_space`. The 4096 below is cited only
    /// for the units, not as the size. It is a byte count, not the sector count SPEC(VHD)'s wording implies:
    /// Hyper-V's `W2ku` locator at `0x1000` has `data_space = 4096`,
    /// which as bytes ends exactly at the BAT at `0x2000`, and as
    /// sectors would run 2 MiB over the BAT and the first data block.
    const LOCATOR_DATA_BYTES: usize = SECTOR as usize;

    match opts.subformat {
        VhdSubformat::Dynamic => {
            // A backing reference makes this a differencing child. The
            // path is needed twice: as UTF-16BE in the dynamic header's
            // parent unicode name, and as UTF-16LE in the locator
            // platform data.
            let parent_path: Option<&str> = match &opts.backing {
                Some(b) => {
                    if b.path.len() > MAX_BACKING_FILE_LEN {
                        return Err(CreateError::BackingFileTooLong);
                    }
                    // Both destinations are UTF-16 fields, so a path
                    // that is not valid UTF-8 cannot be represented at
                    // all. Refuse rather than transcode lossily: a
                    // mangled path names a different file.
                    //
                    // BackingFileUnsupported is accurate rather than
                    // merely convenient here -- the host renders it as
                    // "invalid option for target format", and a path
                    // this target format cannot encode is exactly that.
                    // It is not the BackingFileTooLong situation, where
                    // the message would have named a specific wrong
                    // number.
                    //
                    // **What keeps this unreachable from the CLI is that
                    // the VMM's backing argument is a `String`, so clap
                    // rejects non-UTF-8 before it can get here.** If
                    // that ever becomes an `OsString`, this is the line
                    // that needs its own error code; today only direct
                    // crate callers (the fuzzer) reach it.
                    Some(
                        core::str::from_utf8(b.path)
                            .map_err(|_| CreateError::BackingFileUnsupported)?,
                    )
                }
                None => None,
            };
            let differencing = parent_path.is_some();
            let disk_type = if differencing {
                vhd::DISK_TYPE_DIFFERENCING
            } else {
                vhd::DISK_TYPE_DYNAMIC
            };

            if opts.block_size == 0
                || !opts.block_size.is_power_of_two()
                || opts.block_size < 512 * 1024
                || opts.block_size > 256 * 1024 * 1024
            {
                return Err(CreateError::InvalidBlockSize);
            }
            let block_size = opts.block_size as u64;
            // BAT entries are u32-indexed in the on-disk dynamic header; a
            // u64 → u32 truncation here would emit a smaller BAT than the
            // virtual address space requires. Reject overflow with a
            // clear error rather than silently corrupting the image.
            let max_table_entries: u32 = u32::try_from(opts.virtual_size.div_ceil(block_size))
                .map_err(|_| CreateError::Overflow)?;
            let bat_bytes: u64 = max_table_entries as u64 * 4;
            let bat_padded: u64 = bat_bytes.div_ceil(SECTOR) * SECTOR;

            // The locator data region exists only for a differencing
            // child; a zero-length region leaves the BAT at 1536 and
            // the scratch carving below byte-identical to the
            // non-differencing layout, which every VHD instar has
            // written until now and which golden comparisons pin.
            let locator_bytes: usize = if differencing { LOCATOR_DATA_BYTES } else { 0 };

            let head_footer_off: u64 = 0;
            let dyn_header_off: u64 = SECTOR; // sector 1
            let locator_data_off: u64 = SECTOR + DYN_HEADER_BYTES as u64; // 1536
            let bat_off: u64 = locator_data_off + locator_bytes as u64;
            let tail_footer_off: u64 = bat_off + bat_padded;
            let total_file_size: u64 = tail_footer_off + FOOTER_BYTES as u64;

            let total_bytes_needed: usize =
                FOOTER_BYTES * 2 + DYN_HEADER_BYTES + locator_bytes + bat_padded as usize;
            if scratch.len() < total_bytes_needed {
                return Err(CreateError::ScratchTooSmall);
            }

            let (head_footer_region, rest) = scratch.split_at_mut(FOOTER_BYTES);
            let (dyn_header_region, rest) = rest.split_at_mut(DYN_HEADER_BYTES);
            let (locator_region, rest) = rest.split_at_mut(locator_bytes);
            let (bat_region, rest) = rest.split_at_mut(bat_padded as usize);
            let (tail_footer_region, _) = rest.split_at_mut(FOOTER_BYTES);

            head_footer_region.fill(0);
            vhd::build_footer(
                head_footer_region,
                opts.virtual_size,
                disk_type,
                dyn_header_off,
                &UUID_ZERO,
            );

            dyn_header_region.fill(0);
            vhd::build_dynamic_header(
                dyn_header_region,
                bat_off,
                max_table_entries,
                opts.block_size,
            );

            if let Some(path) = parent_path {
                // Parent unicode name, parent unique id and parent
                // timestamp. The 255-UTF-16-code-unit cap lives inside
                // this builder and is not re-checked here — a second
                // implementation of the same limit is a second chance
                // to disagree with it.
                //
                // The name field gets the path **as typed**, never the
                // Windows-normalised form the locator below carries:
                // this is the field qemu's `block/vpc.c` and libvhdi
                // resolve a parent through, so normalising it would
                // hand both oracles a path that does not name the file.
                vhd::build_dynamic_header_parent(
                    dyn_header_region,
                    &opts.parent_unique_id,
                    opts.parent_timestamp,
                    path,
                )
                .map_err(map_vhd_build_error)?;

                // `W2ku` names an absolute Windows-side path and `W2ru`
                // a relative one, chosen from the path the user
                // actually typed.
                //
                // The platform code decides the *bytes* as well as the
                // code. A relative path is rewritten into the Windows
                // convention `W2ru` is defined in — `/` to `\`, leading
                // `.\` — which is what the Hyper-V fixtures contain; a
                // POSIX-absolute path has no honest `W2ku` rendering
                // and keeps its bytes. See
                // `windows_relative_parent_path`.
                //
                // This is the locator only. The parent unicode name
                // field written just above keeps the typed bytes,
                // because that is the field qemu's `block/vpc.c` and
                // libvhdi resolve a parent through, and neither of them
                // reads this table at all.
                let mut locator_path_buf = [0u8; vhd::MAX_PARENT_NAME_UTF8];
                let (platform_code, locator_path): (&[u8; 4], &str) =
                    if path.as_bytes().first() == Some(&b'/') {
                        (b"W2ku", path)
                    } else {
                        let normalised = windows_relative_parent_path(path, &mut locator_path_buf)?;
                        (b"W2ru", normalised)
                    };

                // Locator platform data: the path again, UTF-16 LITTLE
                // endian this time, zero-padded to the sector.
                locator_region.fill(0);
                let data_len = vhd::build_parent_locator_data(locator_path, locator_region)
                    .map_err(|e| match e {
                        // `locator_region` is always exactly one sector,
                        // so the builder can only run out of room here
                        // for a path too long to emit — 256 UTF-16 code
                        // units is what 512 bytes hold. It is the same
                        // condition as the name field's own cap and
                        // gets the same error; `map_vhd_build_error`
                        // reads this variant as a planner bug because
                        // its other caller passes a fixed-size header.
                        //
                        // A relative path reaches this two code units
                        // longer than the user typed, so the emitter's
                        // effective cap for one is two shorter than the
                        // name field's 255.
                        vhd::VhdBuildError::BufferTooSmall => CreateError::ParentNameTooLong,
                        other => map_vhd_build_error(other),
                    })?;

                // One entry, in the first of the eight slots; the
                // other seven stay zero. (`slot` is zero-based here;
                // prose that numbers the slots from one calls this
                // "slot 1".)
                vhd::build_parent_locator_entry(
                    dyn_header_region,
                    0,
                    platform_code,
                    LOCATOR_DATA_BYTES as u32,
                    data_len as u32,
                    locator_data_off,
                )
                .map_err(map_vhd_build_error)?;
            }

            // BAT: meaningful entries are 0xFF, padding is zero.
            bat_region[..bat_bytes as usize].fill(0xFF);
            bat_region[bat_bytes as usize..bat_padded as usize].fill(0);

            tail_footer_region.fill(0);
            vhd::build_footer(
                tail_footer_region,
                opts.virtual_size,
                disk_type,
                dyn_header_off,
                &UUID_ZERO,
            );

            let mut plan = MetadataPlan::new();
            plan.push(MetadataWrite {
                byte_offset: head_footer_off,
                bytes: head_footer_region,
            })?;
            plan.push(MetadataWrite {
                byte_offset: dyn_header_off,
                bytes: dyn_header_region,
            })?;
            if differencing {
                plan.push(MetadataWrite {
                    byte_offset: locator_data_off,
                    bytes: locator_region,
                })?;
            }
            plan.push(MetadataWrite {
                byte_offset: bat_off,
                bytes: bat_region,
            })?;
            plan.push(MetadataWrite {
                byte_offset: tail_footer_off,
                bytes: tail_footer_region,
            })?;
            debug_assert_eq!(plan.minimum_file_size, total_file_size);
            Ok(plan)
        }
        VhdSubformat::Fixed => {
            if opts.backing.is_some() {
                // A differencing VHD is Dynamic-only: `disk_type = 4`
                // means "the BAT says which blocks are mine and the
                // rest come from my parent", and a fixed VHD has
                // neither a BAT nor a dynamic header to hold the parent
                // locators. Hyper-V produces no such image and
                // SPEC(VHD) describes none. This is the existing error
                // with its existing meaning: this target format, in
                // this subformat, does not support backing files.
                return Err(CreateError::BackingFileUnsupported);
            }
            if scratch.len() < FOOTER_BYTES {
                return Err(CreateError::ScratchTooSmall);
            }
            let (footer_region, _) = scratch.split_at_mut(FOOTER_BYTES);
            footer_region.fill(0);
            vhd::build_footer(
                footer_region,
                opts.virtual_size,
                vhd::DISK_TYPE_FIXED,
                0xFFFF_FFFF_FFFF_FFFF,
                &UUID_ZERO,
            );
            let mut plan = MetadataPlan::new();
            plan.push(MetadataWrite {
                byte_offset: opts.virtual_size,
                bytes: footer_region,
            })?;
            Ok(plan)
        }
    }
}

/// Build a plan for an empty VHDX image, dynamic or fixed.
///
/// Layout (all offsets MB-aligned per the VHDX spec):
///
///   bytes 0..0x10000:                file identifier
///   bytes 0x10000..0x11000:          header 1
///   bytes 0x20000..0x21000:          header 2
///   bytes 0x30000..0x40000:          region table 1
///   bytes 0x40000..0x50000:          region table 2
///   bytes 0x100000..0x200000:        log region (sparse zero hole)
///   bytes 0x200000..bat_end:         BAT region (sparse zero hole)
///   bytes bat_end..bat_end+0x100000: metadata region
///
/// The log region and BAT region are left as sparse zero holes —
/// reading zeros from a hole is equivalent to `PAYLOAD_BLOCK_NOT_PRESENT`
/// (state 0) for every BAT entry, and the log region is unused for a
/// freshly-created clean image. minimum_file_size extends to the end
/// of the metadata region.
///
/// With `opts.backing` set the image is a differencing child: the
/// metadata region gains the File Parameters `HasParent` bit and a
/// sixth metadata item, the parent locator. Neither changes the file
/// layout — the locator lives inside the metadata region that was
/// already there — so `minimum_file_size` is the same either way.
///
/// A [`VhdxSubformat::Fixed`] image has the same writes with the File
/// Parameters `LeaveBlocksAllocated` bit set, and the plan's
/// [`VhdxPlan::fixed`] says what the caller adds: a BAT whose every
/// payload entry names its block, streamed through
/// [`vhdx::fill_fixed_bat`] into the region the writes leave as a hole,
/// and a file extended to qemu-img's fixed length. A fixed image with a
/// backing reference is [`CreateError::BackingFileUnsupported`].
pub fn plan_vhdx<'a>(
    opts: &VhdxCreateOpts<'_>,
    scratch: &'a mut [u8],
) -> Result<VhdxPlan<'a>, CreateError> {
    if opts.virtual_size == 0 {
        return Err(CreateError::InvalidVirtualSize);
    }
    let fixed = match opts.subformat {
        VhdxSubformat::Dynamic => false,
        VhdxSubformat::Fixed => true,
    };
    if fixed && opts.backing.is_some() {
        // The same refusal, for the same reason, as a fixed VHD with a
        // backing file in `plan_vhd`: a differencing child is defined by
        // a BAT whose blocks are absent until the child writes them, and
        // a fixed image has every block present from the start. Its BAT
        // filler has no sector bitmaps to write, so it could not describe
        // a child's blocks either. qemu-img refuses a backing file for
        // any VHDX ("Backing file not supported for file format
        // 'vhdx'", measured on every pinned build), so there is no
        // qemu-written fixed child to match. Checked before the path is
        // looked at, so the answer does not depend on which path it is.
        return Err(CreateError::BackingFileUnsupported);
    }
    // The parent path, typed. Both the locator's path value and its
    // `parent_linkage` sibling are UTF-16 fields, so a path that is not
    // valid UTF-8 cannot be represented at all; refuse rather than
    // transcode lossily, because a mangled path names a different file.
    // This is the same reasoning, and the same pair of errors, as
    // `plan_vhd`'s parent path above — including that
    // BackingFileUnsupported ("invalid option for target format") is
    // accurate for a path this target format cannot encode, where
    // BackingFileTooLong would have named a specific wrong number.
    //
    // As for VHD, what keeps the non-UTF-8 arm unreachable from the CLI
    // is that the VMM's backing argument is a `String`; only direct
    // crate callers (the fuzzer) reach it.
    let parent_path: Option<&str> = match &opts.backing {
        Some(b) => {
            if b.path.len() > MAX_BACKING_FILE_LEN {
                return Err(CreateError::BackingFileTooLong);
            }
            Some(core::str::from_utf8(b.path).map_err(|_| CreateError::BackingFileUnsupported)?)
        }
        None => None,
    };

    const FILE_ID_LEN: usize = 4096;
    const REGION_TABLE_LEN: usize = 65536;

    // Every offset, length and sector size below comes from the one
    // writer layout, so this planner places the regions where convert
    // does and where `measure` predicts. `layout` also rounds the size
    // up to 512 bytes, which SPEC(VHDX) requires of `VirtualDiskSize`,
    // and refuses a block size outside 1 MiB to 256 MiB.
    //
    // A child pads its BAT out to whole chunk groups; an image with no
    // parent stops at the last entry it needs. `parent_path` is the
    // typed form of `opts.backing` decided above, so the BAT is sized
    // by the same fact the File Parameters `HasParent` bit and the
    // parent locator are written from, and the three cannot disagree.
    let geometry = vhdx::layout(opts.virtual_size, opts.block_size, parent_path.is_some())
        .map_err(map_vhdx_layout_error)?;
    let metadata_region_len = geometry.metadata_region_len as usize;

    let file_id_off: u64 = 0;
    let header1_off: u64 = vhdx::HEADER1_OFFSET;
    let header2_off: u64 = vhdx::HEADER2_OFFSET;
    let rt1_off: u64 = vhdx::REGION_TABLE1_OFFSET;
    let rt2_off: u64 = vhdx::REGION_TABLE2_OFFSET;
    let metadata_off: u64 = geometry.metadata_offset;
    let total_file_size: u64 = geometry.data_start;

    let total_scratch_needed: usize = FILE_ID_LEN
        + vhdx::HEADER_SIZE
        + vhdx::HEADER_SIZE
        + REGION_TABLE_LEN
        + metadata_region_len;
    if scratch.len() < total_scratch_needed {
        return Err(CreateError::ScratchTooSmall);
    }

    let (file_id_region, rest) = scratch.split_at_mut(FILE_ID_LEN);
    let (header1_region, rest) = rest.split_at_mut(vhdx::HEADER_SIZE);
    let (header2_region, rest) = rest.split_at_mut(vhdx::HEADER_SIZE);
    let (rt_region, rest) = rest.split_at_mut(REGION_TABLE_LEN);
    let (metadata_region, _) = rest.split_at_mut(metadata_region_len);

    file_id_region.fill(0);
    vhdx::build_file_identifier(file_id_region);

    header1_region.fill(0);
    vhdx::build_header(header1_region, 1);
    header2_region.fill(0);
    vhdx::build_header(header2_region, 2);

    rt_region.fill(0);
    vhdx::build_region_table(
        rt_region,
        geometry.bat_offset,
        geometry.bat_region_len,
        metadata_off,
        geometry.metadata_region_len,
    );

    metadata_region.fill(0);
    let metadata_items_end = vhdx::build_metadata(
        metadata_region,
        geometry.block_size,
        geometry.virtual_size,
        geometry.logical_sector_size,
        geometry.physical_sector_size,
        // File Parameters `LeaveBlocksAllocated`, which marks a fixed
        // image, as qemu-img sets it for one (`vhdx_create_new_metadata`,
        // qemu 7.0.0). It tells a writer not to free a fixed image's
        // blocks, so it must never be set on a dynamic one.
        fixed,
        // File Parameters `HasParent`. That single bit, plus the
        // locator item appended below, is the whole of what makes this
        // a differencing child on the metadata side.
        parent_path.is_some(),
    );

    if let Some(path) = parent_path {
        // The parent locator item, appended where `build_metadata`
        // says its own items end rather than at a constant, so adding
        // a built-in item cannot silently put the two on top of each
        // other. The 260-UTF-16-code-unit cap
        // lives inside this builder and is not re-checked here — a
        // second implementation of the same limit is a second chance
        // to disagree with it.
        //
        // One path key, chosen from the path the user actually typed,
        // exactly as the VHD emitter chooses between the `W2ku` and
        // `W2ru` platform codes — and, exactly as there, the key
        // decides the value's bytes too. A relative path is rewritten
        // into the Windows convention `relative_path` is defined in
        // (`/` to `\`, leading `.\`), which is what the measured
        // Hyper-V fixtures contain.
        //
        // A POSIX absolute path keeps its bytes under a key named
        // `absolute_win32_path`. That is deliberate: there is no honest
        // Win32 rendering of `/srv/images/parent.vhdx`, and the
        // alternatives are omitting the path key (which SPEC(VHDX)
        // 2.6.2.6.3 forbids), fabricating a drive letter, or refusing
        // absolute paths for vhdx alone. What a differencing chain
        // actually resolves through is `parent_linkage`, not either
        // path key. That is also why the locator carries
        // `parent_linkage` and exactly this one path key, never
        // `volume_path` (which needs a Windows volume GUID) or
        // `parent_linkage2`. Hyper-V writes more entries than that, but
        // a closer match to it is worth less than a guest that needs
        // only the one path it is handed, and adding an entry later
        // changes this emitter and nothing else. `docs/quirks/differencing.md`
        // describes how `info` renders each key back.
        let mut locator_path_buf = [0u8; vhdx::MAX_PARENT_LOCATOR_VALUE_UTF8];
        let (path_key, path_value): (&[u8], &str) = if path.as_bytes().first() == Some(&b'/') {
            (vhdx::KEY_ABSOLUTE_WIN32_PATH, path)
        } else {
            let normalised = windows_relative_parent_path(path, &mut locator_path_buf)?;
            (vhdx::KEY_RELATIVE_PATH, normalised)
        };
        vhdx::build_parent_locator(
            metadata_region,
            metadata_items_end as u32,
            &opts.parent_data_write_guid,
            path_key,
            path_value,
        )
        .map_err(map_vhdx_build_error)?;
    }

    // The BAT region is deliberately untouched by these writes,
    // differencing, dynamic or fixed. For a dynamic image it stays a
    // sparse zero hole, which is every payload entry
    // PAYLOAD_BLOCK_NOT_PRESENT and every sector-bitmap entry
    // SB_BLOCK_NOT_PRESENT — exactly what SPEC(VHDX) 2.5.1.1 says a
    // differencing child with no blocks of its own should say, so
    // there is nothing to add here rather than something forgotten. A
    // fixed image's BAT is the caller's to stream from `fixed_plan`
    // below, because it can be far larger than any buffer this planner
    // is given.

    // Region table is identical at both offsets, so both writes
    // reference the same slice.
    let rt_slice: &[u8] = rt_region;

    let mut plan = MetadataPlan::new();
    plan.push(MetadataWrite {
        byte_offset: file_id_off,
        bytes: file_id_region,
    })?;
    plan.push(MetadataWrite {
        byte_offset: header1_off,
        bytes: header1_region,
    })?;
    plan.push(MetadataWrite {
        byte_offset: header2_off,
        bytes: header2_region,
    })?;
    plan.push(MetadataWrite {
        byte_offset: rt1_off,
        bytes: rt_slice,
    })?;
    plan.push(MetadataWrite {
        byte_offset: rt2_off,
        bytes: rt_slice,
    })?;
    plan.push(MetadataWrite {
        byte_offset: metadata_off,
        bytes: metadata_region,
    })?;
    debug_assert_eq!(plan.minimum_file_size, total_file_size);

    // Built from `geometry`, the layout every write above came from, so
    // the BAT a caller fills and the region table that declares it are
    // the same geometry by construction.
    let fixed_plan = if fixed {
        Some(FixedVhdxPlan {
            layout: geometry,
            state: if opts.block_state_zero {
                vhdx::FixedBlockState::Zero
            } else {
                vhdx::FixedBlockState::FullyPresent
            },
            bat_bytes: u64::from(geometry.bat_entries)
                .checked_mul(8)
                .ok_or(CreateError::Overflow)?,
            file_length: geometry.fixed_file_length,
        })
    } else {
        None
    };

    Ok(VhdxPlan {
        metadata: plan,
        fixed: fixed_plan,
    })
}

/// Does a differencing child of `target` accept a parent the probe
/// detected as `detected`?
///
/// A differencing child must be the same format as its parent: Hyper-V
/// writes and resolves VHD parents for VHD children and VHDX parents
/// for VHDX children, and neither child format has a way to say "my
/// parent is some other format". Detection decides, not the `-F` hint,
/// because the hint is only populated when the user passes one — and
/// when the user did pass one that the parent's bytes disprove, refuse
/// rather than silently prefer the bytes. `hint` is
/// [`ImageFormat::Unknown`] when `-F` was not passed, which is
/// reachable from the CLI via `-u`.
///
/// Every other target is unconstrained: qcow2 and vmdk accept
/// mixed-format parents and this does not change that.
#[must_use]
pub fn parent_format_matches(
    target: ImageFormat,
    detected: ImageFormat,
    hint: ImageFormat,
) -> bool {
    let required = match target {
        ImageFormat::Vhd => ImageFormat::Vhd,
        ImageFormat::Vhdx => ImageFormat::Vhdx,
        _ => return true,
    };
    if detected != required {
        return false;
    }
    matches!(hint, ImageFormat::Unknown) || hint == detected
}

/// Should a backing file the header detected as `detected` be re-read
/// at its last sector, looking for a VHD footer?
///
/// A VHD's footer is the last 512 bytes of the *file*, and a
/// fixed-subformat VHD keeps no copy of it at offset 0, so header
/// detection calls a fixed parent [`ImageFormat::Raw`]. Every other
/// read path falls back to the footer before believing that — `info`,
/// `check` and `resize` all do — so `create` has to agree, or it
/// refuses as a non-VHD a parent `instar info` reports as `vpc`, and
/// one instar itself writes with `-o subformat=fixed`.
///
/// Any hint that positively asserts a non-VHD format suppresses the
/// fallback, `-F raw` included. The hint is the user asserting what the
/// file is, and it is also what the child records as its backing
/// format — so sizing the parent from a VHD footer while writing `raw`
/// into the child would have the two disagree by the footer's 512
/// bytes. Detection returns `Raw` as its catch-all as well as its real
/// answer, so without this the fallback would second-guess the hint on
/// every file it does not recognise: a genuinely raw parent whose last
/// 512 bytes happen to begin with `conectix` — image-derived, untrusted
/// bytes — would be sized from those bytes even under `-F qcow2`.
///
/// Only [`ImageFormat::Unknown`] (no hint) and [`ImageFormat::Vhd`]
/// (`-F vpc`, which agrees with the fallback) let it run. Note that
/// `-u` alone is *not* `-F raw`: it leaves the hint `Unknown`, so the
/// fallback still applies. See `docs/create.md`.
///
/// What the fallback promotes is validated by the footer's own
/// checksum: the caller reaches it through
/// `VhdFooter::parse_last_sector_verified`, so a file whose last sector
/// merely begins with `conectix` is no longer promoted, and no identity
/// field is copied out of unconstrained bytes. That is a property of the
/// footer, not of this predicate, which still decides only whether the
/// tail may be looked at at all -- and it keeps this in step with
/// `info`, `check` and `resize`, each of which now verifies the same
/// checksum before acting on a footer's fields.
#[must_use]
pub fn footer_fallback_applies(detected: ImageFormat, hint: ImageFormat) -> bool {
    match detected {
        // The header said VHD, so the footer is where the fields are.
        ImageFormat::Vhd => true,
        // The header said nothing, which a fixed VHD's does not —
        // unless the user asserted some format, in which case they win.
        ImageFormat::Raw => matches!(hint, ImageFormat::Unknown | ImageFormat::Vhd),
        _ => false,
    }
}

#[cfg(test)]
extern crate std;

/// The differencing parent-acceptance truth table.
///
/// These two predicates decide, for every `create -b`, whether a parent
/// is refused and whether its bytes are re-read. They live here rather
/// than in the operation binary because `src/operations/create` is
/// excluded from `cargo test --workspace` (see the `--exclude create-op`
/// line in the Makefile), so a unit test written beside them there would
/// never run. Proving the table costs no VM round trip.
#[cfg(test)]
mod parent_acceptance_tests {
    use super::*;

    const EVERY_FORMAT: [ImageFormat; 6] = [
        ImageFormat::Raw,
        ImageFormat::Qcow2,
        ImageFormat::Vmdk4,
        ImageFormat::Vhd,
        ImageFormat::Vhdx,
        ImageFormat::Unknown,
    ];

    #[test]
    fn a_vpc_child_takes_a_vhd_parent_and_nothing_else() {
        for detected in EVERY_FORMAT {
            let accepted = parent_format_matches(ImageFormat::Vhd, detected, ImageFormat::Unknown);
            assert_eq!(
                accepted,
                detected == ImageFormat::Vhd,
                "detected {detected:?}"
            );
        }
    }

    #[test]
    fn a_vhdx_child_takes_a_vhdx_parent_and_nothing_else() {
        for detected in EVERY_FORMAT {
            let accepted = parent_format_matches(ImageFormat::Vhdx, detected, ImageFormat::Unknown);
            assert_eq!(
                accepted,
                detected == ImageFormat::Vhdx,
                "detected {detected:?}"
            );
        }
    }

    /// qcow2 and vmdk record a parent by path and never resolve it by
    /// format, so every combination is accepted — including the ones
    /// the vpc and vhdx rows above refuse.
    #[test]
    fn every_other_target_accepts_every_parent() {
        for target in [ImageFormat::Qcow2, ImageFormat::Vmdk4, ImageFormat::Raw] {
            for detected in EVERY_FORMAT {
                for hint in EVERY_FORMAT {
                    assert!(
                        parent_format_matches(target, detected, hint),
                        "{target:?} refused {detected:?} with hint {hint:?}"
                    );
                }
            }
        }
    }

    /// An absent `-F` is not an assertion, so it cannot contradict the
    /// bytes; a present one that does is refused rather than ignored.
    #[test]
    fn a_hint_the_bytes_disprove_is_refused() {
        assert!(parent_format_matches(
            ImageFormat::Vhd,
            ImageFormat::Vhd,
            ImageFormat::Unknown
        ));
        assert!(parent_format_matches(
            ImageFormat::Vhd,
            ImageFormat::Vhd,
            ImageFormat::Vhd
        ));
        assert!(!parent_format_matches(
            ImageFormat::Vhd,
            ImageFormat::Vhd,
            ImageFormat::Raw
        ));
        assert!(!parent_format_matches(
            ImageFormat::Vhdx,
            ImageFormat::Vhdx,
            ImageFormat::Vhd
        ));
    }

    /// The fallback exists for the fixed VHD that detects as `Raw`, so
    /// that row is the one that must be true, and `-F raw` is the one
    /// spelling that turns it off.
    #[test]
    fn a_hint_that_contradicts_vhd_suppresses_the_fallback() {
        // Detection returns `Raw` for anything it does not recognise,
        // so this arm decides what happens to every unrecognised file.
        // Only "no hint" and "the user said vpc" may follow it to the
        // footer; a positively asserted qcow2/vmdk/vhdx/raw parent is
        // taken at the user's word, so untrusted tail bytes that happen
        // to start with `conectix` cannot re-classify it.
        assert!(footer_fallback_applies(
            ImageFormat::Raw,
            ImageFormat::Unknown
        ));
        assert!(footer_fallback_applies(ImageFormat::Raw, ImageFormat::Vhd));
        for hint in [
            ImageFormat::Raw,
            ImageFormat::Qcow2,
            ImageFormat::Vmdk4,
            ImageFormat::Vhdx,
        ] {
            assert!(
                !footer_fallback_applies(ImageFormat::Raw, hint),
                "hint {hint:?} did not suppress the fallback"
            );
        }
    }

    #[test]
    fn a_bare_unsafe_flag_still_follows_the_footer() {
        // `-u` without `-F` leaves the hint Unknown, so it does not
        // suppress the fallback -- unlike `-F raw`, which does.
        // Documented in docs/create.md as the difference between the
        // two spellings of "assume raw", and measured through the CLI
        // by `test_create_honours_an_explicit_raw_backing_hint`.
        assert!(footer_fallback_applies(
            ImageFormat::Raw,
            ImageFormat::Unknown
        ));
        assert!(!footer_fallback_applies(ImageFormat::Raw, ImageFormat::Raw));
    }

    /// A header that named VHD is re-read whatever the hint says: the
    /// footer is simply where a VHD's fields live.
    #[test]
    fn a_vhd_header_is_always_followed_to_its_footer() {
        for hint in EVERY_FORMAT {
            assert!(
                footer_fallback_applies(ImageFormat::Vhd, hint),
                "hint {hint:?}"
            );
        }
    }

    /// Every format with a parser of its own is sized from its header,
    /// so re-reading the tail would be wasted I/O at best and a
    /// misdetection at worst.
    #[test]
    fn a_recognised_non_vhd_format_is_never_re_read() {
        for detected in [
            ImageFormat::Qcow2,
            ImageFormat::Vmdk4,
            ImageFormat::Vhdx,
            ImageFormat::Unknown,
        ] {
            for hint in EVERY_FORMAT {
                assert!(
                    !footer_fallback_applies(detected, hint),
                    "{detected:?} re-read with hint {hint:?}"
                );
            }
        }
    }
}

/// The Windows rendering of a relative parent path, at the level of the
/// function rather than of an emitted image.
///
/// `tests/round_trip.rs` asserts the same rule against the bytes both
/// emitters actually write; what this adds is the two things no image
/// can show — the exact-fit and one-past-fit behaviour of the
/// caller-supplied buffer, which is what stands in for an allocator in a
/// `no_std` crate.
#[cfg(test)]
mod windows_relative_parent_path_tests {
    use super::*;

    /// Normalise into a generously sized buffer and compare.
    fn render(path: &str) -> std::string::String {
        let mut buf = [0u8; vhd::MAX_PARENT_NAME_UTF8];
        let out = windows_relative_parent_path(path, &mut buf).expect("normalise");
        std::string::String::from(out)
    }

    /// Normalise and return the refusal, for the paths that have one.
    fn refuse(path: &str) -> CreateError {
        let mut buf = [0u8; vhd::MAX_PARENT_NAME_UTF8];
        windows_relative_parent_path(path, &mut buf).expect_err("should refuse")
    }

    #[test]
    fn a_bare_name_gains_the_prefix() {
        assert_eq!(render("parent.vhd"), r".\parent.vhd");
    }

    #[test]
    fn a_leading_dot_slash_is_replaced_not_doubled() {
        assert_eq!(render("./parent.vhd"), r".\parent.vhd");
        assert_eq!(render("./sub/parent.vhd"), r".\sub\parent.vhd");
        // `..` is not `.`: only an exact `./` prefix is consumed.
        assert_eq!(render("../parent.vhd"), r".\..\parent.vhd");
        // A lone `.` is not a prefix either — there is no separator.
        assert_eq!(render(".hidden.vhd"), r".\.hidden.vhd");
    }

    #[test]
    fn repeated_separators_and_dot_components_collapse() {
        // All four are the same file as `./parent.vhd` on POSIX, so all
        // four must emit the same locator. Consuming only one `./` left
        // `.\\parent.vhd`, which a Windows reader takes as a UNC-ish
        // root rather than a sibling file.
        for spelling in [
            "./parent.vhd",
            ".//parent.vhd",
            "././parent.vhd",
            ".///parent.vhd",
        ] {
            assert_eq!(render(spelling), r".\parent.vhd", "{spelling}");
        }
        // Interior runs collapse for the same reason.
        assert_eq!(render("sub//parent.vhd"), r".\sub\parent.vhd");
        assert_eq!(render(".//sub///parent.vhd"), r".\sub\parent.vhd");
        // A path that is nothing but separators and dots names no file.
        assert!(matches!(refuse(".//"), CreateError::BackingFileUnsupported));
    }

    #[test]
    fn a_relative_path_that_is_only_dots_is_refused() {
        // `rest` empties out, so the bare `.\` that would otherwise be
        // emitted -- naming the containing directory rather than any
        // file -- never reaches `build_parent_locator`.
        for spelling in ["./", ".//", "././"] {
            assert!(
                matches!(refuse(spelling), CreateError::BackingFileUnsupported),
                "{spelling}"
            );
        }
    }

    #[test]
    fn every_separator_is_translated() {
        assert_eq!(render("sub/dir/parent.vhd"), r".\sub\dir\parent.vhd");
    }

    /// Multi-byte characters survive: `/` is ASCII and ASCII bytes never
    /// occur inside a UTF-8 sequence, so a byte-wise substitution cannot
    /// corrupt one.
    #[test]
    fn non_ascii_characters_are_untouched() {
        assert_eq!(render("répertoire/pärent.vhd"), r".\répertoire\pärent.vhd");
        assert_eq!(render("\u{1F600}/x.vhd"), ".\\\u{1F600}\\x.vhd");
    }

    /// The buffer bound: exactly enough succeeds, one byte less refuses
    /// as [`CreateError::ParentNameTooLong`].
    #[test]
    fn the_buffer_bound_is_input_length_plus_two() {
        let path = "parent.vhd";
        let mut exact = [0u8; 12];
        assert_eq!(
            windows_relative_parent_path(path, &mut exact),
            Ok(r".\parent.vhd"),
        );
        let mut short = [0u8; 11];
        assert_eq!(
            windows_relative_parent_path(path, &mut short),
            Err(CreateError::ParentNameTooLong),
        );
    }

    /// A consumed `./` gives the two bytes back, so this needs no more
    /// room than the input.
    #[test]
    fn a_consumed_dot_slash_costs_nothing() {
        let mut exact = [0u8; 12];
        assert_eq!(
            windows_relative_parent_path("./parent.vhd", &mut exact),
            Ok(r".\parent.vhd"),
        );
    }

    /// A literal backslash is refused rather than rendered, because
    /// the rendering is what makes a backslash mean "separator": the
    /// two paths below would otherwise emit the same locator, and a
    /// VHDX child has no second record of its parent's path to
    /// disambiguate with. The refusal is its own error, not
    /// `ParentNameTooLong`, because nothing here is too long.
    /// An empty relative path renders as a bare prefix naming the
    /// containing directory, which is why it is refused before the
    /// rendering rather than by the locator builder's own empty check
    /// -- by then it is no longer empty. Not reachable from the CLI,
    /// where the host rejects `-b ""`, but `fuzz_create_emitters`
    /// drives the planners directly.
    #[test]
    fn an_empty_path_is_refused_before_it_gains_a_prefix() {
        assert_eq!(refuse(""), CreateError::BackingFileUnsupported);
        // `./` is the same case: the check is on what is left after
        // the prefix is consumed, not on the input.
        assert_eq!(refuse("./"), CreateError::BackingFileUnsupported);
        assert_eq!(render("./x"), r".\x");
    }

    #[test]
    fn a_literal_backslash_is_refused_not_rendered() {
        assert_eq!(
            render("a/b.vhd"),
            r".\a\b.vhd",
            "the separator case is the one the refusal protects",
        );
        assert_eq!(refuse(r"a\b.vhd"), CreateError::ParentPathNotRepresentable);
        // Anywhere in the path, not just between components.
        assert_eq!(
            refuse(r"back\slash.vhd"),
            CreateError::ParentPathNotRepresentable
        );
        assert_eq!(
            refuse(r".\parent.vhd"),
            CreateError::ParentPathNotRepresentable
        );
        assert_eq!(
            refuse(r"sub/dir\parent.vhd"),
            CreateError::ParentPathNotRepresentable
        );
        assert_eq!(
            refuse("trailing.vhd\\"),
            CreateError::ParentPathNotRepresentable
        );
    }

    /// Every *other* byte survives, so the refusal is as narrow as the
    /// ambiguity that motivates it. A colon, a drive-letter-shaped
    /// prefix and a `..` component are all Windows-meaningful in some
    /// reading, but none of them is produced by the rendering, so none
    /// of them can be confused with something instar introduced.
    #[test]
    fn only_backslash_is_refused() {
        assert_eq!(render("c:parent.vhd"), r".\c:parent.vhd");
        assert_eq!(render("../parent.vhd"), r".\..\parent.vhd");
        assert_eq!(render("a*b?.vhd"), r".\a*b?.vhd");
        assert_eq!(render("\u{1F600}.vhd"), ".\\\u{1F600}.vhd");
    }
}

#[cfg(test)]
mod qcow2_plan_tests {
    use super::*;
    use std::vec;

    /// Materialise a plan's writes into a contiguous byte vector of
    /// length `plan.minimum_file_size`, zero-filling any gaps.
    fn materialise(plan: &MetadataPlan<'_>) -> std::vec::Vec<u8> {
        let mut buf = std::vec![0u8; plan.minimum_file_size as usize];
        for w in plan.writes() {
            let start = w.byte_offset as usize;
            let end = start + w.bytes.len();
            buf[start..end].copy_from_slice(w.bytes);
        }
        buf
    }

    fn default_opts(virtual_size: u64) -> Qcow2CreateOpts<'static> {
        Qcow2CreateOpts {
            virtual_size,
            cluster_size: 65536,
            refcount_bits: 16,
            extended_l2: false,
            lazy_refcounts: false,
            compat_v3: true,
            backing: None,
            preallocation: qcow2::create::Preallocation::Off,
        }
    }

    fn run_round_trip(opts: &Qcow2CreateOpts<'_>) -> std::vec::Vec<u8> {
        let mut scratch = vec![0u8; QCOW2_MAX_METADATA_SCRATCH];
        let plan = plan_qcow2(opts, &mut scratch).expect("plan");
        // Structural invariants:
        let sum: u64 = plan.writes().iter().map(|w| w.bytes.len() as u64).sum();
        assert_eq!(plan.total_metadata_bytes, sum);
        let max_end: u64 = plan
            .writes()
            .iter()
            .map(|w| w.byte_offset + w.bytes.len() as u64)
            .max()
            .unwrap_or(0);
        assert_eq!(plan.minimum_file_size, max_end);
        materialise(&plan)
    }

    #[test]
    fn plan_qcow2_default_1mib_round_trips() {
        let opts = default_opts(1 << 20);
        let bytes = run_round_trip(&opts);
        let parsed = qcow2::QcowHeader::parse(&bytes).expect("parse header");
        assert_eq!(parsed.version, 3);
        assert_eq!(parsed.virtual_size, 1 << 20);
        assert_eq!(parsed.cluster_size, 65536);
        assert!(!parsed.extended_l2);
        assert_eq!(parsed.crypt_method, 0);
    }

    #[test]
    fn plan_qcow2_cluster_512_round_trips() {
        let mut opts = default_opts(1 << 30);
        opts.cluster_size = 512;
        let bytes = run_round_trip(&opts);
        let parsed = qcow2::QcowHeader::parse(&bytes).expect("parse header");
        assert_eq!(parsed.cluster_size, 512);
        assert_eq!(parsed.virtual_size, 1 << 30);
    }

    #[test]
    fn plan_qcow2_extended_l2_round_trips() {
        let mut opts = default_opts(1 << 30);
        opts.extended_l2 = true;
        let bytes = run_round_trip(&opts);
        let parsed = qcow2::QcowHeader::parse(&bytes).expect("parse header");
        assert!(parsed.extended_l2);
    }

    #[test]
    fn plan_qcow2_refuses_extended_l2_below_the_subcluster_floor() {
        // `create -f qcow2 -o extended_l2=on,cluster_size=4k` wrote an
        // image qemu-img refuses to open ("Unsupported subcluster size:
        // 128"), and `qemu-img create` refuses the same request. A file
        // with no reader is worse than a refused request (issue #805).
        for cluster_size in [512u32, 4096, 8192] {
            let mut opts = default_opts(1 << 30);
            opts.extended_l2 = true;
            opts.cluster_size = cluster_size;
            let mut scratch = vec![0u8; QCOW2_MAX_METADATA_SCRATCH];
            assert_eq!(
                plan_qcow2(&opts, &mut scratch).err(),
                Some(CreateError::InvalidClusterSize),
                "extended_l2 with a {cluster_size}-byte cluster must be refused"
            );

            // The same cluster size without the feature is ordinary.
            opts.extended_l2 = false;
            assert!(plan_qcow2(&opts, &mut scratch).is_ok());
        }

        // 16 KiB clusters give exactly 512-byte subclusters, the
        // smallest qemu accepts.
        let mut opts = default_opts(1 << 30);
        opts.extended_l2 = true;
        opts.cluster_size = 1 << qcow2::MIN_EXTENDED_L2_CLUSTER_BITS;
        let bytes = run_round_trip(&opts);
        let parsed = qcow2::QcowHeader::parse(&bytes).expect("parse header");
        assert!(parsed.extended_l2);
        assert_eq!(parsed.cluster_size, 16384);
    }

    #[test]
    fn plan_qcow2_refcount_bits_1_round_trips() {
        let mut opts = default_opts(1 << 30);
        opts.refcount_bits = 1;
        let bytes = run_round_trip(&opts);
        // build_header now derives refcount_order from refcount_bits, so the
        // header's declared width matches the 1-bit-packed refcount blocks
        // (previously it hardcoded refcount_order=4 and corrupted sub-byte
        // images — instar #365).
        let parsed = qcow2::QcowHeader::parse(&bytes).expect("parse header");
        assert_eq!(parsed.virtual_size, 1 << 30);
        assert_eq!(parsed.refcount_bits, 1);
    }

    #[test]
    fn plan_qcow2_lazy_refcounts_round_trips() {
        let mut opts = default_opts(1 << 30);
        opts.lazy_refcounts = true;
        let bytes = run_round_trip(&opts);
        let parsed = qcow2::QcowHeader::parse(&bytes).expect("parse header");
        assert!(parsed.lazy_refcounts);
    }

    #[test]
    fn plan_qcow2_backing_file_round_trips() {
        let mut opts = default_opts(1 << 30);
        let backing = BackingRef {
            path: b"../backing.qcow2",
            format: Some(ImageFormat::Qcow2),
        };
        opts.backing = Some(backing);
        let bytes = run_round_trip(&opts);
        let parsed = qcow2::QcowHeader::parse(&bytes).expect("parse header");
        assert_eq!(parsed.backing_file_size as usize, backing.path.len());
        let off = parsed.backing_file_offset as usize;
        assert_eq!(&bytes[off..off + backing.path.len()], backing.path);
        let exts = qcow2::parse_header_extensions(&bytes, &parsed);
        assert_eq!(exts.backing_format.as_str(), "qcow2");
    }

    #[test]
    fn plan_qcow2_records_an_iso_backing_as_raw() {
        // The record names a qemu *driver*, and qemu has none called
        // `iso`: an overlay recording it is one qemu-img refuses to
        // open. An ISO is read through the raw driver, so that is
        // the name written -- the spelling `rebase` records too,
        // from the same `ImageFormat::qemu_driver_name` table.
        let mut opts = default_opts(1 << 30);
        opts.backing = Some(BackingRef {
            path: b"base.iso",
            format: Some(ImageFormat::Iso),
        });
        let bytes = run_round_trip(&opts);
        let parsed = qcow2::QcowHeader::parse(&bytes).expect("parse header");
        let exts = qcow2::parse_header_extensions(&bytes, &parsed);
        let data = exts.backing_format_offset;
        assert_eq!(&bytes[data..data + exts.backing_format_len], b"raw");
    }

    #[test]
    fn plan_qcow2_minimum_file_size_matches_layout() {
        let opts = default_opts(1 << 30);
        let mut scratch = vec![0u8; QCOW2_MAX_METADATA_SCRATCH];
        let plan = plan_qcow2(&opts, &mut scratch).expect("plan");
        // The layout's total_file_size and the plan's
        // minimum_file_size should agree.
        let layout = qcow2::create::compute_layout(
            opts.virtual_size,
            16,
            16,
            false,
            qcow2::create::Preallocation::Off,
        )
        .unwrap();
        assert_eq!(plan.minimum_file_size, layout.total_file_size);
    }

    #[test]
    fn plan_qcow2_rejects_invalid_cluster_size() {
        let mut opts = default_opts(1 << 20);
        opts.cluster_size = 1000; // not a power of two
        let mut scratch = vec![0u8; QCOW2_MAX_METADATA_SCRATCH];
        assert!(matches!(
            plan_qcow2(&opts, &mut scratch),
            Err(CreateError::InvalidClusterSize)
        ));
    }

    #[test]
    fn plan_qcow2_rejects_zero_virtual_size() {
        let opts = default_opts(0);
        let mut scratch = vec![0u8; QCOW2_MAX_METADATA_SCRATCH];
        assert!(matches!(
            plan_qcow2(&opts, &mut scratch),
            Err(CreateError::InvalidVirtualSize)
        ));
    }

    #[test]
    fn plan_qcow2_rejects_too_small_scratch() {
        let opts = default_opts(1 << 20);
        let mut scratch = [0u8; 32];
        assert!(matches!(
            plan_qcow2(&opts, &mut scratch),
            Err(CreateError::ScratchTooSmall)
        ));
    }

    #[test]
    fn plan_qcow2_handles_many_refcount_blocks() {
        // virtual_size=32 GiB with cluster_size=512 forces ~130
        // refcount blocks. They must coalesce into a single
        // MetadataWrite so the plan's inline write storage doesn't
        // overflow.
        //
        // This used to pair those 512-byte clusters with extended_l2,
        // which `qemu-img create` refuses and its driver cannot open,
        // and which `plan_qcow2` now refuses too (issue #805). The
        // small cluster size is what makes the refcount blocks
        // numerous; the feature flag was incidental.
        let opts = Qcow2CreateOpts {
            virtual_size: 1u64 << 35,
            cluster_size: 512,
            refcount_bits: 16,
            extended_l2: false,
            lazy_refcounts: false,
            compat_v3: true,
            backing: None,
            preallocation: qcow2::create::Preallocation::Off,
        };
        let mut scratch = vec![0u8; QCOW2_MAX_METADATA_SCRATCH];
        let plan = plan_qcow2(&opts, &mut scratch).expect("plan");
        // Header + L1 + reftable + one coalesced refblocks region = 4.
        assert_eq!(plan.writes().len(), 4);
    }

    #[test]
    fn plan_qcow2_writes_dont_overlap() {
        let opts = default_opts(1 << 30);
        let mut scratch = vec![0u8; QCOW2_MAX_METADATA_SCRATCH];
        let plan = plan_qcow2(&opts, &mut scratch).expect("plan");
        let mut sorted: std::vec::Vec<&MetadataWrite<'_>> = plan.writes().iter().collect();
        sorted.sort_by_key(|w| w.byte_offset);
        for pair in sorted.windows(2) {
            let prev = pair[0];
            let next = pair[1];
            assert!(
                prev.byte_offset + prev.bytes.len() as u64 <= next.byte_offset,
                "overlap between writes",
            );
        }
    }
}

#[cfg(test)]
mod vmdk_plan_tests {
    use super::*;
    use std::vec;

    fn materialise(plan: &MetadataPlan<'_>) -> std::vec::Vec<u8> {
        let mut buf = std::vec![0u8; plan.minimum_file_size as usize];
        for w in plan.writes() {
            let start = w.byte_offset as usize;
            let end = start + w.bytes.len();
            buf[start..end].copy_from_slice(w.bytes);
        }
        buf
    }

    fn default_opts(virtual_size: u64) -> VmdkCreateOpts<'static> {
        VmdkCreateOpts {
            virtual_size,
            subformat: VmdkSubformat::MonolithicSparse,
            grain_size: 65536,
            backing: None,
            parent_cid: None,
        }
    }

    fn run(opts: &VmdkCreateOpts<'_>) -> std::vec::Vec<u8> {
        let mut scratch = vec![0u8; VMDK_MAX_METADATA_SCRATCH];
        let plan = plan_vmdk(opts, &mut scratch).expect("plan");
        let sum: u64 = plan.writes().iter().map(|w| w.bytes.len() as u64).sum();
        assert_eq!(plan.total_metadata_bytes, sum);
        let max_end: u64 = plan
            .writes()
            .iter()
            .map(|w| w.byte_offset + w.bytes.len() as u64)
            .max()
            .unwrap_or(0);
        assert_eq!(plan.minimum_file_size, max_end);
        materialise(&plan)
    }

    #[test]
    fn plan_vmdk_monolithic_sparse_1mib_round_trips() {
        let opts = default_opts(1 << 20);
        let bytes = run(&opts);
        let parsed = vmdk::Vmdk4Header::parse(&bytes).expect("parse header");
        assert_eq!(parsed.virtual_size, 1 << 20);
        assert_eq!(parsed.grain_size_sectors * 512, 65536);
    }

    #[test]
    fn plan_vmdk_monolithic_sparse_1gib_grain_4k() {
        let mut opts = default_opts(1 << 30);
        opts.grain_size = 4096;
        let bytes = run(&opts);
        let parsed = vmdk::Vmdk4Header::parse(&bytes).expect("parse header");
        assert_eq!(parsed.virtual_size, 1 << 30);
        assert_eq!(parsed.cluster_size, 4096);
    }

    #[test]
    fn plan_vmdk_records_the_size_asked_for_not_the_next_grain() {
        // 16 MiB + 512 bytes: one sector past a 64 KiB grain. qemu-img
        // 10.0.13 records 32769 sectors for the same request, in both the
        // header and the descriptor's extent line; rounding on to the next
        // grain recorded 32896, claiming 64512 bytes of address space the
        // caller never asked for (issue #904).
        let target: u64 = (16 << 20) + 512;
        let opts = default_opts(target);
        let bytes = run(&opts);
        let parsed = vmdk::Vmdk4Header::parse(&bytes).expect("parse header");
        assert_eq!(parsed.virtual_size, target);

        // The extent line has to agree with the header: a descriptor that
        // declares a different size is an image whose two readers disagree.
        let desc = &bytes[512..512 + (vmdk::DESC_SECTORS * 512) as usize];
        let end = desc.iter().position(|&b| b == 0).unwrap_or(desc.len());
        let text = core::str::from_utf8(&desc[..end]).expect("descriptor utf8");
        let extent = text
            .lines()
            .find(|l| l.starts_with("RW "))
            .expect("extent line");
        let declared: u64 = extent
            .split_whitespace()
            .nth(1)
            .expect("extent line sector count")
            .parse()
            .expect("extent line sector count is a number");
        assert_eq!(declared, target / 512, "extent line in {text}");
    }

    #[test]
    fn plan_vmdk_rounds_a_sub_sector_size_up_to_a_whole_sector() {
        // A capacity is a count of 512-byte sectors, so a size that is not
        // a whole number of them has to round up: truncating would drop the
        // final partial sector, and the bytes there are part of the image
        // the caller asked for. The CLI rounds before it gets here, so only
        // a direct caller of this function can see the difference -- which
        // is why it is pinned here rather than through `instar create`.
        let opts = default_opts(1000);
        let bytes = run(&opts);
        let parsed = vmdk::Vmdk4Header::parse(&bytes).expect("parse header");
        assert_eq!(parsed.virtual_size, 1024, "1000 bytes needs two sectors");

        // qemu-img agrees: `qemu-img create -f vmdk q.vmdk 1000` records
        // capacity 2, measured against qemu-img 10.0.13.
        let opts = default_opts(513);
        let bytes = run(&opts);
        let parsed = vmdk::Vmdk4Header::parse(&bytes).expect("parse header");
        assert_eq!(parsed.virtual_size, 1024);
    }

    #[test]
    fn plan_vmdk_still_reaches_the_last_sector_of_a_partial_grain() {
        // The capacity is no longer a whole number of grains, so the grain
        // directory is the thing that must still round up: its entries have
        // to reach the image's final sector, or the last partial grain has
        // no metadata behind it and the bytes there cannot be written. The
        // file length is the evidence -- the plan reserves the directory it
        // sized, so a directory sized by truncation leaves a shorter file.
        let target: u64 = (16 << 20) + 512;
        let opts = default_opts(target);
        let bytes = run(&opts);
        let parsed = vmdk::Vmdk4Header::parse(&bytes).expect("parse header");
        let grain_sectors = parsed.grain_size_sectors;
        let full = vmdk::Vmdk4HeaderFull::parse(&bytes[..512]).expect("parse full header");
        let sectors_per_gt = full.num_gtes_per_gt as u64 * grain_sectors;
        let gd_entries = (target / 512).div_ceil(sectors_per_gt);
        assert!(
            gd_entries * sectors_per_gt >= target / 512,
            "the grain tables stop short of the image's last sector"
        );
        // And the grain directory the plan actually wrote is that large.
        let gd_bytes = gd_entries as usize * 4;
        let gd_offset = full.gd_offset_sectors as usize * 512;
        assert!(
            bytes.len() >= gd_offset + gd_bytes,
            "the file is too short to hold {gd_entries} grain-directory entries"
        );
    }

    #[test]
    fn plan_vmdk_stream_optimized_round_trips() {
        let mut opts = default_opts(1 << 20);
        opts.subformat = VmdkSubformat::StreamOptimized;
        let bytes = run(&opts);
        let parsed = vmdk::Vmdk4Header::parse(&bytes).expect("parse header");
        assert_eq!(parsed.virtual_size, 1 << 20);
        assert_eq!(parsed.version, 3);
    }

    #[test]
    fn plan_vmdk_with_backing_embeds_path_in_descriptor() {
        let mut opts = default_opts(1 << 20);
        let path = b"../parent.vmdk";
        opts.backing = Some(BackingRef {
            path,
            format: Some(ImageFormat::Vmdk4),
        });
        let bytes = run(&opts);
        // Locate the descriptor (starts at sector 1).
        let desc = &bytes[512..512 + (vmdk::DESC_SECTORS * 512) as usize];
        let needle = b"parentFileNameHint=\"../parent.vmdk\"";
        assert!(
            desc.windows(needle.len()).any(|w| w == needle),
            "descriptor missing parentFileNameHint",
        );
    }

    #[test]
    fn plan_vmdk_rejects_deferred_subformat() {
        // Every subformat the planner does not emit, not just the first:
        // a sparse geometry exists for the split subformats now, and the
        // planner still refusing them is what keeps that geometry from
        // being reachable through `create` before anything wires it up.
        for subformat in [
            VmdkSubformat::MonolithicFlat,
            VmdkSubformat::TwoGbMaxExtentSparse,
            VmdkSubformat::TwoGbMaxExtentFlat,
        ] {
            let mut opts = default_opts(1 << 20);
            opts.subformat = subformat;
            let mut scratch = vec![0u8; VMDK_MAX_METADATA_SCRATCH];
            assert!(
                matches!(
                    plan_vmdk(&opts, &mut scratch),
                    Err(CreateError::InvalidSubformat)
                ),
                "{subformat:?} should be refused"
            );
        }
    }

    #[test]
    fn plan_vmdk_rejects_bad_grain_size() {
        let mut opts = default_opts(1 << 20);
        opts.grain_size = 1000; // not power of two
        let mut scratch = vec![0u8; VMDK_MAX_METADATA_SCRATCH];
        assert!(matches!(
            plan_vmdk(&opts, &mut scratch),
            Err(CreateError::InvalidGrainSize)
        ));
    }

    #[test]
    fn plan_vmdk_rejects_capacity_overflow() {
        // virtual_size = u64::MAX must return Overflow, not panic.
        // Regression test for coverage-fuzz panics at lib.rs:526
        // (github.com/shakenfist/instar issues #309, #314, #318, #322,
        // #328, #331, #339). The refusal comes from the grain-directory
        // entry count, which such a size pushes past u32; the capacity
        // itself no longer multiplies, so it cannot overflow there.
        let mut opts = default_opts(u64::MAX);
        opts.grain_size = 65536;
        let mut scratch = vec![0u8; VMDK_MAX_METADATA_SCRATCH];
        assert!(matches!(
            plan_vmdk(&opts, &mut scratch),
            Err(CreateError::Overflow)
        ));
    }

    #[test]
    fn plan_vmdk_writes_dont_overlap() {
        let opts = default_opts(1 << 30);
        let mut scratch = vec![0u8; VMDK_MAX_METADATA_SCRATCH];
        let plan = plan_vmdk(&opts, &mut scratch).expect("plan");
        let mut sorted: std::vec::Vec<&MetadataWrite<'_>> = plan.writes().iter().collect();
        sorted.sort_by_key(|w| w.byte_offset);
        for pair in sorted.windows(2) {
            let prev = pair[0];
            let next = pair[1];
            assert!(prev.byte_offset + prev.bytes.len() as u64 <= next.byte_offset);
        }
    }
}

#[cfg(test)]
mod vhd_plan_tests {
    use super::*;
    use std::vec;

    fn materialise(plan: &MetadataPlan<'_>) -> std::vec::Vec<u8> {
        let mut buf = std::vec![0u8; plan.minimum_file_size as usize];
        for w in plan.writes() {
            let start = w.byte_offset as usize;
            let end = start + w.bytes.len();
            buf[start..end].copy_from_slice(w.bytes);
        }
        buf
    }

    fn default_dynamic(virtual_size: u64) -> VhdCreateOpts<'static> {
        VhdCreateOpts {
            virtual_size,
            subformat: VhdSubformat::Dynamic,
            block_size: 2 * 1024 * 1024, // 2 MiB
            backing: None,
            parent_unique_id: [0; 16],
            parent_timestamp: 0,
        }
    }

    fn default_fixed(virtual_size: u64) -> VhdCreateOpts<'static> {
        VhdCreateOpts {
            virtual_size,
            subformat: VhdSubformat::Fixed,
            block_size: 0,
            backing: None,
            parent_unique_id: [0; 16],
            parent_timestamp: 0,
        }
    }

    fn run(opts: &VhdCreateOpts<'_>) -> std::vec::Vec<u8> {
        let mut scratch = vec![0u8; VHD_MAX_METADATA_SCRATCH];
        let plan = plan_vhd(opts, &mut scratch).expect("plan");
        let sum: u64 = plan.writes().iter().map(|w| w.bytes.len() as u64).sum();
        assert_eq!(plan.total_metadata_bytes, sum);
        let max_end: u64 = plan
            .writes()
            .iter()
            .map(|w| w.byte_offset + w.bytes.len() as u64)
            .max()
            .unwrap_or(0);
        assert_eq!(plan.minimum_file_size, max_end);
        materialise(&plan)
    }

    #[test]
    fn plan_vhd_dynamic_1mib_round_trips() {
        let opts = default_dynamic(1 << 20);
        let bytes = run(&opts);
        // Tail footer should parse.
        let footer = vhd::VhdFooter::parse(&bytes[bytes.len() - 512..]).expect("parse footer");
        assert_eq!(footer.current_size, 1 << 20);
        assert_eq!(footer.disk_type, vhd::DISK_TYPE_DYNAMIC);
    }

    #[test]
    fn plan_vhd_dynamic_1gib_round_trips() {
        let opts = default_dynamic(1 << 30);
        let bytes = run(&opts);
        let footer = vhd::VhdFooter::parse(&bytes[bytes.len() - 512..]).expect("parse footer");
        assert_eq!(footer.current_size, 1 << 30);
        // Head copy should also parse identically.
        let head = vhd::VhdFooter::parse(&bytes[..512]).expect("parse head footer");
        assert_eq!(head.current_size, 1 << 30);
        assert_eq!(head.disk_type, vhd::DISK_TYPE_DYNAMIC);
    }

    #[test]
    fn plan_vhd_fixed_round_trips() {
        let opts = default_fixed(1 << 20);
        let bytes = run(&opts);
        // File size should be virtual_size + 512.
        assert_eq!(bytes.len() as u64, (1 << 20) + 512);
        let footer = vhd::VhdFooter::parse(&bytes[bytes.len() - 512..]).expect("parse footer");
        assert_eq!(footer.current_size, 1 << 20);
        assert_eq!(footer.disk_type, vhd::DISK_TYPE_FIXED);
    }

    #[test]
    fn plan_vhd_dynamic_bat_all_unallocated() {
        let opts = default_dynamic(1 << 20);
        let bytes = run(&opts);
        // BAT begins at offset 1536 (sector 3).
        let bat_start = 1536;
        // virtual_size 1 MiB / block_size 2 MiB = 1 entry
        let entry = u32::from_be_bytes([
            bytes[bat_start],
            bytes[bat_start + 1],
            bytes[bat_start + 2],
            bytes[bat_start + 3],
        ]);
        assert_eq!(entry, 0xFFFF_FFFF);
    }

    /// A `Fixed` VHD still refuses a backing reference: `disk_type = 4`
    /// needs the BAT and dynamic header a fixed image does not have.
    /// The `Dynamic` arm emits a differencing child instead;
    /// `plan_vhd_dynamic_accepts_backing` below covers it.
    #[test]
    fn plan_vhd_fixed_rejects_backing() {
        let mut opts = default_fixed(1 << 20);
        opts.backing = Some(BackingRef {
            path: b"parent.vhd",
            format: Some(ImageFormat::Vhd),
        });
        let mut scratch = vec![0u8; VHD_MAX_METADATA_SCRATCH];
        assert!(matches!(
            plan_vhd(&opts, &mut scratch),
            Err(CreateError::BackingFileUnsupported)
        ));
    }

    /// The counterpart the `Fixed` refusal above no longer covers: a
    /// `Dynamic` VHD with a backing reference is accepted and planned as a
    /// differencing child. Its layout, fields and encodings are covered in
    /// depth by `tests/round_trip.rs`; this is the one-line statement that
    /// the two subformats now diverge here.
    #[test]
    fn plan_vhd_dynamic_accepts_backing() {
        let mut opts = default_dynamic(1 << 20);
        opts.backing = Some(BackingRef {
            path: b"parent.vhd",
            format: Some(ImageFormat::Vhd),
        });
        let mut scratch = vec![0u8; VHD_MAX_METADATA_SCRATCH];
        let plan = plan_vhd(&opts, &mut scratch).expect("differencing plan");
        // Five writes rather than four: the locator platform data region.
        assert_eq!(plan.writes().len(), 5);
        let bytes = materialise(&plan);
        let footer = vhd::VhdFooter::parse(&bytes[bytes.len() - 512..]).expect("parse footer");
        assert_eq!(footer.disk_type, vhd::DISK_TYPE_DIFFERENCING);
    }

    #[test]
    fn plan_vhd_rejects_bad_block_size() {
        let mut opts = default_dynamic(1 << 20);
        opts.block_size = 1000;
        let mut scratch = vec![0u8; VHD_MAX_METADATA_SCRATCH];
        assert!(matches!(
            plan_vhd(&opts, &mut scratch),
            Err(CreateError::InvalidBlockSize)
        ));
    }

    #[test]
    fn plan_vhd_rejects_oversize_virtual_size() {
        // VHD tops out at 0xFF000000 sectors (2040 GiB): `qemu-img create
        // -f vpc` accepts exactly this and rejects one sector more. Without
        // the cap, a Fixed VHD places its footer at byte_offset ==
        // virtual_size, so a virtual_size near u64::MAX makes
        // total_metadata_bytes + minimum_file_size overflow u64 — the
        // fuzz_create_emitters invariant-3 panic (instar #353 #355 #357 #361
        // #362 #363 #367). The cap sits before the subformat split, so it
        // rejects oversize inputs for both Fixed and Dynamic before any
        // subformat-specific work runs.
        const VHD_MAX: u64 = 0xFF00_0000 * 512;
        let mut scratch = vec![0u8; VHD_MAX_METADATA_SCRATCH];

        // The boundary value is accepted for Fixed (it needs only a footer's
        // worth of scratch, so no materialisation is required to confirm).
        let plan = plan_vhd(&default_fixed(VHD_MAX), &mut scratch).expect("max is accepted");
        assert!(plan
            .total_metadata_bytes
            .checked_add(plan.minimum_file_size)
            .is_some());

        // One sector past the cap is rejected for both subformats.
        for opts in [default_fixed(VHD_MAX + 512), default_dynamic(VHD_MAX + 512)] {
            assert!(matches!(
                plan_vhd(&opts, &mut scratch),
                Err(CreateError::InvalidVirtualSize)
            ));
        }

        // The exact fuzz reproducer virtual_sizes are all rejected rather
        // than producing a plan that trips invariant 3.
        for vsize in [
            0xffff_ffff_ffff_fd80u64, // #367
            0xffff_ffff_ffff_fd00,    // #363 / #362
            0xffff_ffff_ffff_fdff,    // #361 / #357
            0xffff_ffff_ffff_fdc1,    // #355
            0xffff_ffff_ffff_fc02,    // #353
        ] {
            assert!(matches!(
                plan_vhd(&default_fixed(vsize), &mut scratch),
                Err(CreateError::InvalidVirtualSize)
            ));
        }
    }

    #[test]
    fn plan_vhd_writes_dont_overlap() {
        let opts = default_dynamic(1 << 30);
        let mut scratch = vec![0u8; VHD_MAX_METADATA_SCRATCH];
        let plan = plan_vhd(&opts, &mut scratch).expect("plan");
        let mut sorted: std::vec::Vec<&MetadataWrite<'_>> = plan.writes().iter().collect();
        sorted.sort_by_key(|w| w.byte_offset);
        for pair in sorted.windows(2) {
            let prev = pair[0];
            let next = pair[1];
            assert!(prev.byte_offset + prev.bytes.len() as u64 <= next.byte_offset);
        }
    }
}

#[cfg(test)]
mod vhdx_plan_tests {
    use super::*;
    use std::vec;

    fn materialise(plan: &MetadataPlan<'_>) -> std::vec::Vec<u8> {
        let mut buf = std::vec![0u8; plan.minimum_file_size as usize];
        for w in plan.writes() {
            let start = w.byte_offset as usize;
            let end = start + w.bytes.len();
            buf[start..end].copy_from_slice(w.bytes);
        }
        buf
    }

    fn default_opts(virtual_size: u64) -> VhdxCreateOpts<'static> {
        VhdxCreateOpts {
            virtual_size,
            block_size: 32 * 1024 * 1024,
            subformat: VhdxSubformat::Dynamic,
            block_state_zero: true,
            backing: None,
            parent_data_write_guid: [0u8; 16],
        }
    }

    fn run(opts: &VhdxCreateOpts<'_>) -> std::vec::Vec<u8> {
        let mut scratch = vec![0u8; VHDX_MAX_METADATA_SCRATCH];
        let plan = plan_vhdx(opts, &mut scratch).expect("plan").metadata;
        let sum: u64 = plan.writes().iter().map(|w| w.bytes.len() as u64).sum();
        assert_eq!(plan.total_metadata_bytes, sum);
        let max_end: u64 = plan
            .writes()
            .iter()
            .map(|w| w.byte_offset + w.bytes.len() as u64)
            .max()
            .unwrap_or(0);
        assert_eq!(plan.minimum_file_size, max_end);
        materialise(&plan)
    }

    #[test]
    fn plan_vhdx_dynamic_1mib_round_trips() {
        let opts = default_opts(1 << 20);
        let bytes = run(&opts);
        // File identifier signature at offset 0.
        let sig = u64::from_le_bytes(bytes[..8].try_into().unwrap());
        assert_eq!(sig, vhdx::FILE_IDENTIFIER_SIGNATURE);
        // Header 1 parses.
        let h1 = &bytes
            [vhdx::HEADER1_OFFSET as usize..vhdx::HEADER1_OFFSET as usize + vhdx::HEADER_SIZE];
        let hdr = vhdx::VhdxHeader::parse(h1).expect("parse header 1");
        assert_eq!(hdr.sequence_number, 1);
        // Header 2 has sequence 2.
        let h2 = &bytes
            [vhdx::HEADER2_OFFSET as usize..vhdx::HEADER2_OFFSET as usize + vhdx::HEADER_SIZE];
        let hdr2 = vhdx::VhdxHeader::parse(h2).expect("parse header 2");
        assert_eq!(hdr2.sequence_number, 2);
    }

    #[test]
    fn plan_vhdx_region_table_points_at_bat_and_metadata() {
        let opts = default_opts(1 << 30);
        let bytes = run(&opts);
        let rt = &bytes
            [vhdx::REGION_TABLE1_OFFSET as usize..vhdx::REGION_TABLE1_OFFSET as usize + 65536];
        let (entries, _count) = vhdx::parse_region_table(rt).expect("parse region table");
        // One BAT entry, one metadata entry — in some order.
        let mut have_bat = false;
        let mut have_meta = false;
        for e in &entries {
            if e.file_offset == 0x20_0000 {
                have_bat = true;
            }
            if e.file_offset > 0x20_0000 && e.length == 1024 * 1024 {
                have_meta = true;
            }
        }
        assert!(have_bat, "no BAT region pointer");
        assert!(have_meta, "no metadata region pointer");
    }

    /// At 131041 MiB with 1 MiB blocks the BAT is 131041 payload entries
    /// and 131040 / 4096 = 31 sector bitmap entries: 131072 entries,
    /// exactly 1 MiB. qemu lays the image out with a 1 MiB BAT region
    /// at 2 MiB and the metadata region at 3 MiB, and so must this
    /// planner. Counting a trailing bitmap entry as well (issue #626)
    /// needed 131073 entries, a 2 MiB region, and moved the metadata
    /// region to 4 MiB.
    #[test]
    fn plan_vhdx_131041_mib_1_mib_blocks_has_a_1_mib_bat() {
        const MIB: u64 = 1024 * 1024;
        let opts = VhdxCreateOpts {
            virtual_size: 131_041 * MIB,
            block_size: MIB as u32,
            subformat: VhdxSubformat::Dynamic,
            block_state_zero: true,
            backing: None,
            parent_data_write_guid: [0u8; 16],
        };
        let mut scratch = vec![0u8; VHDX_MAX_METADATA_SCRATCH];
        let plan = plan_vhdx(&opts, &mut scratch).expect("plan").metadata;
        assert_eq!(plan.minimum_file_size, 4 * MIB);
        let bytes = materialise(&plan);
        for rt_off in [vhdx::REGION_TABLE1_OFFSET, vhdx::REGION_TABLE2_OFFSET] {
            let rt = &bytes[rt_off as usize..rt_off as usize + 65536];
            // `parse_region_table` returns the BAT entry, then the
            // metadata entry, matched by GUID.
            let ([bat, metadata], _count) =
                vhdx::parse_region_table(rt).expect("parse region table");
            assert_eq!(
                (bat.file_offset, bat.length),
                (2 * MIB, MIB as u32),
                "BAT region in the region table at {rt_off}"
            );
            assert_eq!(
                (metadata.file_offset, metadata.length),
                (3 * MIB, MIB as u32),
                "metadata region in the region table at {rt_off}"
            );
        }
    }

    #[test]
    fn plan_vhdx_region_table_duplicated() {
        let opts = default_opts(1 << 20);
        let bytes = run(&opts);
        let rt1 = &bytes
            [vhdx::REGION_TABLE1_OFFSET as usize..vhdx::REGION_TABLE1_OFFSET as usize + 65536];
        let rt2 = &bytes
            [vhdx::REGION_TABLE2_OFFSET as usize..vhdx::REGION_TABLE2_OFFSET as usize + 65536];
        assert_eq!(rt1, rt2);
    }

    /// `plan_vhdx` no longer refuses a backing reference: it emits a
    /// differencing child. The refusal a user still sees has moved
    /// into the create operation's `ImageFormat::Vhdx` arm, which
    /// `crates/create`'s harness cannot reach: it lives in the guest
    /// binary. `test_create_vhd_and_vhdx_reject_backing` in
    /// `tests/test_create.py` is what covers it.
    ///
    /// What the emitted bytes actually contain is asserted in
    /// `tests/round_trip.rs`, against this crate's own VHDX parser.
    #[test]
    fn plan_vhdx_accepts_backing() {
        let plain = default_opts(1 << 20);
        let mut differencing = default_opts(1 << 20);
        differencing.backing = Some(BackingRef {
            path: b"parent.vhdx",
            format: Some(ImageFormat::Vhdx),
        });

        let mut scratch = vec![0u8; VHDX_MAX_METADATA_SCRATCH];
        let plan = plan_vhdx(&differencing, &mut scratch)
            .expect("differencing plan")
            .metadata;
        let (child_writes, child_min, child_meta) = (
            plan.writes().len(),
            plan.minimum_file_size,
            plan.total_metadata_bytes,
        );

        let mut scratch = vec![0u8; VHDX_MAX_METADATA_SCRATCH];
        let plan = plan_vhdx(&plain, &mut scratch)
            .expect("plain plan")
            .metadata;

        // The locator lives inside the metadata region that was already
        // there, so a differencing child is the same six writes, the
        // same total, and the same file size as a plain image of the
        // same geometry. Anything else means the emitter grew the file
        // or added a region, which is what `minimum_file_size` would
        // have to be re-derived for.
        assert_eq!(child_writes, plan.writes().len(), "write count");
        assert_eq!(child_min, plan.minimum_file_size, "minimum_file_size");
        assert_eq!(child_meta, plan.total_metadata_bytes, "metadata bytes");
    }

    /// A `Fixed` VHDX refuses a backing reference, as a fixed VHD does
    /// and as qemu-img refuses any VHDX backing file. The refusal comes
    /// before the path is examined, so a path the dynamic arm would
    /// refuse for its own reason (too long, not UTF-8) gets the same
    /// answer: a fixed VHDX takes no backing file at all.
    #[test]
    fn plan_vhdx_fixed_rejects_backing() {
        let too_long = [b'a'; MAX_BACKING_FILE_LEN + 1];
        for path in [&b"parent.vhdx"[..], &too_long[..], &[0xff, 0xfe][..]] {
            let mut opts = default_opts(1 << 20);
            opts.subformat = VhdxSubformat::Fixed;
            opts.backing = Some(BackingRef {
                path,
                format: Some(ImageFormat::Vhdx),
            });
            for block_state_zero in [false, true] {
                opts.block_state_zero = block_state_zero;
                let mut scratch = vec![0u8; VHDX_MAX_METADATA_SCRATCH];
                assert!(
                    matches!(
                        plan_vhdx(&opts, &mut scratch),
                        Err(CreateError::BackingFileUnsupported)
                    ),
                    "path of {} bytes, block_state_zero={block_state_zero}",
                    path.len()
                );
            }
        }
    }

    /// Only a fixed image gets a fixed plan, and a dynamic one is
    /// planned the same whatever `block_state_zero` says.
    #[test]
    fn plan_vhdx_fixed_plan_follows_the_subformat() {
        let mut scratch = vec![0u8; VHDX_MAX_METADATA_SCRATCH];
        let dynamic = default_opts(1 << 30);
        assert!(plan_vhdx(&dynamic, &mut scratch)
            .expect("dynamic plan")
            .fixed
            .is_none());

        let fixed = VhdxCreateOpts {
            subformat: VhdxSubformat::Fixed,
            ..dynamic
        };
        for (block_state_zero, state) in [
            (true, vhdx::FixedBlockState::Zero),
            (false, vhdx::FixedBlockState::FullyPresent),
        ] {
            let opts = VhdxCreateOpts {
                block_state_zero,
                ..fixed
            };
            let plan = plan_vhdx(&opts, &mut scratch)
                .expect("fixed plan")
                .fixed
                .expect("a fixed image has a fixed plan");
            assert_eq!(plan.state, state, "block_state_zero={block_state_zero}");
        }
    }

    #[test]
    fn plan_vhdx_rejects_bad_block_size() {
        let mut opts = default_opts(1 << 20);
        opts.block_size = 1000;
        let mut scratch = vec![0u8; VHDX_MAX_METADATA_SCRATCH];
        assert!(matches!(
            plan_vhdx(&opts, &mut scratch),
            Err(CreateError::InvalidBlockSize)
        ));
    }

    /// SPEC(VHDX) requires `VirtualDiskSize` to be a multiple of the
    /// logical sector size, and qemu rounds an odd size up to 512
    /// bytes (`vhdx_co_create_opts`, qemu 7.0.0). The planner writes
    /// the rounded size into the metadata item.
    #[test]
    fn plan_vhdx_rounds_the_virtual_size_up_to_512() {
        let opts = default_opts(1_073_741_825);
        let bytes = run(&opts);
        let rt = &bytes
            [vhdx::REGION_TABLE1_OFFSET as usize..vhdx::REGION_TABLE1_OFFSET as usize + 65536];
        let ([_bat, metadata], _count) = vhdx::parse_region_table(rt).expect("parse region table");
        let start = metadata.file_offset as usize;
        let region = &bytes[start..start + metadata.length as usize];
        let items = vhdx::parse_metadata_region(region).expect("parse metadata region");
        assert_eq!(items.virtual_disk_size, 1_073_742_336);
    }

    /// A block size of 0 is qemu's default for the size
    /// (`vhdx_co_create`, qemu 7.0.0): 8 MiB up to 1 GiB, then 16 MiB,
    /// each threshold a strict `>`. The planner writes the resolved
    /// value into the Block Size metadata item.
    #[test]
    fn plan_vhdx_block_size_0_is_qemus_default_for_the_size() {
        for (virtual_size, block_size) in [
            (1u64 << 30, 8 * 1024 * 1024),
            ((1u64 << 30) + 512, 16 * 1024 * 1024),
        ] {
            let opts = VhdxCreateOpts {
                block_size: 0,
                ..default_opts(virtual_size)
            };
            let bytes = run(&opts);
            let rt = &bytes
                [vhdx::REGION_TABLE1_OFFSET as usize..vhdx::REGION_TABLE1_OFFSET as usize + 65536];
            let ([_bat, metadata], _count) =
                vhdx::parse_region_table(rt).expect("parse region table");
            let start = metadata.file_offset as usize;
            let region = &bytes[start..start + metadata.length as usize];
            let items = vhdx::parse_metadata_region(region).expect("parse metadata region");
            assert_eq!(items.block_size, block_size, "virtual size {virtual_size}");
        }
    }

    /// 64 TiB is the largest image qemu creates (`vhdx_co_create`,
    /// qemu 7.0.0, a strict `>` on the rounded size), so one sector
    /// more is refused as a size the format cannot hold.
    #[test]
    fn plan_vhdx_refuses_a_size_above_64_tib() {
        let mut scratch = vec![0u8; VHDX_MAX_METADATA_SCRATCH];
        let opts = default_opts(vhdx::MAX_VIRTUAL_SIZE);
        assert!(plan_vhdx(&opts, &mut scratch).is_ok());
        for size in [vhdx::MAX_VIRTUAL_SIZE + 1, vhdx::MAX_VIRTUAL_SIZE + 512] {
            let opts = default_opts(size);
            assert!(
                matches!(
                    plan_vhdx(&opts, &mut scratch),
                    Err(CreateError::InvalidVirtualSize)
                ),
                "size {size}"
            );
        }
    }

    #[test]
    fn plan_vhdx_writes_dont_overlap() {
        let opts = default_opts(1 << 30);
        let mut scratch = vec![0u8; VHDX_MAX_METADATA_SCRATCH];
        let plan = plan_vhdx(&opts, &mut scratch).expect("plan").metadata;
        let mut sorted: std::vec::Vec<&MetadataWrite<'_>> = plan.writes().iter().collect();
        sorted.sort_by_key(|w| w.byte_offset);
        for pair in sorted.windows(2) {
            let prev = pair[0];
            let next = pair[1];
            assert!(prev.byte_offset + prev.bytes.len() as u64 <= next.byte_offset);
        }
    }
}
