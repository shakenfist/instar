//! Plan in-place metadata mutations to resize disk images.
//!
//! Given the parsed header of an existing image and
//! `(new_virtual_size, options, preallocation)`, the
//! `plan_resize_*` functions in this crate return a [`ResizePlan`]
//! — an ordered, bounded sequence of [`ResizePatch`] operations
//! (in-place writes, file-extending appends, zero-fills) that
//! together implement the resize.
//!
//! This crate is `no_std` and performs no I/O. Scratch buffers
//! are caller-supplied; the returned [`ResizePlan`] borrows from
//! the scratch buffer.
//!
//! Planners exist for raw (grow and shrink), qcow2 (grow and
//! shrink), vhd fixed and dynamic (grow), vhdx dynamic (grow) and
//! vmdk monolithicSparse (grow). Unsupported combinations are
//! refused with a specific [`ResizeError`] rather than planned.

#![no_std]

mod qcow2;
mod vhd;
mod vhdx;
mod vmdk;

/// Errors returned by the `plan_resize_*` family of functions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResizeError {
    /// New virtual size is zero, misaligned, or exceeds the
    /// format's maximum addressable range.
    InvalidNewVirtualSize,
    /// Caller asked to shrink but did not pass the equivalent of
    /// `qemu-img resize --shrink`.
    ShrinkWithoutFlag,
    /// Caller asked to shrink past data that is still allocated
    /// in the image (qcow2 shrink only; other formats reject
    /// shrink unconditionally with `UnsupportedShrink`).
    ShrinkBelowAllocated,
    /// The source format is not supported by this version of
    /// `instar resize` (QED, LUKS, ...). A qcow2 whose encryption
    /// cannot be carried is [`ResizeError::EncryptedUnsupported`].
    UnsupportedFormat,
    /// The format is supported but the subformat isn't (multi-
    /// file VMDK, differencing VHD / VHDX, ...).
    UnsupportedSubformat,
    /// The format is supported but shrinking it isn't (vmdk /
    /// vhd / vhdx in v1). qemu-img-compatible: the corresponding
    /// `qemu-img resize` invocations fail too.
    UnsupportedShrink,
    /// An internal size computation overflowed.
    Overflow,
    /// The caller-supplied scratch buffer is too small for the
    /// requested layout.
    ScratchTooSmall,
    /// The requested preallocation mode isn't supported for the
    /// target format/subformat (e.g. `metadata` on vmdk).
    PreallocationUnsupported,
    /// The image is marked dirty or corrupt (qcow2's
    /// `INCOMPAT_DIRTY` / `INCOMPAT_CORRUPT` bits). Resize refuses
    /// to operate on it until the user runs `instar check` and
    /// resolves the inconsistency.
    RequiresCheckFirst,
    /// The image's staged metadata is internally inconsistent or
    /// disagrees with what the host pre-populated. Covers several
    /// underlying conditions, all of which present as "we can't
    /// safely plan from what we have":
    ///
    /// * `current_virtual_size` from the host disagrees with the
    ///   guest's parse of the existing header (race between host
    ///   pre-probe and guest read, or a host bug);
    /// * a qcow2 refcount-table entry the planner needs to update
    ///   is zero (a pre-pass / planner accounting bug, or a
    ///   pathological image);
    /// * a qcow2 `existing_l1_bytes` shorter than
    ///   `current_l1_entries * 8` (a staging bug);
    /// * a qcow2 shrink of an image whose L1 table is too small
    ///   to cover its own virtual size (a crafted image qemu
    ///   refuses to open);
    /// * a qcow2 grow whose L1 table has more entries than the
    ///   target table (a crafted image qemu opens and resizes;
    ///   see docs/resize.md);
    /// * vhd / vhdx / vmdk header or footer fields that disagree
    ///   with what the host pre-probed.
    ///
    /// The host surfaces a single diagnostic for the whole class
    /// rather than trying to distinguish them.
    HeaderMismatch,
    /// A format-specific parser (`vhd::VhdFooter::parse`,
    /// `vhd::VhdDynamicHeader::parse`, etc.) failed to interpret
    /// the existing metadata the host staged into the opts.
    /// Indicates either a corrupted image or a host bug.
    ParseFailed,
    /// The image carries persistent dirty bitmaps (the qcow2
    /// bitmaps autoclear bit is set). resize rebuilds the whole
    /// header cluster via `build_header`, which drops unknown
    /// header extensions (including the `0x23852875` bitmaps
    /// extension) and zeroes `autoclear_features`, orphaning the
    /// on-disk bitmap clusters. Rather than silently destroy the
    /// bitmaps, resize refuses — matching `snapshot`'s posture.
    BitmapsPresent,
    /// The image is a fixed VHDX: its File Parameters
    /// `LeaveBlocksAllocated` flag is set. SPEC(VHDX) 2.6.2.1 says
    /// a writer "SHOULD NOT change the state of any blocks to a
    /// BLOCK_NOT_PRESENT state" on such an image, and the VHDX
    /// planner's grow adds exactly such blocks: the image would
    /// come out still flagged fixed but no longer fully allocated.
    /// Refused for every request, grow, no-op and shrink alike, as
    /// `qemu-img resize` refuses every VHDX.
    FixedVhdx,
    /// A `--shrink` of a qcow2 with internal snapshots would free a
    /// cluster. A snapshot shares every L2 table and data cluster
    /// with the active image, and the shrink planner frees by setting
    /// a refcount to 0 and rewrites a straddling L2 table in place:
    /// the snapshot loses its copy of the data above the new size,
    /// and a discarded L2 table it still points at is left with
    /// `refcount=0 reference=1`. qemu copies the shared metadata on
    /// write instead; until instar does (#1044) such a shrink is
    /// refused. A shrink that frees nothing is unaffected.
    ShrinkDiscardsSnapshotData,
    /// A `--shrink` would discard a compressed cluster. A compressed
    /// L2 entry names a byte range that can share host clusters with
    /// other compressed clusters, not a host cluster of its own, so
    /// the planner has nothing it can safely free for it and would
    /// otherwise leak the range. zlib-compressed clusters do not set
    /// `INCOMPAT_COMPRESSION`, so the incompatible-features gate does
    /// not see them.
    ShrinkDiscardsCompressed,
    /// The qcow2 uses encryption other than LUKS (`crypt_method` 1,
    /// legacy AES, or an undefined value). The header rebuild can only
    /// write `crypt_method` 0 or 2, so it would leave a payload nothing
    /// can decrypt. Not [`ResizeError::UnsupportedFormat`]: qcow2 resizes, and
    /// that message would hide the encryption that is the cause.
    EncryptedUnsupported,
    /// The image's backing reference does not fit the header cluster
    /// the resize rebuilds: its path, plus the header extensions and
    /// their terminator, is longer than one cluster.
    ///
    /// Distinguished from [`Self::ScratchTooSmall`], which is about
    /// the guest's staging budget: nothing larger would help here,
    /// because the limit is the image's own cluster size.
    ///
    /// Not reachable through an image `qemu-img` wrote. qemu puts the
    /// path in the header cluster and refuses to record one that does
    /// not fit ("No space left on device" from `qemu-img create -b`),
    /// and a rebuild of such an image needs exactly the bytes the
    /// original held. What reaches this is an image whose path lives
    /// outside the header cluster, which the format allows and no
    /// writer here produces.
    BackingMetadataTooLarge,
}

/// What the resize will do to the file. Carried in [`ResizePlan`]
/// so the host can render the right success line and so the
/// post-pass `set_len` knows whether to grow or shrink.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResizeAction {
    /// New virtual size > current virtual size.
    Grow,
    /// New virtual size < current virtual size.
    Shrink,
    /// New == current. The plan is empty; the host should print
    /// "Image resized." and exit zero, matching qemu-img's
    /// behaviour for a no-op resize.
    NoOp,
}

/// A single byte-level operation against the file being resized.
///
/// Patches are emitted by a planner and applied **in order** by
/// the guest. Ordering is load-bearing for crash safety on some
/// formats (qcow2's refcount-then-data-then-header sequence;
/// vhdx's two-header sequence-number dance). Planners must not
/// reorder patches; the guest must not reorder patches.
#[derive(Debug, Clone, Copy)]
pub enum ResizePatch<'a> {
    /// Overwrite an existing byte range. Used for header
    /// rewrites, footer copy updates, in-place L1/BAT entry
    /// updates, and refcount decrements.
    Write {
        /// Absolute byte offset within the file.
        byte_offset: u64,
        /// Bytes to write.
        bytes: &'a [u8],
    },
    /// Extend the file by writing new bytes starting at
    /// `byte_offset`. `byte_offset` must equal the file size at
    /// the moment the patch is applied — the guest cannot skip
    /// forward and leave a hole. Used for appending new L1
    /// regions, refcount blocks, BAT extensions, and new
    /// metadata regions.
    Append {
        /// Absolute byte offset within the file (== current EOF).
        byte_offset: u64,
        /// Bytes to write.
        bytes: &'a [u8],
    },
    /// Zero `len` bytes at `byte_offset`. Equivalent to `Write`
    /// with a zero buffer of size `len`, but lets the planner
    /// declare large zero regions without paying for the staging
    /// buffer. The guest implementation writes `ceil(len /
    /// sector_size)` zero sectors via `write_output_sector`.
    ZeroFill {
        /// Absolute byte offset within the file.
        byte_offset: u64,
        /// Number of zero bytes to write.
        len: u64,
    },
}

/// Maximum number of patch entries a [`ResizePlan`] can hold.
///
/// QCOW2 grow at small cluster sizes with a refcount-table
/// extension is the dominant case: a header rewrite plus an L1
/// append plus ~32 refcount-block appends plus old-L1 refcount
/// decrements plus new L1-table refcount increments. 128 is a
/// conservative bound with headroom over that worst case; a
/// planner that would exceed it fails rather than truncating the
/// plan.
pub const MAX_RESIZE_PATCHES: usize = 128;

/// A complete in-place mutation plan.
///
/// The plan stores its patches inline as a fixed-size array so
/// the whole value is `Copy` and the guest does not need to pass
/// a separate patches buffer alongside the byte scratch. Only
/// the first [`ResizePlan::patches`]`().len()` entries are
/// populated.
#[derive(Debug, Clone, Copy)]
pub struct ResizePlan<'a> {
    /// File size the host should `ftruncate` to after applying
    /// every patch. For `Shrink` this may be smaller than the
    /// pre-resize file size; for `Grow` larger; for `NoOp`
    /// unchanged from the pre-resize file size.
    pub total_file_size: u64,
    /// What this plan does at a high level.
    pub action: ResizeAction,
    /// Number of populated entries in `patches_storage`.
    patch_count: u16,
    /// Inline storage; only `..patch_count` is valid.
    patches_storage: [ResizePatch<'a>; MAX_RESIZE_PATCHES],
}

impl<'a> ResizePlan<'a> {
    /// Construct an empty plan for the given action and target
    /// file size. Push patches into it with [`Self::push`].
    pub const fn new(action: ResizeAction, total_file_size: u64) -> Self {
        ResizePlan {
            total_file_size,
            action,
            patch_count: 0,
            patches_storage: [ResizePatch::EMPTY; MAX_RESIZE_PATCHES],
        }
    }

    /// Ordered list of patches to apply.
    pub fn patches(&self) -> &[ResizePatch<'a>] {
        &self.patches_storage[..self.patch_count as usize]
    }

    /// Append a patch to the plan. Returns
    /// [`ResizeError::ScratchTooSmall`] if the plan's storage is
    /// full — this indicates either a planner bug or a format
    /// pathologically large in the way that motivated the
    /// [`MAX_RESIZE_PATCHES`] bound; if you hit it legitimately,
    /// raise the constant.
    pub fn push(&mut self, patch: ResizePatch<'a>) -> Result<(), ResizeError> {
        let idx = self.patch_count as usize;
        if idx >= MAX_RESIZE_PATCHES {
            return Err(ResizeError::ScratchTooSmall);
        }
        self.patches_storage[idx] = patch;
        self.patch_count += 1;
        Ok(())
    }
}

impl<'a> ResizePatch<'a> {
    /// Empty placeholder used as the default array element when
    /// building a [`ResizePlan`].
    pub const EMPTY: ResizePatch<'static> = ResizePatch::Write {
        byte_offset: 0,
        bytes: &[],
    };

    /// Byte offset where this patch starts in the file.
    pub fn byte_offset(&self) -> u64 {
        match self {
            ResizePatch::Write { byte_offset, .. }
            | ResizePatch::Append { byte_offset, .. }
            | ResizePatch::ZeroFill { byte_offset, .. } => *byte_offset,
        }
    }

    /// Length of the range covered by this patch, in bytes.
    pub fn len(&self) -> u64 {
        match self {
            ResizePatch::Write { bytes, .. } | ResizePatch::Append { bytes, .. } => {
                bytes.len() as u64
            }
            ResizePatch::ZeroFill { len, .. } => *len,
        }
    }

    /// True if this patch covers zero bytes. Trivial helper.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// Preallocation mode for newly-added regions.
///
/// Layout numerically matches `shared::ResizeConfig::PREALLOC_*`
/// (and, for consistency, `shared::CreateConfig::PREALLOC_*`).
/// Forward-compat tripwire: a test in `tests/round_trip.rs`
/// asserts the variant count is exactly four.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum Preallocation {
    /// Metadata only; the new region is sparse.
    Off = 0,
    /// Pre-populate format metadata (qcow2 L2 / vhdx BAT entries)
    /// pointing at zero clusters in the new region; the host
    /// does not extend the data region itself.
    Metadata = 1,
    /// Reserve disk blocks for the new region via
    /// `posix_fallocate` without writing.
    Falloc = 2,
    /// Reserve disk blocks for the new region and zero them.
    Full = 3,
}

/// VMDK subformat identifiers. Variants outside the v1 supported
/// set still appear in the enum so the host CLI can map qemu-
/// img's subformat string to a variant and emit
/// [`ResizeError::UnsupportedSubformat`] rather than treating it
/// as unknown.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VmdkSubformat {
    MonolithicSparse,
    StreamOptimized,
    MonolithicFlat,
    TwoGbMaxExtentSparse,
    TwoGbMaxExtentFlat,
}

/// VHD subformat identifiers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VhdSubformat {
    Dynamic,
    Fixed,
}

/// Options for [`plan_resize_raw`].
///
/// Raw has no metadata; the host's post-pass `set_len` does the
/// work. The planner only classifies the action and reports the
/// new file size.
#[derive(Debug, Clone, Copy)]
pub struct RawResizeOpts {
    /// Current virtual size in bytes (== current file size for
    /// raw).
    pub current_virtual_size: u64,
    /// Requested new virtual size in bytes.
    pub new_virtual_size: u64,
    /// Preallocation for the newly-added region (`Grow` only).
    /// The raw planner does not consume this; the host-side
    /// preallocation pass reads it from the config after the
    /// file has been extended.
    pub preallocation: Preallocation,
}

/// Options for [`plan_resize_qcow2`].
#[derive(Debug, Clone, Copy)]
pub struct Qcow2ResizeOpts<'a> {
    /// Current virtual size in bytes (from the existing header's
    /// `size` field).
    pub current_virtual_size: u64,
    /// Requested new virtual size in bytes.
    pub new_virtual_size: u64,
    /// Cluster size in bytes (from the existing header; the
    /// guest cross-checks against the parsed value).
    pub cluster_size: u32,
    /// Refcount entry width in bits (from the existing header).
    pub refcount_bits: u8,
    /// True if the existing image uses 16-byte extended L2
    /// entries.
    pub extended_l2: bool,
    /// Preallocation mode for the new range.
    pub preallocation: Preallocation,
    /// True iff the host CLI passed `--shrink`.
    pub allow_shrink: bool,
    /// Read-only view of the existing image's L1 table. The guest
    /// reads `current_l1_entries * 8` bytes starting at
    /// `current_l1_table_offset` into scratch before calling the
    /// planner; the planner copies these bytes verbatim into the
    /// new L1 region. A shorter slice is refused with
    /// [`ResizeError::HeaderMismatch`].
    pub existing_l1_bytes: &'a [u8],
    /// Read-only view of the existing image's refcount table.
    /// The guest reads `current_refcount_table_clusters *
    /// cluster_size` bytes starting at
    /// `current_refcount_table_offset` into scratch before calling
    /// the planner; the planner walks it to find the offsets of
    /// existing refcount blocks (so the new refcount table can
    /// preserve pointers to unchanged blocks).
    pub existing_refcount_table_bytes: &'a [u8],
    /// Read-only snapshot of the *existing* refcount blocks that
    /// the planner needs to patch (those that span the new L1
    /// region's first cluster, new refcount-block clusters, etc).
    /// The guest does a pre-pass to identify which blocks the
    /// planner will modify and stages only those here; if the
    /// planner needs a block that wasn't staged it returns
    /// [`ResizeError::ScratchTooSmall`].
    ///
    /// Storage is a flat concatenation of cluster-sized blocks in
    /// `existing_refcount_block_indices` order.
    pub existing_refcount_block_bytes: &'a [u8],
    /// The refcount-table indices of the blocks staged in
    /// `existing_refcount_block_bytes`, in the same order.
    /// `block i` lives in
    /// `&existing_refcount_block_bytes[i * cluster_size..(i + 1) *
    /// cluster_size]`.
    pub existing_refcount_block_indices: &'a [u64],
    /// Current file size in bytes (pre-resize EOF). The planner
    /// places appended regions at this offset.
    pub current_file_size: u64,
    /// Current `header.l1_size` (entries, not bytes).
    pub current_l1_entries: u32,
    /// Current `header.l1_table_offset`.
    pub current_l1_table_offset: u64,
    /// Current `header.refcount_table_offset`.
    pub current_refcount_table_offset: u64,
    /// Current `header.refcount_table_clusters`.
    pub current_refcount_table_clusters: u32,
    /// Current `header.incompatible_features`. The planner rejects
    /// `INCOMPAT_EXTERNAL_DATA` / `INCOMPAT_COMPRESSION` and any
    /// unknown bits with [`ResizeError::UnsupportedFormat`]; it
    /// rejects `INCOMPAT_DIRTY` / `INCOMPAT_CORRUPT` with
    /// [`ResizeError::RequiresCheckFirst`].
    pub current_incompatible_features: u64,
    /// The image's `autoclear_features` word (header offset 88), as
    /// [`qcow2::autoclear_features`] reads it; used to refuse images
    /// carrying persistent dirty bitmaps. Zero for a v2 image, which
    /// has no such word -- offset 88 is inside a v2 header's
    /// extension area, so the caller must not read it raw.
    pub current_autoclear_features: u64,
    /// `crypt_method` from the existing header (offset 32, both
    /// versions). LUKS (2) is carried, and requires
    /// [`Self::luks_header`]; any other non-zero value is refused with
    /// [`ResizeError::EncryptedUnsupported`], because the header
    /// rebuild can only write 0 or 2 and would leave the payload
    /// undecryptable.
    pub current_crypt_method: u32,
    /// `nb_snapshots` from the existing header (offset 60).
    ///
    /// Every qcow2 resize path rebuilds the whole header cluster, and
    /// an image's snapshot table is addressed by two fixed header
    /// fields rather than by an extension, so the rebuild has to be
    /// handed them or it writes zeros and orphans the table: the
    /// clusters stay allocated and refcounted with nothing pointing
    /// at them, and every snapshot disappears (#1011). `qemu-img
    /// resize` keeps a snapshot-bearing image's snapshots, on grow
    /// and on shrink alike (measured against 10.0.13), so instar
    /// carries them rather than refusing the image the way it does
    /// for dirty bitmaps.
    pub current_nb_snapshots: u32,
    /// `snapshots_offset` from the existing header (offset 64). See
    /// [`Qcow2ResizeOpts::current_nb_snapshots`].
    pub current_snapshots_offset: u64,
    /// The existing image's qcow2 version (2 or 3).
    ///
    /// The header rebuild writes this version back. Writing v3
    /// unconditionally turned every `compat=0.10` image into a
    /// `compat=1.1` one, which `qemu-img resize` does not do: it
    /// leaves the version alone (#1034). The two layouts differ in
    /// more than the version word -- a v2 header has no feature
    /// words, no `refcount_order` and no `header_length`, and its
    /// extensions start at offset 72 -- so the rebuild needs the
    /// version, not a flag applied afterwards.
    pub current_version: u32,
    /// Optional backing-file path bytes (from the existing
    /// header). Copied verbatim into the new header so the
    /// backing-file reference survives the rewrite.
    pub backing_file: Option<&'a [u8]>,
    /// Optional backing-format hint (from the existing header's
    /// EXT_BACKING_FORMAT extension).
    pub backing_format: Option<&'a [u8]>,
    /// Whether the existing header has the `lazy_refcounts`
    /// compatible feature bit set.
    pub lazy_refcounts: bool,
    /// `(offset, len)` LUKS encryption header pointer from the existing
    /// header's `EXT_ENCRYPT_HEADER` (`0x0537BE77`) extension. Required,
    /// non-zero, when [`Self::current_crypt_method`] is 2 and absent
    /// otherwise, or the plan fails with [`ResizeError::ParseFailed`].
    /// Passed through to `BuildHeaderOptions::luks_header`, which is
    /// what makes the rebuilt header keep `crypt_method = 2`.
    pub luks_header: Option<(u64, u64)>,
    /// Read-only snapshots of L2 tables the shrink planner
    /// needs to walk. The guest's pre-pass identifies which
    /// L2 tables cover virtual addresses in
    /// `[new_virtual_size, current_virtual_size)` and stages
    /// them here as a flat concatenation of cluster-sized
    /// blocks in `existing_l2_indices` order. If the planner
    /// needs an L2 table not present here it returns
    /// [`ResizeError::ScratchTooSmall`].
    pub existing_l2_bytes: &'a [u8],
    /// L1 indices of the L2 tables staged in
    /// `existing_l2_bytes`, in the same order. Table `i` lives
    /// in `&existing_l2_bytes[i * cluster_size..(i + 1) *
    /// cluster_size]`.
    pub existing_l2_indices: &'a [u32],
}

/// Options for [`plan_resize_vmdk`].
#[derive(Debug, Clone, Copy)]
pub struct VmdkResizeOpts<'a> {
    /// Current virtual size in bytes.
    pub current_virtual_size: u64,
    /// Requested new virtual size in bytes.
    pub new_virtual_size: u64,
    /// Grain size in bytes (from the existing header).
    pub grain_size: u32,
    /// Subformat of the existing image.
    pub subformat: VmdkSubformat,
    /// True iff the host CLI passed `--shrink`. v1 rejects vmdk
    /// shrink unconditionally with
    /// [`ResizeError::UnsupportedShrink`].
    pub allow_shrink: bool,
    /// Preallocation mode for the new range.
    pub preallocation: Preallocation,
    /// Existing 512-byte sparse extent header bytes
    /// (sector 0). The planner reads `capacity_sectors`,
    /// `grain_size_sectors`, `num_gtes_per_gt`,
    /// `descriptor_offset_sectors`,
    /// `descriptor_size_sectors`, `gd_offset_sectors`, and
    /// `overhead_sectors` from here.
    pub existing_header: &'a [u8],
    /// Existing descriptor bytes (typically 10 KiB starting at
    /// `descriptor_offset_sectors * 512`). The planner parses
    /// CID, parentCID, createType, and the extent line's
    /// filename / size_sectors from here.
    pub existing_descriptor: &'a [u8],
    /// Existing GD region bytes. Used by the relocate path to
    /// preserve old entries; the metadata-only path doesn't
    /// touch it. The slice's length must be at least
    /// `current_num_gd_entries * 4`.
    pub existing_gd: &'a [u8],
    /// Current `num_gd_entries` decoded from the existing
    /// header.
    pub current_num_gd_entries: u32,
    /// Current GD region size in sectors (the number of
    /// sectors the GD region occupies in the file). Used for
    /// the in-place-vs-relocate slack computation.
    pub current_gd_sectors: u32,
    /// Current file size in bytes (pre-resize EOF). The
    /// relocate path appends a new GD region here.
    pub current_file_size: u64,
}

/// Options for [`plan_resize_vhd`].
#[derive(Debug, Clone, Copy)]
pub struct VhdResizeOpts<'a> {
    /// Current virtual size in bytes.
    pub current_virtual_size: u64,
    /// Requested new virtual size in bytes.
    pub new_virtual_size: u64,
    /// Block size in bytes (from the existing dynamic header;
    /// unused for `Fixed`).
    pub block_size: u32,
    /// Subformat of the existing image.
    pub subformat: VhdSubformat,
    /// True iff the host CLI passed `--shrink`. v1 rejects vhd
    /// shrink unconditionally with [`ResizeError::UnsupportedShrink`].
    pub allow_shrink: bool,
    /// Preallocation mode for the new range.
    pub preallocation: Preallocation,
    /// Existing footer bytes (512). For dynamic VHDs this is
    /// the head footer at offset 0. The planner reads
    /// `disk_type`, `current_size`, and `uuid` from here so the
    /// rewritten footers preserve disk identity.
    pub existing_footer: &'a [u8],
    /// Existing dynamic header bytes (1024). Only meaningful
    /// for dynamic; `&[]` for fixed.
    pub existing_dynamic_header: &'a [u8],
    /// Existing BAT bytes (only meaningful for dynamic). The
    /// planner walks these to decide whether the new BAT fits
    /// in place or must be relocated.
    pub existing_bat: &'a [u8],
    /// Current file size in bytes (pre-resize EOF). The
    /// relocate path uses this to compute where the new BAT
    /// region lands.
    pub current_file_size: u64,
    /// Disk type from the existing footer
    /// (`DISK_TYPE_FIXED` / `DYNAMIC` / `DIFFERENCING`). The
    /// planner rejects differencing with
    /// [`ResizeError::UnsupportedSubformat`].
    pub disk_type: u32,
    /// Current dynamic header's `table_offset`. 0 for fixed.
    pub current_table_offset: u64,
    /// Current dynamic header's `max_table_entries`. 0 for
    /// fixed.
    pub current_max_table_entries: u32,
}

/// Options for [`plan_resize_vhdx`].
#[derive(Debug, Clone, Copy)]
pub struct VhdxResizeOpts<'a> {
    /// Current virtual size in bytes (from the
    /// `VirtualDiskSize` metadata entry).
    pub current_virtual_size: u64,
    /// Requested new virtual size in bytes.
    pub new_virtual_size: u64,
    /// Block size in bytes (from the `FileParameters` metadata
    /// entry).
    pub block_size: u32,
    /// Preallocation mode for the new range.
    pub preallocation: Preallocation,
    /// True iff the host CLI passed `--shrink`. VHDX shrink is
    /// rejected unconditionally with
    /// [`ResizeError::UnsupportedShrink`] (no qemu upstream
    /// implementation to mirror) but the flag is carried for
    /// host-side diagnostics.
    pub allow_shrink: bool,
    /// Existing bytes of the *active* header (4 KiB).  The
    /// guest's pre-pass selects whichever header has the
    /// higher `sequence_number` and stages it here.  Used to
    /// read `sequence_number` and `log_guid`.
    pub existing_active_header: &'a [u8],
    /// File offset of the active header: either `0x10000` or
    /// `0x20000`.  The planner writes the *other* header first
    /// with `sequence_number + 1` so it becomes active.
    pub current_active_header_offset: u64,
    /// Current `sequence_number` of the active header.
    pub current_sequence_number: u64,
    /// Existing region table bytes (64 KiB).  Either copy is
    /// fine — they're identical when consistent.
    pub existing_region_table: &'a [u8],
    /// Existing BAT bytes (`current_total_bat_entries * 8`).
    /// The planner walks these to preserve allocated-block
    /// references when relocating.
    pub existing_bat: &'a [u8],
    /// Current BAT region's file offset (from the region
    /// table).
    pub current_bat_offset: u64,
    /// Current BAT region's length in bytes (from the region
    /// table).
    pub current_bat_length: u32,
    /// Current `total_bat_entries` (computed by the parser at
    /// init time via `calculate_bat_layout`).
    pub current_total_bat_entries: u32,
    /// Current metadata region's file offset.
    pub current_metadata_offset: u64,
    /// Current metadata region's length (typically 1 MiB).
    pub current_metadata_length: u32,
    /// Offset of the `VirtualDiskSize` item relative to the
    /// metadata region, as the metadata table records it. The
    /// planner rewrites the item here; SPEC(VHDX) 2.6.1.2 fixes
    /// no position for it, so it must not be assumed.
    pub virtual_disk_size_item_offset: u32,
    /// `logical_sector_size` from the existing metadata.
    pub logical_sector_size: u32,
    /// `physical_sector_size` from the existing metadata.
    pub physical_sector_size: u32,
    /// Whether the existing image has a parent (differencing
    /// disk).  Resize rejects differencing with
    /// [`ResizeError::UnsupportedSubformat`].
    pub has_parent: bool,
    /// The File Parameters `LeaveBlocksAllocated` flag, which
    /// marks a fixed image.  Resize rejects a fixed image with
    /// [`ResizeError::FixedVhdx`].
    pub leave_blocks_allocated: bool,
    /// Current file size in bytes (pre-resize EOF).  The
    /// relocate path appends a new BAT region here.
    pub current_file_size: u64,
}

// ============================================================================
// Worst-case scratch buffer sizes
// ============================================================================
//
// Each per-format planner takes a caller-supplied scratch buffer
// large enough to stage its append/write payloads. These
// constants are generous per-format upper bounds for callers
// that allocate on the host (tests, fuzzers). They were sized
// before the planners were written and have not been tightened
// to each planner's measured worst case. The guest binary does
// not use them: it hands every planner a fixed 8 MiB scratch
// region and maps an overflow to `ScratchTooSmall`.

/// Worst-case scratch buffer size for [`plan_resize_qcow2`].
pub const QCOW2_MAX_RESIZE_SCRATCH: usize = 32 * 1024 * 1024;

/// Worst-case scratch buffer size for [`plan_resize_vmdk`].
pub const VMDK_MAX_RESIZE_SCRATCH: usize = 4 * 1024 * 1024;

/// Worst-case scratch buffer size for [`plan_resize_vhd`].
pub const VHD_MAX_RESIZE_SCRATCH: usize = 4 * 1024 * 1024;

/// Worst-case scratch buffer size for [`plan_resize_vhdx`].
pub const VHDX_MAX_RESIZE_SCRATCH: usize = 8 * 1024 * 1024;

// ============================================================================
// Planner functions
// ============================================================================
//
// One planner per format. Each dispatches into its format module
// and returns a patch list for the host to apply in order.

/// Plan a resize of a raw image.
///
/// Raw resize is metadata-free: the host's post-pass `set_len`
/// extends or truncates the file. The planner classifies the
/// action and reports the target file size; the patches list is
/// always empty.
///
/// Raw resize does **not** require `--shrink`: `qemu-img resize
/// -f raw IMAGE SMALLER` succeeds without `--shrink` because the
/// host-side `ftruncate` is the user's deliberate choice and
/// there is no metadata to consult. The planner therefore
/// ignores any `allow_shrink` signal from the host CLI on the
/// raw path.
pub fn plan_resize_raw(opts: &RawResizeOpts) -> Result<ResizePlan<'static>, ResizeError> {
    if opts.new_virtual_size == 0 {
        return Err(ResizeError::InvalidNewVirtualSize);
    }
    let action = if opts.new_virtual_size == opts.current_virtual_size {
        ResizeAction::NoOp
    } else if opts.new_virtual_size > opts.current_virtual_size {
        ResizeAction::Grow
    } else {
        ResizeAction::Shrink
    };
    Ok(ResizePlan::new(action, opts.new_virtual_size))
}

/// Plan a resize of a qcow2 image.
///
/// Grow covers all three flavours (HeaderOnly, L1Grow and
/// L1AndRefcountGrow); shrink is planned when the caller passes
/// `allow_shrink`. `Preallocation::Metadata` is not yet
/// supported and is rejected with `PreallocationUnsupported`.
pub fn plan_resize_qcow2<'a>(
    opts: &Qcow2ResizeOpts<'_>,
    scratch: &'a mut [u8],
) -> Result<ResizePlan<'a>, ResizeError> {
    // Every arm trusts `current_l1_entries` to describe
    // `existing_l1_bytes`: the shrink walk indexes the slice by entry
    // number and would panic past its end, and the grow arms copy only
    // what the slice holds, so a short one would write zeros over live
    // L1 entries in the rebuilt table. The guest always stages exactly
    // `current_l1_entries * 8` bytes; a shorter slice is a caller bug.
    let l1_bytes_needed = u64::from(opts.current_l1_entries) * 8;
    if (opts.existing_l1_bytes.len() as u64) < l1_bytes_needed {
        return Err(ResizeError::HeaderMismatch);
    }
    qcow2::plan_grow(opts, scratch)
}

/// Plan a resize of a vmdk image.
///
/// Supports monolithicSparse grow only; other subformats are
/// rejected with `UnsupportedSubformat` and shrink with
/// `UnsupportedShrink`.
pub fn plan_resize_vmdk<'a>(
    opts: &VmdkResizeOpts<'_>,
    scratch: &'a mut [u8],
) -> Result<ResizePlan<'a>, ResizeError> {
    vmdk::plan_grow(opts, scratch)
}

/// Plan a resize of a vhd image.
///
/// Supports fixed and dynamic grow; shrink is not yet
/// implemented and is rejected with `UnsupportedShrink`.
pub fn plan_resize_vhd<'a>(
    opts: &VhdResizeOpts<'_>,
    scratch: &'a mut [u8],
) -> Result<ResizePlan<'a>, ResizeError> {
    vhd::plan_grow(opts, scratch)
}

/// Plan a resize of a vhdx image.
///
/// Supports dynamic grow; shrink is not supported by qemu
/// upstream and the planner rejects it. A differencing image is
/// rejected with `UnsupportedSubformat` and a fixed one with
/// `FixedVhdx`.
pub fn plan_resize_vhdx<'a>(
    opts: &VhdxResizeOpts<'_>,
    scratch: &'a mut [u8],
) -> Result<ResizePlan<'a>, ResizeError> {
    vhdx::plan_grow(opts, scratch)
}

// ============================================================================
// Targeted qcow2 grow pre-pass query
// ============================================================================

/// Classification of a qcow2 grow request.
///
/// Returned by [`compute_qcow2_grow_query`] so the guest can stage
/// exactly the refcount blocks each flavour will touch, lifting the
/// "stage every block" image-size ceiling.  Mirrors the internal
/// action enum used by [`plan_resize_qcow2`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Qcow2GrowAction {
    /// No metadata mutation beyond the header rewrite.
    HeaderOnly,
    /// L1 table must be appended/relocated, refcount table still
    /// addresses every newly-allocated cluster.
    L1Grow,
    /// L1 *and* refcount table grow — new refcount blocks need
    /// allocating.
    L1AndRefcountGrow,
}

/// Upper bound on the number of distinct refcount blocks any grow
/// flavour will demand.  Worst case observed in
/// [`plan_l1_and_refcount_grow`] is ~6 (overlap blocks for the
/// new L1 / RT region plus cleanup blocks for the old L1 / RT
/// region); 16 leaves comfortable headroom for non-default cluster
/// sizes without bloating the result struct.
pub const QCOW2_MAX_REQUIRED_BLOCKS: usize = 16;

/// Scalar inputs to [`compute_qcow2_grow_query`].  Mirrors the
/// subset of [`Qcow2ResizeOpts`] the query function actually
/// reads — the slices and indices arrays that the full
/// [`Qcow2ResizeOpts`] carries are not needed here because the
/// query runs *before* the guest stages refcount-block contents.
///
/// The `existing_refcount_table_bytes` slice IS needed: counting
/// non-zero entries in the table determines `existing_block_count`,
/// which sets the upper bound of the "overlap" cluster range for
/// the [`Qcow2GrowAction::L1AndRefcountGrow`] flavour.
#[derive(Debug, Clone, Copy)]
pub struct Qcow2ResizeGrowQuery<'a> {
    pub cluster_size: u32,
    pub refcount_bits: u8,
    pub extended_l2: bool,
    pub current_virtual_size: u64,
    pub new_virtual_size: u64,
    pub current_file_size: u64,
    pub current_l1_entries: u32,
    pub current_l1_table_offset: u64,
    pub current_refcount_table_offset: u64,
    pub current_refcount_table_clusters: u32,
    pub current_incompatible_features: u64,
    /// The image's `autoclear_features` word (header offset 88), as
    /// [`qcow2::autoclear_features`] reads it: zero for a v2 image,
    /// which has none. Used to refuse images carrying persistent
    /// dirty bitmaps. See
    /// [`Qcow2ResizeOpts::current_autoclear_features`].
    pub current_autoclear_features: u64,
    /// See [`Qcow2ResizeOpts::current_crypt_method`].
    pub current_crypt_method: u32,
    pub preallocation: Preallocation,
    pub allow_shrink: bool,
    pub existing_refcount_table_bytes: &'a [u8],
}

/// Result of [`compute_qcow2_grow_query`].  Carries the chosen
/// action and the *distinct* refcount-block indices the planner
/// will demand via `ensure_block_staged`.
///
/// `required_blocks_len` may be zero (HeaderOnly flavour and the
/// no-op case both stage nothing).  Otherwise the first
/// `required_blocks_len` entries are valid block indices into the
/// existing refcount table; the rest of the array is undefined.
#[derive(Debug, Clone, Copy)]
pub struct Qcow2GrowQueryResult {
    pub action: Qcow2GrowAction,
    pub required_blocks: [u64; QCOW2_MAX_REQUIRED_BLOCKS],
    pub required_blocks_len: usize,
}

/// Compute, *before* staging any refcount blocks, the grow flavour
/// that [`plan_resize_qcow2`] would choose and the exact set of
/// existing refcount-block indices it will demand via
/// `ensure_block_staged`.
///
/// The guest's pre-pass calls this first, then stages only the
/// returned blocks — replacing the older "stage every non-zero
/// refcount block" pattern that imposed an image-size ceiling
/// proportional to cluster size.
///
/// The function is pure: no I/O, no allocation, returns the same
/// errors [`plan_resize_qcow2`]'s grow path does for the
/// pre-classification stage (`InvalidNewVirtualSize`,
/// `UnsupportedFormat`, `RequiresCheckFirst`, `ShrinkWithoutFlag`,
/// `HeaderMismatch`, `PreallocationUnsupported`).  Shrink is not
/// handled here — for `new_virtual_size < current_virtual_size`
/// the function returns `UnsupportedShrink` (the caller should
/// use a separate L2-staging pre-pass for shrink).
pub fn compute_qcow2_grow_query(
    q: &Qcow2ResizeGrowQuery<'_>,
) -> Result<Qcow2GrowQueryResult, ResizeError> {
    qcow2::compute_grow_query(q)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn raw_opts(current: u64, new: u64) -> RawResizeOpts {
        RawResizeOpts {
            current_virtual_size: current,
            new_virtual_size: new,
            preallocation: Preallocation::Off,
        }
    }

    #[test]
    fn raw_noop_when_sizes_equal() {
        let plan = plan_resize_raw(&raw_opts(1 << 20, 1 << 20)).unwrap();
        assert_eq!(plan.action, ResizeAction::NoOp);
        assert_eq!(plan.total_file_size, 1 << 20);
        assert_eq!(plan.patches().len(), 0);
    }

    #[test]
    fn raw_grow_when_new_larger() {
        let plan = plan_resize_raw(&raw_opts(1 << 20, 2 << 20)).unwrap();
        assert_eq!(plan.action, ResizeAction::Grow);
        assert_eq!(plan.total_file_size, 2 << 20);
        assert_eq!(plan.patches().len(), 0);
    }

    #[test]
    fn raw_shrink_when_new_smaller_no_flag_needed() {
        // Raw resize matches qemu-img: --shrink is not required
        // for raw because there is no metadata to consult.
        let plan = plan_resize_raw(&raw_opts(2 << 20, 1 << 20)).unwrap();
        assert_eq!(plan.action, ResizeAction::Shrink);
        assert_eq!(plan.total_file_size, 1 << 20);
        assert_eq!(plan.patches().len(), 0);
    }

    #[test]
    fn raw_zero_size_rejected() {
        let err = plan_resize_raw(&raw_opts(1 << 20, 0)).unwrap_err();
        assert_eq!(err, ResizeError::InvalidNewVirtualSize);
    }

    #[test]
    fn plan_push_increments_count_and_keeps_total_file_size() {
        let mut plan = ResizePlan::new(ResizeAction::Grow, 2 << 20);
        assert_eq!(plan.patches().len(), 0);
        plan.push(ResizePatch::Write {
            byte_offset: 0,
            bytes: &[0xAB; 8],
        })
        .unwrap();
        assert_eq!(plan.patches().len(), 1);
        // total_file_size is set at construction and is not
        // touched by push — it describes the post-resize EOF the
        // host should set_len to, not the cumulative bytes
        // written by the patches.
        assert_eq!(plan.total_file_size, 2 << 20);
    }

    #[test]
    fn plan_push_returns_scratch_too_small_when_full() {
        let mut plan = ResizePlan::new(ResizeAction::Grow, 0);
        for _ in 0..MAX_RESIZE_PATCHES {
            plan.push(ResizePatch::Write {
                byte_offset: 0,
                bytes: &[],
            })
            .unwrap();
        }
        let err = plan
            .push(ResizePatch::Write {
                byte_offset: 0,
                bytes: &[],
            })
            .unwrap_err();
        assert_eq!(err, ResizeError::ScratchTooSmall);
    }

    #[test]
    fn patch_byte_offset_and_len_per_variant() {
        let w = ResizePatch::Write {
            byte_offset: 100,
            bytes: &[0; 16],
        };
        assert_eq!(w.byte_offset(), 100);
        assert_eq!(w.len(), 16);

        let a = ResizePatch::Append {
            byte_offset: 200,
            bytes: &[0; 4],
        };
        assert_eq!(a.byte_offset(), 200);
        assert_eq!(a.len(), 4);

        let z = ResizePatch::ZeroFill {
            byte_offset: 300,
            len: 4096,
        };
        assert_eq!(z.byte_offset(), 300);
        assert_eq!(z.len(), 4096);
    }

    #[test]
    fn patch_is_empty() {
        assert!(ResizePatch::EMPTY.is_empty());
        assert!(!ResizePatch::Write {
            byte_offset: 0,
            bytes: &[1],
        }
        .is_empty());
    }

    // Note: the non-raw planners are covered by their dedicated
    // integration suites (tests/qcow2_grow.rs,
    // tests/qcow2_shrink.rs, tests/vhd_grow.rs, tests/vhdx_grow.rs,
    // tests/vmdk_grow.rs), not here.
}
