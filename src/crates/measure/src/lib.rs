//! Pre-calculate disk image file size for given format options.
//!
//! Each `measure_<fmt>` function answers: "if I ask instar to write
//! `allocated_bytes` of allocated data into a fresh `<fmt>` image of
//! virtual size `virtual_size` with options `opts`, how large will the
//! resulting file be?"
//!
//! Two values are returned per call:
//! - `required`: the expected size when instar's sparse writer skips holes
//!   (i.e. only allocated extents are written).
//! - `fully_allocated`: the expected size if every cluster/grain/block in
//!   the virtual address range were written.
//!
//! This is a pure, `no_std` library crate. It performs no I/O.

#![no_std]

pub use shared::AllocationSummary;

/// The measured output sizes for a target format.
///
/// Returned by every `measure_<fmt>` function on success.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MeasureOutput {
    /// Expected file size when only allocated extents are written (sparse
    /// writer skips holes, matching instar's `convert` behaviour).
    pub required: u64,
    /// Expected file size when every cluster/grain/block in the virtual
    /// range is written (no holes).
    pub fully_allocated: u64,
}

impl MeasureOutput {
    /// Construct a `MeasureOutput` after verifying its summability
    /// invariant: `required + fully_allocated` must fit in `u64`.
    /// Callers can otherwise produce values that individually fit but
    /// overflow when summed (e.g. `measure_raw(u64::MAX)` would yield
    /// `required = fully_allocated = u64::MAX`), which downstream
    /// consumers and `fuzz_measure_calc` invariant 4 reject.
    pub fn try_new(required: u64, fully_allocated: u64) -> MeasureResult {
        required
            .checked_add(fully_allocated)
            .ok_or(MeasureError::Overflow)?;
        Ok(MeasureOutput {
            required,
            fully_allocated,
        })
    }
}

/// Errors returned by the measure functions.
///
/// - `Overflow`: an intermediate or final value exceeds `u64::MAX`.
/// - `InvalidOption`: an option value is outside the permitted set
///   (e.g. `cluster_size` not a power of two, `refcount_bits` not in
///   `{1,2,4,8,16,32,64}`, `grain_size` < 4 KiB, `block_size` out of
///   range).
/// - `InvalidSize`: `virtual_size` or `allocated_bytes` is outside the
///   range accepted by the target format (e.g. qcow2 caps at 2^63).
/// - `TooLarge`: `virtual_size` is above the largest image the target
///   format may be created at (VHDX: `vhdx::MAX_VIRTUAL_SIZE`, 64 TiB).
///   Distinct from `InvalidSize`, which the host reports as a source it
///   cannot read: here the source was read, and only the target refuses.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MeasureError {
    /// An arithmetic overflow occurred during size calculation.
    Overflow,
    /// A format option value is invalid or unsupported.
    InvalidOption,
    /// The virtual size or allocated bytes is out of range for the format.
    InvalidSize,
    /// The virtual size is above the target format's creation limit.
    TooLarge,
}

/// Convenience alias for the result type returned by all measure functions.
pub type MeasureResult = core::result::Result<MeasureOutput, MeasureError>;

// ---------------------------------------------------------------------------
// Shared option enums
// ---------------------------------------------------------------------------

/// Preallocation mode for qcow2 images.
///
/// Controls how much of the image is materialised on disk at creation time.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Preallocation {
    /// Sparse output; holes are not written (default).
    Off,
    /// Metadata only: all L2 tables and refcount structures are written so
    /// that every cluster has a refcount entry, but data clusters are not
    /// written. Matches `qemu-img`'s `preallocation=metadata` behaviour.
    Metadata,
    /// All clusters are allocated using `fallocate(2)` (or equivalent).
    /// `required` equals `fully_allocated`.
    Falloc,
    /// All clusters are fully zeroed. `required` equals `fully_allocated`.
    Full,
}

/// VMDK sub-format selector.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VmdkSubformat {
    /// Monolithic sparse extent with a grain directory and grain tables.
    MonolithicSparse,
    /// Stream-optimised VMDK (compressed, with per-grain markers).
    StreamOptimized,
    /// Monolithic flat (raw) extent with a text descriptor.
    MonolithicFlat,
    /// Split sparse: a text descriptor plus one sparse extent file per
    /// 2 GiB of virtual size, each with its own grain directory and
    /// grain tables.
    TwoGbMaxExtentSparse,
    /// Split flat: a text descriptor plus one raw extent file per 2 GiB
    /// of virtual size.
    TwoGbMaxExtentFlat,
}

/// VHD sub-format selector.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VhdSubformat {
    /// Dynamic VHD: block allocation table grows on demand.
    Dynamic,
    /// Fixed VHD: all data blocks are pre-allocated.
    Fixed,
}

/// VHDX sub-format selector.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum VhdxSubformat {
    /// Dynamic VHDX: the BAT grows on demand and only allocated payload
    /// blocks occupy the file.
    #[default]
    Dynamic,
    /// Fixed VHDX: every payload block is present at its fixed file
    /// offset, so the file is dense.
    Fixed,
}

// ---------------------------------------------------------------------------
// Raw
// ---------------------------------------------------------------------------

/// Measure a raw output image.
///
/// For raw images `required` and `fully_allocated` are both the
/// virtual size rounded up to a 512-byte sector; there is no format
/// overhead beyond that. The rounding is qemu's: `raw_measure`
/// (`block/raw-format.c`) answers a hypothetical size with
/// `ROUND_UP(size, BDRV_SECTOR_SIZE)`, so `qemu-img measure -O raw
/// --size 1025` is 1536 and `--size 1` is 512 (measured against
/// qemu-img 10.0.13). A size that came from scanning a source is
/// already sector-rounded, so this changes nothing for it.
pub fn measure_raw(virtual_size: u64) -> MeasureResult {
    let rounded = round_up_u64(virtual_size, 512)?;
    MeasureOutput::try_new(rounded, rounded)
}

// ---------------------------------------------------------------------------
// qcow2
// ---------------------------------------------------------------------------

/// Options for a qcow2 output image.
#[derive(Clone, Copy, Debug)]
pub struct Qcow2Opts {
    /// Cluster size in bytes. Must be a power of two in `[512, 2 MiB]`.
    /// Default: 65536.
    pub cluster_size: u32,
    /// Refcount entry width in bits. Must be one of `{1,2,4,8,16,32,64}`.
    /// Default: 16.
    pub refcount_bits: u8,
    /// Use extended L2 entries (64-bit data + 64-bit subcluster bitmap per
    /// entry). Requires `compat_v3 = true`. Default: false.
    pub extended_l2: bool,
    /// Enable lazy refcount updates. Does not affect image size; accepted
    /// and ignored. Default: false.
    pub lazy_refcounts: bool,
    /// Produce a qcow2 v3 (compat 1.1) image. `false` selects v2.
    /// `extended_l2 = true` requires `compat_v3 = true`. Default: true.
    pub compat_v3: bool,
    /// Enable compressed clusters. Does not affect the `required` bound
    /// (incompressible data is the worst case, matching `qemu-img`).
    /// Default: false.
    pub compress: bool,
    /// Preallocation mode. Default: `Preallocation::Off`.
    pub preallocation: Preallocation,
    /// Additional bytes consumed by a LUKS-in-qcow2 header
    /// (`crypt_method=2`). When `Some(n)`, `round_up(n, cluster_size)` is
    /// added to both `required` and `fully_allocated`. Default: `None`.
    pub luks_header_overhead: Option<u64>,
}

impl Default for Qcow2Opts {
    fn default() -> Self {
        Self {
            cluster_size: 65536,
            refcount_bits: 16,
            extended_l2: false,
            lazy_refcounts: false,
            compat_v3: true,
            compress: false,
            preallocation: Preallocation::Off,
            luks_header_overhead: None,
        }
    }
}

/// Measure a qcow2 output image.
///
/// Implements the same fixed-point refcount layout algorithm used by
/// `qemu-img measure -O qcow2`. The formula is sourced from
/// `calculate_refcount_layout()` and `init_qcow2_output_layout()` in
/// `src/operations/convert/src/main.rs`, with two adjustments to match
/// `qemu-img`'s own `qcow2_measure` (verified against `qemu-img 10.0.8`
/// fixture rows in this crate's tests):
///
/// 1. The L2 table is sized to cover the full virtual range, not just
///    `allocated_bytes`. qemu-img writes one L2 cluster per L1 entry
///    that the virtual size requires, regardless of which clusters are
///    actually allocated. This means `l2_clusters_required ==
///    l2_clusters_full == l1_entries`.
/// 2. The refcount table is sized as if every data cluster in the
///    virtual range were allocated. This is because the refcount table
///    must be large enough to track every cluster the image could ever
///    contain. The same refcount layout is then used for both
///    `required` (which excludes unallocated data clusters) and
///    `fully_allocated`.
///
/// As a consequence, `Preallocation::Metadata` and
/// `Preallocation::Off` produce identical results for qcow2 — every
/// metadata cluster is already counted in `required` under `Off`.
/// `Falloc` and `Full` set `required = fully_allocated`.
pub fn measure_qcow2(s: &AllocationSummary, opts: &Qcow2Opts) -> MeasureResult {
    // ---- Validate options. -------------------------------------------------
    if opts.cluster_size < 512
        || opts.cluster_size > 2 * 1024 * 1024
        || !opts.cluster_size.is_power_of_two()
    {
        return Err(MeasureError::InvalidOption);
    }
    match opts.refcount_bits {
        1 | 2 | 4 | 8 | 16 | 32 | 64 => {}
        _ => return Err(MeasureError::InvalidOption),
    }
    if opts.extended_l2 && !opts.compat_v3 {
        return Err(MeasureError::InvalidOption);
    }
    // An extended-L2 image needs 512-byte subclusters, so clusters of
    // at least 16 KiB: `qemu-img create` refuses smaller ones and the
    // qcow2 driver cannot open them. Refused here as well as in
    // `plan_qcow2`, so measure does not size a target that nothing
    // could create or read (issue #805).
    if opts.extended_l2 && opts.cluster_size < (1u32 << qcow2::MIN_EXTENDED_L2_CLUSTER_BITS) {
        return Err(MeasureError::InvalidOption);
    }

    // ---- Validate sizes. ---------------------------------------------------
    // qcow2 caps virtual_size at 2^63.
    if s.virtual_size > (1u64 << 63) {
        return Err(MeasureError::InvalidSize);
    }
    if s.allocated_bytes > s.virtual_size {
        return Err(MeasureError::InvalidSize);
    }

    let cluster_size = opts.cluster_size as u64;
    let l2_entry_size: u64 = if opts.extended_l2 { 16 } else { 8 };
    let entries_per_l2 = cluster_size / l2_entry_size;
    let l2_coverage = cluster_size
        .checked_mul(entries_per_l2)
        .ok_or(MeasureError::Overflow)?;

    // ---- L1 table. ---------------------------------------------------------
    let l1_entries = if s.virtual_size == 0 {
        0
    } else {
        ceil_div(s.virtual_size, l2_coverage)
    };
    let l1_size_bytes = l1_entries.checked_mul(8).ok_or(MeasureError::Overflow)?;
    let l1_clusters = if l1_entries == 0 {
        0
    } else {
        ceil_div(l1_size_bytes, cluster_size)
    };

    // ---- L2 cluster counts. ------------------------------------------------
    // qemu-img sizes L2 tables to cover the full virtual range regardless of
    // which clusters carry data. This is the contiguous-from-zero assumption
    // that qemu-img documents in `qcow2_measure`.
    let l2_clusters_full = l1_entries;
    let l2_clusters_required = l2_clusters_full;

    // ---- Data cluster counts. ---------------------------------------------
    // Prefer the spatial count from the source scanner when available;
    // `ceil_div(allocated_bytes, cluster_size)` collapses fragmented
    // sources into one contiguous run and under-counts target clusters
    // when allocations straddle target-cluster boundaries (bug #286).
    // Sentinel `0` means the scanner did not populate the field, so
    // fall back to the legacy approximation.
    let data_clusters_required = if s.target_units_with_data != 0 {
        s.target_units_with_data
    } else {
        ceil_div(s.allocated_bytes, cluster_size)
    };
    let data_clusters_full = if s.virtual_size == 0 {
        0
    } else {
        ceil_div(s.virtual_size, cluster_size)
    };

    // ---- LUKS header overhead. --------------------------------------------
    let luks_clusters = match opts.luks_header_overhead {
        Some(n) if n > 0 => ceil_div(n, cluster_size),
        _ => 0,
    };

    // ---- Refcount layout sized for the FULLY-ALLOCATED image. -------------
    // qemu-img sizes the refcount table for the worst case (every data cluster
    // tracked) and uses that same layout in `required`.
    let used_clusters_full = checked_sum(&[
        1, // header
        l1_clusters,
        l2_clusters_full,
        data_clusters_full,
        luks_clusters,
    ])?;
    let (reftable_clusters, refblock_count, _total_full_via_helper) =
        calculate_refcount_layout(used_clusters_full, cluster_size, opts.refcount_bits)?;

    // ---- Final cluster counts. --------------------------------------------
    let required_clusters = checked_sum(&[
        1,
        l1_clusters,
        l2_clusters_required,
        luks_clusters,
        data_clusters_required,
        reftable_clusters,
        refblock_count,
    ])?;
    let full_clusters = checked_sum(&[
        1,
        l1_clusters,
        l2_clusters_full,
        luks_clusters,
        data_clusters_full,
        reftable_clusters,
        refblock_count,
    ])?;

    let mut required = required_clusters
        .checked_mul(cluster_size)
        .ok_or(MeasureError::Overflow)?;
    let fully_allocated = full_clusters
        .checked_mul(cluster_size)
        .ok_or(MeasureError::Overflow)?;

    // ---- Apply preallocation. ---------------------------------------------
    match opts.preallocation {
        Preallocation::Off => {}
        Preallocation::Metadata => {
            // All metadata is already in `required` (l2_clusters_required ==
            // l2_clusters_full and the refcount table is sized for the full
            // image), so Metadata is a no-op vs Off. Matches qemu-img.
        }
        Preallocation::Falloc | Preallocation::Full => {
            required = fully_allocated;
        }
    }

    // `compress` and `lazy_refcounts` are accepted for option-surface parity
    // with qemu-img but do not affect the size bound.
    let _ = (opts.compress, opts.lazy_refcounts);

    MeasureOutput::try_new(required, fully_allocated)
}

/// Ceiling division for `u64`. Caller guarantees `b > 0`.
#[inline]
fn ceil_div(a: u64, b: u64) -> u64 {
    // (a - 1) / b + 1 is exact for every non-zero `a` and avoids the
    // `a + (b-1)` overflow that the obvious formula has. The previous
    // implementation used `saturating_add`, which silently produced
    // an off-by-one (under-counting by 1) when the sum saturated near
    // u64::MAX — a corner unreachable in practice today because the
    // qcow2 size cap is 2^63 and the other formats reject u64::MAX
    // before reaching ceil_div, but defence-in-depth against future
    // callers and fuzz inputs.
    if a == 0 {
        0
    } else {
        (a - 1) / b + 1
    }
}

/// Sum a slice of `u64`s with overflow checking.
fn checked_sum(parts: &[u64]) -> Result<u64, MeasureError> {
    let mut total: u64 = 0;
    for p in parts {
        total = total.checked_add(*p).ok_or(MeasureError::Overflow)?;
    }
    Ok(total)
}

/// Compute the qcow2 refcount table layout via fixed-point iteration.
///
/// Returns `(reftable_clusters, refblock_count, total_clusters)` where
/// `total_clusters = used_clusters + reftable_clusters + refblock_count`.
///
/// Generalised from `convert::calculate_refcount_layout` (which hard-coded
/// 16-bit refcounts) to support any width in `{1,2,4,8,16,32,64}`. The fixed
/// point converges in ≤4 iterations on real images; the 16-iteration cap is a
/// fuzz-safety net.
fn calculate_refcount_layout(
    used_clusters: u64,
    cluster_size: u64,
    refcount_bits: u8,
) -> Result<(u64, u64, u64), MeasureError> {
    // entries_per_refblock = bits_per_cluster / refcount_bits
    let bits_per_cluster = cluster_size.checked_mul(8).ok_or(MeasureError::Overflow)?;
    let entries_per_refblock = bits_per_cluster / refcount_bits as u64;
    if entries_per_refblock == 0 {
        return Err(MeasureError::InvalidOption);
    }

    let mut reftable_clusters: u64 = 1;
    let mut refblock_count: u64 = 1;
    let mut converged = false;

    for _ in 0..16 {
        let total = used_clusters
            .checked_add(reftable_clusters)
            .ok_or(MeasureError::Overflow)?
            .checked_add(refblock_count)
            .ok_or(MeasureError::Overflow)?;
        let new_refblock_count = ceil_div(total, entries_per_refblock);
        let new_reftable_bytes = new_refblock_count
            .checked_mul(8)
            .ok_or(MeasureError::Overflow)?;
        let new_reftable_clusters = ceil_div(new_reftable_bytes, cluster_size);
        if new_refblock_count == refblock_count && new_reftable_clusters == reftable_clusters {
            converged = true;
            break;
        }
        refblock_count = new_refblock_count;
        reftable_clusters = new_reftable_clusters;
    }

    if !converged {
        return Err(MeasureError::Overflow);
    }

    let total = used_clusters
        .checked_add(reftable_clusters)
        .ok_or(MeasureError::Overflow)?
        .checked_add(refblock_count)
        .ok_or(MeasureError::Overflow)?;
    Ok((reftable_clusters, refblock_count, total))
}

// ---------------------------------------------------------------------------
// VMDK
// ---------------------------------------------------------------------------

/// Options for a VMDK output image.
#[derive(Clone, Copy, Debug)]
pub struct VmdkOpts {
    /// VMDK sub-format. Default: `VmdkSubformat::MonolithicSparse`.
    pub subformat: VmdkSubformat,
    /// Grain size in bytes. Must be a power of two in `[4096, 65536]`.
    /// Default: 65536.
    pub grain_size: u32,
}

impl Default for VmdkOpts {
    fn default() -> Self {
        Self {
            subformat: VmdkSubformat::MonolithicSparse,
            grain_size: 65536,
        }
    }
}

/// Measure a VMDK output image.
///
/// Supports `MonolithicSparse`, `StreamOptimized`, `MonolithicFlat`,
/// `TwoGbMaxExtentSparse` and `TwoGbMaxExtentFlat` sub-formats.
/// Constants are sourced from the `vmdk` crate.
///
/// # Formula sources
///
/// - `vmdk::DEFAULT_NUM_GTES_PER_GT` (= 512) — grain table entries per GT.
/// - `vmdk::DESC_SECTORS` (= 20) — descriptor sectors reserved after the
///   512-byte binary header. Sourced from `src/crates/vmdk/src/lib.rs`.
/// - `vmdk::GRAIN_MARKER_SIZE` (= 12) — per-grain marker header for
///   `StreamOptimized`. Sourced from `src/crates/vmdk/src/lib.rs`.
/// - `vmdk::METADATA_MARKER_SIZE` (= 512) — metadata marker sector size.
/// - `shared::MAX_SECTOR_SIZE` (= 65536) — alignment boundary used by the
///   `StreamOptimized` writer to pad before the footer tail. Sourced from
///   `src/operations/convert/src/main.rs:convert_to_vmdk_compressed`.
///
/// # MonolithicSparse layout (sourced from `init_vmdk_output_layout` /
/// `convert_to_vmdk` in `src/operations/convert/src/main.rs`)
///
/// ```text
/// header (512) | descriptor (DESC_SECTORS×512) | grain data | GTs | GD
/// ```
///
/// GTs are allocated interleaved with grain data in the actual writer
/// (one GT per GD entry that has ≥ 1 grain), but for measurement purposes we
/// conservatively count `num_gd_entries` GTs in both `required` and
/// `fully_allocated`. This is a strict upper bound for `required` (the real
/// writer skips GTs for GD entries with no allocated grains), which ensures
/// `measure_vmdk` is always ≥ the actual writer output size.
///
/// # StreamOptimized layout (sourced from `convert_to_vmdk_compressed`)
///
/// ```text
/// header (512) | descriptor (DESC_SECTORS×512)
/// | [grain_marker(12) + compressed_data, padded to 512] × allocated_grains
/// | [GT_marker(512) + GT_data(padded to 512)] × num_gd_entries
/// | GD_marker(512) + GD_data(padded to 512, min 512)
/// | padding to MAX_SECTOR_SIZE boundary
/// | footer_marker(512) + footer(512) + EOS(512)
/// ```
///
/// Compressed size is bounded by `grain_size` (incompressible worst case),
/// so each grain costs `grain_size + 512` bytes after the 12-byte marker
/// bleeds into an additional 512-byte sector.
///
/// # MonolithicFlat layout
///
/// Two-file layout in the VMDK spec: a text descriptor file + a flat extent
/// file. For measurement purposes we report `descriptor + extent` summed
/// together so that both `required` and `fully_allocated` represent the total
/// disk consumption. The descriptor is bounded to 1 sector (512 bytes); in
/// practice it is smaller, making this a safe upper bound.
///
/// # TwoGbMaxExtent layouts
///
/// Both split sub-formats are a text descriptor file plus one extent
/// file per 2 GiB of virtual size, and both are measured as the sum of
/// every file for the same reason `MonolithicFlat` is: the answer a
/// caller sizes a volume with is the total disk consumption, not the
/// largest single file.
///
/// The descriptor's length is bounded rather than computed, because
/// `measure` is given no output path and each extent line carries a
/// filename derived from one. The bound scales with the extent count,
/// since the single-sector bound used for one extent is crossed around
/// the eighth line.
///
/// A split flat extent is dense, so its length is its span and
/// `required` equals `fully_allocated`. A split sparse extent is a
/// VMDK4 file in its own right: its metadata region is written in full
/// when the extent file is created, whether or not a grain follows, so
/// every extent costs its own `vmdk::sparse_geometry` overhead even in
/// `required`. Grain data costs a whole grain wherever it lands, so the
/// data term is the grain count times the grain size and does not
/// depend on how the grains fall between extents.
pub fn measure_vmdk(s: &AllocationSummary, opts: &VmdkOpts) -> MeasureResult {
    // ---- Validate options. -------------------------------------------------
    let grain_size = opts.grain_size as u64;
    if !(4096..=65536).contains(&grain_size) || !opts.grain_size.is_power_of_two() {
        return Err(MeasureError::InvalidOption);
    }

    // ---- Validate sizes. ---------------------------------------------------
    if s.allocated_bytes > s.virtual_size {
        return Err(MeasureError::InvalidSize);
    }

    match opts.subformat {
        VmdkSubformat::MonolithicSparse => {
            measure_vmdk_sparse_or_stream(s, grain_size, MonolithicGrainLayout::Sparse)
        }
        VmdkSubformat::StreamOptimized => {
            measure_vmdk_sparse_or_stream(s, grain_size, MonolithicGrainLayout::StreamOptimized)
        }
        VmdkSubformat::MonolithicFlat => measure_vmdk_flat(s),
        VmdkSubformat::TwoGbMaxExtentFlat => measure_vmdk_split_flat(s),
        VmdkSubformat::TwoGbMaxExtentSparse => measure_vmdk_split_sparse(s, grain_size),
    }
}

/// Which of the two single-file grain layouts
/// `measure_vmdk_sparse_or_stream` is working out.
///
/// Narrower than `VmdkSubformat` on purpose: the shared helper computes
/// one grain geometry for a single extent spanning the whole virtual
/// size, which is the wrong shape for every other sub-format. Taking
/// the pair it serves rather than the whole selector means a sub-format
/// it has no answer for cannot be passed to it, instead of being
/// refused by an arm that would panic in the guest.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum MonolithicGrainLayout {
    /// Grains and grain tables interleaved in one file.
    Sparse,
    /// Compressed grains with markers, and a footer tail.
    StreamOptimized,
}

/// Internal helper for `MonolithicSparse` and `StreamOptimized`.
fn measure_vmdk_sparse_or_stream(
    s: &AllocationSummary,
    grain_size: u64,
    layout: MonolithicGrainLayout,
) -> MeasureResult {
    // Constants from the vmdk crate.
    // vmdk::DEFAULT_NUM_GTES_PER_GT = 512  (grain table entries per GT)
    // vmdk::DESC_SECTORS = 20              (descriptor sectors, verified in
    //                                      src/crates/vmdk/src/lib.rs:103)
    let gtes_per_gt = vmdk::DEFAULT_NUM_GTES_PER_GT as u64;
    let gt_bytes = gtes_per_gt.checked_mul(4).ok_or(MeasureError::Overflow)?; // = 2048

    // ---- Grain/directory geometry. -----------------------------------------
    let capacity_sectors = ceil_div(s.virtual_size, 512);
    let grain_size_sectors = grain_size / 512; // grain_size is ≥ 4096, always > 0
    let total_grains = ceil_div(capacity_sectors, grain_size_sectors);
    let num_gd_entries = ceil_div(total_grains, gtes_per_gt);
    let gd_bytes = num_gd_entries
        .checked_mul(4)
        .ok_or(MeasureError::Overflow)?;

    // ---- Allocated grain counts. -------------------------------------------
    // See bug #286 — prefer scanner-supplied target-unit count so a
    // fragmented source is not collapsed into a contiguous run.
    let allocated_grains_required = if s.target_units_with_data != 0 {
        s.target_units_with_data
    } else {
        ceil_div(s.allocated_bytes, grain_size)
    };
    let allocated_grains_full = total_grains;

    // ---- Per-sub-format calculation. ----------------------------------------
    match layout {
        MonolithicGrainLayout::Sparse => measure_vmdk_monolithic_sparse(
            grain_size,
            allocated_grains_required,
            allocated_grains_full,
            num_gd_entries,
            gt_bytes,
            gd_bytes,
        ),
        MonolithicGrainLayout::StreamOptimized => measure_vmdk_stream_optimized(
            grain_size,
            allocated_grains_required,
            allocated_grains_full,
            num_gd_entries,
            gt_bytes,
            gd_bytes,
        ),
    }
}

/// Compute grain-data-start offset (= header + descriptor, aligned to 512).
///
/// header = 512 bytes
/// descriptor = vmdk::DESC_SECTORS × 512 bytes
///
/// With output_sector_size = 512 (the on-disk grain alignment used for
/// measure purposes), the result is exactly 512 + DESC_SECTORS * 512.
#[inline]
fn vmdk_grain_data_start() -> Result<u64, MeasureError> {
    // 512 (header) + DESC_SECTORS * 512 (descriptor)
    // vmdk::DESC_SECTORS = 20, so this is 512 + 10240 = 10752.
    let desc_bytes = vmdk::DESC_SECTORS
        .checked_mul(512)
        .ok_or(MeasureError::Overflow)?;
    let start = 512u64
        .checked_add(desc_bytes)
        .ok_or(MeasureError::Overflow)?;
    Ok(start)
}

/// MonolithicSparse size calculation.
///
/// Layout: header | descriptor | [GT | grains]* | GD
///
/// For measurement, all `num_gd_entries` GTs are counted even for
/// `required`, providing a safe upper bound.
fn measure_vmdk_monolithic_sparse(
    grain_size: u64,
    allocated_grains_required: u64,
    allocated_grains_full: u64,
    num_gd_entries: u64,
    gt_bytes: u64,
    gd_bytes: u64,
) -> MeasureResult {
    let grain_data_start = vmdk_grain_data_start()?;

    // GT overhead: each GT is padded to 512 bytes.
    // round_up(gt_bytes=2048, 512) = 2048
    let gt_padded = round_up_u64(gt_bytes, 512)?;
    let all_gts = num_gd_entries
        .checked_mul(gt_padded)
        .ok_or(MeasureError::Overflow)?;

    // GD overhead: padded to 512 bytes, minimum 512.
    let gd_padded = round_up_u64(gd_bytes, 512)?.max(512);

    // required
    let grains_bytes_required = allocated_grains_required
        .checked_mul(grain_size)
        .ok_or(MeasureError::Overflow)?;
    let required = checked_sum(&[grain_data_start, grains_bytes_required, all_gts, gd_padded])?;

    // fully_allocated
    let grains_bytes_full = allocated_grains_full
        .checked_mul(grain_size)
        .ok_or(MeasureError::Overflow)?;
    let fully_allocated = checked_sum(&[grain_data_start, grains_bytes_full, all_gts, gd_padded])?;

    MeasureOutput::try_new(required, fully_allocated)
}

/// StreamOptimized size calculation.
///
/// Layout: header | descriptor
///         | [grain_marker(12) + compressed_data, padded to 512] × grains
///         | [GT_marker(512) + GT_data(padded to 512)] × num_gd_entries
///         | GD_marker(512) + GD_data(padded to 512, min 512)
///         | padding to MAX_SECTOR_SIZE
///         | footer_marker(512) + footer(512) + EOS(512)
///
/// Compressed size is bounded by grain_size (incompressible worst case),
/// so each grain marker + data costs:
///   round_up(12 + grain_size, 512) = grain_size + 512
/// (the 12-byte preamble causes one extra 512-byte sector to be consumed).
///
/// The padding before the footer tail (3 × 512 = 1536 bytes) aligns the
/// total file to a `MAX_SECTOR_SIZE` (65536-byte) boundary. This matches
/// `convert_to_vmdk_compressed` in `src/operations/convert/src/main.rs`
/// (lines 3561-3579).
fn measure_vmdk_stream_optimized(
    grain_size: u64,
    allocated_grains_required: u64,
    allocated_grains_full: u64,
    num_gd_entries: u64,
    gt_bytes: u64,
    gd_bytes: u64,
) -> MeasureResult {
    let grain_data_start = vmdk_grain_data_start()?;

    // Each grain: marker_preamble (12 bytes) + compressed_data, padded to 512.
    // Worst case (incompressible): round_up(12 + grain_size, 512) = grain_size + 512
    // because grain_size is already a multiple of 512 and 12 > 0 pushes into
    // the next sector.
    let per_grain_cost = grain_size.checked_add(512).ok_or(MeasureError::Overflow)?;

    // GT overhead: GT marker (512) + GT data padded to 512.
    // round_up(gt_bytes=2048, 512) = 2048
    let gt_padded = round_up_u64(gt_bytes, 512)?;
    // 512-byte GT marker per GD entry that has grain data; conservatively
    // count all num_gd_entries (upper bound).
    let gt_marker_cost = 512u64;
    let per_gt_cost = gt_marker_cost
        .checked_add(gt_padded)
        .ok_or(MeasureError::Overflow)?;
    let all_gts_cost = num_gd_entries
        .checked_mul(per_gt_cost)
        .ok_or(MeasureError::Overflow)?;

    // GD overhead: GD marker (512) + GD data padded to 512, minimum 512.
    let gd_data_padded = round_up_u64(gd_bytes, 512)?.max(512);
    let gd_cost = 512u64
        .checked_add(gd_data_padded)
        .ok_or(MeasureError::Overflow)?;

    // Footer tail: footer_marker(512) + footer(512) + EOS(512) = 1536 bytes.
    // The writer pads (write_pos + 1536) to a MAX_SECTOR_SIZE boundary.
    // MAX_SECTOR_SIZE = 65536, sourced from shared::MAX_SECTOR_SIZE.
    let footer_tail: u64 = 3 * 512;
    let max_sector_size: u64 = shared::MAX_SECTOR_SIZE as u64;

    // required
    let grains_cost_required = allocated_grains_required
        .checked_mul(per_grain_cost)
        .ok_or(MeasureError::Overflow)?;
    let pre_footer_required = checked_sum(&[
        grain_data_start,
        grains_cost_required,
        all_gts_cost,
        gd_cost,
    ])?;
    let required = round_up_u64(
        pre_footer_required
            .checked_add(footer_tail)
            .ok_or(MeasureError::Overflow)?,
        max_sector_size,
    )?;

    // fully_allocated
    let grains_cost_full = allocated_grains_full
        .checked_mul(per_grain_cost)
        .ok_or(MeasureError::Overflow)?;
    let pre_footer_full =
        checked_sum(&[grain_data_start, grains_cost_full, all_gts_cost, gd_cost])?;
    let fully_allocated = round_up_u64(
        pre_footer_full
            .checked_add(footer_tail)
            .ok_or(MeasureError::Overflow)?,
        max_sector_size,
    )?;

    MeasureOutput::try_new(required, fully_allocated)
}

/// MonolithicFlat size calculation.
///
/// Two-file layout (descriptor + extent), but for measurement we report the
/// sum of both files so the result is the total disk consumption. The
/// descriptor is bounded to 1 sector (512 bytes) — an upper bound since in
/// practice the descriptor is a short text file smaller than one sector.
/// The extent is exactly `virtual_size` bytes (flat, no overhead).
///
/// For flat VMDK, `required == fully_allocated` regardless of allocation
/// because the extent is always a dense file equal to `virtual_size`.
fn measure_vmdk_flat(s: &AllocationSummary) -> MeasureResult {
    // descriptor_size = 512 bytes (one sector, upper bound)
    // extent_size = virtual_size (flat / dense, no sparseness)
    let total = 512u64
        .checked_add(s.virtual_size)
        .ok_or(MeasureError::Overflow)?;
    MeasureOutput::try_new(total, total)
}

/// Bytes allowed per extent line in a split descriptor's length bound.
///
/// An extent line is `RW <sectors> FLAT "<name>" 0`, or the `SPARSE`
/// form, which is the same length: `SPARSE` is two characters longer
/// than `FLAT`, and only the flat form carries the trailing ` 0`. The
/// longest line in any pinned qemu descriptor is 34 bytes with its
/// newline, naming a file of 13 characters, so this leaves room for a
/// stem some 90 characters longer before the bound stops being one.
const SPLIT_DESCRIPTOR_BYTES_PER_EXTENT: u64 = 128;

/// Bytes allowed for everything in a split descriptor that is not an
/// extent line: the header fields, the `createType`, the ddb block.
///
/// The pinned qemu descriptors fill 318 bytes of it at most, and none
/// of what it covers grows with the extent count.
const SPLIT_DESCRIPTOR_FIXED_BYTES: u64 = 512;

/// Upper bound on the length of a split VMDK's descriptor file.
///
/// A bound rather than a length because `measure` is given no output
/// path, and every extent line names a file derived from one, so the
/// exact bytes are not knowable here. The bound has to scale with the
/// extent count: a single sector covers a one-extent descriptor but is
/// crossed around the eighth line, and under-reporting `required` is
/// the one direction this answer must never go.
fn vmdk_split_descriptor_bound(extent_count: u64) -> Result<u64, MeasureError> {
    extent_count
        .checked_mul(SPLIT_DESCRIPTOR_BYTES_PER_EXTENT)
        .and_then(|lines| lines.checked_add(SPLIT_DESCRIPTOR_FIXED_BYTES))
        .ok_or(MeasureError::Overflow)
}

/// Translate a `vmdk::sparse_geometry` refusal into a measure refusal.
///
/// The capacity handed to the geometry is one the split layout chose,
/// not one a caller gave, so the only refusals reachable from a measure
/// call are the grain option and the arithmetic backstop. The rest are
/// mapped rather than assumed away, so that a refusal never has to
/// become a panic in guest code.
fn vmdk_geometry_error(e: vmdk::GeometryError) -> MeasureError {
    match e {
        vmdk::GeometryError::ZeroCapacity => MeasureError::InvalidSize,
        vmdk::GeometryError::InvalidGrainSize | vmdk::GeometryError::InvalidEntriesPerTable => {
            MeasureError::InvalidOption
        }
        vmdk::GeometryError::TooManyGrainTables | vmdk::GeometryError::TableUnaddressable => {
            MeasureError::TooLarge
        }
        vmdk::GeometryError::Overflow => MeasureError::Overflow,
    }
}

/// The bytes a sparse extent of `capacity_sectors` occupies before any
/// grain is written: its header, descriptor region, both grain
/// directories and both copies of its grain tables, rounded up to a
/// grain boundary because a grain's file offset is addressed in grains.
fn vmdk_sparse_extent_overhead(
    capacity_sectors: u64,
    grain_size_sectors: u64,
) -> Result<u64, MeasureError> {
    vmdk::sparse_geometry(
        capacity_sectors,
        grain_size_sectors,
        vmdk::DEFAULT_NUM_GTES_PER_GT,
    )
    .map(|geometry| geometry.metadata_len_bytes)
    .map_err(vmdk_geometry_error)
}

/// TwoGbMaxExtentFlat size calculation.
///
/// A descriptor file plus one dense extent file per 2 GiB of virtual
/// size, reported as the sum of all of them, which is what the
/// single-extent flat subformat already reports for its two files.
///
/// `required == fully_allocated` because a flat extent is dense: the
/// extents tile the whole disk whether or not anything is written to
/// them.
fn measure_vmdk_split_flat(s: &AllocationSummary) -> MeasureResult {
    let layout = vmdk::split_layout(s.virtual_size, vmdk::SplitKind::Flat);
    let descriptor = vmdk_split_descriptor_bound(layout.extent_count)?;

    // The extents tile the disk end to end, so their lengths sum to the
    // span the layout cut up -- the virtual size rounded up to a whole
    // sector, which is the length the writer gives the last extent.
    let extent_bytes = layout
        .total_sectors
        .checked_mul(512)
        .ok_or(MeasureError::Overflow)?;

    let total = descriptor
        .checked_add(extent_bytes)
        .ok_or(MeasureError::Overflow)?;
    MeasureOutput::try_new(total, total)
}

/// TwoGbMaxExtentSparse size calculation.
///
/// A descriptor file plus one sparse VMDK4 extent file per 2 GiB of
/// virtual size, reported as the sum of all of them.
///
/// Every extent file is created with its metadata region written in
/// full, so each one costs its overhead in `required` as well as in
/// `fully_allocated`, however little of the disk is allocated. All but
/// the last extent share a capacity and so an overhead; the last is
/// shorter and needs fewer grain tables, so it is computed separately.
///
/// Grain data is counted as a whole grain per allocated grain, which
/// makes the data term independent of how the grains fall between
/// extents. Only the last extent's capacity can be a part grain, so the
/// grain count over all extents is the count the whole span would have
/// in one file.
fn measure_vmdk_split_sparse(s: &AllocationSummary, grain_size: u64) -> MeasureResult {
    let layout = vmdk::split_layout(s.virtual_size, vmdk::SplitKind::Sparse);
    let descriptor = vmdk_split_descriptor_bound(layout.extent_count)?;
    let grain_size_sectors = grain_size / 512; // grain_size is ≥ 4096, always > 0

    let mut overhead = 0u64;
    if layout.extent_count > 0 {
        let full_extents = layout.extent_count - 1;
        if full_extents > 0 {
            let per_full =
                vmdk_sparse_extent_overhead(vmdk::SPLIT_EXTENT_SECTORS, grain_size_sectors)?;
            overhead = per_full
                .checked_mul(full_extents)
                .ok_or(MeasureError::Overflow)?;
        }
        let last = vmdk_sparse_extent_overhead(layout.last_extent_sectors, grain_size_sectors)?;
        overhead = overhead.checked_add(last).ok_or(MeasureError::Overflow)?;
    }

    // Taken over the whole span rather than per extent, which is the
    // same count: a full extent is 4,194,304 sectors and every legal
    // grain is a power of two between 8 and 128 sectors, so only the
    // last extent can end mid-grain.
    let total_grains = ceil_div(layout.total_sectors, grain_size_sectors);
    // See bug #286 — prefer scanner-supplied target-unit count so a
    // fragmented source is not collapsed into a contiguous run.
    let allocated_grains = if s.target_units_with_data != 0 {
        s.target_units_with_data
    } else {
        ceil_div(s.allocated_bytes, grain_size)
    };

    let data_required = allocated_grains
        .checked_mul(grain_size)
        .ok_or(MeasureError::Overflow)?;
    let data_full = total_grains
        .checked_mul(grain_size)
        .ok_or(MeasureError::Overflow)?;

    let required = checked_sum(&[descriptor, overhead, data_required])?;
    let fully_allocated = checked_sum(&[descriptor, overhead, data_full])?;
    MeasureOutput::try_new(required, fully_allocated)
}

/// Round `a` up to the nearest multiple of `b`. Caller guarantees `b > 0`.
#[inline]
fn round_up_u64(a: u64, b: u64) -> Result<u64, MeasureError> {
    if b == 0 {
        return Err(MeasureError::Overflow);
    }
    if a == 0 {
        return Ok(0);
    }
    let remainder = a % b;
    if remainder == 0 {
        Ok(a)
    } else {
        a.checked_add(b - remainder).ok_or(MeasureError::Overflow)
    }
}

// ---------------------------------------------------------------------------
// VHD
// ---------------------------------------------------------------------------

/// Options for a VHD output image.
#[derive(Clone, Copy, Debug)]
pub struct VhdOpts {
    /// VHD sub-format. Default: `VhdSubformat::Dynamic`.
    pub subformat: VhdSubformat,
    /// Block size in bytes. Must be a power of two in `[512 KiB, 2 GiB]`.
    /// Ignored for `Fixed` images. Default: 2 MiB.
    pub block_size: u32,
}

impl Default for VhdOpts {
    fn default() -> Self {
        Self {
            subformat: VhdSubformat::Dynamic,
            block_size: 2 * 1024 * 1024,
        }
    }
}

/// Measure a VHD output image.
///
/// Supports `Dynamic` and `Fixed` sub-formats. Constants (`FOOTER_SIZE`,
/// `DYNAMIC_HEADER_SIZE`) are sourced from the `vhd` crate.
///
/// # Leading-footer question (answered by reading the writer)
///
/// The VHD specification says that dynamic VHDs have a copy of the footer
/// at byte offset 0, followed by the dynamic header at offset 512.  The
/// trailing (canonical) footer is appended after the last data block.
///
/// Instar's writer (`convert_to_vhd_dynamic` in
/// `src/operations/convert/src/main.rs`) confirms this:
///
/// - Line 3702: `let footer_copy_offset: u64 = 0;`
/// - Lines 3738-3761: "Write initial footer copy at offset 0" — calls
///   `vhd::build_footer` then `write_bytes_to_output` at
///   `footer_copy_offset = 0`, writing `align_up(FOOTER_SIZE, oss)` bytes.
/// - Lines 4060-4075: writes the trailing (canonical) footer at
///   `align_up(next_free_byte, oss)`.
///
/// With `oss = 512` (the on-disk sector size used during measurement),
/// `align_up(FOOTER_SIZE=512, 512) = 512`, so the leading footer occupies
/// exactly 512 bytes at offset 0.  The dynamic header follows at offset 512,
/// the BAT follows at offset 1536 (512 + 1024), and so on.
///
/// # Fixed VHD layout
///
/// ```text
/// [raw data, round_up(virtual_size, 512) bytes] | footer (512)
/// ```
///
/// # Dynamic VHD layout
///
/// ```text
/// footer_copy (512)
/// | dynamic_header (1024)
/// | BAT (bat_entries × 4, padded to 512)
/// | [sector_bitmap + block_data] × allocated_blocks
/// | trailing_footer (512)
/// ```
pub fn measure_vhd(s: &AllocationSummary, opts: &VhdOpts) -> MeasureResult {
    // ---- Validate sizes. ---------------------------------------------------
    if s.allocated_bytes > s.virtual_size {
        return Err(MeasureError::InvalidSize);
    }

    match opts.subformat {
        VhdSubformat::Fixed => measure_vhd_fixed(s),
        VhdSubformat::Dynamic => {
            // ---- Validate block_size for Dynamic. --------------------------
            // Must be a power of two in [512 KiB, 2 GiB].
            let bs = opts.block_size as u64;
            let min_bs: u64 = 512 * 1024; // 512 KiB
            let max_bs: u64 = 2 * 1024 * 1024 * 1024; // 2 GiB
            if bs < min_bs || bs > max_bs || !opts.block_size.is_power_of_two() {
                return Err(MeasureError::InvalidOption);
            }
            measure_vhd_dynamic(s, bs)
        }
    }
}

/// Fixed VHD size calculation.
///
/// Layout: `[raw data, round_up(virtual_size, 512) bytes] | footer (512)`.
///
/// Fixed VHDs are dense; `required == fully_allocated` regardless of
/// `allocated_bytes`.
fn measure_vhd_fixed(s: &AllocationSummary) -> MeasureResult {
    // Data region: round_up(virtual_size, 512).
    let data_size = round_up_u64(s.virtual_size, 512)?;
    // Trailing footer: vhd::FOOTER_SIZE = 512.
    let total = data_size
        .checked_add(vhd::FOOTER_SIZE as u64)
        .ok_or(MeasureError::Overflow)?;
    MeasureOutput::try_new(total, total)
}

/// Dynamic VHD size calculation.
///
/// `block_size` has already been validated (power of two, [512 KiB, 2 GiB]).
fn measure_vhd_dynamic(s: &AllocationSummary, block_size: u64) -> MeasureResult {
    // ---- Header region. ---------------------------------------------------
    // leading_footer  = 512  (footer copy at offset 0, verified in writer)
    // dynamic_header  = 1024 (vhd::DYNAMIC_HEADER_SIZE)
    let leading_footer = vhd::FOOTER_SIZE as u64; // 512
    let dyn_header = vhd::DYNAMIC_HEADER_SIZE as u64; // 1024

    // ---- BAT. -------------------------------------------------------------
    let bat_entries = ceil_div(s.virtual_size, block_size);
    let bat_bytes = bat_entries.checked_mul(4).ok_or(MeasureError::Overflow)?;
    let bat_padded = round_up_u64(bat_bytes, 512)?;

    // ---- Per-block overhead. -----------------------------------------------
    // sector_bitmap_per_block = round_up(block_size / 512 / 8, 512)
    //
    // For block_size = 2 MiB (default):
    //   2*1024*1024 / 512 / 8 = 512 → round_up(512, 512) = 512
    // For block_size = 512 KiB:
    //   512*1024 / 512 / 8 = 128 → round_up(128, 512) = 512
    // For block_size = 4 MiB:
    //   4*1024*1024 / 512 / 8 = 1024 → round_up(1024, 512) = 1024
    // bitmap_bits = block_size / 512  (one bit per 512-byte logical sector)
    let bitmap_bits = block_size / 512;
    let bitmap_bytes_raw = ceil_div(bitmap_bits, 8); // bytes needed for the bitmap
    let sector_bitmap = round_up_u64(bitmap_bytes_raw, 512)?; // rounded to 512

    let block_overhead = sector_bitmap
        .checked_add(block_size)
        .ok_or(MeasureError::Overflow)?;

    // ---- Allocated block counts. ------------------------------------------
    // See bug #286 — prefer scanner-supplied target-unit count so a
    // fragmented source is not collapsed into a contiguous run.
    let allocated_blocks_required = if s.target_units_with_data != 0 {
        s.target_units_with_data
    } else {
        ceil_div(s.allocated_bytes, block_size)
    };
    let allocated_blocks_full = bat_entries; // every block in the virtual range

    // ---- required. ---------------------------------------------------------
    // leading_footer + dynamic_header + bat_padded
    // + allocated_blocks_required * block_overhead
    // + trailing_footer (512)
    let data_required = allocated_blocks_required
        .checked_mul(block_overhead)
        .ok_or(MeasureError::Overflow)?;
    let required = checked_sum(&[
        leading_footer,
        dyn_header,
        bat_padded,
        data_required,
        vhd::FOOTER_SIZE as u64, // trailing footer
    ])?;

    // ---- fully_allocated. --------------------------------------------------
    let data_full = allocated_blocks_full
        .checked_mul(block_overhead)
        .ok_or(MeasureError::Overflow)?;
    let fully_allocated = checked_sum(&[
        leading_footer,
        dyn_header,
        bat_padded,
        data_full,
        vhd::FOOTER_SIZE as u64, // trailing footer
    ])?;

    MeasureOutput::try_new(required, fully_allocated)
}

// ---------------------------------------------------------------------------
// VHDX
// ---------------------------------------------------------------------------

/// Options for a VHDX output image.
#[derive(Clone, Copy, Debug, Default)]
pub struct VhdxOpts {
    /// VHDX sub-format. Default: `VhdxSubformat::Dynamic`.
    pub subformat: VhdxSubformat,
    /// Block size in bytes: a power of two in `[1 MiB, 256 MiB]`, or 0 for
    /// qemu's default for the size (`vhdx::default_block_size`).
    /// Default: 0, because qemu's default depends on the virtual size,
    /// which options alone do not know.
    pub block_size: u32,
}

/// Measure a VHDX output image.
///
/// Sizes the image from `vhdx::layout`, the same function the convert
/// writer places its regions with, so the prediction cannot drift from
/// the file convert writes.
///
/// # Layout
///
/// ```text
/// file_id      offset 0          (64 KiB region)
/// header1      offset 0x10000    (64 KiB region, 4 KiB header)
/// header2      offset 0x20000    (64 KiB region)
/// region_t1    offset 0x30000    (64 KiB region)
/// region_t2    offset 0x40000    (64 KiB region)
/// log          vhdx::LOG_OFFSET  (1 MiB region)
/// bat          vhdx::BAT_OFFSET  (round_up(bat_bytes, 1 MiB), at least 1 MiB)
/// metadata     follows BAT       (1 MiB region)
/// payload      follows metadata  (each block round_up(block_size, 1 MiB))
/// ```
///
/// VHDX has no trailing footer: the file ends after the last allocated
/// payload block. The convert writer does not append a footer; it only
/// rewrites the BAT in place.
///
/// # Formula
///
/// ```text
/// payload_start   = layout.data_start
///
/// block_alloc     = round_up(block_size, MB_ALIGN)
///                   (== block_size when block_size is itself a power-of-two
///                    >= 1 MiB, which `vhdx::layout` enforces)
///
/// required        = payload_start + ceil_div(allocated_bytes, block_size)
///                                    * block_alloc
/// fully_allocated = payload_start + layout.payload_blocks * block_alloc
/// ```
///
/// `layout.bat_entries`, which sizes the BAT region inside
/// `data_start`, already accounts for the chunk-ratio interleaving (a
/// sector-bitmap BAT entry after each whole group of `chunk_ratio`
/// payload entries that another payload entry follows, which is
/// `n + (n - 1) / chunk_ratio` entries, as `vhdx::bat_entry_count`
/// says) so no manual interleaving is needed here. The layout is asked
/// for an image with no parent: see the call site for why a
/// differencing target is not a shape `measure` can be asked for.
///
/// At a virtual size of zero there are no BAT entries, and the layout
/// still declares a 1 MiB BAT region, as the convert writer does, so the
/// prediction is 4 MiB rather than the 3 MiB a region sized from the
/// count alone would give.
///
/// # Fixed VHDX
///
/// When `opts.subformat` is [`VhdxSubformat::Fixed`] this dispatches to
/// [`measure_vhdx_fixed`] after the block size has been resolved and
/// checked. The formula above is the dynamic path; a fixed image is
/// dense and sized from `layout.fixed_file_length` instead. This mirrors
/// [`measure_vhd`], which documents its two subformats the same way.
///
/// # Errors
///
/// A block size the layout refuses is [`MeasureError::InvalidOption`];
/// a virtual size above `vhdx::MAX_VIRTUAL_SIZE` (64 TiB) is
/// [`MeasureError::TooLarge`].
pub fn measure_vhdx(s: &AllocationSummary, opts: &VhdxOpts) -> MeasureResult {
    // ---- Layout via the writer's helper. ----------------------------------
    // The layout also checks the block size (a power of two from 1 MiB to
    // 256 MiB), before the sizes below as this function always has.
    //
    // has_parent = false: `measure` predicts the size of a self-contained
    // image. `VhdxOpts` carries no parent, nothing on the wire to the guest
    // offers one, and a differencing target is not a shape `measure` can be
    // asked for -- so the padded BAT rule has no caller here. A differencing
    // target would also need a parent locator in the metadata region and a
    // predicted size for it, neither of which this function computes, so the
    // option is the thing to add first if that ever changes.
    let geometry = vhdx::layout(s.virtual_size, opts.block_size, false).map_err(|e| match e {
        vhdx::LayoutError::InvalidBlockSize => MeasureError::InvalidOption,
        vhdx::LayoutError::TooLarge => MeasureError::TooLarge,
        vhdx::LayoutError::Overflow => MeasureError::Overflow,
    })?;

    // ---- Validate sizes. ---------------------------------------------------
    if s.allocated_bytes > s.virtual_size {
        return Err(MeasureError::InvalidSize);
    }

    if opts.subformat == VhdxSubformat::Fixed {
        return measure_vhdx_fixed(&geometry);
    }

    let bs = u64::from(geometry.block_size);
    let total_payload_blocks = u64::from(geometry.payload_blocks);
    let mb_align = vhdx::MB_ALIGN; // 1 MiB
    let payload_start = geometry.data_start;

    // ---- Per-block allocation cost. ---------------------------------------
    // VHDX spec requires each payload block to start on a 1 MiB boundary, so
    // each occupies round_up(block_size, MB_ALIGN). For the validated range
    // [1 MiB, 256 MiB] this equals block_size, but the formula does not
    // assume that.
    let block_alloc = round_up_u64(bs, mb_align)?;

    // ---- Allocated block counts. ------------------------------------------
    // See bug #286 — prefer scanner-supplied target-unit count so a
    // fragmented source is not collapsed into a contiguous run.
    let allocated_blocks_required = if s.target_units_with_data != 0 {
        s.target_units_with_data
    } else {
        ceil_div(s.allocated_bytes, bs)
    };
    let allocated_blocks_full = total_payload_blocks;

    // ---- Final sizes. ------------------------------------------------------
    let payload_required = allocated_blocks_required
        .checked_mul(block_alloc)
        .ok_or(MeasureError::Overflow)?;
    let payload_full = allocated_blocks_full
        .checked_mul(block_alloc)
        .ok_or(MeasureError::Overflow)?;

    let required = payload_start
        .checked_add(payload_required)
        .ok_or(MeasureError::Overflow)?;
    let fully_allocated = payload_start
        .checked_add(payload_full)
        .ok_or(MeasureError::Overflow)?;

    MeasureOutput::try_new(required, fully_allocated)
}

/// Fixed VHDX size calculation.
///
/// A fixed VHDX is dense: every payload byte is in the file at its fixed
/// offset whether or not the source block held data, so `required ==
/// fully_allocated`, both equal to `layout.fixed_file_length` (the length
/// qemu-img truncates the file to: `fixed_data_start + virtual_size`,
/// already checked in `vhdx::layout`). The block size still matters,
/// because it sizes the BAT region and therefore `fixed_data_start`, so
/// the layout call stays; the source allocation does not, so this reads
/// neither `allocated_bytes` nor `target_units_with_data`.
///
/// `measure_vhdx` dispatches here only after `vhdx::layout` has resolved
/// and validated the block size, so `-o subformat=fixed,block_size=512K`
/// is still refused with `InvalidOption`. This is deliberately the
/// opposite order from `measure_vhd`, which dispatches to its fixed path
/// before validating: for VHDX the block size changes the BAT region and
/// therefore the fixed file length, so it has to be checked first.
fn measure_vhdx_fixed(geometry: &vhdx::VhdxLayout) -> MeasureResult {
    MeasureOutput::try_new(geometry.fixed_file_length, geometry.fixed_file_length)
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn raw_zero() {
        assert_eq!(
            measure_raw(0),
            Ok(MeasureOutput {
                required: 0,
                fully_allocated: 0
            })
        );
    }

    #[test]
    fn raw_one_byte() {
        // Rounded up to a sector, as qemu's `raw_measure` rounds it:
        // `qemu-img measure -O raw --size 1` is 512.
        assert_eq!(
            measure_raw(1),
            Ok(MeasureOutput {
                required: 512,
                fully_allocated: 512
            })
        );
    }

    #[test]
    fn raw_sub_sector_sizes_round_up() {
        // Measured against qemu-img 10.0.13: `--size 511` is 512,
        // `--size 1023` is 1024 and `--size 1025` is 1536. instar
        // answered the unrounded size for each of these until #903.
        for (asked, expected) in [(511u64, 512u64), (1023, 1024), (1025, 1536)] {
            assert_eq!(
                measure_raw(asked),
                Ok(MeasureOutput {
                    required: expected,
                    fully_allocated: expected
                }),
                "measure -O raw --size {asked}"
            );
        }
    }

    #[test]
    fn raw_measure_near_the_i64_ceiling_chooses_its_failure_mode() {
        // The top of the range, pinned so the failure mode is chosen
        // rather than incidental.
        //
        // The largest size the host accepts is `i64::MAX`, qemu-img's
        // own ceiling. Below `2^63 - 512` the rounded answer is
        // summable and instar agrees with qemu-img. For the 511 sizes
        // from `2^63 - 511` to `i64::MAX` the rounding lands on exactly
        // `2^63`, and `MeasureOutput::try_new` refuses that: `required`
        // and `fully_allocated` are both `2^63`, whose sum is `2^64`.
        // That summability invariant is the one `fuzz_measure_calc`
        // checks and fifteen issues were filed against, so these sizes
        // answer `Overflow` rather than qemu-img's
        // `required size: 9223372036854775808` (measured against
        // qemu-img 10.0.13).
        //
        // An error for an absurd input is the deliberate choice here:
        // before the #903 rounding these sizes answered the unrounded
        // size, which was simply the wrong number. The divergence is
        // recorded in docs/measure.md.
        let largest_summable = (1u64 << 63) - 512;
        assert_eq!(
            measure_raw(largest_summable),
            Ok(MeasureOutput {
                required: largest_summable,
                fully_allocated: largest_summable
            })
        );
        // The first size that rounds to 2^63, and the last the host
        // accepts: both unanswerable, for the same reason.
        assert_eq!(
            measure_raw(largest_summable + 1),
            Err(MeasureError::Overflow)
        );
        assert_eq!(measure_raw(i64::MAX as u64), Err(MeasureError::Overflow));
        // Above the host's ceiling `run_measure` refuses before the
        // guest runs, so this is only reachable from the crate.
        assert_eq!(measure_raw(u64::MAX), Err(MeasureError::Overflow));
    }

    #[test]
    fn raw_one_sector() {
        assert_eq!(
            measure_raw(512),
            Ok(MeasureOutput {
                required: 512,
                fully_allocated: 512
            })
        );
    }

    #[test]
    fn raw_one_mib() {
        assert_eq!(
            measure_raw(1024 * 1024),
            Ok(MeasureOutput {
                required: 1_048_576,
                fully_allocated: 1_048_576
            }),
        );
    }

    #[test]
    fn raw_max_u64() {
        // u64::MAX as a virtual_size is hypothetical (qemu-img measure --size
        // 18446744073709551615 -O raw errors at the CLI level). Individually
        // both fields equal the input, but their sum overflows u64; the
        // calculator must surface that as `MeasureError::Overflow` to
        // satisfy `MeasureOutput::try_new`'s summability invariant.
        assert_eq!(measure_raw(u64::MAX), Err(MeasureError::Overflow));
    }

    // Regression tests for github.com/shakenfist/instar issues #289, #290,
    // #291, #294, #296, #303, #305, #307, #312, #316, #320, #327, #329,
    // #333, #337 — fuzz_measure_calc panicked at invariant 4
    // (required + fully_allocated overflows u64) for adversarial inputs
    // that drive each calculator to outputs whose sum exceeds u64::MAX.
    // The calculators must surface MeasureError::Overflow, not panic.
    #[test]
    fn try_new_rejects_sum_overflow() {
        assert_eq!(
            MeasureOutput::try_new(u64::MAX, 1),
            Err(MeasureError::Overflow)
        );
        assert_eq!(
            MeasureOutput::try_new(u64::MAX / 2 + 1, u64::MAX / 2 + 1),
            Err(MeasureError::Overflow)
        );
        assert_eq!(
            MeasureOutput::try_new(u64::MAX, 0),
            Ok(MeasureOutput {
                required: u64::MAX,
                fully_allocated: 0,
            })
        );
    }

    #[test]
    fn measure_qcow2_huge_virtual_size_does_not_panic() {
        let s = AllocationSummary {
            virtual_size: u64::MAX,
            allocated_bytes: 0,
            target_units_with_data: 0,
        };
        let opts = Qcow2Opts {
            cluster_size: 65536,
            refcount_bits: 16,
            extended_l2: false,
            lazy_refcounts: false,
            compat_v3: false,
            compress: false,
            preallocation: Preallocation::Off,
            luks_header_overhead: None,
        };
        // Either an overflow on intermediates or InvalidSize is acceptable;
        // the harness's only oracle is panic.
        let r = measure_qcow2(&s, &opts);
        assert!(r.is_err(), "expected Err, got {:?}", r);
    }

    #[test]
    fn measure_vmdk_huge_virtual_size_does_not_panic() {
        let s = AllocationSummary {
            virtual_size: u64::MAX,
            allocated_bytes: 0,
            target_units_with_data: 0,
        };
        let opts = VmdkOpts {
            subformat: VmdkSubformat::MonolithicSparse,
            grain_size: 65536,
        };
        let r = measure_vmdk(&s, &opts);
        assert!(r.is_err(), "expected Err, got {:?}", r);
    }

    #[test]
    fn measure_vhd_fixed_huge_virtual_size_does_not_panic() {
        // round_up_u64(virtual_size, 512) + 512 footer; both fields equal
        // the total, so their sum trips the try_new guard whenever total
        // exceeds u64::MAX / 2.
        let s = AllocationSummary {
            virtual_size: u64::MAX / 2 + 1,
            allocated_bytes: 0,
            target_units_with_data: 0,
        };
        let opts = VhdOpts {
            subformat: VhdSubformat::Fixed,
            block_size: 2 * 1024 * 1024,
        };
        let r = measure_vhd(&s, &opts);
        assert!(r.is_err(), "expected Err, got {:?}", r);
    }

    #[test]
    fn measure_vhdx_huge_virtual_size_does_not_panic() {
        let s = AllocationSummary {
            virtual_size: u64::MAX,
            allocated_bytes: 0,
            target_units_with_data: 0,
        };
        let opts = VhdxOpts {
            subformat: VhdxSubformat::Dynamic,
            block_size: 32 * 1024 * 1024,
        };
        let r = measure_vhdx(&s, &opts);
        assert!(r.is_err(), "expected Err, got {:?}", r);
    }

    // -----------------------------------------------------------------------
    // qcow2 fixture table
    //
    // All `expected_*` numbers are sourced from `qemu-img 10.0.8` running on
    // the dev host on 2026-05-10 unless explicitly marked `formula-derived`.
    // qemu-img invocation:
    //   qemu-img measure --output=json --size <SIZE> -O qcow2 -o <OPTS>
    // qemu-img only emits the empty-image case in `--size` mode (i.e. it
    // computes `required` for `allocated_bytes == 0` and `fully-allocated`
    // for `allocated_bytes == virtual_size`). Rows with partial allocation
    // therefore use `formula-derived` numbers and exist to exercise the
    // arithmetic paths that qemu-img cannot directly verify.
    // -----------------------------------------------------------------------

    const KIB: u64 = 1024;
    const MIB: u64 = 1024 * KIB;
    const GIB: u64 = 1024 * MIB;
    const TIB: u64 = 1024 * GIB;

    #[derive(Clone, Copy)]
    struct Q2Case {
        name: &'static str,
        virtual_size: u64,
        allocated_bytes: u64,
        cluster_size: u32,
        refcount_bits: u8,
        extended_l2: bool,
        compat_v3: bool,
        preallocation: Preallocation,
        expected_required: u64,
        expected_full: u64,
    }

    const QCOW2_CASES: &[Q2Case] = &[
        // --- Empty images, default refcount_bits=16, default cluster_size sweep
        // (qemu-img sourced) ---
        Q2Case {
            name: "1M empty cs=512",
            virtual_size: MIB,
            allocated_bytes: 0,
            cluster_size: 512,
            refcount_bits: 16,
            extended_l2: false,
            compat_v3: true,
            preallocation: Preallocation::Off,
            expected_required: 22528,
            expected_full: 1071104,
        },
        Q2Case {
            name: "1M empty cs=4K",
            virtual_size: MIB,
            allocated_bytes: 0,
            cluster_size: 4096,
            refcount_bits: 16,
            extended_l2: false,
            compat_v3: true,
            preallocation: Preallocation::Off,
            expected_required: 20480,
            expected_full: 1069056,
        },
        Q2Case {
            name: "1M empty cs=64K",
            virtual_size: MIB,
            allocated_bytes: 0,
            cluster_size: 65536,
            refcount_bits: 16,
            extended_l2: false,
            compat_v3: true,
            preallocation: Preallocation::Off,
            expected_required: 327680,
            expected_full: 1376256,
        },
        Q2Case {
            name: "1M empty cs=2M",
            virtual_size: MIB,
            allocated_bytes: 0,
            cluster_size: 2 * 1024 * 1024,
            refcount_bits: 16,
            extended_l2: false,
            compat_v3: true,
            preallocation: Preallocation::Off,
            expected_required: 10485760,
            expected_full: 12582912,
        },
        Q2Case {
            name: "64M empty cs=512",
            virtual_size: 64 * MIB,
            allocated_bytes: 0,
            cluster_size: 512,
            refcount_bits: 16,
            extended_l2: false,
            compat_v3: true,
            preallocation: Preallocation::Off,
            expected_required: 1337856,
            expected_full: 68446720,
        },
        Q2Case {
            name: "64M empty cs=4K",
            virtual_size: 64 * MIB,
            allocated_bytes: 0,
            cluster_size: 4096,
            refcount_bits: 16,
            extended_l2: false,
            compat_v3: true,
            preallocation: Preallocation::Off,
            expected_required: 180224,
            expected_full: 67289088,
        },
        Q2Case {
            name: "64M empty cs=64K",
            virtual_size: 64 * MIB,
            allocated_bytes: 0,
            cluster_size: 65536,
            refcount_bits: 16,
            extended_l2: false,
            compat_v3: true,
            preallocation: Preallocation::Off,
            expected_required: 327680,
            expected_full: 67436544,
        },
        Q2Case {
            name: "64M empty cs=2M",
            virtual_size: 64 * MIB,
            allocated_bytes: 0,
            cluster_size: 2 * 1024 * 1024,
            refcount_bits: 16,
            extended_l2: false,
            compat_v3: true,
            preallocation: Preallocation::Off,
            expected_required: 10485760,
            expected_full: 77594624,
        },
        Q2Case {
            name: "1G empty cs=512",
            virtual_size: GIB,
            allocated_bytes: 0,
            cluster_size: 512,
            refcount_bits: 16,
            extended_l2: false,
            compat_v3: true,
            preallocation: Preallocation::Off,
            expected_required: 21385216,
            expected_full: 1095127040,
        },
        Q2Case {
            name: "1G empty cs=4K",
            virtual_size: GIB,
            allocated_bytes: 0,
            cluster_size: 4096,
            refcount_bits: 16,
            extended_l2: false,
            compat_v3: true,
            preallocation: Preallocation::Off,
            expected_required: 2637824,
            expected_full: 1076379648,
        },
        Q2Case {
            name: "1G empty cs=64K",
            virtual_size: GIB,
            allocated_bytes: 0,
            cluster_size: 65536,
            refcount_bits: 16,
            extended_l2: false,
            compat_v3: true,
            preallocation: Preallocation::Off,
            expected_required: 393216,
            expected_full: 1074135040,
        },
        Q2Case {
            name: "1G empty cs=2M",
            virtual_size: GIB,
            allocated_bytes: 0,
            cluster_size: 2 * 1024 * 1024,
            refcount_bits: 16,
            extended_l2: false,
            compat_v3: true,
            preallocation: Preallocation::Off,
            expected_required: 10485760,
            expected_full: 1084227584,
        },
        Q2Case {
            name: "1T empty cs=4K",
            virtual_size: TIB,
            allocated_bytes: 0,
            cluster_size: 4096,
            refcount_bits: 16,
            extended_l2: false,
            compat_v3: true,
            preallocation: Preallocation::Off,
            expected_required: 2690920448,
            expected_full: 1102202548224,
        },
        Q2Case {
            name: "1T empty cs=64K",
            virtual_size: TIB,
            allocated_bytes: 0,
            cluster_size: 65536,
            refcount_bits: 16,
            extended_l2: false,
            compat_v3: true,
            preallocation: Preallocation::Off,
            expected_required: 168034304,
            expected_full: 1099679662080,
        },
        Q2Case {
            name: "1T empty cs=2M",
            virtual_size: TIB,
            allocated_bytes: 0,
            cluster_size: 2 * 1024 * 1024,
            refcount_bits: 16,
            extended_l2: false,
            compat_v3: true,
            preallocation: Preallocation::Off,
            expected_required: 12582912,
            expected_full: 1099524210688,
        },
        // --- refcount_bits=1 (3 rows, qemu-img sourced) ---
        Q2Case {
            name: "1M empty cs=64K rb=1",
            virtual_size: MIB,
            allocated_bytes: 0,
            cluster_size: 65536,
            refcount_bits: 1,
            extended_l2: false,
            compat_v3: true,
            preallocation: Preallocation::Off,
            expected_required: 327680,
            expected_full: 1376256,
        },
        Q2Case {
            name: "1G empty cs=64K rb=1",
            virtual_size: GIB,
            allocated_bytes: 0,
            cluster_size: 65536,
            refcount_bits: 1,
            extended_l2: false,
            compat_v3: true,
            preallocation: Preallocation::Off,
            expected_required: 393216,
            expected_full: 1074135040,
        },
        Q2Case {
            name: "1T empty cs=64K rb=1",
            virtual_size: TIB,
            allocated_bytes: 0,
            cluster_size: 65536,
            refcount_bits: 1,
            extended_l2: false,
            compat_v3: true,
            preallocation: Preallocation::Off,
            expected_required: 136577024,
            expected_full: 1099648204800,
        },
        // --- refcount_bits=64 (3 rows, qemu-img sourced) ---
        Q2Case {
            name: "1M empty cs=64K rb=64",
            virtual_size: MIB,
            allocated_bytes: 0,
            cluster_size: 65536,
            refcount_bits: 64,
            extended_l2: false,
            compat_v3: true,
            preallocation: Preallocation::Off,
            expected_required: 327680,
            expected_full: 1376256,
        },
        Q2Case {
            name: "1G empty cs=64K rb=64",
            virtual_size: GIB,
            allocated_bytes: 0,
            cluster_size: 65536,
            refcount_bits: 64,
            extended_l2: false,
            compat_v3: true,
            preallocation: Preallocation::Off,
            expected_required: 524288,
            expected_full: 1074266112,
        },
        Q2Case {
            name: "1T empty cs=64K rb=64",
            virtual_size: TIB,
            allocated_bytes: 0,
            cluster_size: 65536,
            refcount_bits: 64,
            extended_l2: false,
            compat_v3: true,
            preallocation: Preallocation::Off,
            expected_required: 268697600,
            expected_full: 1099780325376,
        },
        // --- extended_l2=on (3 rows, qemu-img sourced; cs>=64K required) ---
        Q2Case {
            name: "1M empty cs=64K ext_l2",
            virtual_size: MIB,
            allocated_bytes: 0,
            cluster_size: 65536,
            refcount_bits: 16,
            extended_l2: true,
            compat_v3: true,
            preallocation: Preallocation::Off,
            expected_required: 327680,
            expected_full: 1376256,
        },
        Q2Case {
            name: "64M empty cs=64K ext_l2",
            virtual_size: 64 * MIB,
            allocated_bytes: 0,
            cluster_size: 65536,
            refcount_bits: 16,
            extended_l2: true,
            compat_v3: true,
            preallocation: Preallocation::Off,
            expected_required: 327680,
            expected_full: 67436544,
        },
        Q2Case {
            name: "1G empty cs=64K ext_l2",
            virtual_size: GIB,
            allocated_bytes: 0,
            cluster_size: 65536,
            refcount_bits: 16,
            extended_l2: true,
            compat_v3: true,
            preallocation: Preallocation::Off,
            expected_required: 524288,
            expected_full: 1074266112,
        },
        // --- compat=0.10 (qcow2 v2; 3 rows, qemu-img sourced — sizes match
        // v3 because qemu-img does not factor compat into measure) ---
        Q2Case {
            name: "1M empty cs=64K v2",
            virtual_size: MIB,
            allocated_bytes: 0,
            cluster_size: 65536,
            refcount_bits: 16,
            extended_l2: false,
            compat_v3: false,
            preallocation: Preallocation::Off,
            expected_required: 327680,
            expected_full: 1376256,
        },
        Q2Case {
            name: "64M empty cs=64K v2",
            virtual_size: 64 * MIB,
            allocated_bytes: 0,
            cluster_size: 65536,
            refcount_bits: 16,
            extended_l2: false,
            compat_v3: false,
            preallocation: Preallocation::Off,
            expected_required: 327680,
            expected_full: 67436544,
        },
        Q2Case {
            name: "1G empty cs=64K v2",
            virtual_size: GIB,
            allocated_bytes: 0,
            cluster_size: 65536,
            refcount_bits: 16,
            extended_l2: false,
            compat_v3: false,
            preallocation: Preallocation::Off,
            expected_required: 393216,
            expected_full: 1074135040,
        },
        // --- preallocation=metadata (3 rows, qemu-img sourced; identical to
        // Off because all metadata is already counted in `required`) ---
        Q2Case {
            name: "1M empty cs=64K prealloc=metadata",
            virtual_size: MIB,
            allocated_bytes: 0,
            cluster_size: 65536,
            refcount_bits: 16,
            extended_l2: false,
            compat_v3: true,
            preallocation: Preallocation::Metadata,
            expected_required: 327680,
            expected_full: 1376256,
        },
        Q2Case {
            name: "64M empty cs=64K prealloc=metadata",
            virtual_size: 64 * MIB,
            allocated_bytes: 0,
            cluster_size: 65536,
            refcount_bits: 16,
            extended_l2: false,
            compat_v3: true,
            preallocation: Preallocation::Metadata,
            expected_required: 327680,
            expected_full: 67436544,
        },
        Q2Case {
            name: "1G empty cs=64K prealloc=metadata",
            virtual_size: GIB,
            allocated_bytes: 0,
            cluster_size: 65536,
            refcount_bits: 16,
            extended_l2: false,
            compat_v3: true,
            preallocation: Preallocation::Metadata,
            expected_required: 393216,
            expected_full: 1074135040,
        },
        // --- preallocation=falloc/full (qemu-img sourced) ---
        Q2Case {
            name: "64M empty cs=64K prealloc=falloc",
            virtual_size: 64 * MIB,
            allocated_bytes: 0,
            cluster_size: 65536,
            refcount_bits: 16,
            extended_l2: false,
            compat_v3: true,
            preallocation: Preallocation::Falloc,
            expected_required: 67436544,
            expected_full: 67436544,
        },
        Q2Case {
            name: "64M empty cs=64K prealloc=full",
            virtual_size: 64 * MIB,
            allocated_bytes: 0,
            cluster_size: 65536,
            refcount_bits: 16,
            extended_l2: false,
            compat_v3: true,
            preallocation: Preallocation::Full,
            expected_required: 67436544,
            expected_full: 67436544,
        },
        // --- Fully-allocated rows (allocated_bytes == virtual_size,
        // qemu-img sourced; `required == fully_allocated` by construction) ---
        Q2Case {
            name: "64M full cs=64K",
            virtual_size: 64 * MIB,
            allocated_bytes: 64 * MIB,
            cluster_size: 65536,
            refcount_bits: 16,
            extended_l2: false,
            compat_v3: true,
            preallocation: Preallocation::Off,
            expected_required: 67436544,
            expected_full: 67436544,
        },
        Q2Case {
            name: "1G full cs=64K",
            virtual_size: GIB,
            allocated_bytes: GIB,
            cluster_size: 65536,
            refcount_bits: 16,
            extended_l2: false,
            compat_v3: true,
            preallocation: Preallocation::Off,
            expected_required: 1074135040,
            expected_full: 1074135040,
        },
        // --- Partial allocation (formula-derived; qemu-img --size only
        // emits the empty-image case) ---
        Q2Case {
            name: "64M alloc=16M cs=64K (formula-derived)",
            virtual_size: 64 * MIB,
            allocated_bytes: 16 * MIB,
            cluster_size: 65536,
            refcount_bits: 16,
            extended_l2: false,
            compat_v3: true,
            preallocation: Preallocation::Off,
            expected_required: 17104896,
            expected_full: 67436544,
        },
        Q2Case {
            name: "1G alloc=256M cs=64K (formula-derived)",
            virtual_size: GIB,
            allocated_bytes: 256 * MIB,
            cluster_size: 65536,
            refcount_bits: 16,
            extended_l2: false,
            compat_v3: true,
            preallocation: Preallocation::Off,
            expected_required: 268828672,
            expected_full: 1074135040,
        },
        Q2Case {
            name: "1G alloc=512M cs=64K (formula-derived)",
            virtual_size: GIB,
            allocated_bytes: 512 * MIB,
            cluster_size: 65536,
            refcount_bits: 16,
            extended_l2: false,
            compat_v3: true,
            preallocation: Preallocation::Off,
            expected_required: 537264128,
            expected_full: 1074135040,
        },
        Q2Case {
            name: "1G alloc=512M cs=4K (formula-derived)",
            virtual_size: GIB,
            allocated_bytes: 512 * MIB,
            cluster_size: 4096,
            refcount_bits: 16,
            extended_l2: false,
            compat_v3: true,
            preallocation: Preallocation::Off,
            expected_required: 539508736,
            expected_full: 1076379648,
        },
        Q2Case {
            name: "1M alloc=512K cs=4K (formula-derived)",
            virtual_size: MIB,
            allocated_bytes: 512 * KIB,
            cluster_size: 4096,
            refcount_bits: 16,
            extended_l2: false,
            compat_v3: true,
            preallocation: Preallocation::Off,
            expected_required: 544768,
            expected_full: 1069056,
        },
    ];

    #[test]
    fn qcow2_fixture_table() {
        for c in QCOW2_CASES {
            let s = AllocationSummary {
                virtual_size: c.virtual_size,
                allocated_bytes: c.allocated_bytes,
                target_units_with_data: 0,
            };
            let opts = Qcow2Opts {
                cluster_size: c.cluster_size,
                refcount_bits: c.refcount_bits,
                extended_l2: c.extended_l2,
                compat_v3: c.compat_v3,
                preallocation: c.preallocation,
                ..Qcow2Opts::default()
            };
            let m =
                measure_qcow2(&s, &opts).unwrap_or_else(|e| panic!("{}: error {:?}", c.name, e));
            assert_eq!(
                m.required, c.expected_required,
                "{}: required got {} expected {}",
                c.name, m.required, c.expected_required
            );
            assert_eq!(
                m.fully_allocated, c.expected_full,
                "{}: fully_allocated got {} expected {}",
                c.name, m.fully_allocated, c.expected_full
            );
            assert!(
                m.required <= m.fully_allocated,
                "{}: required > fully_allocated",
                c.name
            );
        }
    }

    #[test]
    fn qcow2_fixture_count() {
        // Pin the row count so that accidental table truncations show up
        // as a test failure instead of a silent regression.
        assert!(
            QCOW2_CASES.len() >= 30,
            "fixture table should have at least 30 rows, got {}",
            QCOW2_CASES.len()
        );
    }

    // --- Option validation ---------------------------------------------------

    #[test]
    fn qcow2_invalid_cluster_size_not_power_of_two() {
        let s = AllocationSummary {
            virtual_size: MIB,
            allocated_bytes: 0,
            target_units_with_data: 0,
        };
        let opts = Qcow2Opts {
            cluster_size: 1023,
            ..Qcow2Opts::default()
        };
        assert_eq!(measure_qcow2(&s, &opts), Err(MeasureError::InvalidOption));
    }

    #[test]
    fn qcow2_invalid_cluster_size_too_small() {
        let s = AllocationSummary {
            virtual_size: MIB,
            allocated_bytes: 0,
            target_units_with_data: 0,
        };
        let opts = Qcow2Opts {
            cluster_size: 256,
            ..Qcow2Opts::default()
        };
        assert_eq!(measure_qcow2(&s, &opts), Err(MeasureError::InvalidOption));
    }

    #[test]
    fn qcow2_invalid_cluster_size_too_large() {
        let s = AllocationSummary {
            virtual_size: MIB,
            allocated_bytes: 0,
            target_units_with_data: 0,
        };
        let opts = Qcow2Opts {
            cluster_size: 4 * 1024 * 1024,
            ..Qcow2Opts::default()
        };
        assert_eq!(measure_qcow2(&s, &opts), Err(MeasureError::InvalidOption));
    }

    #[test]
    fn qcow2_invalid_refcount_bits() {
        let s = AllocationSummary {
            virtual_size: MIB,
            allocated_bytes: 0,
            target_units_with_data: 0,
        };
        let opts = Qcow2Opts {
            refcount_bits: 3,
            ..Qcow2Opts::default()
        };
        assert_eq!(measure_qcow2(&s, &opts), Err(MeasureError::InvalidOption));
    }

    #[test]
    fn qcow2_invalid_refcount_bits_zero() {
        let s = AllocationSummary {
            virtual_size: MIB,
            allocated_bytes: 0,
            target_units_with_data: 0,
        };
        let opts = Qcow2Opts {
            refcount_bits: 0,
            ..Qcow2Opts::default()
        };
        assert_eq!(measure_qcow2(&s, &opts), Err(MeasureError::InvalidOption));
    }

    #[test]
    fn qcow2_extended_l2_requires_sixteen_kib_clusters() {
        // Measuring a target nothing can create or open is a number
        // with no image behind it (issue #805).
        let s = AllocationSummary {
            virtual_size: MIB,
            allocated_bytes: 0,
            target_units_with_data: 0,
        };
        for cluster_size in [512u32, 4096, 8192] {
            let opts = Qcow2Opts {
                extended_l2: true,
                cluster_size,
                ..Qcow2Opts::default()
            };
            assert_eq!(
                measure_qcow2(&s, &opts),
                Err(MeasureError::InvalidOption),
                "extended_l2 with a {cluster_size}-byte cluster must be refused"
            );

            // The same cluster size without the feature is measurable.
            let plain = Qcow2Opts {
                extended_l2: false,
                cluster_size,
                ..Qcow2Opts::default()
            };
            assert!(measure_qcow2(&s, &plain).is_ok());
        }

        let at_floor = Qcow2Opts {
            extended_l2: true,
            cluster_size: 1 << qcow2::MIN_EXTENDED_L2_CLUSTER_BITS,
            ..Qcow2Opts::default()
        };
        assert!(measure_qcow2(&s, &at_floor).is_ok());
    }

    #[test]
    fn qcow2_extended_l2_requires_v3() {
        let s = AllocationSummary {
            virtual_size: MIB,
            allocated_bytes: 0,
            target_units_with_data: 0,
        };
        let opts = Qcow2Opts {
            extended_l2: true,
            compat_v3: false,
            ..Qcow2Opts::default()
        };
        assert_eq!(measure_qcow2(&s, &opts), Err(MeasureError::InvalidOption));
    }

    #[test]
    fn qcow2_virtual_size_above_2_pow_63() {
        let s = AllocationSummary {
            virtual_size: (1u64 << 63) + 1,
            allocated_bytes: 0,
            target_units_with_data: 0,
        };
        let opts = Qcow2Opts::default();
        assert_eq!(measure_qcow2(&s, &opts), Err(MeasureError::InvalidSize));
    }

    #[test]
    fn qcow2_virtual_size_at_cap_does_not_error_immediately() {
        // 2^63 itself is permitted by the size validator (it is the cap).
        // The actual measurement may overflow downstream depending on
        // cluster_size; here we only confirm that the size check itself
        // does not reject it.
        let s = AllocationSummary {
            virtual_size: 1u64 << 63,
            allocated_bytes: 0,
            target_units_with_data: 0,
        };
        let opts = Qcow2Opts::default();
        // The default 64 KiB cluster yields a manageable total here.
        let m = measure_qcow2(&s, &opts).expect("2^63 with cs=64K should compute");
        assert!(m.fully_allocated >= s.virtual_size);
    }

    #[test]
    fn qcow2_allocated_above_virtual() {
        let s = AllocationSummary {
            virtual_size: MIB,
            allocated_bytes: MIB + 1,
            target_units_with_data: 0,
        };
        let opts = Qcow2Opts::default();
        assert_eq!(measure_qcow2(&s, &opts), Err(MeasureError::InvalidSize));
    }

    #[test]
    fn qcow2_overflow_above_u64_max() {
        // virtual_size = u64::MAX is well above the 2^63 qcow2 cap; the
        // size validator rejects it before any arithmetic runs. This is
        // the documented behaviour: qcow2 caps at 2^63 and reports
        // `InvalidSize` rather than `Overflow` for inputs above that cap.
        let s = AllocationSummary {
            virtual_size: u64::MAX,
            allocated_bytes: 0,
            target_units_with_data: 0,
        };
        let opts = Qcow2Opts {
            cluster_size: 512,
            ..Qcow2Opts::default()
        };
        assert_eq!(measure_qcow2(&s, &opts), Err(MeasureError::InvalidSize));
    }

    #[test]
    fn qcow2_max_virtual_size_with_small_cluster() {
        // 2^63 with cs=512 sits at the upper end of valid inputs. The
        // arithmetic must complete without overflow because every
        // intermediate is bounded by the 2^63 cap.
        let s = AllocationSummary {
            virtual_size: 1u64 << 63,
            allocated_bytes: 0,
            target_units_with_data: 0,
        };
        let opts = Qcow2Opts {
            cluster_size: 512,
            ..Qcow2Opts::default()
        };
        let m = measure_qcow2(&s, &opts).expect("2^63 with cs=512 must compute");
        // Sanity: fully_allocated must cover the virtual range plus all
        // metadata.
        assert!(m.fully_allocated >= s.virtual_size);
        assert!(m.required <= m.fully_allocated);
    }

    #[test]
    fn qcow2_zero_virtual_size() {
        // Empty virtual range: no L1, no L2, no data; just header + minimal
        // refcount table.
        let s = AllocationSummary {
            virtual_size: 0,
            allocated_bytes: 0,
            target_units_with_data: 0,
        };
        let opts = Qcow2Opts::default();
        let m = measure_qcow2(&s, &opts).expect("zero-virtual-size must compute");
        // header(1) + refblock(1) + reftable(1) = 3 clusters at default 64 KiB.
        assert_eq!(m.required, 3 * 65536);
        assert_eq!(m.fully_allocated, 3 * 65536);
    }

    #[test]
    fn qcow2_required_uses_target_units_with_data_when_set() {
        // Regression for bug #286. Same `allocated_bytes` (2 source
        // clusters × 4096 = 8192), but two scenarios that produce
        // different correct answers depending on the *spatial*
        // distribution of those bytes. The legacy
        // `ceil(allocated_bytes / target_cluster)` formula can't
        // distinguish them; the new `target_units_with_data` field can.
        let opts = Qcow2Opts::default(); // target cluster = 64 KiB
        let baseline = AllocationSummary {
            virtual_size: 16 * MIB,
            allocated_bytes: 8192,
            target_units_with_data: 0, // legacy path
        };
        let fragmented = AllocationSummary {
            virtual_size: 16 * MIB,
            allocated_bytes: 8192,
            target_units_with_data: 2, // two distinct target clusters touched
        };
        let m_baseline = measure_qcow2(&baseline, &opts).unwrap();
        let m_fragmented = measure_qcow2(&fragmented, &opts).unwrap();
        // Fragmented case needs one extra 64 KiB target cluster.
        assert_eq!(
            m_fragmented.required,
            m_baseline.required + opts.cluster_size as u64,
        );
    }

    #[test]
    fn qcow2_luks_header_overhead() {
        // 1 MiB LUKS header. Cluster size 64 KiB, so the LUKS header
        // occupies 16 additional clusters added to both required and
        // fully_allocated. Compare to the no-LUKS baseline for 64M empty.
        let s = AllocationSummary {
            virtual_size: 64 * MIB,
            allocated_bytes: 0,
            target_units_with_data: 0,
        };
        let baseline_opts = Qcow2Opts::default();
        let baseline = measure_qcow2(&s, &baseline_opts).unwrap();

        let luks_opts = Qcow2Opts {
            luks_header_overhead: Some(MIB),
            ..Qcow2Opts::default()
        };
        let luks = measure_qcow2(&s, &luks_opts).unwrap();
        assert_eq!(
            luks.required,
            baseline.required + 16 * 65536,
            "LUKS adds 16 clusters to required"
        );
        assert_eq!(
            luks.fully_allocated,
            baseline.fully_allocated + 16 * 65536,
            "LUKS adds 16 clusters to fully_allocated"
        );
    }

    #[test]
    fn qcow2_luks_header_partial_cluster() {
        // 100 KiB rounds up to 2 * 64 KiB clusters.
        let s = AllocationSummary {
            virtual_size: 64 * MIB,
            allocated_bytes: 0,
            target_units_with_data: 0,
        };
        let baseline = measure_qcow2(&s, &Qcow2Opts::default()).unwrap();
        let opts = Qcow2Opts {
            luks_header_overhead: Some(100 * KIB),
            ..Qcow2Opts::default()
        };
        let with_luks = measure_qcow2(&s, &opts).unwrap();
        assert_eq!(with_luks.required, baseline.required + 2 * 65536);
    }

    #[test]
    fn qcow2_luks_header_zero_is_noop() {
        // `Some(0)` is treated like `None` — no LUKS clusters added.
        let s = AllocationSummary {
            virtual_size: 64 * MIB,
            allocated_bytes: 0,
            target_units_with_data: 0,
        };
        let baseline = measure_qcow2(&s, &Qcow2Opts::default()).unwrap();
        let opts = Qcow2Opts {
            luks_header_overhead: Some(0),
            ..Qcow2Opts::default()
        };
        let with_luks = measure_qcow2(&s, &opts).unwrap();
        assert_eq!(with_luks, baseline);
    }

    #[test]
    fn qcow2_compress_does_not_alter_size() {
        let s = AllocationSummary {
            virtual_size: 64 * MIB,
            allocated_bytes: 16 * MIB,
            target_units_with_data: 0,
        };
        let off = Qcow2Opts::default();
        let on = Qcow2Opts {
            compress: true,
            ..Qcow2Opts::default()
        };
        assert_eq!(measure_qcow2(&s, &off), measure_qcow2(&s, &on));
    }

    #[test]
    fn qcow2_lazy_refcounts_does_not_alter_size() {
        let s = AllocationSummary {
            virtual_size: 64 * MIB,
            allocated_bytes: 16 * MIB,
            target_units_with_data: 0,
        };
        let off = Qcow2Opts::default();
        let on = Qcow2Opts {
            lazy_refcounts: true,
            ..Qcow2Opts::default()
        };
        assert_eq!(measure_qcow2(&s, &off), measure_qcow2(&s, &on));
    }

    #[test]
    fn qcow2_metadata_equals_off_for_empty() {
        // Metadata preallocation is a no-op vs Off because all metadata
        // clusters are already in `required` (qemu-img semantics).
        let s = AllocationSummary {
            virtual_size: GIB,
            allocated_bytes: 0,
            target_units_with_data: 0,
        };
        let off = Qcow2Opts::default();
        let meta = Qcow2Opts {
            preallocation: Preallocation::Metadata,
            ..Qcow2Opts::default()
        };
        assert_eq!(measure_qcow2(&s, &off), measure_qcow2(&s, &meta));
    }

    #[test]
    fn qcow2_falloc_equals_full_required_equals_fully_allocated() {
        let s = AllocationSummary {
            virtual_size: GIB,
            allocated_bytes: 256 * MIB,
            target_units_with_data: 0,
        };
        let falloc = Qcow2Opts {
            preallocation: Preallocation::Falloc,
            ..Qcow2Opts::default()
        };
        let full = Qcow2Opts {
            preallocation: Preallocation::Full,
            ..Qcow2Opts::default()
        };
        let m_falloc = measure_qcow2(&s, &falloc).unwrap();
        let m_full = measure_qcow2(&s, &full).unwrap();
        assert_eq!(m_falloc, m_full);
        assert_eq!(m_falloc.required, m_falloc.fully_allocated);
    }

    // -----------------------------------------------------------------------
    // VMDK tests
    //
    // All expected values are formula-derived (qemu-img does not support
    // `measure -O vmdk`). See `measure_vmdk` doc-comment for the formula.
    //
    // Constants used throughout:
    //   DESC_SECTORS = 20  → descriptor = 20 × 512 = 10240 bytes
    //   header = 512 bytes
    //   grain_data_start = 512 + 10240 = 10752 bytes
    //   gtes_per_gt = 512
    //   gt_bytes = 512 × 4 = 2048 bytes; round_up(2048, 512) = 2048
    //
    // -----------------------------------------------------------------------

    // --- MonolithicSparse cases ---

    #[test]
    fn vmdk_mono_sparse_1m_64k_empty() {
        // MonolithicSparse, 1M virtual, 64K grain, empty (allocated=0).
        //
        // capacity_sectors = ceil(1M / 512) = 2048
        // grain_size_sectors = 65536 / 512 = 128
        // total_grains = ceil(2048 / 128) = 16
        // num_gd_entries = ceil(16 / 512) = 1
        // gd_bytes = 1×4 = 4; round_up(4, 512) = 512
        // allocated_grains_required = ceil(0 / 65536) = 0
        //
        // required = 10752 + 0×65536 + 1×2048 + 512
        //          = 10752 + 2048 + 512 = 13312
        //
        // allocated_grains_full = 16
        // fully_allocated = 10752 + 16×65536 + 1×2048 + 512
        //                 = 10752 + 1048576 + 2048 + 512 = 1061888
        let s = AllocationSummary {
            virtual_size: MIB,
            allocated_bytes: 0,
            target_units_with_data: 0,
        };
        let opts = VmdkOpts {
            subformat: VmdkSubformat::MonolithicSparse,
            grain_size: 65536,
        };
        let m = measure_vmdk(&s, &opts).unwrap();
        assert_eq!(m.required, 13312, "required");
        assert_eq!(m.fully_allocated, 1061888, "fully_allocated");
    }

    #[test]
    fn vmdk_mono_sparse_1g_64k_empty() {
        // MonolithicSparse, 1G virtual, 64K grain, empty (allocated=0).
        //
        // capacity_sectors = ceil(1G / 512) = 2097152
        // grain_size_sectors = 128
        // total_grains = ceil(2097152 / 128) = 16384
        // num_gd_entries = ceil(16384 / 512) = 32
        // gd_bytes = 32×4 = 128; round_up(128, 512) = 512
        // allocated_grains_required = 0
        //
        // required = 10752 + 0 + 32×2048 + 512
        //          = 10752 + 65536 + 512 = 76800
        //
        // allocated_grains_full = 16384
        // fully_allocated = 10752 + 16384×65536 + 32×2048 + 512
        //                 = 10752 + 1073741824 + 65536 + 512 = 1073818624
        let s = AllocationSummary {
            virtual_size: GIB,
            allocated_bytes: 0,
            target_units_with_data: 0,
        };
        let opts = VmdkOpts {
            subformat: VmdkSubformat::MonolithicSparse,
            grain_size: 65536,
        };
        let m = measure_vmdk(&s, &opts).unwrap();
        assert_eq!(m.required, 76800, "required");
        assert_eq!(m.fully_allocated, 1073818624, "fully_allocated");
    }

    #[test]
    fn vmdk_mono_sparse_1g_4k_full() {
        // MonolithicSparse, 1G virtual, 4K grain, fully allocated.
        //
        // capacity_sectors = 2097152
        // grain_size_sectors = 4096 / 512 = 8
        // total_grains = ceil(2097152 / 8) = 262144
        // num_gd_entries = ceil(262144 / 512) = 512
        // gd_bytes = 512×4 = 2048; round_up(2048, 512) = 2048
        // allocated_grains_required = ceil(1G / 4096) = 262144
        //
        // required = 10752 + 262144×4096 + 512×2048 + 2048
        //          = 10752 + 1073741824 + 1048576 + 2048 = 1074803200
        // fully_allocated = required (all grains allocated)
        let s = AllocationSummary {
            virtual_size: GIB,
            allocated_bytes: GIB,
            target_units_with_data: 0,
        };
        let opts = VmdkOpts {
            subformat: VmdkSubformat::MonolithicSparse,
            grain_size: 4096,
        };
        let m = measure_vmdk(&s, &opts).unwrap();
        assert_eq!(m.required, 1074803200, "required");
        assert_eq!(m.fully_allocated, 1074803200, "fully_allocated");
        assert_eq!(m.required, m.fully_allocated);
    }

    // --- StreamOptimized cases ---
    //
    // Per-grain cost (worst-case incompressible):
    //   round_up(GRAIN_MARKER_SIZE(12) + grain_size, 512) = grain_size + 512
    //   (because grain_size is ≥ 512 and a multiple of 512, so the 12-byte
    //   preamble pushes into an extra sector)
    //
    // Per-GT cost: GT_marker(512) + round_up(gt_bytes=2048, 512) = 512+2048 = 2560
    //
    // GD cost: GD_marker(512) + max(round_up(gd_bytes, 512), 512)
    //
    // Total = round_up(grain_data_start + grains_cost + all_gts_cost + gd_cost
    //                  + 1536 [footer tail], 65536 [MAX_SECTOR_SIZE])

    #[test]
    fn vmdk_stream_optimized_1m_64k_empty() {
        // StreamOptimized, 1M virtual, 64K grain, empty (allocated=0).
        //
        // grain_data_start = 10752
        // num_gd_entries = 1; gd_bytes=4; round_up(4,512)=512
        // grains_cost = 0×(65536+512) = 0
        // all_gts_cost = 1×(512+2048) = 2560
        // gd_cost = 512 + 512 = 1024
        //
        // pre_footer = 10752 + 0 + 2560 + 1024 = 14336
        // total = round_up(14336 + 1536, 65536) = round_up(15872, 65536) = 65536
        let s = AllocationSummary {
            virtual_size: MIB,
            allocated_bytes: 0,
            target_units_with_data: 0,
        };
        let opts = VmdkOpts {
            subformat: VmdkSubformat::StreamOptimized,
            grain_size: 65536,
        };
        let m = measure_vmdk(&s, &opts).unwrap();
        assert_eq!(m.required, 65536, "required");
        // fully_allocated:
        // allocated_grains_full = 16
        // grains_cost_full = 16×(65536+512) = 16×66048 = 1056768
        // pre_footer_full = 10752 + 1056768 + 2560 + 1024 = 1071104
        // total_full = round_up(1071104+1536, 65536) = round_up(1072640, 65536)
        //   1072640 / 65536 = 16.366... → ceil = 17 → 17×65536 = 1114112
        assert_eq!(m.fully_allocated, 1114112, "fully_allocated");
    }

    #[test]
    fn vmdk_stream_optimized_1g_64k_partial() {
        // StreamOptimized, 1G virtual, 64K grain, partial (allocated=512K).
        //
        // grain_data_start = 10752
        // capacity_sectors = 2097152; total_grains = 16384
        // num_gd_entries = 32; gd_bytes=128; round_up(128,512)=512
        // allocated_grains_required = ceil(512K / 64K) = 8
        // grains_cost_required = 8×(65536+512) = 8×66048 = 528384
        // all_gts_cost = 32×(512+2048) = 32×2560 = 81920
        // gd_cost = 512 + 512 = 1024
        //
        // pre_footer_required = 10752 + 528384 + 81920 + 1024 = 622080
        // required = round_up(622080+1536, 65536) = round_up(623616, 65536)
        //   623616 / 65536 = 9.51... → ceil = 10 → 10×65536 = 655360
        //
        // allocated_grains_full = 16384
        // grains_cost_full = 16384×(65536+512) = 16384×66048 = 1082130432
        // pre_footer_full = 10752 + 1082130432 + 81920 + 1024 = 1082224128
        // fully_allocated = round_up(1082224128+1536, 65536)
        //   = round_up(1082225664, 65536)
        //   1082225664 / 65536 = 16513.0... let's check: 16513×65536 = ?
        //   16000×65536 = 1048576000; 513×65536 = 33619968
        //   16513×65536 = 1048576000+33619968 = 1082195968 ≠ 1082225664
        //   1082225664 / 65536 = 16513.49... → ceil = 16514
        //   16514×65536 = 1082195968 + 65536 = 1082261504
        let s = AllocationSummary {
            virtual_size: GIB,
            allocated_bytes: 512 * KIB,
            target_units_with_data: 0,
        };
        let opts = VmdkOpts {
            subformat: VmdkSubformat::StreamOptimized,
            grain_size: 65536,
        };
        let m = measure_vmdk(&s, &opts).unwrap();
        assert_eq!(m.required, 655360, "required");
        assert_eq!(m.fully_allocated, 1082261504, "fully_allocated");
    }

    #[test]
    fn vmdk_stream_optimized_1g_4k_full() {
        // StreamOptimized, 1G virtual, 4K grain, fully allocated.
        //
        // grain_data_start = 10752
        // capacity_sectors = 2097152
        // grain_size_sectors = 8; total_grains = 262144
        // num_gd_entries = 512; gd_bytes=2048; round_up(2048,512)=2048
        // allocated_grains = 262144 (full)
        // grains_cost = 262144×(4096+512) = 262144×4608 = 1207959552
        // all_gts_cost = 512×(512+2048) = 512×2560 = 1310720
        // gd_cost = 512 + 2048 = 2560
        //
        // pre_footer = 10752 + 1207959552 + 1310720 + 2560 = 1209283584
        // total = round_up(1209283584+1536, 65536) = round_up(1209285120, 65536)
        //   1209285120 / 65536 = ?
        //   65536 × 18452 = 65536 × 18000 + 65536 × 452
        //                 = 1179648000 + 29622272 = 1209270272
        //   1209270272 < 1209285120 → need 18453
        //   18453 × 65536 = 1209270272 + 65536 = 1209335808
        //   1209335808 >= 1209285120+1536=1209286656 ✓
        let s = AllocationSummary {
            virtual_size: GIB,
            allocated_bytes: GIB,
            target_units_with_data: 0,
        };
        let opts = VmdkOpts {
            subformat: VmdkSubformat::StreamOptimized,
            grain_size: 4096,
        };
        let m = measure_vmdk(&s, &opts).unwrap();
        assert_eq!(m.required, 1209335808, "required");
        assert_eq!(m.fully_allocated, 1209335808, "fully_allocated");
        assert_eq!(m.required, m.fully_allocated);
    }

    // --- MonolithicFlat cases ---

    #[test]
    fn vmdk_mono_flat_1m() {
        // MonolithicFlat, 1M virtual (grain_size irrelevant for flat).
        //
        // required = descriptor(512) + virtual_size(1M)
        //          = 512 + 1048576 = 1049088
        // fully_allocated = required (flat is always dense)
        let s = AllocationSummary {
            virtual_size: MIB,
            allocated_bytes: 0,
            target_units_with_data: 0,
        };
        let opts = VmdkOpts {
            subformat: VmdkSubformat::MonolithicFlat,
            grain_size: 65536,
        };
        let m = measure_vmdk(&s, &opts).unwrap();
        assert_eq!(m.required, 1049088);
        assert_eq!(m.fully_allocated, 1049088);
        assert_eq!(m.required, m.fully_allocated);
    }

    #[test]
    fn vmdk_mono_flat_1g() {
        // MonolithicFlat, 1G virtual.
        //
        // required = 512 + 1G = 512 + 1073741824 = 1073742336
        let s = AllocationSummary {
            virtual_size: GIB,
            allocated_bytes: GIB,
            target_units_with_data: 0,
        };
        let opts = VmdkOpts {
            subformat: VmdkSubformat::MonolithicFlat,
            grain_size: 65536,
        };
        let m = measure_vmdk(&s, &opts).unwrap();
        assert_eq!(m.required, 1073742336);
        assert_eq!(m.fully_allocated, 1073742336);
    }

    #[test]
    fn vmdk_mono_flat_64m() {
        // MonolithicFlat, 64M virtual, 4K grain (grain_size irrelevant).
        //
        // required = 512 + 64M = 512 + 67108864 = 67109376
        let s = AllocationSummary {
            virtual_size: 64 * MIB,
            allocated_bytes: 32 * MIB,
            target_units_with_data: 0,
        };
        let opts = VmdkOpts {
            subformat: VmdkSubformat::MonolithicFlat,
            grain_size: 4096,
        };
        let m = measure_vmdk(&s, &opts).unwrap();
        assert_eq!(m.required, 67109376);
        assert_eq!(m.fully_allocated, 67109376);
    }

    // --- TwoGbMaxExtent (split) cases ---
    //
    // The extent lengths asserted below are the ones qemu-img writes,
    // read out of tests/golden/qemu-create-pins.json, which phases of
    // this work before the measure model proved instar writes byte for
    // byte. The predicted extent bytes have to equal them exactly; only
    // the descriptor term is a bound.

    fn split_opts(subformat: VmdkSubformat) -> VmdkOpts {
        VmdkOpts {
            subformat,
            grain_size: 65536,
        }
    }

    #[test]
    fn vmdk_split_flat_1m_is_one_extent() {
        // 1 MiB cuts to one extent of 1048576 bytes.
        // descriptor bound = 512 + 128×1 = 640
        // total = 640 + 1048576 = 1049216
        let s = AllocationSummary {
            virtual_size: MIB,
            allocated_bytes: 0,
            target_units_with_data: 0,
        };
        let m = measure_vmdk(&s, &split_opts(VmdkSubformat::TwoGbMaxExtentFlat)).unwrap();
        assert_eq!(m.required - 640, 1048576, "extent bytes");
        assert_eq!(m.required, 1049216);
        assert_eq!(m.fully_allocated, m.required, "a flat extent is dense");
    }

    #[test]
    fn vmdk_split_flat_5g_is_three_extents() {
        // 5 GiB cuts to [2147483648, 2147483648, 1073741824], summing to
        // 5368709120.
        // descriptor bound = 512 + 128×3 = 896
        // total = 896 + 5368709120 = 5368710016
        let s = AllocationSummary {
            virtual_size: 5 * GIB,
            allocated_bytes: 0,
            target_units_with_data: 0,
        };
        let m = measure_vmdk(&s, &split_opts(VmdkSubformat::TwoGbMaxExtentFlat)).unwrap();
        assert_eq!(
            m.required - 896,
            2147483648 + 2147483648 + 1073741824,
            "extent bytes"
        );
        assert_eq!(m.required, 5368710016);
        assert_eq!(m.fully_allocated, m.required);
    }

    #[test]
    fn vmdk_split_flat_21g_is_eleven_extents() {
        // 21 GiB cuts to ten extents of 2147483648 and a last of
        // 1073741824, summing to 22548578304 — the case whose real
        // descriptor crosses the single-sector bound the one-extent
        // subformat uses.
        // descriptor bound = 512 + 128×11 = 1920
        // total = 1920 + 22548578304 = 22548580224
        let s = AllocationSummary {
            virtual_size: 21 * GIB,
            allocated_bytes: 0,
            target_units_with_data: 0,
        };
        let m = measure_vmdk(&s, &split_opts(VmdkSubformat::TwoGbMaxExtentFlat)).unwrap();
        assert_eq!(
            m.required - 1920,
            10 * 2147483648u64 + 1073741824,
            "extent bytes"
        );
        assert_eq!(m.required - 1920, 22548578304, "extent bytes");
        assert_eq!(m.required, 22548580224);
        assert_eq!(m.fully_allocated, m.required);
    }

    #[test]
    fn vmdk_split_flat_4g_has_no_partial_last_extent() {
        // An exact multiple of the 2 GiB extent size must not grow a
        // zero-length trailing extent: two extents, both full.
        // descriptor bound = 512 + 128×2 = 768
        // total = 768 + 4294967296 = 4294968064
        let s = AllocationSummary {
            virtual_size: 4 * GIB,
            allocated_bytes: 0,
            target_units_with_data: 0,
        };
        let m = measure_vmdk(&s, &split_opts(VmdkSubformat::TwoGbMaxExtentFlat)).unwrap();
        assert_eq!(m.required - 768, 2 * 2147483648u64, "extent bytes");
        assert_eq!(m.required, 4294968064);
        assert_eq!(m.fully_allocated, m.required);
    }

    #[test]
    fn vmdk_split_sparse_1m_is_overhead_only_when_empty() {
        // 1 MiB cuts to one sparse extent of 2048 sectors, whose
        // metadata occupies 128 sectors = 65536 bytes — the length
        // qemu-img's freshly created extent has.
        // descriptor bound = 512 + 128 = 640
        // required = 640 + 65536 + 0 = 66176
        // fully: total_grains = 2048/128 = 16; 16×65536 = 1048576
        //        = 640 + 65536 + 1048576 = 1114752
        let s = AllocationSummary {
            virtual_size: MIB,
            allocated_bytes: 0,
            target_units_with_data: 0,
        };
        let m = measure_vmdk(&s, &split_opts(VmdkSubformat::TwoGbMaxExtentSparse)).unwrap();
        assert_eq!(m.required, 66176);
        assert_eq!(m.fully_allocated, 1114752);
        assert_eq!(m.required - 640, 65536, "extent bytes when empty");
    }

    #[test]
    fn vmdk_split_sparse_5g_charges_every_extent_its_overhead() {
        // 5 GiB cuts to two full extents of 327680 bytes of metadata and
        // a 1 GiB last extent of 196608 — the per-extent file lengths
        // qemu-img writes for an empty image.
        // overhead = 2×327680 + 196608 = 851968
        // descriptor bound = 896
        // required = 896 + 851968 = 852864
        // fully: total_grains = 10485760/128 = 81920
        //        81920×65536 = 5368709120
        //        = 896 + 851968 + 5368709120 = 5369561984
        let s = AllocationSummary {
            virtual_size: 5 * GIB,
            allocated_bytes: 0,
            target_units_with_data: 0,
        };
        let m = measure_vmdk(&s, &split_opts(VmdkSubformat::TwoGbMaxExtentSparse)).unwrap();
        assert_eq!(m.required - 896, 327680 + 327680 + 196608, "extent bytes");
        assert_eq!(m.required, 852864);
        assert_eq!(m.fully_allocated, 5369561984);
    }

    #[test]
    fn vmdk_split_sparse_5g_adds_whole_grains_for_allocated_data() {
        // The same layout with 512 KiB allocated: eight 64 KiB grains on
        // top of every extent's overhead, wherever they land.
        // required = 896 + 851968 + 8×65536 = 1377152
        let s = AllocationSummary {
            virtual_size: 5 * GIB,
            allocated_bytes: 512 * KIB,
            target_units_with_data: 0,
        };
        let m = measure_vmdk(&s, &split_opts(VmdkSubformat::TwoGbMaxExtentSparse)).unwrap();
        assert_eq!(m.required, 1377152);
        assert_eq!(m.fully_allocated, 5369561984);
    }

    #[test]
    fn vmdk_split_sparse_grain_count_does_not_depend_on_distribution() {
        // The scanner's target-unit count is the grain count for the
        // whole disk, not a per-extent split, so eight grains cost the
        // same whether they sit in one extent or in all three.
        let spread = AllocationSummary {
            virtual_size: 5 * GIB,
            allocated_bytes: 512 * KIB,
            target_units_with_data: 8,
        };
        let m = measure_vmdk(&spread, &split_opts(VmdkSubformat::TwoGbMaxExtentSparse)).unwrap();
        assert_eq!(m.required, 1377152);
    }

    #[test]
    fn vmdk_split_sparse_21g_is_eleven_extents() {
        // Ten full extents of 327680 bytes of metadata and a 1 GiB last
        // of 196608, matching the eleven file lengths qemu-img writes.
        // overhead = 10×327680 + 196608 = 3473408
        // descriptor bound = 1920
        // required = 1920 + 3473408 = 3475328
        // fully: total_grains = 44040192/128 = 344064
        //        344064×65536 = 22548578304
        //        = 1920 + 3473408 + 22548578304 = 22552053632
        let s = AllocationSummary {
            virtual_size: 21 * GIB,
            allocated_bytes: 0,
            target_units_with_data: 0,
        };
        let m = measure_vmdk(&s, &split_opts(VmdkSubformat::TwoGbMaxExtentSparse)).unwrap();
        assert_eq!(
            m.required - 1920,
            10 * 327680 + 196608,
            "extent bytes when empty"
        );
        assert_eq!(m.required, 3475328);
        assert_eq!(m.fully_allocated, 22552053632);
    }

    #[test]
    fn vmdk_split_sparse_2049m_gives_the_short_tail_its_own_overhead() {
        // The sharpest case for the tail extent: 2049 MiB cuts to one
        // full extent and a 1 MiB tail, whose metadata is 128 sectors
        // against a full extent's 640. Charging the tail a full extent's
        // overhead would read 655360 here instead of 393216.
        // overhead = 327680 + 65536 = 393216; descriptor bound = 768
        // required = 768 + 393216 = 393984
        // fully: total_grains = 4196352/128 = 32784
        //        32784×65536 = 2148532224
        //        = 768 + 393216 + 2148532224 = 2148926208
        let s = AllocationSummary {
            virtual_size: 2049 * MIB,
            allocated_bytes: 0,
            target_units_with_data: 0,
        };
        let m = measure_vmdk(&s, &split_opts(VmdkSubformat::TwoGbMaxExtentSparse)).unwrap();
        assert_eq!(m.required - 768, 327680 + 65536, "extent bytes when empty");
        assert_eq!(m.required, 393984);
        assert_eq!(m.fully_allocated, 2148926208);
    }

    #[test]
    fn vmdk_sparse_extent_overhead_matches_the_pinned_extents() {
        // Every pinned split-sparse extent's file length, when the image
        // holds no data, is exactly its metadata: a 2 GiB extent 327680
        // bytes, a 1 GiB tail 196608 and a 1 MiB tail 65536, at a grain
        // of 128 sectors and at every pinned qemu version. A tail's
        // overhead is its own, not a full extent's.
        assert_eq!(vmdk_sparse_extent_overhead(4194304, 128).unwrap(), 327680);
        assert_eq!(vmdk_sparse_extent_overhead(2097152, 128).unwrap(), 196608);
        assert_eq!(vmdk_sparse_extent_overhead(2048, 128).unwrap(), 65536);
    }

    #[test]
    fn vmdk_split_sparse_4g_has_two_full_extents() {
        // An exact multiple of the extent size: both extents have a full
        // extent's overhead, and there is no short last one.
        // overhead = 2×327680 = 655360; descriptor bound = 768
        // required = 768 + 655360 = 656128
        // fully: total_grains = 8388608/128 = 65536
        //        = 768 + 655360 + 65536×65536 = 4295623424
        let s = AllocationSummary {
            virtual_size: 4 * GIB,
            allocated_bytes: 0,
            target_units_with_data: 0,
        };
        let m = measure_vmdk(&s, &split_opts(VmdkSubformat::TwoGbMaxExtentSparse)).unwrap();
        assert_eq!(m.required - 768, 2 * 327680, "extent bytes when empty");
        assert_eq!(m.required, 656128);
        assert_eq!(m.fully_allocated, 4295623424);
    }

    #[test]
    fn vmdk_split_descriptor_bound_covers_the_pinned_descriptors() {
        // The real descriptors qemu-img writes at these extent counts
        // are 343, 418 and 690 bytes, rendered from the pins with an
        // eight-digit CID and a three-character output stem, which is
        // what makes those figures reproducible. The bound must be
        // above all three, and the one-extent case must not regress
        // against the single-sector bound the monolithic flat
        // subformat uses.
        assert!(vmdk_split_descriptor_bound(1).unwrap() > 343);
        assert!(vmdk_split_descriptor_bound(3).unwrap() > 418);
        assert!(vmdk_split_descriptor_bound(11).unwrap() > 690);
        assert_eq!(vmdk_split_descriptor_bound(64).unwrap(), 8704);
    }

    #[test]
    fn vmdk_split_flat_overflow_at_u64_max_virtual_size() {
        // The extents of a u64::MAX disk span 2^64 bytes, which no file
        // length fits: Overflow, not a wrapped answer.
        let s = AllocationSummary {
            virtual_size: u64::MAX,
            allocated_bytes: 0,
            target_units_with_data: 0,
        };
        assert_eq!(
            measure_vmdk(&s, &split_opts(VmdkSubformat::TwoGbMaxExtentFlat)),
            Err(MeasureError::Overflow)
        );
    }

    #[test]
    fn vmdk_split_sparse_overflow_at_u64_max_virtual_size() {
        let s = AllocationSummary {
            virtual_size: u64::MAX,
            allocated_bytes: 0,
            target_units_with_data: 0,
        };
        assert_eq!(
            measure_vmdk(&s, &split_opts(VmdkSubformat::TwoGbMaxExtentSparse)),
            Err(MeasureError::Overflow)
        );
    }

    // --- VMDK option validation tests ---

    #[test]
    fn vmdk_grain_size_8192_is_valid() {
        // 8192 is in [4096, 65536] and is a power of two — must succeed.
        let s = AllocationSummary {
            virtual_size: MIB,
            allocated_bytes: 0,
            target_units_with_data: 0,
        };
        let opts = VmdkOpts {
            subformat: VmdkSubformat::MonolithicSparse,
            grain_size: 8192,
        };
        assert!(measure_vmdk(&s, &opts).is_ok());
    }

    #[test]
    fn vmdk_grain_size_2048_is_invalid() {
        // 2048 < 4096 — below the floor.
        let s = AllocationSummary {
            virtual_size: MIB,
            allocated_bytes: 0,
            target_units_with_data: 0,
        };
        let opts = VmdkOpts {
            subformat: VmdkSubformat::MonolithicSparse,
            grain_size: 2048,
        };
        assert_eq!(measure_vmdk(&s, &opts), Err(MeasureError::InvalidOption));
    }

    #[test]
    fn vmdk_grain_size_131072_is_invalid() {
        // 131072 > 65536 — above the ceiling.
        let s = AllocationSummary {
            virtual_size: MIB,
            allocated_bytes: 0,
            target_units_with_data: 0,
        };
        let opts = VmdkOpts {
            subformat: VmdkSubformat::MonolithicSparse,
            grain_size: 131072,
        };
        assert_eq!(measure_vmdk(&s, &opts), Err(MeasureError::InvalidOption));
    }

    #[test]
    fn vmdk_grain_size_12288_is_invalid() {
        // 12288 is in [4096, 65536] but is NOT a power of two.
        let s = AllocationSummary {
            virtual_size: MIB,
            allocated_bytes: 0,
            target_units_with_data: 0,
        };
        let opts = VmdkOpts {
            subformat: VmdkSubformat::MonolithicSparse,
            grain_size: 12288,
        };
        assert_eq!(measure_vmdk(&s, &opts), Err(MeasureError::InvalidOption));
    }

    #[test]
    fn vmdk_allocated_above_virtual_is_invalid() {
        let s = AllocationSummary {
            virtual_size: MIB,
            allocated_bytes: MIB + 1,
            target_units_with_data: 0,
        };
        let opts = VmdkOpts::default();
        assert_eq!(measure_vmdk(&s, &opts), Err(MeasureError::InvalidSize));
    }

    // -----------------------------------------------------------------------
    // VHD tests
    //
    // All expected values are formula-derived (qemu-img does not support
    // `measure -O vpc`). The layout is verified by reading the writer code
    // in `src/operations/convert/src/main.rs:convert_to_vhd_dynamic` which
    // emits a real footer copy at offset 0 (see measure_vhd doc-comment).
    //
    // Constants used throughout:
    //   FOOTER_SIZE            = 512  (vhd::FOOTER_SIZE)
    //   DYNAMIC_HEADER_SIZE    = 1024 (vhd::DYNAMIC_HEADER_SIZE)
    //   DEFAULT_BLOCK_SIZE     = 2 MiB = 2097152
    //
    // Dynamic VHD layout:
    //   leading_footer (512) | dynamic_header (1024)
    //   | BAT (bat_entries×4, padded to 512)
    //   | [sector_bitmap + block_data] × allocated_blocks
    //   | trailing_footer (512)
    //
    // sector_bitmap_per_block = round_up(block_size / 512 / 8, 512)
    //   With block_size = 2 MiB:  2097152/512/8 = 512 → bitmap = 512
    //   With block_size = 512 KiB: 524288/512/8 = 128 → bitmap = 512
    //   With block_size = 2 GiB: 2147483648/512/8 = 524288 → bitmap = 524288
    //
    // block_overhead = sector_bitmap + block_size
    //   With 2 MiB blocks:   512 + 2097152 = 2097664
    //   With 512 KiB blocks: 512 +  524288 =  524800
    //   With 2 GiB blocks: 524288 + 2147483648 = 2148007936
    //
    // Fixed VHD layout:
    //   [raw data, round_up(virtual_size, 512)] | footer (512)
    //
    // -----------------------------------------------------------------------

    // --- Fixed VHD ---

    #[test]
    fn vhd_fixed_1gib() {
        // Fixed VHD, 1 GiB virtual.
        //
        // data = round_up(1G, 512) = 1G (already 512-aligned)
        //      = 1073741824
        // total = 1073741824 + 512 = 1073742336
        // required == fully_allocated (fixed is always dense)
        let s = AllocationSummary {
            virtual_size: GIB,
            allocated_bytes: GIB / 2,
            target_units_with_data: 0,
        };
        let opts = VhdOpts {
            subformat: VhdSubformat::Fixed,
            block_size: 2 * 1024 * 1024,
        };
        let m = measure_vhd(&s, &opts).unwrap();
        assert_eq!(m.required, 1_073_742_336, "required");
        assert_eq!(m.fully_allocated, 1_073_742_336, "fully_allocated");
        assert_eq!(m.required, m.fully_allocated);
    }

    // --- Dynamic VHD ---

    #[test]
    fn vhd_dynamic_1mib_2mib_block_empty() {
        // Dynamic VHD, 1 MiB virtual, 2 MiB block_size, empty (allocated=0).
        //
        // bat_entries = ceil(1M / 2M) = 1
        // bat_bytes = 1×4 = 4; bat_padded = round_up(4, 512) = 512
        // sector_bitmap = round_up(2M/512/8, 512) = round_up(512, 512) = 512
        // block_overhead = 512 + 2M = 512 + 2097152 = 2097664
        //
        // allocated_blocks_required = ceil(0 / 2M) = 0
        // required = 512 + 1024 + 512 + 0×2097664 + 512
        //          = 512 + 1024 + 512 + 0 + 512 = 2560
        //
        // allocated_blocks_full = bat_entries = 1
        // fully_allocated = 512 + 1024 + 512 + 1×2097664 + 512
        //                 = 512 + 1024 + 512 + 2097664 + 512 = 2100224
        let s = AllocationSummary {
            virtual_size: MIB,
            allocated_bytes: 0,
            target_units_with_data: 0,
        };
        let opts = VhdOpts {
            subformat: VhdSubformat::Dynamic,
            block_size: 2 * 1024 * 1024,
        };
        let m = measure_vhd(&s, &opts).unwrap();
        assert_eq!(m.required, 2560, "required");
        assert_eq!(m.fully_allocated, 2_100_224, "fully_allocated");
    }

    #[test]
    fn vhd_dynamic_1gib_2mib_block_empty() {
        // Dynamic VHD, 1 GiB virtual, 2 MiB block_size, empty (allocated=0).
        //
        // bat_entries = ceil(1G / 2M) = ceil(1073741824 / 2097152) = 512
        // bat_bytes = 512×4 = 2048; bat_padded = round_up(2048, 512) = 2048
        // sector_bitmap = round_up(2M/512/8, 512) = 512
        // block_overhead = 512 + 2097152 = 2097664
        //
        // allocated_blocks_required = ceil(0 / 2M) = 0
        // required = 512 + 1024 + 2048 + 0×2097664 + 512
        //          = 512 + 1024 + 2048 + 0 + 512 = 4096
        //
        // allocated_blocks_full = 512
        // fully_allocated = 512 + 1024 + 2048 + 512×2097664 + 512
        //                 = 512 + 1024 + 2048 + 1074003968 + 512 = 1074008064
        let s = AllocationSummary {
            virtual_size: GIB,
            allocated_bytes: 0,
            target_units_with_data: 0,
        };
        let opts = VhdOpts {
            subformat: VhdSubformat::Dynamic,
            block_size: 2 * 1024 * 1024,
        };
        let m = measure_vhd(&s, &opts).unwrap();
        assert_eq!(m.required, 4096, "required");
        assert_eq!(m.fully_allocated, 1_074_008_064, "fully_allocated");
    }

    #[test]
    fn vhd_dynamic_1gib_2mib_block_full() {
        // Dynamic VHD, 1 GiB virtual, 2 MiB block_size, fully allocated.
        //
        // bat_entries = 512; bat_padded = 2048
        // sector_bitmap = 512; block_overhead = 2097664
        //
        // allocated_blocks_required = ceil(1G / 2M) = 512
        // required = 512 + 1024 + 2048 + 512×2097664 + 512
        //          = 512 + 1024 + 2048 + 1074003968 + 512 = 1074008064
        //
        // fully_allocated = required (all blocks allocated)
        let s = AllocationSummary {
            virtual_size: GIB,
            allocated_bytes: GIB,
            target_units_with_data: 0,
        };
        let opts = VhdOpts {
            subformat: VhdSubformat::Dynamic,
            block_size: 2 * 1024 * 1024,
        };
        let m = measure_vhd(&s, &opts).unwrap();
        assert_eq!(m.required, 1_074_008_064, "required");
        assert_eq!(m.fully_allocated, 1_074_008_064, "fully_allocated");
        assert_eq!(m.required, m.fully_allocated);
    }

    #[test]
    fn vhd_dynamic_1gib_512kib_block_empty() {
        // Dynamic VHD, 1 GiB virtual, 512 KiB block_size, empty.
        //
        // bat_entries = ceil(1G / 512K) = ceil(1073741824 / 524288) = 2048
        // bat_bytes = 2048×4 = 8192; bat_padded = round_up(8192, 512) = 8192
        // sector_bitmap = round_up(512K/512/8, 512) = round_up(128, 512) = 512
        // block_overhead = 512 + 524288 = 524800
        //
        // allocated_blocks_required = ceil(0 / 512K) = 0
        // required = 512 + 1024 + 8192 + 0×524800 + 512
        //          = 512 + 1024 + 8192 + 0 + 512 = 10240
        //
        // allocated_blocks_full = 2048
        // fully_allocated = 512 + 1024 + 8192 + 2048×524800 + 512
        //                 = 512 + 1024 + 8192 + 1074790400 + 512 = 1074800640
        let s = AllocationSummary {
            virtual_size: GIB,
            allocated_bytes: 0,
            target_units_with_data: 0,
        };
        let opts = VhdOpts {
            subformat: VhdSubformat::Dynamic,
            block_size: 512 * 1024,
        };
        let m = measure_vhd(&s, &opts).unwrap();
        assert_eq!(m.required, 10240, "required");
        assert_eq!(m.fully_allocated, 1_074_800_640, "fully_allocated");
    }

    #[test]
    fn vhd_dynamic_64gib_2gib_block_empty() {
        // Dynamic VHD, 64 GiB virtual, 2 GiB block_size, empty.
        // (This exercises the upper block_size limit of 2 GiB.)
        //
        // block_size = 2 GiB = 2147483648
        // bat_entries = ceil(64G / 2G) = ceil(68719476736 / 2147483648) = 32
        // bat_bytes = 32×4 = 128; bat_padded = round_up(128, 512) = 512
        // sector_bitmap = round_up(2G/512/8, 512)
        //               = round_up(2147483648/512/8, 512)
        //               = round_up(524288, 512) = 524288
        // block_overhead = 524288 + 2147483648 = 2148007936
        //
        // allocated_blocks_required = ceil(0 / 2G) = 0
        // required = 512 + 1024 + 512 + 0×2148007936 + 512
        //          = 512 + 1024 + 512 + 0 + 512 = 2560
        //
        // allocated_blocks_full = 32
        // fully_allocated = 512 + 1024 + 512 + 32×2148007936 + 512
        //                 = 512 + 1024 + 512 + 68736253952 + 512 = 68736256512
        let s = AllocationSummary {
            virtual_size: 64 * GIB,
            allocated_bytes: 0,
            target_units_with_data: 0,
        };
        let opts = VhdOpts {
            subformat: VhdSubformat::Dynamic,
            block_size: 2 * 1024 * 1024 * 1024,
        };
        let m = measure_vhd(&s, &opts).unwrap();
        assert_eq!(m.required, 2560, "required");
        assert_eq!(m.fully_allocated, 68_736_256_512, "fully_allocated");
    }

    // --- VHD option validation tests ---

    #[test]
    fn vhd_dynamic_block_size_4096_is_invalid() {
        // 4096 < 512 KiB — below the floor.
        let s = AllocationSummary {
            virtual_size: GIB,
            allocated_bytes: 0,
            target_units_with_data: 0,
        };
        let opts = VhdOpts {
            subformat: VhdSubformat::Dynamic,
            block_size: 4096,
        };
        assert_eq!(measure_vhd(&s, &opts), Err(MeasureError::InvalidOption));
    }

    #[test]
    fn vhd_dynamic_block_size_4gib_is_invalid() {
        // 4 GiB > 2 GiB — above the ceiling.
        // 4 GiB = 4294967296 which overflows u32, so we use a u32 that wraps:
        // 4294967295 = u32::MAX, which is also > 2 GiB and thus invalid.
        let s = AllocationSummary {
            virtual_size: GIB,
            allocated_bytes: 0,
            target_units_with_data: 0,
        };
        let opts = VhdOpts {
            subformat: VhdSubformat::Dynamic,
            block_size: u32::MAX, // > 2 GiB
        };
        assert_eq!(measure_vhd(&s, &opts), Err(MeasureError::InvalidOption));
    }

    #[test]
    fn vhd_dynamic_block_size_768k_not_power_of_two() {
        // 768 KiB = 786432 is in [512 KiB, 2 GiB] but is NOT a power of two.
        let s = AllocationSummary {
            virtual_size: GIB,
            allocated_bytes: 0,
            target_units_with_data: 0,
        };
        let opts = VhdOpts {
            subformat: VhdSubformat::Dynamic,
            block_size: 768 * 1024,
        };
        assert_eq!(measure_vhd(&s, &opts), Err(MeasureError::InvalidOption));
    }

    #[test]
    fn vhd_allocated_above_virtual_is_invalid() {
        let s = AllocationSummary {
            virtual_size: GIB,
            allocated_bytes: GIB + 1,
            target_units_with_data: 0,
        };
        let opts = VhdOpts::default();
        assert_eq!(measure_vhd(&s, &opts), Err(MeasureError::InvalidSize));
    }

    // --- VHD invariant checks ---

    #[test]
    fn vhd_invariant_required_le_fully_allocated() {
        // For both subformats and a spread of sizes/allocations,
        // required <= fully_allocated must hold.
        let sizes = [MIB, 64 * MIB, GIB];
        let block_sizes = [512 * 1024u32, 1024 * 1024, 2 * 1024 * 1024];
        for &vs in &sizes {
            for &bs in &block_sizes {
                for &alloc in &[0u64, vs / 2, vs] {
                    let s = AllocationSummary {
                        virtual_size: vs,
                        allocated_bytes: alloc,
                        target_units_with_data: 0,
                    };
                    let opts = VhdOpts {
                        subformat: VhdSubformat::Dynamic,
                        block_size: bs,
                    };
                    let m = measure_vhd(&s, &opts)
                        .unwrap_or_else(|e| panic!("vhd invariant vs={vs} bs={bs}: {e:?}"));
                    assert!(
                        m.required <= m.fully_allocated,
                        "required > fully_allocated: vs={vs} bs={bs} alloc={alloc}"
                    );
                }
            }
        }
    }

    // ====================================================================
    // VHDX
    // ====================================================================
    //
    // Layout of every VHDX dynamic image, as `vhdx::layout` places it for
    // both `measure_vhdx` and `convert_to_vhdx`. The expected values below
    // are worked by hand rather than taken from the layout, so that they
    // check it:
    //
    //   before the BAT  = 2 MiB        (file id + 2 headers + 2 region tables
    //                                   share [0, 1 MiB); log region is
    //                                   [1 MiB, 2 MiB))
    //   bat_region      = round_up(total_bat_entries * 8, 1 MiB), at least
    //                     1 MiB
    //   metadata_region = 1 MiB
    //   payload_start   = 2 MiB + bat_region + metadata_region

    #[test]
    fn vhdx_block_size_0_is_qemus_default_for_the_size() {
        // 1025 MiB is above qemu's 1 GiB threshold, so block size 0 is
        // 16 MiB (`vhdx_co_create`, qemu 7.0.0): 65 payload blocks, where
        // 8 MiB would need 129 and 32 MiB 33, one BAT region of 1 MiB,
        // and a payload start of 4 MiB.
        let s = AllocationSummary {
            virtual_size: 1025 * MIB,
            allocated_bytes: 1025 * MIB,
            target_units_with_data: 0,
        };
        let expected = Ok(MeasureOutput {
            required: 4 * MIB + 65 * 16 * MIB,
            fully_allocated: 4 * MIB + 65 * 16 * MIB,
        });
        assert_eq!(measure_vhdx(&s, &VhdxOpts::default()), expected);
        assert_eq!(
            measure_vhdx(
                &s,
                &VhdxOpts {
                    subformat: VhdxSubformat::Dynamic,
                    block_size: 16 * MIB as u32
                }
            ),
            expected
        );
    }

    #[test]
    fn vhdx_1gib_32mib_block_empty() {
        // virtual_size = 1 GiB, block_size = 32 MiB, allocated = 0
        //
        // total_blocks = ceil(1 GiB / 32 MiB) = 32
        // chunk_ratio  = (1<<23) * 512 / (32 MiB)
        //              = 4 294 967 296 / 33 554 432 = 128
        // sb_entries   = (32 - 1) / 128 = 0
        // total_bat_entries = 32 + 0 = 32
        // bat_size_bytes    = 32 * 8 = 256
        // bat_region        = round_up(256, 1 MiB) = 1 MiB
        // payload_start     = 2 MiB + 1 MiB + 1 MiB = 4 MiB
        // required          = 4 MiB + 0 = 4 194 304
        // fully_allocated   = 4 MiB + 32 * 32 MiB
        //                   = 4 MiB + 1024 MiB = 1028 MiB = 1 077 936 128
        let s = AllocationSummary {
            virtual_size: GIB,
            allocated_bytes: 0,
            target_units_with_data: 0,
        };
        let opts = VhdxOpts {
            subformat: VhdxSubformat::Dynamic,
            block_size: 32 * MIB as u32,
        };
        assert_eq!(
            measure_vhdx(&s, &opts),
            Ok(MeasureOutput {
                required: 4 * MIB,
                fully_allocated: 4 * MIB + 32 * 32 * MIB,
            })
        );
    }

    #[test]
    fn vhdx_1gib_32mib_block_full() {
        // virtual_size = 1 GiB, block_size = 32 MiB, allocated = 1 GiB
        //
        // allocated_blocks_required = ceil(1 GiB / 32 MiB) = 32
        // required        = 4 MiB + 32 * 32 MiB = 1028 MiB = 1 077 936 128
        // fully_allocated = same (whole image is allocated)
        let s = AllocationSummary {
            virtual_size: GIB,
            allocated_bytes: GIB,
            target_units_with_data: 0,
        };
        let opts = VhdxOpts {
            subformat: VhdxSubformat::Dynamic,
            block_size: 32 * MIB as u32,
        };
        let expected = 4 * MIB + 32 * 32 * MIB;
        assert_eq!(
            measure_vhdx(&s, &opts),
            Ok(MeasureOutput {
                required: expected,
                fully_allocated: expected,
            })
        );
    }

    #[test]
    fn vhdx_1gib_1mib_block_empty() {
        // virtual_size = 1 GiB, block_size = 1 MiB, allocated = 0
        //
        // total_blocks = ceil(1 GiB / 1 MiB) = 1024
        // chunk_ratio  = (1<<23) * 512 / (1 MiB) = 4 294 967 296 / 1 048 576
        //              = 4096
        // sb_entries   = (1024 - 1) / 4096 = 0
        // total_bat_entries = 1024 + 0 = 1024
        // bat_size_bytes    = 1024 * 8 = 8192
        // bat_region        = round_up(8192, 1 MiB) = 1 MiB
        // payload_start     = 2 + 1 + 1 = 4 MiB
        // required          = 4 MiB
        // fully_allocated   = 4 MiB + 1024 * 1 MiB = 1028 MiB
        let s = AllocationSummary {
            virtual_size: GIB,
            allocated_bytes: 0,
            target_units_with_data: 0,
        };
        let opts = VhdxOpts {
            subformat: VhdxSubformat::Dynamic,
            block_size: MIB as u32,
        };
        assert_eq!(
            measure_vhdx(&s, &opts),
            Ok(MeasureOutput {
                required: 4 * MIB,
                fully_allocated: 4 * MIB + 1024 * MIB,
            })
        );
    }

    #[test]
    fn vhdx_64gib_256mib_block_empty() {
        // virtual_size = 64 GiB, block_size = 256 MiB (upper limit), alloc = 0
        //
        // total_blocks = ceil(64 GiB / 256 MiB) = 256
        // chunk_ratio  = (1<<23) * 512 / (256 MiB)
        //              = 4 294 967 296 / 268 435 456 = 16
        // sb_entries   = (256 - 1) / 16 = 15
        // total_bat_entries = 256 + 15 = 271
        // bat_size_bytes    = 271 * 8 = 2168
        // bat_region        = round_up(2168, 1 MiB) = 1 MiB
        // payload_start     = 4 MiB
        // required          = 4 MiB
        // fully_allocated   = 4 MiB + 256 * 256 MiB = 65540 MiB
        let s = AllocationSummary {
            virtual_size: 64 * GIB,
            allocated_bytes: 0,
            target_units_with_data: 0,
        };
        let opts = VhdxOpts {
            subformat: VhdxSubformat::Dynamic,
            block_size: 256 * MIB as u32,
        };
        assert_eq!(
            measure_vhdx(&s, &opts),
            Ok(MeasureOutput {
                required: 4 * MIB,
                fully_allocated: 4 * MIB + 256 * 256 * MIB,
            })
        );
    }

    #[test]
    fn vhdx_131041mib_1mib_block_bat_fills_one_mib() {
        // virtual_size = 131041 MiB, block_size = 1 MiB, allocated = 0
        //
        // total_blocks = 131041
        // chunk_ratio  = 4096
        // sb_entries   = (131041 - 1) / 4096 = 31
        // total_bat_entries = 131041 + 31 = 131072
        // bat_size_bytes    = 131072 * 8 = 1 MiB exactly
        // bat_region        = 1 MiB
        // payload_start     = 2 + 1 + 1 = 4 MiB
        // required          = 4 MiB
        // fully_allocated   = 4 MiB + 131041 * 1 MiB
        //
        // This is the geometry issue #626 is about: counting a trailing
        // bitmap entry as well gives 131073 entries, a 2 MiB BAT region
        // and a prediction 1 MiB larger than the image qemu writes.
        let s = AllocationSummary {
            virtual_size: 131_041 * MIB,
            allocated_bytes: 0,
            target_units_with_data: 0,
        };
        let opts = VhdxOpts {
            subformat: VhdxSubformat::Dynamic,
            block_size: MIB as u32,
        };
        assert_eq!(
            measure_vhdx(&s, &opts),
            Ok(MeasureOutput {
                required: 4 * MIB,
                fully_allocated: 4 * MIB + 131_041 * MIB,
            })
        );
    }

    #[test]
    fn vhdx_zero_virtual_size_has_a_1_mib_bat_region() {
        // virtual_size = 0: no payload blocks and no BAT entries. The
        // convert writer still declares a 1 MiB BAT region, because an
        // empty one makes qemu refuse the file, so the prediction is
        // 2 MiB + 1 MiB BAT + 1 MiB metadata = 4 MiB, not the 3 MiB a
        // region sized from the entry count alone would give.
        let s = AllocationSummary {
            virtual_size: 0,
            allocated_bytes: 0,
            target_units_with_data: 0,
        };
        let opts = VhdxOpts {
            subformat: VhdxSubformat::Dynamic,
            block_size: 32 * MIB as u32,
        };
        assert_eq!(
            measure_vhdx(&s, &opts),
            Ok(MeasureOutput {
                required: 4 * MIB,
                fully_allocated: 4 * MIB,
            })
        );
    }

    #[test]
    fn vhdx_refuses_a_virtual_size_above_64_tib() {
        // 64 TiB is the largest VHDX qemu creates, a strict `>` on the
        // size rounded up to 512 bytes (`vhdx_co_create`, qemu 7.0.0).
        let opts = VhdxOpts {
            subformat: VhdxSubformat::Dynamic,
            block_size: 32 * MIB as u32,
        };
        let at = AllocationSummary {
            virtual_size: vhdx::MAX_VIRTUAL_SIZE,
            allocated_bytes: 0,
            target_units_with_data: 0,
        };
        assert!(measure_vhdx(&at, &opts).is_ok());
        for virtual_size in [vhdx::MAX_VIRTUAL_SIZE + 1, vhdx::MAX_VIRTUAL_SIZE + 512] {
            let s = AllocationSummary {
                virtual_size,
                allocated_bytes: 0,
                target_units_with_data: 0,
            };
            assert_eq!(
                measure_vhdx(&s, &opts),
                Err(MeasureError::TooLarge),
                "virtual size {virtual_size}"
            );
        }
    }

    // --- VHDX fixed subformat tests ---
    //
    // A fixed VHDX is dense: `required == fully_allocated ==
    // vhdx::layout(...).fixed_file_length`, independent of the source
    // allocation. Each case takes the fixed file length straight from
    // `vhdx::layout` (the writer's own helper) so the measure path is
    // checked against it, not against a hand-worked constant.

    fn assert_vhdx_fixed(virtual_size: u64, allocated_bytes: u64, block_size: u32) {
        let s = AllocationSummary {
            virtual_size,
            allocated_bytes,
            target_units_with_data: 0,
        };
        let opts = VhdxOpts {
            subformat: VhdxSubformat::Fixed,
            block_size,
        };
        let layout = vhdx::layout(virtual_size, block_size, false)
            .unwrap_or_else(|e| panic!("layout vs={virtual_size} bs={block_size}: {e:?}"));
        assert_eq!(
            measure_vhdx(&s, &opts),
            Ok(MeasureOutput {
                required: layout.fixed_file_length,
                fully_allocated: layout.fixed_file_length,
            }),
            "vs={virtual_size} alloc={allocated_bytes} bs={block_size}"
        );
    }

    #[test]
    fn vhdx_fixed_is_fixed_file_length_regardless_of_allocation() {
        // A spread of sizes and block sizes, with the source allocation
        // varied from empty to full, to prove the fixed answer does not
        // depend on it.
        for &alloc in &[0, GIB / 2, GIB] {
            assert_vhdx_fixed(GIB, alloc, 32 * MIB as u32);
            assert_vhdx_fixed(GIB, alloc, MIB as u32);
        }
        assert_vhdx_fixed(64 * GIB, 0, 256 * MIB as u32);
    }

    #[test]
    fn vhdx_fixed_block_size_moves_the_data_start_above_the_bat_floor() {
        // Every other fixed case is small enough that the BAT region
        // floors at 1 MiB, so fixed_data_start is the constant 8 MiB and
        // block_size cannot be seen to move it. At 1 TiB the 1 MiB-block
        // BAT exceeds the floor, pushing fixed_data_start past 8 MiB,
        // while a 256 MiB block keeps the BAT under the floor at 8 MiB.
        // The two predictions therefore differ by the BAT growth alone,
        // which only happens if measure propagates block_size into the
        // layout.
        let virtual_size = 1024 * GIB;

        let small_block = vhdx::layout(virtual_size, MIB as u32, false).unwrap();
        assert!(
            small_block.fixed_data_start > 8 * MIB,
            "BAT region did not exceed the 1 MiB floor: {}",
            small_block.fixed_data_start
        );
        assert_vhdx_fixed(virtual_size, 0, MIB as u32);

        let big_block = vhdx::layout(virtual_size, 256 * MIB as u32, false).unwrap();
        assert_eq!(big_block.fixed_data_start, 8 * MIB);
        assert_vhdx_fixed(virtual_size, 0, 256 * MIB as u32);

        assert_ne!(small_block.fixed_file_length, big_block.fixed_file_length);
    }

    #[test]
    fn vhdx_fixed_uses_qemus_default_block_size() {
        // block_size 0 resolves to qemu's default for the size; the fixed
        // file length still comes from the same layout call.
        let s = AllocationSummary {
            virtual_size: 1025 * MIB,
            allocated_bytes: 1025 * MIB,
            target_units_with_data: 0,
        };
        let opts = VhdxOpts {
            subformat: VhdxSubformat::Fixed,
            ..VhdxOpts::default()
        };
        let layout = vhdx::layout(1025 * MIB, 0, false).unwrap();
        assert_eq!(
            measure_vhdx(&s, &opts),
            Ok(MeasureOutput {
                required: layout.fixed_file_length,
                fully_allocated: layout.fixed_file_length,
            })
        );
    }

    #[test]
    fn vhdx_fixed_partial_last_block_is_not_padded_to_a_block() {
        // A virtual size that is neither a whole number of blocks nor a
        // whole number of 512-byte sectors. The fixed file ends at
        // fixed_data_start + round_up(virtual_size, 512), part way through
        // the last block, so measure must not round it to a block boundary.
        let virtual_size = GIB + 1234 * 512 + 7;
        assert_vhdx_fixed(virtual_size, 0, 32 * MIB as u32);
        let layout = vhdx::layout(virtual_size, 32 * MIB as u32, false).unwrap();
        let payload = layout.fixed_file_length - layout.fixed_data_start;
        assert_eq!(payload, virtual_size.div_ceil(512) * 512);
        assert_ne!(
            payload % (32 * MIB),
            0,
            "payload unexpectedly block-aligned"
        );
    }

    #[test]
    fn vhdx_fixed_zero_virtual_size_is_the_data_start() {
        // Zero virtual size: no payload, so fixed_file_length equals
        // fixed_data_start.
        assert_vhdx_fixed(0, 0, 32 * MIB as u32);
        let layout = vhdx::layout(0, 32 * MIB as u32, false).unwrap();
        assert_eq!(layout.fixed_file_length, layout.fixed_data_start);
    }

    // --- VHDX option validation tests ---

    #[test]
    fn vhdx_block_size_below_floor_is_invalid() {
        // 512 KiB < 1 MiB — below the floor.
        let s = AllocationSummary {
            virtual_size: GIB,
            allocated_bytes: 0,
            target_units_with_data: 0,
        };
        let opts = VhdxOpts {
            subformat: VhdxSubformat::Dynamic,
            block_size: 512 * 1024,
        };
        assert_eq!(measure_vhdx(&s, &opts), Err(MeasureError::InvalidOption));
    }

    #[test]
    fn vhdx_block_size_above_ceiling_is_invalid() {
        // 512 MiB > 256 MiB — above the ceiling.
        let s = AllocationSummary {
            virtual_size: GIB,
            allocated_bytes: 0,
            target_units_with_data: 0,
        };
        let opts = VhdxOpts {
            subformat: VhdxSubformat::Dynamic,
            block_size: 512 * 1024 * 1024,
        };
        assert_eq!(measure_vhdx(&s, &opts), Err(MeasureError::InvalidOption));
    }

    #[test]
    fn vhdx_block_size_not_power_of_two_is_invalid() {
        // 3 MiB is in [1 MiB, 256 MiB] but is NOT a power of two.
        let s = AllocationSummary {
            virtual_size: GIB,
            allocated_bytes: 0,
            target_units_with_data: 0,
        };
        let opts = VhdxOpts {
            subformat: VhdxSubformat::Dynamic,
            block_size: 3 * 1024 * 1024,
        };
        assert_eq!(measure_vhdx(&s, &opts), Err(MeasureError::InvalidOption));
    }

    #[test]
    fn vhdx_allocated_above_virtual_is_invalid() {
        let s = AllocationSummary {
            virtual_size: GIB,
            allocated_bytes: GIB + 1,
            target_units_with_data: 0,
        };
        let opts = VhdxOpts::default();
        assert_eq!(measure_vhdx(&s, &opts), Err(MeasureError::InvalidSize));
    }

    // ====================================================================
    // Overflow boundaries
    // ====================================================================
    //
    // Deterministic overflow tests for the three non-raw non-qcow2
    // formats. (qcow2 has its own qcow2_overflow_* tests above; raw
    // simply returns Ok(virtual_size, virtual_size) for any u64 so
    // there's no overflow path.)
    //
    // The fuzz harness in src/fuzz/fuzz_targets/fuzz_measure_calc.rs
    // also exercises these paths randomly; the explicit tests below
    // are the deterministic regression net.

    #[test]
    fn vmdk_overflow_at_u64_max_virtual_size() {
        // virtual_size = u64::MAX with the default 64 KiB grain produces
        // an unbounded grain count whose product with grain_size overflows.
        // The calculator must report Overflow rather than wrap or panic.
        let s = AllocationSummary {
            virtual_size: u64::MAX,
            allocated_bytes: 0,
            target_units_with_data: 0,
        };
        let opts = VmdkOpts::default();
        assert_eq!(measure_vmdk(&s, &opts), Err(MeasureError::Overflow));
    }

    #[test]
    fn vhd_dynamic_overflow_at_u64_max_virtual_size() {
        let s = AllocationSummary {
            virtual_size: u64::MAX,
            allocated_bytes: 0,
            target_units_with_data: 0,
        };
        let opts = VhdOpts {
            subformat: VhdSubformat::Dynamic,
            block_size: 512 * 1024, // smallest valid block_size maximises bat_entries
        };
        assert_eq!(measure_vhd(&s, &opts), Err(MeasureError::Overflow));
    }

    #[test]
    fn vhd_fixed_overflow_at_u64_max_virtual_size() {
        // Fixed VHD adds a 512-byte footer to virtual_size; u64::MAX as
        // virtual_size triggers a checked_add overflow.
        let s = AllocationSummary {
            virtual_size: u64::MAX,
            allocated_bytes: u64::MAX,
            target_units_with_data: 0,
        };
        let opts = VhdOpts {
            subformat: VhdSubformat::Fixed,
            block_size: 0,
        };
        assert_eq!(measure_vhd(&s, &opts), Err(MeasureError::Overflow));
    }

    /// u64::MAX is far above the 64 TiB ceiling `vhdx::layout` applies,
    /// so it is refused as a size the format cannot hold, before any
    /// arithmetic could overflow.
    #[test]
    fn vhdx_u64_max_virtual_size_is_too_large() {
        let s = AllocationSummary {
            virtual_size: u64::MAX,
            allocated_bytes: 0,
            target_units_with_data: 0,
        };
        let opts = VhdxOpts::default();
        assert_eq!(measure_vhdx(&s, &opts), Err(MeasureError::TooLarge));
    }

    // ====================================================================
    // Format-wide invariants
    // ====================================================================
    //
    // Every measure function, for a small set of (virtual_size,
    // allocated_bytes) combos with default options, must return Ok and
    // satisfy the cross-format invariants
    //
    //   required <= fully_allocated
    //   fully_allocated >= virtual_size  (raw + qcow2; the sparse formats'
    //                                     fully_allocated also satisfies it
    //                                     by construction but we only assert
    //                                     it where it's a meaningful bound)
    //   measure_*(allocated=0).required > 0  for non-empty virtual sizes
    //                                        (every format has at least
    //                                         header overhead).

    #[test]
    fn all_formats_invariants() {
        // A small but spread-out set of sizes. Keep them above 0 so the
        // "required > 0 for empty allocation" bound is meaningful, and
        // include sizes that exercise multi-cluster / multi-block layouts.
        // VHDX needs at least 1 MiB to produce >= 1 BAT entry.
        let cases = [
            (MIB, 0u64),
            (MIB, MIB),
            (64 * MIB, 0),
            (64 * MIB, 16 * MIB),
            (64 * MIB, 64 * MIB),
            (GIB, 0),
            (GIB, GIB / 4),
            (GIB, GIB),
        ];

        for &(vs, alloc) in &cases {
            let s = AllocationSummary {
                virtual_size: vs,
                allocated_bytes: alloc,
                target_units_with_data: 0,
            };

            // raw
            let m = measure_raw(vs).unwrap_or_else(|e| panic!("raw vs={vs}: {e:?}"));
            assert!(m.required <= m.fully_allocated, "raw R<=F vs={vs}");
            assert!(m.fully_allocated >= vs, "raw F>=V vs={vs}");

            // qcow2 (default opts)
            let m = measure_qcow2(&s, &Qcow2Opts::default())
                .unwrap_or_else(|e| panic!("qcow2 vs={vs} alloc={alloc}: {e:?}"));
            assert!(
                m.required <= m.fully_allocated,
                "qcow2 R<=F vs={vs} alloc={alloc}"
            );
            // qcow2 fully_allocated is always > virtual_size (header + L1 +
            // L2 + refcount overhead).
            assert!(
                m.fully_allocated > vs,
                "qcow2 F>V vs={vs} alloc={alloc} F={}",
                m.fully_allocated
            );

            // vmdk (default opts: MonolithicSparse, 64 KiB grain)
            let m = measure_vmdk(&s, &VmdkOpts::default())
                .unwrap_or_else(|e| panic!("vmdk vs={vs} alloc={alloc}: {e:?}"));
            assert!(
                m.required <= m.fully_allocated,
                "vmdk R<=F vs={vs} alloc={alloc}"
            );

            // vhd (default opts: Dynamic, 2 MiB block)
            let m = measure_vhd(&s, &VhdOpts::default())
                .unwrap_or_else(|e| panic!("vhd vs={vs} alloc={alloc}: {e:?}"));
            assert!(
                m.required <= m.fully_allocated,
                "vhd R<=F vs={vs} alloc={alloc}"
            );

            // vhdx (default opts: qemu's default block size for vs)
            let m = measure_vhdx(&s, &VhdxOpts::default())
                .unwrap_or_else(|e| panic!("vhdx vs={vs} alloc={alloc}: {e:?}"));
            assert!(
                m.required <= m.fully_allocated,
                "vhdx R<=F vs={vs} alloc={alloc}"
            );

            // For allocated == 0, every format has non-trivial header
            // overhead (raw is the exception: required == virtual_size,
            // which is > 0 for all our non-empty sizes).
            if alloc == 0 {
                assert!(measure_raw(vs).unwrap().required > 0, "raw R>0 vs={vs}");
                assert!(
                    measure_qcow2(&s, &Qcow2Opts::default()).unwrap().required > 0,
                    "qcow2 R>0 vs={vs}"
                );
                assert!(
                    measure_vmdk(&s, &VmdkOpts::default()).unwrap().required > 0,
                    "vmdk R>0 vs={vs}"
                );
                assert!(
                    measure_vhd(&s, &VhdOpts::default()).unwrap().required > 0,
                    "vhd R>0 vs={vs}"
                );
                assert!(
                    measure_vhdx(&s, &VhdxOpts::default()).unwrap().required > 0,
                    "vhdx R>0 vs={vs}"
                );
            }
        }
    }

    // --- VMDK invariant checks ---

    #[test]
    fn vmdk_invariant_required_le_fully_allocated() {
        // For all subformats and a spread of sizes/allocations,
        // required <= fully_allocated must hold.
        let sizes = [MIB, 64 * MIB, GIB];
        let grains = [4096u32, 8192, 16384, 32768, 65536];
        let subformats = [
            VmdkSubformat::MonolithicSparse,
            VmdkSubformat::StreamOptimized,
            VmdkSubformat::MonolithicFlat,
            VmdkSubformat::TwoGbMaxExtentSparse,
            VmdkSubformat::TwoGbMaxExtentFlat,
        ];
        for &vs in &sizes {
            for &gs in &grains {
                for &sf in &subformats {
                    let s = AllocationSummary {
                        virtual_size: vs,
                        allocated_bytes: vs / 2,
                        target_units_with_data: 0,
                    };
                    let opts = VmdkOpts {
                        subformat: sf,
                        grain_size: gs,
                    };
                    let m = measure_vmdk(&s, &opts)
                        .unwrap_or_else(|e| panic!("vmdk invariant vs={vs} gs={gs}: {e:?}"));
                    assert!(
                        m.required <= m.fully_allocated,
                        "required > fully_allocated: vs={vs} gs={gs}"
                    );
                    assert!(
                        m.fully_allocated >= vs,
                        "fully_allocated < virtual_size: vs={vs} gs={gs}"
                    );
                }
            }
        }
    }
}
