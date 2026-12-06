//! qcow2 rebase planner.
//!
//! Two entry points share the same signature:
//!
//! - [`plan_rebase_qcow2`] in [`crate::RebaseMode::Unsafe`] mode
//!   (`-u`) emits the complete patch list the guest applies in
//!   order: optional backing-format extension, optional path
//!   write (in place or to a relocated cluster), and the
//!   header field rewrite last.
//! - [`plan_rebase_qcow2`] in [`crate::RebaseMode::Safe`] mode
//!   emits a [`RebaseQcow2SafeContext`] (overlay geometry the
//!   guest threads through the per-cluster comparison loop)
//!   plus a deferred-apply [`RebasePlan`] of metadata patches
//!   the guest applies after the comparison loop completes.
//!
//! The safe-mode write composition (cluster allocation,
//! refblock staging, dirty tracking) lives in the shared
//! `crates/qcow2-write` + `crates/qcow2-write-exec` engine,
//! which replaced this crate's old
//! `allocate_overlay_cluster_qcow2` helper, its
//! `AllocationState`, and the context's staged refblock copy
//! and dirty bitmap. What remains here is the shared
//! validation, the deferred header/backing-path metadata plan,
//! and the overlay geometry.
//!
//! Refcount-width coverage in v1: only `refcount_bits == 16`
//! (qemu-img's default). Other widths return
//! [`RebaseError::UnsupportedFormat`].

use qcow2::{
    find_header_extension, QcowHeader, BACKING_FILE_OFFSET_OFFSET, BACKING_FILE_SIZE_OFFSET,
    EXT_BACKING_FORMAT, INCOMPAT_CORRUPT, INCOMPAT_DIRTY, INCOMPAT_EXTERNAL_DATA,
    QCOW2_HEADER_LENGTH_V3, V2_HEADER_EXTENSION_OFFSET,
};

use crate::{RebaseError, RebaseMode, RebasePatch, RebasePlan};

/// Maximum supported backing-file path length, matching
/// `CreateConfig::MAX_BACKING_FILE` (1024 bytes).
pub const MAX_BACKING_PATH_LEN: usize = 1024;

/// Bytes both modes rewrite in the fixed header: the
/// `backing_file_offset` u64 at [`BACKING_FILE_OFFSET_OFFSET`]
/// immediately followed by the `backing_file_size` u32. Every
/// use of this span — the minimum-overlay check, and the
/// header-rewrite scratch carve in each planner — reads it from
/// here so the three cannot drift apart.
const HEADER_REWRITE_SPAN: usize = 12;

const _: () = assert!(
    BACKING_FILE_SIZE_OFFSET - BACKING_FILE_OFFSET_OFFSET == 8
        && HEADER_REWRITE_SPAN == (BACKING_FILE_SIZE_OFFSET - BACKING_FILE_OFFSET_OFFSET) + 4,
    "header field layout assumption broken"
);

/// Widest backing-format record the planner will rewrite in
/// place: the extension's own length word plus the padded room
/// its name occupies. The widest driver name a rebase records is
/// `parallels`, 9 bytes padded to 16; every other is 3 to 5
/// bytes and pads to 8. So this is sized for the widest name, and
/// a record wider than it can never be rewritten anyway, because
/// no name pads to its width -- the width check refuses it first.
/// The bound is kept separately because the scratch carve has to
/// be a constant, and the fuzz target, which passes arbitrary
/// names, is what reaches it.
const BACKING_FORMAT_REWRITE_MAX: usize = 4 + 16;

/// Scratch either qcow2 planner carves: the header rewrite, the
/// path buffer and the backing-format record, in that order.
/// Exported so a caller sizing the scratch region can assert
/// against the planners' own sum rather than a copy of it, which
/// is what stops a new carve from silently outgrowing the region.
pub const QCOW2_PLAN_SCRATCH_REQUIRED: usize =
    HEADER_REWRITE_SPAN + MAX_BACKING_PATH_LEN + BACKING_FORMAT_REWRITE_MAX;

/// Round an extension's declared length up to the 8-byte
/// boundary the next extension starts on.
///
/// This is the number that has to be preserved by a rewrite.
/// The records form a chain walked by `8 + align8(len)` per
/// hop, so a rewrite that changes a record's *padded* width
/// moves every record after it -- the backing-format name can
/// grow from `raw` to `qcow2` in place because both pad to 8,
/// and cannot grow past 8 without relaying out the header.
fn align8(len: usize) -> usize {
    (len + 7) & !7
}

/// Options for [`plan_rebase_qcow2`].
///
/// Borrows are bound to the lifetime of the caller's staging
/// data. The planner does not retain anything outside
/// `scratch`; lifetimes on the output are bound to `scratch`,
/// not to the opts.
#[derive(Debug, Clone, Copy)]
pub struct Qcow2RebaseOpts<'a> {
    /// Rebase mode.
    pub mode: RebaseMode,
    /// Overlay's current header bytes (at least 105 bytes for
    /// v2 / 4 KiB for v3 with extensions). The planner re-
    /// parses the header internally to avoid trusting host-
    /// pre-probed fields.
    pub overlay_header: &'a [u8],
    /// Overlay's current file size in bytes (the EOF). Used
    /// to compute relocation targets for the path string and
    /// the Append patch offset.
    pub overlay_file_size: u64,
    /// Raw refcount-table bytes (an array of u64 BE entries
    /// pointing at refcount blocks). Retained for API
    /// stability; unconsumed since safe-mode allocation moved
    /// into `crates/qcow2-write`. Pass an empty slice.
    pub refcount_table: &'a [u8],
    /// Host byte offsets of each refcount block. Retained for
    /// API stability; unconsumed (see `refcount_table`). Pass
    /// an empty slice.
    pub refblock_host_offsets: &'a [u64],
    /// Concatenated refcount-block bytes. Retained for API
    /// stability; unconsumed (see `refcount_table`). Pass an
    /// empty slice.
    pub refcount_blocks: &'a [u8],
    /// Number of refcount blocks present in
    /// `refcount_blocks`. Retained for API stability;
    /// unconsumed (see `refcount_table`). Pass zero.
    pub refblock_count: u32,
    /// New backing file's virtual size in bytes. Used for
    /// compatibility checking.
    pub new_backing_virtual_size: u64,
    /// New backing path string. May be empty when paired
    /// with `detach`.
    pub new_backing_path: &'a [u8],
    /// Detach: `new_backing_path` should be empty and the
    /// rewrite zeros the backing-file pointer.
    pub detach: bool,
    /// The driver name to record for the new backing in the
    /// overlay's `EXT_BACKING_FORMAT` header extension, spelled
    /// as qemu spells it (`raw`, `qcow2`, `vpc`, `vdi`, ...).
    ///
    /// Empty means the caller has no format to state, and the
    /// extension is left exactly as it is: an overlay that
    /// records no backing format keeps recording none, which is
    /// the shape that makes a reader probe the backing file.
    /// Writing a name the caller only guessed at would be worse
    /// than recording nothing, because a reader trusts this
    /// field and refuses the overlay when it is wrong.
    pub new_backing_format_name: &'a [u8],
}

/// Output of [`plan_rebase_qcow2`].
///
/// `Unsafe` carries a complete patch list ready to apply.
/// `Safe` carries the overlay geometry the guest drives at
/// runtime plus a deferred-apply metadata plan to commit after
/// the comparison loop completes.
///
/// The size asymmetry between the two variants is suppressed
/// with `allow(large_enum_variant)` to keep the inline plan
/// storage.
#[allow(clippy::large_enum_variant)]
#[derive(Debug)]
pub enum Qcow2RebaseOutput<'a> {
    /// Unsafe-mode (`-u`) output.
    Unsafe { plan: RebasePlan<'a> },
    /// Safe-mode output.
    Safe {
        context: RebaseQcow2SafeContext,
        deferred_metadata: RebasePlan<'a>,
    },
}

/// Overlay geometry carried by the guest across safe-mode
/// rebase's per-cluster comparison loop.
///
/// This is plain geometry: the staged refcount-block copy and
/// the dirty bitmap the old in-crate allocator mutated live in
/// `qcow2_write::WriteState` and the guest's own staging
/// carve.
#[derive(Debug, Clone, Copy)]
pub struct RebaseQcow2SafeContext {
    /// Overlay cluster size in bytes (echoed from the parsed
    /// header).
    pub overlay_cluster_size: u32,
    /// Total guest clusters the comparison loop iterates over
    /// (`overlay.virtual_size / cluster_size`, rounded up).
    pub overlay_cluster_count: u64,
    /// Overlay L1 table offset in the overlay file.
    pub overlay_l1_table_offset: u64,
    /// Overlay L1 size in entries.
    pub overlay_l1_size: u32,
}

/// Plan a qcow2 rebase.
///
/// Validates compatibility, parses the overlay header, and
/// dispatches to unsafe-mode or safe-mode planning per
/// `opts.mode`.
pub fn plan_rebase_qcow2<'a>(
    opts: &Qcow2RebaseOpts<'_>,
    scratch: &'a mut [u8],
) -> Result<Qcow2RebaseOutput<'a>, RebaseError> {
    // Validation shared by both modes.
    let parsed = QcowHeader::parse(opts.overlay_header).ok_or(RebaseError::ParseFailed)?;
    if parsed.dirty || parsed.corrupt {
        return Err(RebaseError::OverlayCorrupt);
    }
    if parsed.has_external_data || (parsed.incompatible_features & INCOMPAT_EXTERNAL_DATA) != 0 {
        return Err(RebaseError::ExternalDataFile);
    }
    if (parsed.incompatible_features & (INCOMPAT_DIRTY | INCOMPAT_CORRUPT)) != 0 {
        return Err(RebaseError::OverlayCorrupt);
    }
    if parsed.crypt_method != 0 {
        return Err(RebaseError::LuksUnsupported);
    }

    // Both modes rewrite the header's backing-file pointer, so
    // an overlay too short to hold even the header it just
    // parsed has no room for that patch. `parsed.header_length`
    // is the honest floor — an image declaring a 112-byte header
    // in a 64-byte file is corrupt for a more fundamental reason
    // than the pointer rewrite not fitting — but it is
    // attacker-controlled, so the rewrite span is the floor that
    // actually has to hold.
    let min_overlay_size = (BACKING_FILE_OFFSET_OFFSET + HEADER_REWRITE_SPAN)
        .max(parsed.header_length as usize) as u64;
    if opts.overlay_file_size < min_overlay_size {
        return Err(RebaseError::OverlayCorrupt);
    }

    // Detach is encoded as an empty path; reject paths that
    // are present but oversized.
    let path_len = opts.new_backing_path.len();
    if opts.detach && path_len != 0 {
        return Err(RebaseError::HeaderMismatch);
    }
    if path_len > MAX_BACKING_PATH_LEN {
        return Err(RebaseError::BackingPathTooLong);
    }

    if opts.new_backing_virtual_size < opts.overlay_virtual_size_required(&parsed) {
        return Err(RebaseError::NewBackingIncompatible);
    }

    match opts.mode {
        RebaseMode::Unsafe => plan_qcow2_unsafe(opts, &parsed, scratch),
        RebaseMode::Safe => plan_qcow2_safe(opts, &parsed, scratch),
    }
}

impl Qcow2RebaseOpts<'_> {
    /// The overlay's effective virtual size (used for
    /// compatibility checking against the new backing). A
    /// detach drops the requirement to zero — the overlay
    /// becomes standalone and the new backing's size is
    /// irrelevant.
    fn overlay_virtual_size_required(&self, parsed: &QcowHeader) -> u64 {
        if self.detach {
            0
        } else {
            parsed.virtual_size
        }
    }
}

// ---------------------------------------------------------------------------
// Safe mode
// ---------------------------------------------------------------------------

fn plan_qcow2_safe<'a>(
    opts: &Qcow2RebaseOpts<'_>,
    parsed: &QcowHeader,
    scratch: &'a mut [u8],
) -> Result<Qcow2RebaseOutput<'a>, RebaseError> {
    // v1 supports refcount_bits == 16 only. Other widths are
    // a mechanical extension; track them in a follow-up.
    if parsed.refcount_bits != 16 {
        return Err(RebaseError::UnsupportedFormat);
    }

    let cluster_size = parsed.cluster_size;
    if cluster_size == 0 {
        return Err(RebaseError::OverlayCorrupt);
    }

    // Lay out scratch: header rewrite buffer, path buffer.
    // (The staged refcount-block copy and dirty bitmap the
    // old in-crate allocator carved here now live in the
    // guest's qcow2-write staging.)
    let header_rewrite_len = HEADER_REWRITE_SPAN;
    let path_buf_len = MAX_BACKING_PATH_LEN;
    if scratch.len() < QCOW2_PLAN_SCRATCH_REQUIRED {
        return Err(RebaseError::ScratchTooSmall);
    }

    let (header_rewrite_buf, rest) = scratch.split_at_mut(header_rewrite_len);
    let (path_buf, rest) = rest.split_at_mut(path_buf_len);
    let (ext_buf, _rest) = rest.split_at_mut(BACKING_FORMAT_REWRITE_MAX);

    // Populate the path buffer (left-padded with zero bytes
    // beyond `path_len`; the patch references only the first
    // `path_len` bytes).
    let path_len = opts.new_backing_path.len();
    path_buf[..path_len].copy_from_slice(opts.new_backing_path);

    // Build the deferred metadata plan. Order matches the
    // unsafe-mode plan because the guest applies metadata
    // patches in the same sequence: path bytes (so the
    // pointer rewrite never references stale path memory),
    // then the header field rewrite.
    let mut plan = RebasePlan::new(opts.overlay_file_size);

    let (new_backing_file_offset, new_backing_file_size) =
        compute_path_target(opts, parsed, path_len)?;

    // Path bytes patch (only if there is a path to write).
    if new_backing_file_size > 0 {
        let path_patch_bytes: &'a [u8] = &path_buf[..path_len];
        plan.push(RebasePatch::Write {
            byte_offset: new_backing_file_offset,
            bytes: path_patch_bytes,
        })?;
    }

    // Header field rewrite at offset 8: backing_file_offset
    // (u64 BE) followed by backing_file_size (u32 BE).
    header_rewrite_buf[0..8].copy_from_slice(&new_backing_file_offset.to_be_bytes());
    header_rewrite_buf[8..12].copy_from_slice(&new_backing_file_size.to_be_bytes());
    let header_patch_bytes: &'a [u8] = header_rewrite_buf;
    plan.push(RebasePatch::Write {
        byte_offset: BACKING_FILE_OFFSET_OFFSET as u64,
        bytes: header_patch_bytes,
    })?;

    // Last, so the recorded format is only ever updated for a
    // header whose pointer rewrite was already planned.
    push_backing_format_patch(
        opts,
        parsed,
        &mut plan,
        ext_buf,
        (new_backing_file_size > 0).then_some((new_backing_file_offset, new_backing_file_size)),
    )?;

    let context = RebaseQcow2SafeContext {
        overlay_cluster_size: cluster_size as u32,
        overlay_cluster_count: parsed.virtual_size.div_ceil(cluster_size),
        overlay_l1_table_offset: parsed.l1_table_offset,
        overlay_l1_size: parsed.l1_size,
    };

    Ok(Qcow2RebaseOutput::Safe {
        context,
        deferred_metadata: plan,
    })
}

/// End of the overlay's fixed header: the first byte a patch may
/// write without landing in a field the header rewrite owns.
///
/// For v3 that is the declared `header_length` (qemu 5.1+ writes
/// 112, not the 104 minimum, to cover `compression_type` and its
/// padding), floored at the minimum so a header under-declaring
/// its own length cannot lower the bar. For v2 it is the fixed
/// 72-byte end, where v2's extensions begin.
fn fixed_header_end(parsed: &QcowHeader) -> u64 {
    if parsed.version >= 3 {
        u64::from(parsed.header_length.max(QCOW2_HEADER_LENGTH_V3))
    } else {
        V2_HEADER_EXTENSION_OFFSET as u64
    }
}

/// Append the patch that records the new backing's format in the
/// overlay's `EXT_BACKING_FORMAT` header extension.
///
/// Without this the overlay keeps whatever format its *old*
/// backing had, which a reader then trusts: an overlay rebased
/// from a qcow2 backing onto a raw one went on claiming `qcow2`,
/// and `qemu-img info` refused to open it with "Image is not in
/// qcow2 format". The content was right and the overlay was
/// unusable.
///
/// The rewrite is in place, which is what makes it safe to do
/// here rather than in a header relayout: the record's padded
/// width is preserved, so the extension chain behind it does not
/// move. Every name a rebase can record pads to the same 8 bytes
/// except `parallels`, so the common cross-format rebase fits; a
/// record whose width would have to change is refused
/// rather than written at the wrong width, because a shifted
/// chain is a corrupt header.
///
/// The record is found with [`find_header_extension`] rather than
/// [`qcow2::parse_header_extensions`] because this function rewrites
/// it in place, so it needs the record's position and length word,
/// not its parsed contents. Both walks cover either version, and
/// qemu does write this record into v2 overlays (`-o compat=0.10
/// -F`), at offset 72.
///
/// The search only sees `opts.overlay_header`, which both callers
/// stage as the overlay's first sector. qemu writes this record
/// first in the chain, so it is always inside that window; a
/// record a third-party writer placed past it is not found, and
/// the overlay keeps it unchanged -- so the "records no format"
/// branch below means "none in the staged window", not "none".
///
/// `path_write` is the path-bytes write the caller has already
/// planned, if it planned one, so that a header pointing its
/// backing name into the extension area is refused rather than
/// having its path bytes overwritten by this patch.
fn push_backing_format_patch<'a>(
    opts: &Qcow2RebaseOpts<'_>,
    parsed: &QcowHeader,
    plan: &mut RebasePlan<'a>,
    ext_buf: &'a mut [u8],
    path_write: Option<(u64, u32)>,
) -> Result<(), RebaseError> {
    // A detached overlay has no backing to describe, and no
    // reader consults the field once the reference is gone.
    if opts.detach || opts.new_backing_format_name.is_empty() {
        return Ok(());
    }
    let record = find_header_extension(
        opts.overlay_header,
        parsed.header_length as usize,
        EXT_BACKING_FORMAT,
    );
    let Some((data_offset, data_len)) = record.filter(|&(_, len)| len > 0) else {
        // The overlay records no backing format. Adding a record
        // means relaying the extension chain out, which is the
        // same deferred work as long-path relocation; leaving it
        // absent is not a wrong answer, because a reader with no
        // recorded format probes the backing file instead.
        return Ok(());
    };

    let name = opts.new_backing_format_name;
    let padded = align8(data_len);
    if align8(name.len()) != padded || 4 + padded > BACKING_FORMAT_REWRITE_MAX {
        return Err(RebaseError::BackingFormatSlotWidth);
    }
    if ext_buf.len() < 4 + padded {
        return Err(RebaseError::ScratchTooSmall);
    }

    // The record is `(type u32, len u32, data[len], padding)`, so
    // the length word is the four bytes before the data and both
    // are rewritten together: a length that disagreed with the
    // bytes beside it would be read as a different name.
    let len_offset = data_offset
        .checked_sub(4)
        .ok_or(RebaseError::HeaderMismatch)? as u64;

    // `backing_format_offset` is walked out of the staged header
    // using lengths the image itself declares, and this turns it
    // into a write offset -- the shape of issue #485. The bound is
    // the one the format defines: extensions live after the fixed
    // header and inside the first cluster, so a declared chain
    // that walks past either is refused rather than aimed at an L1
    // table or a guest data cluster.
    let record_end = len_offset
        .checked_add(4 + padded as u64)
        .ok_or(RebaseError::Overflow)?;
    let slot_limit = parsed.cluster_size.min(opts.overlay_file_size);
    if len_offset < fixed_header_end(parsed) || record_end > slot_limit {
        return Err(RebaseError::HeaderMismatch);
    }

    // Both this record and the backing path are bounded to the same
    // window -- after the fixed header, inside the first cluster --
    // and `compute_path_target` deliberately does not walk the
    // extensions to narrow its end of it. In a header qemu wrote the
    // two never meet, because the name is laid down after the
    // extension chain. In a hand-made or corrupt one they can, and
    // then the plan holds two writes over the same bytes: this patch
    // is pushed last, so it would silently overwrite the path the
    // plan had just written. Refuse instead, which is what
    // `BackingFormatSlotWidth` already does for the other way
    // this record can be unwritable.
    if let Some((path_offset, path_len)) = path_write {
        let path_end = path_offset
            .checked_add(u64::from(path_len))
            .ok_or(RebaseError::Overflow)?;
        if len_offset < path_end && path_offset < record_end {
            return Err(RebaseError::HeaderMismatch);
        }
    }

    ext_buf[0..4].copy_from_slice(&(name.len() as u32).to_be_bytes());
    ext_buf[4..4 + name.len()].copy_from_slice(name);
    // Out to the padded width: a shorter name must not leave the
    // tail of the longer one it replaced inside the record.
    for byte in ext_buf[4 + name.len()..4 + padded].iter_mut() {
        *byte = 0;
    }
    let bytes: &'a [u8] = &ext_buf[..4 + padded];
    plan.push(RebasePatch::Write {
        byte_offset: len_offset,
        bytes,
    })?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Unsafe mode
// ---------------------------------------------------------------------------

fn plan_qcow2_unsafe<'a>(
    opts: &Qcow2RebaseOpts<'_>,
    parsed: &QcowHeader,
    scratch: &'a mut [u8],
) -> Result<Qcow2RebaseOutput<'a>, RebaseError> {
    let header_rewrite_len = HEADER_REWRITE_SPAN;
    let path_buf_len = MAX_BACKING_PATH_LEN;
    if scratch.len() < QCOW2_PLAN_SCRATCH_REQUIRED {
        return Err(RebaseError::ScratchTooSmall);
    }

    let (header_rewrite_buf, rest) = scratch.split_at_mut(header_rewrite_len);
    let (path_buf, rest) = rest.split_at_mut(path_buf_len);
    let (ext_buf, _rest) = rest.split_at_mut(BACKING_FORMAT_REWRITE_MAX);

    let path_len = opts.new_backing_path.len();
    path_buf[..path_len].copy_from_slice(opts.new_backing_path);

    let mut plan = RebasePlan::new(opts.overlay_file_size);
    let (new_backing_file_offset, new_backing_file_size) =
        compute_path_target(opts, parsed, path_len)?;

    if new_backing_file_size > 0 {
        let path_patch_bytes: &'a [u8] = &path_buf[..path_len];
        plan.push(RebasePatch::Write {
            byte_offset: new_backing_file_offset,
            bytes: path_patch_bytes,
        })?;
    }

    header_rewrite_buf[0..8].copy_from_slice(&new_backing_file_offset.to_be_bytes());
    header_rewrite_buf[8..12].copy_from_slice(&new_backing_file_size.to_be_bytes());
    let header_patch_bytes: &'a [u8] = header_rewrite_buf;
    plan.push(RebasePatch::Write {
        byte_offset: BACKING_FILE_OFFSET_OFFSET as u64,
        bytes: header_patch_bytes,
    })?;

    // Last, so the recorded format is only ever updated for a
    // header whose pointer rewrite was already planned.
    push_backing_format_patch(
        opts,
        parsed,
        &mut plan,
        ext_buf,
        (new_backing_file_size > 0).then_some((new_backing_file_offset, new_backing_file_size)),
    )?;

    Ok(Qcow2RebaseOutput::Unsafe { plan })
}

/// Decide where the new backing path lives in the overlay
/// and what `backing_file_size` the header should carry.
///
/// Returns `(new_backing_file_offset, new_backing_file_size)`.
///
/// v1 supports two cases: detach (zero pointer + zero size)
/// and in-place rewrite (the new path fits in the existing
/// slot and the existing slot is non-empty). The long-path
/// relocation case — where the new path exceeds the existing
/// `backing_file_size` and the planner allocates a fresh
/// cluster — is tracked as follow-up work because it needs
/// the allocator's refcount-block staging path wired
/// through to both modes. v1 rejects with
/// `BackingPathTooLong` for now.
///
/// The in-place case additionally requires the existing slot
/// to sit where the qcow2 format says a backing name lives:
/// inside the overlay's first cluster and clear of the fixed
/// header and its extensions. A header describing anything else
/// is rejected with `HeaderMismatch`. A detach is exempt — it
/// zeroes the pointer and writes nothing to the slot, so the
/// slot's coordinates never become a write offset.
fn compute_path_target(
    opts: &Qcow2RebaseOpts<'_>,
    parsed: &QcowHeader,
    path_len: usize,
) -> Result<(u64, u32), RebaseError> {
    if opts.detach {
        return Ok((0u64, 0u32));
    }
    if (path_len as u32) > parsed.backing_file_size {
        // Even a slightly-longer path needs relocation.
        return Err(RebaseError::BackingPathTooLong);
    }
    if parsed.backing_file_offset == 0 {
        // Original overlay had no backing reference; no
        // slot to write into. Adding one requires
        // relocation; deferred.
        return Err(RebaseError::BackingPathTooLong);
    }

    // `backing_file_offset` and `backing_file_size` are raw
    // header fields and `QcowHeader::parse` range-checks
    // neither, yet the in-place rewrite turns them straight into
    // a write offset. Left unchecked that is issue #485: a
    // fuzzed header claiming an offset past EOF made the planner
    // emit a Write patch outside the file.
    //
    // The bound is the one the format itself defines, not merely
    // "somewhere in the file". qemu's qcow2_do_open refuses
    // `backing_file_offset > cluster_size`, and again refuses a
    // name longer than `cluster_size - backing_file_offset`, so
    // the whole slot must live in the first cluster; that is also
    // the invariant `RebaseError::HeaderMismatch` already
    // documents. Accepting anything inside the file instead would
    // still let the header aim the path bytes at an L2 table or a
    // guest data cluster — the same class of bug as #485, just
    // relocated inside the file rather than past its end.
    //
    // The lower bound is the end of the fixed header, since the
    // plan's own second patch rewrites the pointer field and path
    // bytes landing in the header would corrupt the image. For v3
    // that is the declared `header_length` (qemu 5.1+ writes 112,
    // not the 104 minimum, to cover `compression_type` and its
    // padding), floored at the 104-byte minimum so a header
    // under-declaring its own length cannot lower the bar. It is
    // deliberately not raised past the extensions: parsing them
    // here would mean trusting a second set of unchecked lengths,
    // and both qemu and instar's create path lay the backing
    // string down after the extensions anyway.
    let header_end = fixed_header_end(parsed);
    // `cluster_size` is `1 << cluster_bits` with `cluster_bits`
    // validated to 9..=21 by `QcowHeader::parse`, so it is never
    // zero here. Clamping to the overlay's size as well keeps the
    // bound honest for an overlay smaller than one cluster.
    let slot_limit = parsed.cluster_size.min(opts.overlay_file_size);
    let slot_end = parsed
        .backing_file_offset
        .checked_add(u64::from(parsed.backing_file_size))
        .ok_or(RebaseError::HeaderMismatch)?;
    if parsed.backing_file_offset < header_end || slot_end > slot_limit {
        return Err(RebaseError::HeaderMismatch);
    }

    Ok((parsed.backing_file_offset, path_len as u32))
}

// ---------------------------------------------------------------------------
// Unit tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    /// Build a minimal v3 qcow2 header buffer for tests, with a
    /// declared `header_length` of 104. `cluster_bits = 16` (64
    /// KB clusters), `refcount_bits = 16`, `virtual_size`,
    /// `backing_file_offset`, `backing_file_size` configurable.
    fn make_header(
        virtual_size: u64,
        backing_file_offset: u64,
        backing_file_size: u32,
    ) -> [u8; 4096] {
        make_header_versioned(
            3,
            QCOW2_HEADER_LENGTH_V3,
            virtual_size,
            backing_file_offset,
            backing_file_size,
        )
    }

    /// As [`make_header`], but with the header version and the
    /// declared `header_length` under the test's control. v2
    /// headers end at `V2_HEADER_EXTENSION_OFFSET` and carry no
    /// `header_length` field; qemu 5.1+ writes 112 for v3.
    fn make_header_versioned(
        version: u32,
        header_length: u32,
        virtual_size: u64,
        backing_file_offset: u64,
        backing_file_size: u32,
    ) -> [u8; 4096] {
        let mut h = [0u8; 4096];
        // magic "QFI\xfb"
        h[0..4].copy_from_slice(&qcow2::QCOW2_MAGIC.to_be_bytes());
        h[4..8].copy_from_slice(&version.to_be_bytes());
        // backing_file_offset @ 8
        h[8..16].copy_from_slice(&backing_file_offset.to_be_bytes());
        // backing_file_size @ 16
        h[16..20].copy_from_slice(&backing_file_size.to_be_bytes());
        // cluster_bits @ 20 = 16
        h[20..24].copy_from_slice(&16u32.to_be_bytes());
        // virtual size @ 24
        h[24..32].copy_from_slice(&virtual_size.to_be_bytes());
        // l1_size @ 36 = 1
        h[36..40].copy_from_slice(&1u32.to_be_bytes());
        // l1_table_offset @ 40 = cluster 2
        h[40..48].copy_from_slice(&(2u64 * 65536).to_be_bytes());
        // refcount_table_offset @ 48 = cluster 1
        h[48..56].copy_from_slice(&65536u64.to_be_bytes());
        // refcount_table_clusters @ 56 = 1
        h[56..60].copy_from_slice(&1u32.to_be_bytes());
        // refcount_order @ 96 = 4 (i.e. 16-bit)
        h[96..100].copy_from_slice(&4u32.to_be_bytes());
        // header_length @ 100 (v3 only; parse ignores it for v2)
        h[100..104].copy_from_slice(&header_length.to_be_bytes());
        h
    }

    /// Plan an unsafe-mode rebase of an overlay described by
    /// `header`, with everything not under test held constant.
    /// Returns the planner's result so a test can assert on the
    /// error or reach into the emitted patches.
    fn plan_unsafe_with<'a>(
        header: &[u8],
        overlay_file_size: u64,
        path: &[u8],
        detach: bool,
        scratch: &'a mut [u8],
    ) -> Result<Qcow2RebaseOutput<'a>, RebaseError> {
        let opts = Qcow2RebaseOpts {
            mode: RebaseMode::Unsafe,
            overlay_header: header,
            overlay_file_size,
            refcount_table: &[],
            refblock_host_offsets: &[],
            refcount_blocks: &[],
            refblock_count: 0,
            new_backing_virtual_size: 1 << 20,
            new_backing_path: path,
            detach,
            new_backing_format_name: b"",
        };
        plan_rebase_qcow2(&opts, scratch)
    }

    /// The byte offset of the path-bytes patch in a plan, i.e.
    /// where the planner decided the new backing name goes.
    fn path_patch_offset(out: &Qcow2RebaseOutput<'_>) -> Option<u64> {
        let plan = match out {
            Qcow2RebaseOutput::Unsafe { plan } => plan,
            Qcow2RebaseOutput::Safe {
                deferred_metadata, ..
            } => deferred_metadata,
        };
        plan.patches().iter().find_map(|p| match p {
            RebasePatch::Write { byte_offset, .. }
                if *byte_offset != BACKING_FILE_OFFSET_OFFSET as u64 =>
            {
                Some(*byte_offset)
            }
            _ => None,
        })
    }

    #[test]
    fn rejects_external_data_file() {
        let mut h = make_header(1 << 20, 112, 16);
        // INCOMPAT_EXTERNAL_DATA at offset 72
        h[72..80].copy_from_slice(&INCOMPAT_EXTERNAL_DATA.to_be_bytes());

        let mut scratch = [0u8; 65536];
        let opts = Qcow2RebaseOpts {
            mode: RebaseMode::Safe,
            overlay_header: &h,
            overlay_file_size: 1 << 20,
            refcount_table: &[],
            refblock_host_offsets: &[],
            refcount_blocks: &[],
            refblock_count: 0,
            new_backing_virtual_size: 1 << 20,
            new_backing_path: b"/tmp/new.qcow2",
            detach: false,
            new_backing_format_name: b"",
        };
        let r = plan_rebase_qcow2(&opts, &mut scratch);
        assert_eq!(r.err(), Some(RebaseError::ExternalDataFile));
    }

    #[test]
    fn rejects_encrypted() {
        let mut h = make_header(1 << 20, 112, 16);
        // crypt_method @ 32 = 1 (AES)
        h[32..36].copy_from_slice(&1u32.to_be_bytes());
        let mut scratch = [0u8; 65536];
        let opts = Qcow2RebaseOpts {
            mode: RebaseMode::Safe,
            overlay_header: &h,
            overlay_file_size: 1 << 20,
            refcount_table: &[],
            refblock_host_offsets: &[],
            refcount_blocks: &[],
            refblock_count: 0,
            new_backing_virtual_size: 1 << 20,
            new_backing_path: b"/tmp/new.qcow2",
            detach: false,
            new_backing_format_name: b"",
        };
        let r = plan_rebase_qcow2(&opts, &mut scratch);
        assert_eq!(r.err(), Some(RebaseError::LuksUnsupported));
    }

    #[test]
    fn rejects_backing_smaller_than_overlay() {
        let h = make_header(2 << 20, 112, 16);
        let mut scratch = [0u8; 65536];
        let opts = Qcow2RebaseOpts {
            mode: RebaseMode::Safe,
            overlay_header: &h,
            overlay_file_size: 2 << 20,
            refcount_table: &[],
            refblock_host_offsets: &[],
            refcount_blocks: &[],
            refblock_count: 0,
            new_backing_virtual_size: 1 << 20, // smaller
            new_backing_path: b"/tmp/new.qcow2",
            detach: false,
            new_backing_format_name: b"",
        };
        let r = plan_rebase_qcow2(&opts, &mut scratch);
        assert_eq!(r.err(), Some(RebaseError::NewBackingIncompatible));
    }

    #[test]
    fn rejects_oversized_path() {
        let h = make_header(1 << 20, 112, 16);
        let mut scratch = [0u8; 65536];
        let too_long = [b'x'; MAX_BACKING_PATH_LEN + 1];
        let opts = Qcow2RebaseOpts {
            mode: RebaseMode::Safe,
            overlay_header: &h,
            overlay_file_size: 1 << 20,
            refcount_table: &[],
            refblock_host_offsets: &[],
            refcount_blocks: &[],
            refblock_count: 0,
            new_backing_virtual_size: 1 << 20,
            new_backing_path: &too_long,
            detach: false,
            new_backing_format_name: b"",
        };
        let r = plan_rebase_qcow2(&opts, &mut scratch);
        assert_eq!(r.err(), Some(RebaseError::BackingPathTooLong));
    }

    #[test]
    fn safe_mode_plan_emits_in_place_rewrite() {
        // Existing backing slot at offset 112, size 32
        // bytes. New path is 14 bytes; fits.
        let h = make_header(1 << 20, 112, 32);
        let mut scratch = [0u8; 65536 * 4];
        let one_block_of_refcounts = [0u8; 65536];
        let offsets = [65536u64];
        let opts = Qcow2RebaseOpts {
            mode: RebaseMode::Safe,
            overlay_header: &h,
            overlay_file_size: 1 << 20,
            refcount_table: &[],
            refblock_host_offsets: &offsets,
            refcount_blocks: &one_block_of_refcounts,
            refblock_count: 1,
            new_backing_virtual_size: 1 << 20,
            new_backing_path: b"/tmp/new.qcow2", // 14 bytes
            detach: false,
            new_backing_format_name: b"",
        };
        let out = plan_rebase_qcow2(&opts, &mut scratch).expect("plan succeeds");
        match out {
            Qcow2RebaseOutput::Safe {
                context,
                deferred_metadata,
            } => {
                assert_eq!(context.overlay_cluster_size, 65536);
                assert_eq!(context.overlay_cluster_count, (1 << 20) / 65536);
                let patches = deferred_metadata.patches();
                assert_eq!(patches.len(), 2);
                // First patch: path bytes at the old offset.
                match patches[0] {
                    RebasePatch::Write { byte_offset, bytes } => {
                        assert_eq!(byte_offset, 112);
                        assert_eq!(bytes, b"/tmp/new.qcow2");
                    }
                    _ => panic!("expected Write for path"),
                }
                // Second patch: header rewrite at offset 8.
                match patches[1] {
                    RebasePatch::Write { byte_offset, bytes } => {
                        assert_eq!(byte_offset, BACKING_FILE_OFFSET_OFFSET as u64);
                        assert_eq!(bytes.len(), 12);
                        let bo = u64::from_be_bytes(bytes[0..8].try_into().unwrap());
                        let bs = u32::from_be_bytes(bytes[8..12].try_into().unwrap());
                        assert_eq!(bo, 112);
                        assert_eq!(bs, 14);
                    }
                    _ => panic!("expected Write for header"),
                }
            }
            Qcow2RebaseOutput::Unsafe { .. } => panic!("expected Safe variant"),
        }
    }

    #[test]
    fn safe_mode_detach_writes_zero_pointer() {
        let h = make_header(1 << 20, 112, 32);
        let mut scratch = [0u8; 65536 * 4];
        let one_block_of_refcounts = [0u8; 65536];
        let offsets = [65536u64];
        let opts = Qcow2RebaseOpts {
            mode: RebaseMode::Safe,
            overlay_header: &h,
            overlay_file_size: 1 << 20,
            refcount_table: &[],
            refblock_host_offsets: &offsets,
            refcount_blocks: &one_block_of_refcounts,
            refblock_count: 1,
            new_backing_virtual_size: 0,
            new_backing_path: b"",
            detach: true,
            new_backing_format_name: b"",
        };
        let out = plan_rebase_qcow2(&opts, &mut scratch).expect("plan succeeds");
        match out {
            Qcow2RebaseOutput::Safe {
                deferred_metadata, ..
            } => {
                let patches = deferred_metadata.patches();
                assert_eq!(patches.len(), 1);
                match patches[0] {
                    RebasePatch::Write { byte_offset, bytes } => {
                        assert_eq!(byte_offset, BACKING_FILE_OFFSET_OFFSET as u64);
                        let bo = u64::from_be_bytes(bytes[0..8].try_into().unwrap());
                        let bs = u32::from_be_bytes(bytes[8..12].try_into().unwrap());
                        assert_eq!(bo, 0);
                        assert_eq!(bs, 0);
                    }
                    _ => panic!("expected Write for detach"),
                }
            }
            _ => panic!("expected Safe variant"),
        }
    }

    #[test]
    fn unsafe_mode_plan_emits_in_place_rewrite() {
        // Same scenario as the safe-mode test but with
        // mode=Unsafe. The result should be a plan with the
        // same two patches (path bytes, then header field
        // rewrite) and no context.
        let h = make_header(1 << 20, 112, 32);
        let mut scratch = [0u8; 65536 * 4];
        let opts = Qcow2RebaseOpts {
            mode: RebaseMode::Unsafe,
            overlay_header: &h,
            overlay_file_size: 1 << 20,
            refcount_table: &[],
            refblock_host_offsets: &[],
            refcount_blocks: &[],
            refblock_count: 0,
            new_backing_virtual_size: 1 << 20,
            new_backing_path: b"/tmp/new.qcow2",
            detach: false,
            new_backing_format_name: b"",
        };
        let out = plan_rebase_qcow2(&opts, &mut scratch).expect("plan succeeds");
        match out {
            Qcow2RebaseOutput::Unsafe { plan } => {
                let patches = plan.patches();
                assert_eq!(patches.len(), 2);
                match patches[0] {
                    RebasePatch::Write { byte_offset, bytes } => {
                        assert_eq!(byte_offset, 112);
                        assert_eq!(bytes, b"/tmp/new.qcow2");
                    }
                    _ => panic!("expected Write for path"),
                }
                match patches[1] {
                    RebasePatch::Write { byte_offset, bytes } => {
                        assert_eq!(byte_offset, BACKING_FILE_OFFSET_OFFSET as u64);
                        let bs = u32::from_be_bytes(bytes[8..12].try_into().unwrap());
                        assert_eq!(bs, 14);
                    }
                    _ => panic!("expected Write for header"),
                }
            }
            _ => panic!("expected Unsafe variant"),
        }
    }

    #[test]
    fn unsafe_mode_detach() {
        let h = make_header(1 << 20, 112, 32);
        let mut scratch = [0u8; 65536 * 4];
        let opts = Qcow2RebaseOpts {
            mode: RebaseMode::Unsafe,
            overlay_header: &h,
            overlay_file_size: 1 << 20,
            refcount_table: &[],
            refblock_host_offsets: &[],
            refcount_blocks: &[],
            refblock_count: 0,
            new_backing_virtual_size: 0,
            new_backing_path: b"",
            detach: true,
            new_backing_format_name: b"",
        };
        let out = plan_rebase_qcow2(&opts, &mut scratch).expect("plan succeeds");
        match out {
            Qcow2RebaseOutput::Unsafe { plan } => {
                let patches = plan.patches();
                assert_eq!(patches.len(), 1);
                match patches[0] {
                    RebasePatch::Write { byte_offset, bytes } => {
                        assert_eq!(byte_offset, BACKING_FILE_OFFSET_OFFSET as u64);
                        let bo = u64::from_be_bytes(bytes[0..8].try_into().unwrap());
                        let bs = u32::from_be_bytes(bytes[8..12].try_into().unwrap());
                        assert_eq!(bo, 0);
                        assert_eq!(bs, 0);
                    }
                    _ => panic!("expected Write for detach"),
                }
            }
            _ => panic!("expected Unsafe variant"),
        }
    }

    /// Regression for issue #485: a fuzzed overlay header
    /// whose `backing_file_offset` points far beyond EOF made
    /// the planner emit a Write patch outside the file.
    #[test]
    fn rejects_backing_slot_past_eof() {
        // Offset from the crash: 70267192421360547, with a
        // 256-byte declared slot and an 8 MiB overlay.
        let h = make_header(1 << 20, 70_267_192_421_360_547, 256);
        let mut scratch = [0u8; 65536 * 4];
        let path = [b'x'; 256];
        for mode in [RebaseMode::Unsafe, RebaseMode::Safe] {
            let opts = Qcow2RebaseOpts {
                mode,
                overlay_header: &h,
                overlay_file_size: 8 * 1024 * 1024,
                refcount_table: &[],
                refblock_host_offsets: &[],
                refcount_blocks: &[],
                refblock_count: 0,
                new_backing_virtual_size: 1 << 20,
                new_backing_path: &path,
                detach: false,
                new_backing_format_name: b"",
            };
            let r = plan_rebase_qcow2(&opts, &mut scratch);
            assert_eq!(r.err(), Some(RebaseError::HeaderMismatch));
        }
    }

    /// A slot that is comfortably inside the file but outside
    /// the first cluster still aims the path bytes at an L2
    /// table or a guest data cluster. Same class as #485, just
    /// relocated inside the file — and rejected for the same
    /// reason qemu rejects it at open time.
    #[test]
    fn rejects_backing_slot_outside_first_cluster() {
        let h = make_header(1 << 20, 1 << 20, 256);
        let mut scratch = [0u8; 65536 * 4];
        let path = [b'x'; 256];
        for mode in [RebaseMode::Unsafe, RebaseMode::Safe] {
            let opts = Qcow2RebaseOpts {
                mode,
                overlay_header: &h,
                overlay_file_size: 8 * 1024 * 1024,
                refcount_table: &[],
                refblock_host_offsets: &[],
                refcount_blocks: &[],
                refblock_count: 0,
                new_backing_virtual_size: 1 << 20,
                new_backing_path: &path,
                detach: false,
                new_backing_format_name: b"",
            };
            let r = plan_rebase_qcow2(&opts, &mut scratch);
            assert_eq!(r.err(), Some(RebaseError::HeaderMismatch));
        }
    }

    /// A slot whose end overflows u64 is a corrupt header, not
    /// an arithmetic surprise. Both modes share
    /// `compute_path_target`, so both must refuse.
    #[test]
    fn rejects_backing_slot_offset_overflow() {
        let h = make_header(1 << 20, u64::MAX - 4, 16);
        let mut scratch = [0u8; 65536 * 4];
        for mode in [RebaseMode::Unsafe, RebaseMode::Safe] {
            let opts = Qcow2RebaseOpts {
                mode,
                overlay_header: &h,
                overlay_file_size: 8 * 1024 * 1024,
                refcount_table: &[],
                refblock_host_offsets: &[],
                refcount_blocks: &[],
                refblock_count: 0,
                new_backing_virtual_size: 1 << 20,
                new_backing_path: b"/tmp/new.qcow2",
                detach: false,
                new_backing_format_name: b"",
            };
            let r = plan_rebase_qcow2(&opts, &mut scratch);
            assert_eq!(r.err(), Some(RebaseError::HeaderMismatch));
        }
    }

    /// A slot inside the fixed header would have the path
    /// bytes clobber the header — including the very fields
    /// the plan's second patch rewrites.
    #[test]
    fn rejects_backing_slot_inside_header() {
        let h = make_header(1 << 20, 8, 64);
        let mut scratch = [0u8; 65536 * 4];
        for mode in [RebaseMode::Unsafe, RebaseMode::Safe] {
            let opts = Qcow2RebaseOpts {
                mode,
                overlay_header: &h,
                overlay_file_size: 8 * 1024 * 1024,
                refcount_table: &[],
                refblock_host_offsets: &[],
                refcount_blocks: &[],
                refblock_count: 0,
                new_backing_virtual_size: 1 << 20,
                new_backing_path: b"/tmp/new.qcow2",
                detach: false,
                new_backing_format_name: b"",
            };
            let r = plan_rebase_qcow2(&opts, &mut scratch);
            assert_eq!(r.err(), Some(RebaseError::HeaderMismatch));
        }
    }

    /// qemu 5.1+ declares `header_length = 112` so the fixed
    /// header covers `compression_type` and its padding. A slot
    /// at 104 in such an image is inside the header, and writing
    /// the path there would clobber `compression_type`.
    #[test]
    fn rejects_backing_slot_in_declared_header_tail() {
        let mut scratch = [0u8; 65536 * 4];

        // header_length = 112: 104 is inside the header.
        let h = make_header_versioned(3, 112, 1 << 20, 104, 32);
        let r = plan_unsafe_with(&h, 1 << 20, b"/tmp/new.qcow2", false, &mut scratch);
        assert_eq!(r.err(), Some(RebaseError::HeaderMismatch));

        // 112 is the first byte past it, and is accepted.
        let h = make_header_versioned(3, 112, 1 << 20, 112, 32);
        let r = plan_unsafe_with(&h, 1 << 20, b"/tmp/new.qcow2", false, &mut scratch);
        assert_eq!(
            path_patch_offset(&r.expect("plan should succeed")),
            Some(112)
        );
    }

    /// A header under-declaring its own length must not be able
    /// to lower the bound below the 104-byte v3 minimum.
    #[test]
    fn under_declared_header_length_does_not_lower_bound() {
        let mut scratch = [0u8; 65536 * 4];
        let h = make_header_versioned(3, 72, 1 << 20, 80, 32);
        let r = plan_unsafe_with(&h, 1 << 20, b"/tmp/new.qcow2", false, &mut scratch);
        assert_eq!(r.err(), Some(RebaseError::HeaderMismatch));
    }

    /// The v2 arm of the bound: v2 headers end at
    /// `V2_HEADER_EXTENSION_OFFSET` (72) and declare no
    /// `header_length`, so 71 is inside the header and 72 is the
    /// first writable byte.
    #[test]
    fn v2_slot_bound_is_the_v2_header_end() {
        let mut scratch = [0u8; 65536 * 4];

        let h = make_header_versioned(2, 0, 1 << 20, 71, 32);
        let r = plan_unsafe_with(&h, 1 << 20, b"/tmp/new.qcow2", false, &mut scratch);
        assert_eq!(r.err(), Some(RebaseError::HeaderMismatch));

        let h = make_header_versioned(2, 0, 1 << 20, 72, 32);
        let r = plan_unsafe_with(&h, 1 << 20, b"/tmp/new.qcow2", false, &mut scratch);
        assert_eq!(
            path_patch_offset(&r.expect("plan should succeed")),
            Some(72)
        );
    }

    /// The accepting edges of the v3 bound: a slot starting
    /// exactly at `header_end`, and one ending exactly at the
    /// first-cluster boundary. Both are legal and must not be
    /// rejected by an off-by-one.
    #[test]
    fn accepts_slot_at_both_boundaries() {
        let mut scratch = [0u8; 65536 * 4];

        // Starts exactly at the declared header end.
        let h = make_header(1 << 20, QCOW2_HEADER_LENGTH_V3 as u64, 32);
        let r = plan_unsafe_with(&h, 1 << 20, b"/tmp/new.qcow2", false, &mut scratch);
        assert_eq!(
            path_patch_offset(&r.expect("plan should succeed")),
            Some(QCOW2_HEADER_LENGTH_V3 as u64)
        );

        // Ends exactly at the end of the first cluster.
        let h = make_header(1 << 20, 65536 - 32, 32);
        let r = plan_unsafe_with(&h, 1 << 20, b"/tmp/new.qcow2", false, &mut scratch);
        assert_eq!(
            path_patch_offset(&r.expect("plan should succeed")),
            Some(65536 - 32)
        );

        // One byte further out is not.
        let h = make_header(1 << 20, 65536 - 31, 32);
        let r = plan_unsafe_with(&h, 1 << 20, b"/tmp/new.qcow2", false, &mut scratch);
        assert_eq!(r.err(), Some(RebaseError::HeaderMismatch));
    }

    /// An overlay smaller than one cluster is bounded by the
    /// overlay, not by the nominal cluster size.
    #[test]
    fn slot_bound_clamps_to_a_sub_cluster_overlay() {
        let mut scratch = [0u8; 65536 * 4];
        let h = make_header(1 << 20, 4096 - 32, 32);

        let r = plan_unsafe_with(&h, 4096, b"/tmp/new.qcow2", false, &mut scratch);
        assert_eq!(
            path_patch_offset(&r.expect("plan should succeed")),
            Some(4064)
        );

        let r = plan_unsafe_with(&h, 4095, b"/tmp/new.qcow2", false, &mut scratch);
        assert_eq!(r.err(), Some(RebaseError::HeaderMismatch));
    }

    /// A detach is deliberately exempt: it zeroes the header
    /// pointer and writes nothing to the slot, so a corrupt
    /// slot never becomes a write offset. Pinning this so the
    /// exemption cannot be removed by accident — nor added to
    /// by accident, hence the assertion that no path patch is
    /// emitted.
    #[test]
    fn detach_is_exempt_from_the_slot_bound() {
        let h = make_header(1 << 20, 70_267_192_421_360_547, 256);
        let mut scratch = [0u8; 65536 * 4];
        let out = plan_unsafe_with(&h, 8 * 1024 * 1024, b"", true, &mut scratch)
            .expect("detach should plan despite the corrupt slot");
        assert_eq!(path_patch_offset(&out), None);
    }

    /// A v2 overlay's backing-format record is rewritten too. qemu
    /// writes one at offset 72 (`qemu-img create -o compat=0.10
    /// -F`), and the extension parser the planner used to consult
    /// reports nothing for a v2 header, so the record was left
    /// naming the old backing's format: an overlay rebased onto a
    /// raw backing went on claiming `qcow2`, which qemu-img refuses
    /// to open.
    #[test]
    fn v2_overlay_backing_format_record_is_rewritten() {
        let mut h = make_header_versioned(2, 0, 1 << 20, 96, 9);
        // The record, padded to 8, then EXT_END, then the name.
        h[72..76].copy_from_slice(&qcow2::EXT_BACKING_FORMAT.to_be_bytes());
        h[76..80].copy_from_slice(&5u32.to_be_bytes());
        h[80..88].copy_from_slice(b"qcow2\0\0\0");
        h[88..96].fill(0);
        h[96..105].copy_from_slice(b"old.qcow2");

        let opts = Qcow2RebaseOpts {
            mode: RebaseMode::Unsafe,
            overlay_header: &h[..512],
            overlay_file_size: 1 << 20,
            refcount_table: &[],
            refblock_host_offsets: &[],
            refcount_blocks: &[],
            refblock_count: 0,
            new_backing_virtual_size: 1 << 20,
            new_backing_path: b"new.raw",
            detach: false,
            new_backing_format_name: b"raw",
        };
        let mut scratch = [0xccu8; 4096];
        let out = plan_rebase_qcow2(&opts, &mut scratch).expect("plan");
        let Qcow2RebaseOutput::Unsafe { plan } = out else {
            panic!("expected Unsafe");
        };
        let record = plan.patches().iter().find_map(|p| match p {
            RebasePatch::Write {
                byte_offset: 76,
                bytes,
            } => Some(*bytes),
            _ => None,
        });
        assert_eq!(record, Some(&b"\0\0\0\x03raw\0\0\0\0\0"[..]));
    }

    /// An overlay shorter than the header it declares cannot
    /// hold the backing-pointer rewrite either.
    #[test]
    fn rejects_overlay_shorter_than_header_fields() {
        let h = make_header(1 << 20, 112, 32);
        let mut scratch = [0u8; 65536 * 4];
        let r = plan_unsafe_with(&h, 16, b"/tmp/new.qcow2", false, &mut scratch);
        assert_eq!(r.err(), Some(RebaseError::OverlayCorrupt));
    }

    #[test]
    fn unsafe_mode_rejects_long_path() {
        let h = make_header(1 << 20, 112, 4); // tiny slot
        let mut scratch = [0u8; 65536 * 4];
        let opts = Qcow2RebaseOpts {
            mode: RebaseMode::Unsafe,
            overlay_header: &h,
            overlay_file_size: 1 << 20,
            refcount_table: &[],
            refblock_host_offsets: &[],
            refcount_blocks: &[],
            refblock_count: 0,
            new_backing_virtual_size: 1 << 20,
            new_backing_path: b"/tmp/new.qcow2", // 14 bytes > 4
            detach: false,
            new_backing_format_name: b"",
        };
        let r = plan_rebase_qcow2(&opts, &mut scratch);
        assert_eq!(r.err(), Some(RebaseError::BackingPathTooLong));
    }
}
