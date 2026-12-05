//! Coverage-guided fuzzing for the `crates/commit/` planners.
//!
//! Decodes a 32-byte structured header into a `(format_selector,
//! opts, synthetic existing-state slices)` tuple and dispatches
//! to one of the two `plan_commit_*` functions
//! (`plan_commit_qcow2`, `plan_commit_vmdk`). On every successful
//! return, asserts context invariants:
//!
//! For [`Qcow2CommitContext`] (overlay geometry only — the backing
//! refblock staging lives in `crates/qcow2-write`, whose planner
//! has its own fuzz/simulation surface):
//!
//!   1. `overlay_entries_per_refblock ==
//!      overlay_cluster_size * 8 / overlay_refcount_bits`.
//!   2. `overlay_cluster_count` covers the overlay's virtual
//!      size (`(count - 1) * cs < vsize <= count * cs`, for
//!      nonzero sizes).
//!
//! For [`VmdkCommitContext`]:
//!
//!   3. `backing_gt_dirty.len() ==
//!      (backing_allocated_gt_count + 7) / 8`.
//!   4. `backing_grain_tables.len() == backing_allocated_gt_count *
//!      backing_num_gtes_per_gt * 4`.
//!   5. `backing_gd_dirty.len() == 1`.
//!   6. `overlay_grain_size_sectors > 0` and
//!      `backing_grain_size_sectors > 0`.
//!   7. A planned commit's grain-table host-offset slices match
//!      the counts beside them, on both halves:
//!      `backing_gt_host_sectors.len() ==
//!      backing_allocated_gt_count` on the context, and the
//!      overlay equivalent on the opts the planner accepted.
//!
//! Invariant 7 is the oracle for the planner's own
//! length-mismatch refusals, and the reason each count and its
//! slice are drawn independently. Invariants 3 and 4 cannot stand
//! in for it: the planner derives both those lengths from the
//! count, so they agree with it whether or not the slice does. A
//! planner that stopped refusing a count larger than the slice it
//! was handed would plan against offsets its consumers index by
//! the count, which is a read past their end.
//!
//! Errors (`CommitError::*`) are silently ignored — libFuzzer's
//! only oracle is panic.

#![no_main]
use libfuzzer_sys::fuzz_target;

use std::cell::RefCell;

use commit::{
    plan_commit_qcow2, plan_commit_vmdk, Qcow2CommitContext, Qcow2CommitOpts,
    VmdkCommitContext, VmdkCommitOpts,
};

/// Structured header width (LE throughout):
///
/// ```text
///   0:      format selector (bit 0)
///   1:      backing_allocated_gt_count
///   2:      backing_refblock_count
///   3:      overlay_allocated_gt_count
///   4:      cluster-size selector (3 bits)
///   5:      num_gtes_per_gt selector (2 bits)
///   6:      overlay_allocated_gt_host_sectors length
///   7:      backing_allocated_gt_host_sectors length
///   8..16:  overlay_file_size
///  16..24:  backing_file_size
///  24..32:  virtual_size_word
/// ```
const HEADER_BYTES: usize = 32;

/// Length of the synthesised ascending host-offset array. The
/// counts the planner is told range over a whole byte, so a count
/// above this is the shape where the planner is handed fewer
/// offsets than it was told to expect.
const SYNTHETIC_HOST_OFFSETS: usize = 16;

/// Scratch buffer size for the vmdk planner (backing GD + GT
/// copies plus dirty maps; the qcow2 planner is pure geometry
/// and takes no scratch). 8 MiB is well over the v1 ceiling.
const SCRATCH_BYTES: usize = 8 * 1024 * 1024;

thread_local! {
    /// Reusable scratch buffer for `plan_commit_*`. The shared
    /// buffer is reset between invocations via `borrow_mut`.
    static SCRATCH: RefCell<Vec<u8>> = RefCell::new(vec![0u8; SCRATCH_BYTES]);
}

fuzz_target!(|data: &[u8]| {
    if data.len() < HEADER_BYTES {
        return;
    }

    // ------------------------------------------------------------------
    // Decode the structured header.
    // ------------------------------------------------------------------
    let format_sel = data[0] & 0b1;

    // A count and the slice that is supposed to match it are
    // drawn independently, so they can disagree. The vmdk planner
    // refuses either mismatch —
    // `overlay_allocated_gt_host_sectors.len() !=
    // overlay_allocated_gt_count` and the backing equivalent —
    // and nothing could reach either refusal while each slice was
    // cut to its own count's length.
    //
    // The counts range over a whole byte rather than a nibble, so
    // a count above `SYNTHETIC_HOST_OFFSETS` is reachable: the
    // planner is told it has more grain tables than the harness
    // hands it. `backing_allocated_gt_count` takes byte 1, which
    // was unused; it shared byte 3's two nibbles with
    // `overlay_allocated_gt_count` and cannot while both are a
    // whole byte wide.
    let backing_refblock_count = data[2] as u32;
    let overlay_allocated_gt_count = data[3] as u32;
    let backing_allocated_gt_count = data[1] as u32;
    let overlay_gt_sectors_len = (data[6] as usize) % (SYNTHETIC_HOST_OFFSETS + 1);
    let backing_gt_sectors_len = (data[7] as usize) % (SYNTHETIC_HOST_OFFSETS + 1);

    let cluster_size = match data[4] & 0b111 {
        0 => 512u32,
        1 => 1024,
        2 => 4096,
        3 => 16 * 1024,
        4 => 65536,
        5 => 128 * 1024,
        6 => 1024 * 1024,
        _ => 2 * 1024 * 1024,
    };
    let num_gtes_per_gt = match data[5] & 0b11 {
        0 => 128u32,
        1 => 256,
        2 => 512,
        _ => 1024,
    };

    // Clamp the u64 size fields to a realistic envelope (48 bits
    // = 256 TiB). `overlay_file_size` and `backing_file_size`
    // are floored at 8 MiB so the synthesised metadata offsets
    // land within a plausible file (mirroring the resize and
    // rebase harnesses).
    const SIZE_MASK: u64 = (1 << 48) - 1;
    let overlay_file_size =
        (u64::from_le_bytes(data[8..16].try_into().unwrap()) & SIZE_MASK)
            .max(8 * 1024 * 1024);
    let backing_file_size =
        (u64::from_le_bytes(data[16..24].try_into().unwrap()) & SIZE_MASK)
            .max(8 * 1024 * 1024);
    let virtual_size_word =
        u64::from_le_bytes(data[24..32].try_into().unwrap()) & SIZE_MASK;

    // ------------------------------------------------------------------
    // Carve the post-header pool into per-format slices.
    // ------------------------------------------------------------------
    let pool = &data[HEADER_BYTES..];

    // The carve wraps rather than running off the end. The
    // offsets below reach 96 KiB, so with a start past the pool
    // yielding an empty slice, every slice but the first was
    // empty for any input shorter than that — and libFuzzer
    // schedules by size and speed, so the long inputs that would
    // populate them are the ones it runs least. Between them
    // those two facts kept the planner's staged-length refusals
    // unreached even once the counts could express them (issue
    // #1008): an empty backing header fails to parse before any
    // count is looked at.
    //
    // Wrapping costs correlation between slices on a short input,
    // where two of them read the same bytes. That is a far smaller
    // loss than a slice no ordinary input ever fills, and it is
    // the same trade `fuzz_check_repair` makes by filling its
    // staged buffers cyclically from its pool.
    let slice = |start: usize, max_len: usize| -> &[u8] {
        if pool.is_empty() {
            &[]
        } else {
            let start = start % pool.len();
            let end = (start + max_len).min(pool.len());
            &pool[start..end]
        }
    };

    let small_gt_host_sectors: [u64; SYNTHETIC_HOST_OFFSETS] = [
        0x100, 0x200, 0x300, 0x400, 0x500, 0x600, 0x700, 0x800,
        0x900, 0xa00, 0xb00, 0xc00, 0xd00, 0xe00, 0xf00, 0x1000,
    ];
    let overlay_gt_host_sectors = &small_gt_host_sectors[..overlay_gt_sectors_len];
    let backing_gt_host_sectors = &small_gt_host_sectors[..backing_gt_sectors_len];

    // ------------------------------------------------------------------
    // Dispatch on format_sel.
    // ------------------------------------------------------------------
    SCRATCH.with(|cell| {
        let mut scratch = cell.borrow_mut();

        match format_sel {
            0 => {
                // qcow2.
                let opts = Qcow2CommitOpts {
                    overlay_header: slice(0, 4096),
                    overlay_file_size,
                    backing_header: slice(4096, 4096),
                    backing_file_size,
                };
                if let Ok(ctx) = plan_commit_qcow2(&opts) {
                    assert_qcow2_context(&ctx);
                }
            }
            _ => {
                // vmdk.
                let opts = VmdkCommitOpts {
                    overlay_header: slice(0, 512),
                    overlay_descriptor: slice(512, 10 * 1024),
                    overlay_grain_size_sectors: (cluster_size / 512).max(1),
                    overlay_num_gtes_per_gt: num_gtes_per_gt,
                    overlay_num_gd_entries:
                        backing_refblock_count.max(1),
                    overlay_gd_offset_sectors: 1,
                    overlay_grain_directory: slice(11 * 1024, 4 * 1024),
                    overlay_grain_tables: slice(16 * 1024, 32 * 1024),
                    overlay_allocated_gt_host_sectors: overlay_gt_host_sectors,
                    overlay_allocated_gt_count,
                    overlay_virtual_size: virtual_size_word,
                    overlay_file_size,
                    backing_header: slice(48 * 1024, 512),
                    backing_descriptor: slice(49 * 1024, 10 * 1024),
                    backing_grain_size_sectors: (cluster_size / 512).max(1),
                    backing_num_gtes_per_gt: num_gtes_per_gt,
                    backing_num_gd_entries:
                        backing_refblock_count.max(1),
                    backing_gd_offset_sectors: 1,
                    backing_grain_directory: slice(60 * 1024, 4 * 1024),
                    backing_grain_tables: slice(64 * 1024, 32 * 1024),
                    backing_allocated_gt_host_sectors: backing_gt_host_sectors,
                    backing_allocated_gt_count,
                    backing_virtual_size: virtual_size_word,
                    backing_file_size,
                };
                if let Ok(ctx) = plan_commit_vmdk(&opts, &mut scratch) {
                    // Invariant 7's overlay half. The context
                    // carries no overlay count or offset slice, so
                    // the only place the overlay refusal is
                    // observable is the opts the planner accepted.
                    assert_eq!(
                        opts.overlay_allocated_gt_host_sectors.len(),
                        opts.overlay_allocated_gt_count as usize,
                        "vmdk commit: planned a commit whose \
                         overlay_allocated_gt_host_sectors.len() {} does not \
                         match overlay_allocated_gt_count {}",
                        opts.overlay_allocated_gt_host_sectors.len(),
                        opts.overlay_allocated_gt_count,
                    );
                    assert_vmdk_context(&ctx);
                }
            }
        }
    });
});

/// qcow2 commit context invariants.
fn assert_qcow2_context(ctx: &Qcow2CommitContext) {
    if ctx.overlay_refcount_bits > 0 && ctx.overlay_cluster_size > 0 {
        let expected_epr = (ctx.overlay_cluster_size as u64) * 8
            / (ctx.overlay_refcount_bits as u64);
        assert_eq!(
            ctx.overlay_entries_per_refblock,
            expected_epr,
            "qcow2 commit: overlay_entries_per_refblock {} != \
             overlay_cluster_size {} * 8 / overlay_refcount_bits {} = {}",
            ctx.overlay_entries_per_refblock,
            ctx.overlay_cluster_size,
            ctx.overlay_refcount_bits,
            expected_epr,
        );
    }

    if ctx.overlay_cluster_size > 0 && ctx.overlay_cluster_count > 0 {
        let cs = ctx.overlay_cluster_size as u64;
        let covered = ctx.overlay_cluster_count * cs;
        let prev = (ctx.overlay_cluster_count - 1) * cs;
        assert!(
            prev < covered,
            "qcow2 commit: overlay_cluster_count {} overflows at \
             cluster size {}",
            ctx.overlay_cluster_count,
            cs,
        );
    }
}

/// vmdk commit context invariants.
fn assert_vmdk_context(ctx: &VmdkCommitContext<'_>) {
    assert_eq!(
        ctx.backing_gt_host_sectors.len(),
        ctx.backing_allocated_gt_count as usize,
        "vmdk commit: backing_gt_host_sectors.len() {} != \
         backing_allocated_gt_count {}; a consumer indexing the offsets \
         by the count reads past their end",
        ctx.backing_gt_host_sectors.len(),
        ctx.backing_allocated_gt_count,
    );

    let expected_dirty_len =
        ((ctx.backing_allocated_gt_count as usize) + 7) / 8;
    assert_eq!(
        ctx.backing_gt_dirty.len(),
        expected_dirty_len,
        "vmdk commit: backing_gt_dirty.len() {} != \
         (backing_allocated_gt_count {} + 7) / 8 = {}",
        ctx.backing_gt_dirty.len(),
        ctx.backing_allocated_gt_count,
        expected_dirty_len,
    );

    let expected_tables_len = (ctx.backing_allocated_gt_count as usize)
        * (ctx.backing_num_gtes_per_gt as usize)
        * 4;
    assert_eq!(
        ctx.backing_grain_tables.len(),
        expected_tables_len,
        "vmdk commit: backing_grain_tables.len() {} != \
         backing_allocated_gt_count {} * backing_num_gtes_per_gt {} * 4 = {}",
        ctx.backing_grain_tables.len(),
        ctx.backing_allocated_gt_count,
        ctx.backing_num_gtes_per_gt,
        expected_tables_len,
    );

    assert_eq!(
        ctx.backing_gd_dirty.len(),
        1,
        "vmdk commit: backing_gd_dirty.len() {} != 1 (single-byte flag)",
        ctx.backing_gd_dirty.len(),
    );

    assert!(
        ctx.overlay_grain_size_sectors > 0,
        "vmdk commit: overlay_grain_size_sectors must be > 0",
    );
    assert!(
        ctx.backing_grain_size_sectors > 0,
        "vmdk commit: backing_grain_size_sectors must be > 0",
    );
}
