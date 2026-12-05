//! Coverage-guided fuzzing for the `crates/rebase/` planners.
//!
//! Decodes a 48-byte structured header into a `(format_selector,
//! mode_selector, opts, synthetic existing-state slices)` tuple
//! and dispatches to one of the two `plan_rebase_*` functions
//! (`plan_rebase_qcow2`, `plan_rebase_vmdk`). On every successful
//! return, asserts plan-level invariants:
//!
//!   1. `RebasePlan::patches().len() <= MAX_REBASE_PATCHES` (16).
//!   2. Every patch's `byte_offset + len` doesn't overflow u64.
//!   3. Every `Write` patch's range lies within
//!      `plan.total_file_size`.
//!   4. `Append`s end at or below `plan.total_file_size`.
//!
//! Invariants 2-4 are also enforced by `RebasePlan::push`
//! itself since issue #485, so a planner cannot build a plan
//! that violates them. They are kept here as a backstop against
//! that enforcement being weakened, and because the harness
//! asserts them on plans it did not build.
//!   5. No two `Write` patches overlap.
//!
//! Invariant 3 is also the oracle for the vmdk descriptor slot's
//! own bounds check. The descriptor's offset and size are drawn
//! from the input rather than synthesised from
//! `overlay_file_size`, so the planner is routinely handed a slot
//! that starts or ends past EOF; the descriptor patch is written
//! at that offset, so a planner that stopped refusing the
//! out-of-file case would emit a `Write` past
//! `total_file_size` and fail invariant 3 on the next execution.
//! The offsets are as untrusted in production as they are here:
//! `run_vmdk_unsafe` takes them from the overlay's own vmdk
//! header.
//!
//! For safe-mode `RebaseQcow2SafeContext` (plain overlay
//! geometry; the staged refblock copy and dirty bitmap live in
//! `crates/qcow2-write`):
//!
//!   6. `overlay_cluster_size` is a parse-legal power of two
//!      (512 bytes ..= 2 MiB).
//!   7. `overlay_cluster_count * overlay_cluster_size` covers
//!      at least one byte per cluster (no zero-size clusters).
//!
//! For safe-mode `RebaseVmdkSafeContext`:
//!
//!   9. `gt_dirty.len() == (allocated_gt_count + 7) / 8`.
//!  10. `grain_tables.len() == allocated_gt_count *
//!      num_gtes_per_gt * 4`.
//!  11. `gt_host_sectors.len() == allocated_gt_count`.
//!
//! Invariant 11 is the oracle for the safe planner's own
//! length-mismatch refusal, and the reason the count and the
//! slice are drawn independently. Invariants 9 and 10 cannot
//! stand in for it: the planner derives both those lengths from
//! the count, so they agree with it whether or not the slice
//! does. A planner that stopped refusing a count larger than the
//! slice it was handed would return a context whose consumers
//! index `gt_host_sectors` by `allocated_gt_count`, which is a
//! read past its end.
//!
//! Errors (`RebaseError::*`) are silently ignored — libFuzzer's
//! only oracle is panic.

#![no_main]
use libfuzzer_sys::fuzz_target;

use std::cell::RefCell;

use rebase::{
    plan_rebase_qcow2, plan_rebase_vmdk, MAX_REBASE_PATCHES, Qcow2RebaseOpts,
    Qcow2RebaseOutput, RebaseMode, RebasePatch, RebasePlan, RebaseQcow2SafeContext,
    RebaseVmdkSafeContext, VmdkRebaseOpts, VmdkRebaseOutput,
};

/// Structured header width (LE throughout):
///
/// ```text
///   0:      format selector (bit 0), mode selector (bit 1)
///   1:      flags: bit 0 detach
///   2:      refblock_count
///   3:      allocated_gt_count
///   4:      cluster-size selector (3 bits)
///   5:      num_gtes_per_gt selector (2 bits)
///   6:      descriptor-size shape selector (bits 0-1),
///           refblock_host_offsets length (bits 2-7)
///   7:      descriptor-offset shape selector (bits 0-1),
///           allocated_gt_host_sectors length (bits 2-7)
///   8..16:  overlay_file_size
///  16..24:  new_backing_virtual_size
///  24..32:  overlay_virtual_size
///  32..40:  overlay_descriptor_offset
///  40..44:  overlay_descriptor_size
///  44..48:  new_parent_cid
/// ```
///
/// The last three fields are what issue #537 added. Before them the
/// descriptor's coordinates were synthesised — the offset as
/// `overlay_file_size - 64 KiB` and the size capped at exactly that
/// 64 KiB — so `descriptor_offset + descriptor_size` could never
/// exceed `overlay_file_size` and the slot's bounds check was
/// structurally unreachable. `new_parent_cid` moved here in the same
/// change: it shared bytes 4..8 with the descriptor size, which tied
/// a free-ranging size to the parent CID the fuzzer wants to vary
/// independently.
///
/// Widening the header shifts the pool, so every accumulated input
/// for this target decodes differently from the run that recorded
/// it. That costs the corpus's coverage, not its validity, and
/// issue #537 asks for it deliberately rather than as a rider on a
/// narrower fix.
const HEADER_BYTES: usize = 48;

/// Length of the synthesised ascending host-offset arrays. The
/// counts the planners are told range over a whole byte, so a
/// count above this is the shape where the planner is handed
/// fewer offsets than it was told to expect.
const SYNTHETIC_HOST_OFFSETS: usize = 16;

/// Scratch buffer size. Sized generously to cover both formats'
/// worst case in v1: qcow2 stages up to
/// `MAX_REBASE_PATCHES * cluster_size` for relocations plus the
/// safe-mode refcount-block staging (capped at ~32 KiB per block
/// times a handful of blocks); vmdk safe-mode stages GT bytes
/// for every allocated GT plus the dirty bitmap. 8 MiB is
/// well over the v1 ceiling and keeps the harness's allocator
/// quiet.
const SCRATCH_BYTES: usize = 8 * 1024 * 1024;

thread_local! {
    /// Reusable scratch buffer for `plan_rebase_*`. The shared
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
    let mode_sel = (data[0] >> 1) & 0b1;
    let mode = if mode_sel == 0 {
        RebaseMode::Unsafe
    } else {
        RebaseMode::Safe
    };
    let flags = data[1];
    let detach = (flags & 0b0000_0001) != 0;

    // A count and the slice that is supposed to match it are
    // drawn independently, so they can disagree. The vmdk safe
    // planner refuses a mismatch —
    // `allocated_gt_host_sectors.len() != allocated_gt_count` —
    // and nothing could reach that refusal while the slice was
    // cut to the count's own length.
    //
    // The counts range over a whole byte rather than a nibble, so
    // a count above `SYNTHETIC_HOST_OFFSETS` is reachable: the
    // planner is told it has more grain tables than the harness
    // hands it. `refblock_count` also reaches the vmdk arm's
    // `num_gd_entries`, so widening it widens the grain-directory
    // geometry; it reaches no qcow2 refusal, because
    // `plan_rebase_qcow2` reads neither `refblock_count` nor
    // `refblock_host_offsets`, `refcount_table` or
    // `refcount_blocks`. The refblock staging those four
    // described moved to `crates/qcow2-write` and the opts fields
    // stayed behind, which is why the qcow2 half of this harness
    // has no capacity refusal to reach.
    let refblock_count = data[2] as u32;
    let allocated_gt_count = data[3] as u32;
    let refblock_offsets_len = ((data[6] >> 2) as usize) % (SYNTHETIC_HOST_OFFSETS + 1);
    let gt_sectors_len = ((data[7] >> 2) as usize) % (SYNTHETIC_HOST_OFFSETS + 1);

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
    // = 256 TiB). The same pattern as `fuzz_resize_planners`.
    //
    // `overlay_file_size` keeps its 8 MiB floor, which is now the
    // only thing keeping ordinary descriptor geometry in play: the
    // slot's offset is drawn independently below, so without a
    // file large enough to hold one, almost every draw would land
    // past EOF and the fuzzer would spend its budget on the
    // refusal rather than on the planners behind it. The resize
    // harness floors `current_file_size` at 8 MiB for the
    // equivalent reason.
    const SIZE_MASK: u64 = (1 << 48) - 1;
    let overlay_file_size =
        (u64::from_le_bytes(data[8..16].try_into().unwrap()) & SIZE_MASK)
            .max(8 * 1024 * 1024);
    let new_backing_virtual_size =
        u64::from_le_bytes(data[16..24].try_into().unwrap()) & SIZE_MASK;
    let overlay_virtual_size =
        u64::from_le_bytes(data[24..32].try_into().unwrap()) & SIZE_MASK;

    // The vmdk descriptor slot's coordinates, from the input
    // rather than derived from `overlay_file_size`: the pair is a
    // write offset taken from the overlay's own header in
    // production, so an offset past EOF and a size that carries
    // the slot past EOF are both shapes the planner has to refuse
    // rather than index past.
    //
    // Offset and size are both drawn through a shape selector
    // rather than taken raw, because the bounds they have to reach
    // are decades apart and a uniform draw would effectively only
    // reach the largest.
    let raw_descriptor_offset = u64::from_le_bytes(data[32..40].try_into().unwrap());
    let overlay_descriptor_offset = match data[7] & 0b11 {
        // Inside the file: the ordinary case, and the only one
        // that reaches the planners behind the bounds check.
        0 | 1 => raw_descriptor_offset % overlay_file_size,
        // Within the size envelope, so usually past EOF.
        2 => raw_descriptor_offset & SIZE_MASK,
        // Free: the top of the u64 range, where the bounds check's
        // `checked_add` overflows rather than comparing.
        _ => raw_descriptor_offset,
    };

    // The same for the size. An unshaped u32 draw is under the
    // 8 MiB scratch for 0.2% of its range, so the descriptor
    // rewrite the planner exists for — the whole path behind
    // `ScratchTooSmall` — would become the rare case rather than
    // the common one.
    const DESCRIPTOR_SLOT_MAX: u32 = 64 * 1024;
    let raw_descriptor_size = u32::from_le_bytes(data[40..44].try_into().unwrap());
    let overlay_descriptor_size = match data[6] & 0b11 {
        // Ordinary geometry: a slot the scratch holds, so the
        // rewrite runs and the plan is asserted against.
        0 | 1 => raw_descriptor_size % (DESCRIPTOR_SLOT_MAX + 1),
        // Around the harness's scratch bound, which is where
        // `ScratchTooSmall` starts and stops firing.
        2 => raw_descriptor_size % (SCRATCH_BYTES as u32 + 1),
        // Free: a slot larger than any scratch, and — paired with
        // a high offset — the `checked_add` overflow arm of the
        // bounds check.
        _ => raw_descriptor_size,
    };

    let new_parent_cid = u32::from_le_bytes(data[44..48].try_into().unwrap());

    // ------------------------------------------------------------------
    // Carve the post-header pool into per-format slices.
    // ------------------------------------------------------------------
    let pool = &data[HEADER_BYTES..];

    // The carve wraps rather than running off the end. The
    // offsets below reach 61 KiB, so with a start past the pool
    // yielding an empty slice, every slice but the first was
    // empty for any input shorter than that — and libFuzzer
    // schedules by size and speed, so the long inputs that would
    // populate them are the ones it runs least. Between them
    // those two facts kept the vmdk safe planner's staged-length
    // refusals unreached even once the counts could express them
    // (issue #1008): the arm refuses on an empty grain directory
    // before it looks at a count at all.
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

    // Synthesised ascending sequences for the host-offset
    // arrays. The planner returns ScratchTooSmall or
    // HeaderMismatch if these don't line up with the staged
    // refcount blocks; either outcome is silently ignored.
    let small_refblock_host_offsets: [u64; SYNTHETIC_HOST_OFFSETS] = [
        0x1_0000, 0x2_0000, 0x3_0000, 0x4_0000,
        0x5_0000, 0x6_0000, 0x7_0000, 0x8_0000,
        0x9_0000, 0xa_0000, 0xb_0000, 0xc_0000,
        0xd_0000, 0xe_0000, 0xf_0000, 0x10_0000,
    ];
    let refblock_host_offsets = &small_refblock_host_offsets[..refblock_offsets_len];

    let small_gt_host_sectors: [u64; SYNTHETIC_HOST_OFFSETS] = [
        0x100, 0x200, 0x300, 0x400, 0x500, 0x600, 0x700, 0x800,
        0x900, 0xa00, 0xb00, 0xc00, 0xd00, 0xe00, 0xf00, 0x1000,
    ];
    let gt_host_sectors = &small_gt_host_sectors[..gt_sectors_len];

    // New-backing path string carved from the pool tail. The
    // planner rejects oversized paths with BackingPathTooLong.
    let new_backing_path: &[u8] = if detach {
        &[]
    } else {
        slice(60 * 1024, 256)
    };

    // Format name for the backing-format header extension,
    // carved from the pool tail as well. An empty name, or a
    // name whose padded width does not match the slot already
    // in the header, leaves the extension alone or returns
    // BackingFormatSlotWidth; both are ignored below.
    let new_backing_format_name: &[u8] = if detach {
        &[]
    } else {
        slice(61 * 1024, 24)
    };

    // ------------------------------------------------------------------
    // Dispatch on format_sel.
    // ------------------------------------------------------------------
    SCRATCH.with(|cell| {
        let mut scratch = cell.borrow_mut();

        match format_sel {
            0 => {
                // qcow2.
                let opts = Qcow2RebaseOpts {
                    mode,
                    overlay_header: slice(0, 4096),
                    overlay_file_size,
                    refcount_table: slice(4096, 4096),
                    refblock_host_offsets,
                    refcount_blocks: slice(8192, 32 * 1024),
                    refblock_count,
                    new_backing_virtual_size,
                    new_backing_path,
                    new_backing_format_name,
                    detach,
                };
                if let Ok(output) = plan_rebase_qcow2(&opts, &mut scratch) {
                    match output {
                        Qcow2RebaseOutput::Unsafe { plan } => {
                            assert_plan_invariants(&plan, "qcow2 unsafe");
                        }
                        Qcow2RebaseOutput::Safe {
                            context,
                            deferred_metadata,
                        } => {
                            assert_plan_invariants(
                                &deferred_metadata,
                                "qcow2 safe (deferred)",
                            );
                            assert_qcow2_safe_context(&context);
                        }
                    }
                }
            }
            _ => {
                // vmdk.
                let opts = VmdkRebaseOpts {
                    mode,
                    overlay_virtual_size,
                    overlay_descriptor: slice(0, 10 * 1024),
                    overlay_descriptor_size,
                    overlay_descriptor_offset,
                    new_backing_virtual_size,
                    new_backing_path,
                    new_parent_cid,
                    detach,
                    overlay_grain_size_sectors: (cluster_size / 512).max(1),
                    num_gtes_per_gt,
                    num_gd_entries: refblock_count.max(1),
                    gd_offset_sectors: 1,
                    overlay_file_size,
                    overlay_grain_directory: slice(11 * 1024, 4 * 1024),
                    overlay_grain_tables: slice(16 * 1024, 32 * 1024),
                    allocated_gt_host_sectors: gt_host_sectors,
                    allocated_gt_count,
                };
                if let Ok(output) = plan_rebase_vmdk(&opts, &mut scratch) {
                    match output {
                        VmdkRebaseOutput::Unsafe { plan } => {
                            assert_plan_invariants(&plan, "vmdk unsafe");
                        }
                        VmdkRebaseOutput::Safe {
                            context,
                            deferred_metadata,
                        } => {
                            assert_plan_invariants(
                                &deferred_metadata,
                                "vmdk safe (deferred)",
                            );
                            assert_vmdk_safe_context(&context);
                        }
                    }
                }
            }
        }
    });
});

/// Plan-level invariants. Panicking on violation triggers
/// libFuzzer to record the input as a crash.
fn assert_plan_invariants(plan: &RebasePlan<'_>, label: &str) {
    let patches = plan.patches();

    // Invariant 1: patch count bound.
    assert!(
        patches.len() <= MAX_REBASE_PATCHES,
        "{}: patch count {} > MAX_REBASE_PATCHES ({})",
        label,
        patches.len(),
        MAX_REBASE_PATCHES,
    );

    let total = plan.total_file_size;

    // Invariants 2-4: per-patch bounds.
    for (i, p) in patches.iter().enumerate() {
        let off = p.byte_offset();
        let len = p.len() as u64;
        let end = off.checked_add(len).unwrap_or_else(|| {
            panic!(
                "{}: patch {} offset {} + len {} overflows u64",
                label, i, off, len
            )
        });
        match p {
            RebasePatch::Write { .. } => {
                assert!(
                    end <= total,
                    "{}: Write patch {} ({}..{}) exceeds \
                     total_file_size ({})",
                    label, i, off, end, total,
                );
            }
            RebasePatch::Append { .. } => {
                assert!(
                    end <= total,
                    "{}: Append patch {} ({}..{}) exceeds \
                     total_file_size ({})",
                    label, i, off, end, total,
                );
            }
        }
    }

    // Invariant 5: no two Write patches overlap.
    let mut writes: Vec<(u64, u64)> = patches
        .iter()
        .filter_map(|p| match p {
            RebasePatch::Write { byte_offset, bytes } => {
                Some((*byte_offset, *byte_offset + bytes.len() as u64))
            }
            _ => None,
        })
        .collect();
    writes.sort_by_key(|(off, _)| *off);
    for w in writes.windows(2) {
        let (off_a, end_a) = w[0];
        let (off_b, end_b) = w[1];
        assert!(
            end_a <= off_b,
            "{}: overlapping Write patches: ({}..{}) and ({}..{})",
            label, off_a, end_a, off_b, end_b,
        );
    }
}

/// Safe-mode qcow2 context invariants (overlay geometry only).
fn assert_qcow2_safe_context(ctx: &RebaseQcow2SafeContext) {
    assert!(
        ctx.overlay_cluster_size.is_power_of_two()
            && (512..=2 * 1024 * 1024).contains(&ctx.overlay_cluster_size),
        "qcow2 safe: overlay_cluster_size {} is not a parse-legal \
         power of two",
        ctx.overlay_cluster_size,
    );
    // A parsed header's virtual size fits u64; the context's
    // cluster count must not overflow when re-expanded.
    assert!(
        ctx.overlay_cluster_count
            .checked_mul(ctx.overlay_cluster_size as u64)
            .is_some(),
        "qcow2 safe: overlay_cluster_count {} * cluster_size {} \
         overflows",
        ctx.overlay_cluster_count,
        ctx.overlay_cluster_size,
    );
}

/// Safe-mode vmdk context invariants.
fn assert_vmdk_safe_context(ctx: &RebaseVmdkSafeContext<'_>) {
    let expected_dirty_len = ((ctx.allocated_gt_count as usize) + 7) / 8;
    assert_eq!(
        ctx.gt_dirty.len(),
        expected_dirty_len,
        "vmdk safe: gt_dirty.len() {} != (allocated_gt_count {} + 7) / 8 = {}",
        ctx.gt_dirty.len(),
        ctx.allocated_gt_count,
        expected_dirty_len,
    );

    assert_eq!(
        ctx.gt_host_sectors.len(),
        ctx.allocated_gt_count as usize,
        "vmdk safe: gt_host_sectors.len() {} != allocated_gt_count {}; a \
         consumer indexing the offsets by the count reads past their end",
        ctx.gt_host_sectors.len(),
        ctx.allocated_gt_count,
    );

    let expected_tables_len =
        (ctx.allocated_gt_count as usize) * (ctx.num_gtes_per_gt as usize) * 4;
    assert_eq!(
        ctx.grain_tables.len(),
        expected_tables_len,
        "vmdk safe: grain_tables.len() {} != allocated_gt_count {} * \
         num_gtes_per_gt {} * 4 = {}",
        ctx.grain_tables.len(),
        ctx.allocated_gt_count,
        ctx.num_gtes_per_gt,
        expected_tables_len,
    );
}
