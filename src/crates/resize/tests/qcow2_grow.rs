//! End-to-end integration tests for the qcow2 grow planner.
//!
//! Each test builds a starting qcow2 image bytes via
//! `crates/create`, populates a `Qcow2ResizeOpts` from the
//! parsed header, calls `plan_resize_qcow2`, applies the patch
//! list onto the starting bytes, then parses the result with
//! `qcow2::QcowHeader::parse` and asserts the expected
//! post-resize geometry.

use create::{plan_qcow2, MetadataPlan, Qcow2CreateOpts};
use qcow2::QcowHeader;
use resize::{
    compute_qcow2_grow_query, plan_resize_qcow2, Preallocation, Qcow2GrowAction,
    Qcow2ResizeGrowQuery, Qcow2ResizeOpts, ResizeAction, ResizeError, ResizePatch, ResizePlan,
    QCOW2_MAX_RESIZE_SCRATCH,
};
use shared::be_u64;

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// Materialise a `MetadataPlan` (from crates/create) into a
/// contiguous byte buffer sized to `minimum_file_size`.
fn materialise_create(plan: &MetadataPlan<'_>) -> Vec<u8> {
    let mut buf = vec![0u8; plan.minimum_file_size as usize];
    for w in plan.writes() {
        let start = w.byte_offset as usize;
        let end = start + w.bytes.len();
        buf[start..end].copy_from_slice(w.bytes);
    }
    buf
}

/// Apply a `ResizePlan` to an existing byte buffer. The buffer
/// is extended to `plan.total_file_size` if necessary; patches
/// are applied in order.
fn apply_resize(file: &mut Vec<u8>, plan: &ResizePlan<'_>) {
    if file.len() < plan.total_file_size as usize {
        file.resize(plan.total_file_size as usize, 0);
    }
    for patch in plan.patches() {
        match patch {
            ResizePatch::Write { byte_offset, bytes } => {
                let start = *byte_offset as usize;
                let end = start + bytes.len();
                if end > file.len() {
                    file.resize(end, 0);
                }
                file[start..end].copy_from_slice(bytes);
            }
            ResizePatch::Append { byte_offset, bytes } => {
                let start = *byte_offset as usize;
                let end = start + bytes.len();
                if end > file.len() {
                    file.resize(end, 0);
                }
                file[start..end].copy_from_slice(bytes);
            }
            ResizePatch::ZeroFill { byte_offset, len } => {
                let start = *byte_offset as usize;
                let end = start + *len as usize;
                if end > file.len() {
                    file.resize(end, 0);
                }
                file[start..end].fill(0);
            }
        }
    }
    if file.len() != plan.total_file_size as usize {
        file.resize(plan.total_file_size as usize, 0);
    }
}

/// Build a starting qcow2 image with the given virtual size and
/// cluster size; return the bytes plus the parsed header.
fn build_starting_image(virtual_size: u64, cluster_size: u32) -> (Vec<u8>, QcowHeader) {
    let opts = Qcow2CreateOpts {
        virtual_size,
        cluster_size,
        refcount_bits: 16,
        extended_l2: false,
        lazy_refcounts: false,
        compat_v3: true,
        backing: None,
        preallocation: qcow2::create::Preallocation::Off,
    };
    let mut scratch = vec![0u8; create::QCOW2_MAX_METADATA_SCRATCH];
    let plan = plan_qcow2(&opts, &mut scratch).expect("create plan");
    let bytes = materialise_create(&plan);
    let parsed = QcowHeader::parse(&bytes).expect("parse starting");
    (bytes, parsed)
}

/// Populate a `Qcow2ResizeOpts` from a starting image's bytes
/// and header.
fn opts_from_image<'a>(
    bytes: &'a [u8],
    header: &QcowHeader,
    new_virtual_size: u64,
    preallocation: Preallocation,
    allow_shrink: bool,
) -> Qcow2ResizeOpts<'a> {
    let cluster_size = header.cluster_size as u32;
    let l1_size_bytes = (header.l1_size as usize) * 8;
    let existing_l1_bytes =
        &bytes[header.l1_table_offset as usize..header.l1_table_offset as usize + l1_size_bytes];
    let rt_size_bytes = (header.refcount_table_clusters as usize) * (cluster_size as usize);
    let existing_refcount_table_bytes = &bytes[header.refcount_table_offset as usize
        ..header.refcount_table_offset as usize + rt_size_bytes];

    // Stage every existing refcount block (small count for our
    // test images; in production the guest stages selectively).
    let mut block_indices: Vec<u64> = Vec::new();
    let mut block_bytes: Vec<u8> = Vec::new();
    let mut i = 0;
    while i + 8 <= existing_refcount_table_bytes.len() {
        let entry = be_u64(existing_refcount_table_bytes, i);
        if entry != 0 {
            let idx = (i / 8) as u64;
            block_indices.push(idx);
            let off = entry as usize;
            block_bytes.extend_from_slice(&bytes[off..off + cluster_size as usize]);
        }
        i += 8;
    }
    // Leak the heap allocations into a static-ish lifetime by
    // using a Box::leak; that's fine for tests.
    let block_indices: &'static [u64] = Box::leak(block_indices.into_boxed_slice());
    let block_bytes: &'static [u8] = Box::leak(block_bytes.into_boxed_slice());

    Qcow2ResizeOpts {
        current_virtual_size: header.virtual_size,
        new_virtual_size,
        cluster_size,
        refcount_bits: header.refcount_bits as u8,
        extended_l2: header.extended_l2,
        preallocation,
        allow_shrink,
        existing_l1_bytes,
        existing_refcount_table_bytes,
        existing_refcount_block_bytes: block_bytes,
        existing_refcount_block_indices: block_indices,
        current_file_size: bytes.len() as u64,
        current_l1_entries: header.l1_size,
        current_l1_table_offset: header.l1_table_offset,
        current_refcount_table_offset: header.refcount_table_offset,
        current_refcount_table_clusters: header.refcount_table_clusters,
        current_incompatible_features: header.incompatible_features,
        current_autoclear_features: 0,
        current_crypt_method: 0,
        current_nb_snapshots: header.nb_snapshots,
        current_snapshots_offset: header.snapshots_offset,
        current_version: header.version,
        backing_file: None,
        backing_format: None,
        lazy_refcounts: header.lazy_refcounts,
        luks_header: None,
        existing_l2_bytes: &[],
        existing_l2_indices: &[],
    }
}

/// Helper that does the whole round-trip: build → opts → plan →
/// apply → re-parse.
fn round_trip(
    start_virtual_size: u64,
    new_virtual_size: u64,
    cluster_size: u32,
) -> (QcowHeader, ResizeAction, Vec<u8>) {
    let (mut bytes, header) = build_starting_image(start_virtual_size, cluster_size);
    let opts = opts_from_image(&bytes, &header, new_virtual_size, Preallocation::Off, false);
    let mut scratch = vec![0u8; QCOW2_MAX_RESIZE_SCRATCH];
    let plan = plan_resize_qcow2(&opts, &mut scratch).expect("resize plan");
    let action = plan.action;
    apply_resize(&mut bytes, &plan);
    let parsed = QcowHeader::parse(&bytes).expect("re-parse after resize");
    (parsed, action, bytes)
}

// ---------------------------------------------------------------------------
// Positive paths
// ---------------------------------------------------------------------------

#[test]
fn grow_header_only_when_l1_has_slack() {
    // Default cluster 64 KiB with default refcount bits 16. A
    // 1 MiB image's L1 already addresses 512 MiB (one L1 entry
    // covers cluster_size * entries_per_l2 = 64K * 8K = 512 MiB).
    // Growing to 64 MiB stays within that L1 entry.
    let (parsed, action, _) = round_trip(1 << 20, 64 << 20, 65536);
    assert_eq!(action, ResizeAction::Grow);
    assert_eq!(parsed.virtual_size, 64 << 20);
}

#[test]
fn grow_l1_extends_within_existing_refcount_table() {
    // Default cluster, grow from 1 GiB to 16 GiB. 1 GiB / 512 MiB
    // = 2 L1 entries; 16 GiB / 512 MiB = 32 L1 entries. L1 grows
    // from 16 bytes to 256 bytes (both still fit in one cluster).
    // The refcount table at default cluster covers many MiB of
    // file, so no new refcount blocks needed.
    let (parsed, action, _) = round_trip(1 << 30, 16 << 30, 65536);
    assert_eq!(action, ResizeAction::Grow);
    assert_eq!(parsed.virtual_size, 16 << 30);
    assert!(parsed.l1_size >= 32);
}

#[test]
fn grow_l1_and_refcount_table_extension() {
    // Small cluster + large grow forces the refcount-table
    // extension path. cluster_size=512 has tiny L2 coverage so
    // the L1 grows steeply; the file grows past one refcount-
    // block's coverage.
    let (parsed, action, _) = round_trip(1 << 25, 1 << 28, 512);
    assert_eq!(action, ResizeAction::Grow);
    assert_eq!(parsed.virtual_size, 1 << 28);
}

#[test]
fn grow_l1_spillover_into_new_refcount_block() {
    // Regression: differential fuzz iter 66 (seed 4165940029).
    //
    // 256 MiB at cluster_size=512: the fresh-build refcount layout
    // for the target (257 MiB) still only needs one refcount block,
    // so the old `decide_action` chose L1Grow. But L1Grow appends a
    // 129-cluster L1 region at EOF (cluster 131 onwards), which
    // crosses the existing block's 256-cluster coverage and demands
    // a second refcount block. The planner then asked for a refcount
    // block whose RT entry was zero, surfacing as HeaderMismatch.
    //
    // After the append-aware action decision, this scenario must
    // pick L1AndRefcountGrow and produce a valid resize plan.
    let (parsed, action, _) = round_trip(256 << 20, (256 << 20) + (1 << 20), 512);
    assert_eq!(action, ResizeAction::Grow);
    assert_eq!(parsed.virtual_size, (256 << 20) + (1 << 20));
}

#[test]
fn grow_l1_spillover_updates_existing_rt_in_place() {
    // Same shape as the regression above. The refcount table only
    // has 1 cluster (64 entries) which is plenty for the 2 RBs we
    // now need — so the table does not relocate, but its new entry
    // for the second RB must still be written. Verify by parsing
    // the resulting image and confirming RT entry [1] points to a
    // valid in-file refcount block.
    let (parsed, _action, bytes) = round_trip(256 << 20, (256 << 20) + (1 << 20), 512);
    assert_eq!(parsed.refcount_table_clusters, 1);
    let rt_off = parsed.refcount_table_offset as usize;
    let entry0 = be_u64(&bytes, rt_off);
    let entry1 = be_u64(&bytes, rt_off + 8);
    assert_ne!(entry0, 0, "RT entry 0 should still point at block 0");
    assert_ne!(entry1, 0, "RT entry 1 must point at the new block");
    assert!(
        (entry1 as usize) < bytes.len(),
        "RT entry 1 must point inside the file (off=0x{:x}, len={})",
        entry1,
        bytes.len()
    );
}

#[test]
fn grow_l1_spillover_refcounts_are_consistent() {
    // Verify the post-resize image's refcount blocks correctly
    // refcount every cluster the new L1 region occupies and clear
    // the refcount on the old L1 region. Mirrors `qemu-img check`.
    let (parsed, _action, bytes) = round_trip(256 << 20, (256 << 20) + (1 << 20), 512);
    let cluster_size = parsed.cluster_size;
    let rb_entries = cluster_size * 8 / parsed.refcount_bits as u64;
    let rt_off = parsed.refcount_table_offset as usize;
    let rt_bytes =
        &bytes[rt_off..rt_off + parsed.refcount_table_clusters as usize * cluster_size as usize];

    // Walk every cluster, look up its refcount, and check that
    // metadata clusters (header / L1 / RT / RBs) and L2 entries
    // referenced by L1 are all refcount>=1, while old-L1 clusters
    // we deliberately dropped are 0.
    let refcount_of = |cluster: u64| -> u64 {
        let block_idx = cluster / rb_entries;
        let local_idx = cluster % rb_entries;
        let rb_off = be_u64(rt_bytes, (block_idx * 8) as usize);
        if rb_off == 0 {
            return 0;
        }
        let entry_off = rb_off as usize + (local_idx as usize) * 2;
        u16::from_be_bytes([bytes[entry_off], bytes[entry_off + 1]]) as u64
    };

    let header_cluster = 0;
    assert!(refcount_of(header_cluster) >= 1, "header cluster");

    let new_l1_first = parsed.l1_table_offset / cluster_size;
    let new_l1_size_bytes = (parsed.l1_size as u64) * 8;
    let new_l1_clusters = new_l1_size_bytes.div_ceil(cluster_size);
    for c in new_l1_first..new_l1_first + new_l1_clusters {
        assert!(
            refcount_of(c) >= 1,
            "new L1 cluster {c} must be refcounted (got {})",
            refcount_of(c)
        );
    }

    let rt_cluster_first = parsed.refcount_table_offset / cluster_size;
    for c in rt_cluster_first..rt_cluster_first + parsed.refcount_table_clusters as u64 {
        assert!(refcount_of(c) >= 1, "RT cluster {c}");
    }

    // Old L1 region: clusters 1..=128 in this scenario. Iterate
    // until we hit the new L1's first cluster.
    for c in 1..new_l1_first {
        // Skip any cluster that's actually a referenced RB.
        let mut is_rb = false;
        for i in 0..parsed.refcount_table_clusters as u64 * (cluster_size / 8) {
            let rb_off = be_u64(rt_bytes, (i * 8) as usize);
            if rb_off != 0 && rb_off / cluster_size == c {
                is_rb = true;
                break;
            }
        }
        if is_rb {
            continue;
        }
        // Skip RT clusters.
        if c >= rt_cluster_first && c < rt_cluster_first + parsed.refcount_table_clusters as u64 {
            continue;
        }
        assert_eq!(
            refcount_of(c),
            0,
            "old-L1 cluster {c} must be decremented to 0 (got {})",
            refcount_of(c)
        );
    }
}

#[test]
fn noop_when_sizes_equal() {
    let (bytes, header) = build_starting_image(1 << 20, 65536);
    let opts = opts_from_image(&bytes, &header, 1 << 20, Preallocation::Off, false);
    let mut scratch = vec![0u8; QCOW2_MAX_RESIZE_SCRATCH];
    let plan = plan_resize_qcow2(&opts, &mut scratch).expect("plan");
    assert_eq!(plan.action, ResizeAction::NoOp);
    assert_eq!(plan.patches().len(), 0);
}

// ---------------------------------------------------------------------------
// Crash-safety ordering invariant
// ---------------------------------------------------------------------------

#[test]
fn patches_partition_prepare_header_cleanup() {
    // For L1Grow: prepare-phase patches come before the header
    // rewrite; cleanup-phase patches come after.
    let (bytes, header) = build_starting_image(1 << 25, 65536);
    let opts = opts_from_image(&bytes, &header, 1 << 32, Preallocation::Off, false);
    let mut scratch = vec![0u8; QCOW2_MAX_RESIZE_SCRATCH];
    let plan = plan_resize_qcow2(&opts, &mut scratch).expect("plan");

    let patches = plan.patches();
    // The header rewrite is a Write at offset 0. Find it.
    let header_idx = patches
        .iter()
        .position(|p| matches!(p, ResizePatch::Write { byte_offset: 0, .. }))
        .expect("header rewrite present");

    // Before the header rewrite: only Appends (new regions) and
    // Writes targeting non-zero offsets (existing refcount-block
    // patches). No second Write at offset 0.
    for p in &patches[..header_idx] {
        match p {
            ResizePatch::Append { .. } => {}
            ResizePatch::Write { byte_offset, .. } => {
                assert_ne!(*byte_offset, 0, "second header write in prepare phase");
            }
            ResizePatch::ZeroFill { .. } => {}
        }
    }
    // After the header rewrite: only Writes (refcount-decrement
    // cleanups). No further Appends or ZeroFills.
    for p in &patches[header_idx + 1..] {
        assert!(
            matches!(p, ResizePatch::Write { .. }),
            "cleanup patch is a Write, got {:?}",
            p
        );
    }
}

// ---------------------------------------------------------------------------
// Negative paths
// ---------------------------------------------------------------------------

#[test]
fn rejects_shrink_without_flag() {
    let (bytes, header) = build_starting_image(1 << 30, 65536);
    let opts = opts_from_image(&bytes, &header, 1 << 28, Preallocation::Off, false);
    let mut scratch = vec![0u8; QCOW2_MAX_RESIZE_SCRATCH];
    assert_eq!(
        plan_resize_qcow2(&opts, &mut scratch).unwrap_err(),
        ResizeError::ShrinkWithoutFlag
    );
}

#[test]
fn rejects_zero_new_virtual_size() {
    let (bytes, header) = build_starting_image(1 << 20, 65536);
    let opts = opts_from_image(&bytes, &header, 0, Preallocation::Off, false);
    let mut scratch = vec![0u8; QCOW2_MAX_RESIZE_SCRATCH];
    assert_eq!(
        plan_resize_qcow2(&opts, &mut scratch).unwrap_err(),
        ResizeError::InvalidNewVirtualSize
    );
}

#[test]
fn rejects_preallocation_metadata_pending_followup() {
    let (bytes, header) = build_starting_image(1 << 25, 65536);
    let opts = opts_from_image(&bytes, &header, 1 << 27, Preallocation::Metadata, false);
    let mut scratch = vec![0u8; QCOW2_MAX_RESIZE_SCRATCH];
    assert_eq!(
        plan_resize_qcow2(&opts, &mut scratch).unwrap_err(),
        ResizeError::PreallocationUnsupported
    );
}

#[test]
fn rejects_external_data_incompat_bit() {
    let (bytes, header) = build_starting_image(1 << 20, 65536);
    let mut opts = opts_from_image(&bytes, &header, 2 << 20, Preallocation::Off, false);
    opts.current_incompatible_features = qcow2::INCOMPAT_EXTERNAL_DATA;
    let mut scratch = vec![0u8; QCOW2_MAX_RESIZE_SCRATCH];
    assert_eq!(
        plan_resize_qcow2(&opts, &mut scratch).unwrap_err(),
        ResizeError::UnsupportedFormat
    );
}

#[test]
fn rejects_dirty_image() {
    let (bytes, header) = build_starting_image(1 << 20, 65536);
    let mut opts = opts_from_image(&bytes, &header, 2 << 20, Preallocation::Off, false);
    opts.current_incompatible_features = qcow2::INCOMPAT_DIRTY;
    let mut scratch = vec![0u8; QCOW2_MAX_RESIZE_SCRATCH];
    assert_eq!(
        plan_resize_qcow2(&opts, &mut scratch).unwrap_err(),
        ResizeError::RequiresCheckFirst
    );
}

#[test]
fn rejects_image_with_persistent_bitmaps() {
    // An otherwise-plannable grow, but the qcow2 bitmaps autoclear
    // bit is set. resize rebuilds the header cluster and would drop
    // the bitmaps extension, so plan_grow must refuse instead.
    let (bytes, header) = build_starting_image(1 << 20, 65536);
    let mut opts = opts_from_image(&bytes, &header, 2 << 20, Preallocation::Off, false);
    opts.current_autoclear_features = qcow2::bitmap::AUTOCLEAR_BITMAPS_BIT;
    let mut scratch = vec![0u8; QCOW2_MAX_RESIZE_SCRATCH];
    assert_eq!(
        plan_resize_qcow2(&opts, &mut scratch).unwrap_err(),
        ResizeError::BitmapsPresent
    );
}

#[test]
fn rejects_encryption_it_cannot_carry_on_grow_and_shrink() {
    // The rebuild writes crypt_method as 0 or 2 only, so legacy AES
    // (1) or an undefined value would come out unencrypted (#1043).
    // The gate runs before the grow / shrink dispatch, so both
    // directions are refused.
    let (bytes, header) = build_starting_image(4 << 20, 65536);
    for crypt_method in [1u32, 7] {
        for (new_size, allow_shrink) in [(8u64 << 20, false), (2u64 << 20, true)] {
            let mut opts =
                opts_from_image(&bytes, &header, new_size, Preallocation::Off, allow_shrink);
            opts.current_crypt_method = crypt_method;
            let mut scratch = vec![0u8; QCOW2_MAX_RESIZE_SCRATCH];
            assert_eq!(
                plan_resize_qcow2(&opts, &mut scratch).unwrap_err(),
                ResizeError::EncryptedUnsupported,
                "crypt_method {crypt_method}, resize to {new_size}"
            );
        }
    }
}

#[test]
fn rejects_a_luks_pointer_that_disagrees_with_crypt_method() {
    // A LUKS image without its pointer would be rebuilt unencrypted,
    // and a pointer on an unencrypted image would be rebuilt as LUKS.
    let (bytes, header) = build_starting_image(4 << 20, 65536);
    for (crypt_method, luks_header) in [(2u32, None), (0u32, Some((0x4_0000u64, 0x20_0000u64)))] {
        let mut opts = opts_from_image(&bytes, &header, 8 << 20, Preallocation::Off, false);
        opts.current_crypt_method = crypt_method;
        opts.luks_header = luks_header;
        let mut scratch = vec![0u8; QCOW2_MAX_RESIZE_SCRATCH];
        assert_eq!(
            plan_resize_qcow2(&opts, &mut scratch).unwrap_err(),
            ResizeError::ParseFailed,
            "crypt_method {crypt_method}, luks_header {luks_header:?}"
        );
    }
}

/// Put a snapshot table in an image's header: `nb_snapshots` at
/// offset 60 and `snapshots_offset` at 64, the two fixed fields that
/// address it. The table itself is not built — the planner never
/// reads it, and what is under test is whether the rebuild carries
/// the pointer to it.
fn with_snapshot_table(bytes: &mut [u8], count: u32, offset: u64) {
    bytes[60..64].copy_from_slice(&count.to_be_bytes());
    bytes[64..72].copy_from_slice(&offset.to_be_bytes());
}

#[test]
fn grow_header_only_carries_the_snapshot_table() {
    // #1011: the HeaderOnly path rebuilds the header cluster through
    // qcow2::create::build_header, which zero-fills first. Without
    // the two fields being carried, the rebuilt header says the image
    // has no snapshots and the table is orphaned: its clusters stay
    // allocated and refcounted with nothing pointing at them, so
    // every snapshot disappears and qemu-img check reports the
    // clusters as leaked.
    let (mut bytes, _) = build_starting_image(1 << 20, 65536);
    with_snapshot_table(&mut bytes, 3, 0x9_0000);
    let header = QcowHeader::parse(&bytes).expect("parse starting");
    assert_eq!(header.nb_snapshots, 3);

    let opts = opts_from_image(&bytes, &header, 64 << 20, Preallocation::Off, false);
    let mut scratch = vec![0u8; QCOW2_MAX_RESIZE_SCRATCH];
    let plan = plan_resize_qcow2(&opts, &mut scratch).expect("resize plan");
    let mut file = bytes.clone();
    apply_resize(&mut file, &plan);

    let parsed = QcowHeader::parse(&file).expect("re-parse after resize");
    assert_eq!(parsed.virtual_size, 64 << 20);
    assert_eq!(parsed.nb_snapshots, 3);
    assert_eq!(parsed.snapshots_offset, 0x9_0000);
}

#[test]
fn grow_l1_carries_the_snapshot_table() {
    // The L1-grow path builds its header from a different layout and
    // a different call site, so it needs its own proof.
    let (mut bytes, _) = build_starting_image(1 << 30, 65536);
    with_snapshot_table(&mut bytes, 1, 0x7_0000);
    let header = QcowHeader::parse(&bytes).expect("parse starting");

    let opts = opts_from_image(&bytes, &header, 16 << 30, Preallocation::Off, false);
    let mut scratch = vec![0u8; QCOW2_MAX_RESIZE_SCRATCH];
    let plan = plan_resize_qcow2(&opts, &mut scratch).expect("resize plan");
    let mut file = bytes.clone();
    apply_resize(&mut file, &plan);

    let parsed = QcowHeader::parse(&file).expect("re-parse after resize");
    assert_eq!(parsed.virtual_size, 16 << 30);
    assert!(parsed.l1_size >= 32, "the L1-grow path really ran");
    assert_eq!(parsed.nb_snapshots, 1);
    assert_eq!(parsed.snapshots_offset, 0x7_0000);
}

#[test]
fn grow_carries_the_source_qcow2_version() {
    // #1034: the rebuild wrote v3 unconditionally. The planner reads
    // the version from its opts rather than from the image bytes, so
    // the carriage is provable here: ask for a v2 rebuild and the
    // rebuilt header must parse as v2, with its extension chain and
    // its backing reference where a v2 header keeps them.
    let (bytes, header) = build_starting_image(1 << 20, 65536);
    let mut opts = opts_from_image(&bytes, &header, 64 << 20, Preallocation::Off, false);
    opts.current_version = 2;
    let mut scratch = vec![0u8; QCOW2_MAX_RESIZE_SCRATCH];
    let plan = plan_resize_qcow2(&opts, &mut scratch).expect("resize plan");
    let mut file = bytes.clone();
    apply_resize(&mut file, &plan);

    let parsed = QcowHeader::parse(&file).expect("re-parse after resize");
    assert_eq!(parsed.version, 2);
    assert_eq!(parsed.virtual_size, 64 << 20);
    // A v3 rebuild of the same image stays v3.
    let opts3 = opts_from_image(&bytes, &header, 64 << 20, Preallocation::Off, false);
    let mut scratch3 = vec![0u8; QCOW2_MAX_RESIZE_SCRATCH];
    let plan3 = plan_resize_qcow2(&opts3, &mut scratch3).expect("resize plan");
    let mut file3 = bytes.clone();
    apply_resize(&mut file3, &plan3);
    assert_eq!(QcowHeader::parse(&file3).expect("re-parse").version, 3);
}

#[test]
fn a_snapshotless_grow_still_writes_zeroes_there() {
    // The carriage must not invent a table for an image that has
    // none: a fresh image's two fields are zero and stay zero.
    let (parsed, _, _) = round_trip(1 << 20, 64 << 20, 65536);
    assert_eq!(parsed.nb_snapshots, 0);
    assert_eq!(parsed.snapshots_offset, 0);
}

// ---------------------------------------------------------------------------
// Unaligned file sizes (issue #373)
// ---------------------------------------------------------------------------

/// Give an image qemu-img's on-disk size property: qemu truncates a
/// fresh image at the exact end of its trailing L1 table, so the file
/// size is usually NOT a multiple of `cluster_size` (e.g. 196616
/// bytes for `qemu-img create -o cluster_size=65536 f.qcow2 1M`).
/// instar-created fixtures order their regions differently (the L1 is
/// not the trailing region), so rather than truncating real metadata
/// this helper appends a short zero tail past the last full cluster —
/// the same "EOF mid-cluster, no metadata beyond it" shape. The
/// end-to-end qemu-created-image coverage lives in
/// tests/test_resize.py (TestResizeQemuCreatedImages).
fn with_unaligned_tail(mut bytes: Vec<u8>, cluster_size: u32) -> Vec<u8> {
    assert_eq!(bytes.len() % cluster_size as usize, 0);
    bytes.extend_from_slice(&[0u8; 8]);
    bytes
}

#[test]
fn grow_header_only_on_unaligned_file_keeps_file_size() {
    // Issue #373: growing 1M -> 64M at the default 64K cluster is
    // HeaderOnly (the single L1 entry covers 512 MiB) and must
    // succeed on a cluster-unaligned file — the pre-fix planner
    // refused every unaligned file with HeaderMismatch — without
    // extending it: nothing is appended.
    let (bytes, header) = build_starting_image(1 << 20, 65536);
    let bytes = with_unaligned_tail(bytes, 65536);
    let mut file = bytes.clone();
    let opts = opts_from_image(&bytes, &header, 64 << 20, Preallocation::Off, false);
    let mut scratch = vec![0u8; QCOW2_MAX_RESIZE_SCRATCH];
    let plan = plan_resize_qcow2(&opts, &mut scratch).expect("unaligned HeaderOnly grow");
    assert_eq!(plan.action, ResizeAction::Grow);
    assert_eq!(
        plan.total_file_size,
        bytes.len() as u64,
        "HeaderOnly must not extend the file"
    );
    apply_resize(&mut file, &plan);
    let parsed = QcowHeader::parse(&file).expect("re-parse");
    assert_eq!(parsed.virtual_size, 64 << 20);
}

#[test]
fn grow_l1_on_unaligned_file_appends_at_cluster_boundary() {
    // Issue #373's failing cs=512 leg (1M -> 64M): the L1 append on
    // an unaligned file must land on the next cluster boundary — not
    // at the unaligned EOF, and not refuse with HeaderMismatch.
    let (bytes, header) = build_starting_image(1 << 20, 512);
    let bytes = with_unaligned_tail(bytes, 512);
    let unaligned_len = bytes.len() as u64;
    let mut file = bytes.clone();
    let opts = opts_from_image(&bytes, &header, 64 << 20, Preallocation::Off, false);
    let mut scratch = vec![0u8; QCOW2_MAX_RESIZE_SCRATCH];
    let plan = plan_resize_qcow2(&opts, &mut scratch).expect("unaligned L1 grow");
    assert_eq!(plan.action, ResizeAction::Grow);
    assert_eq!(
        plan.total_file_size % 512,
        0,
        "post-grow file must be cluster-aligned"
    );
    apply_resize(&mut file, &plan);
    let parsed = QcowHeader::parse(&file).expect("re-parse");
    assert_eq!(parsed.virtual_size, 64 << 20);
    assert_eq!(
        parsed.l1_table_offset % 512,
        0,
        "appended L1 must start on a cluster boundary"
    );
    assert!(
        parsed.l1_table_offset >= unaligned_len,
        "appended L1 must not overlap the pre-resize file"
    );
}

#[test]
fn grow_matrix_on_unaligned_files_matches_issue_373() {
    // The issue's grow matrix, on unaligned-EOF fixtures: every leg
    // must plan successfully and re-parse with the target virtual
    // size and cluster-aligned metadata offsets.
    let cases: [(u64, u64, u32); 9] = [
        (4 << 20, 8 << 20, 512),
        (1 << 20, 64 << 20, 512),
        (4 << 20, 8 << 20, 4096),
        (1 << 20, 64 << 20, 4096),
        (64 << 20, 256 << 20, 4096),
        (4 << 20, 8 << 20, 65536),
        (1 << 20, 64 << 20, 65536),
        (64 << 20, 256 << 20, 65536),
        (4 << 20, 8 << 20, 1048576),
    ];
    for &(start, target, cs) in &cases {
        let (bytes, header) = build_starting_image(start, cs);
        let bytes = with_unaligned_tail(bytes, cs);
        let mut file = bytes.clone();
        let opts = opts_from_image(&bytes, &header, target, Preallocation::Off, false);
        let mut scratch = vec![0u8; QCOW2_MAX_RESIZE_SCRATCH];
        let plan = plan_resize_qcow2(&opts, &mut scratch)
            .unwrap_or_else(|e| panic!("{}->{} cs={}: {:?}", start, target, cs, e));
        apply_resize(&mut file, &plan);
        let parsed = QcowHeader::parse(&file).expect("re-parse");
        assert_eq!(parsed.virtual_size, target, "cs={}", cs);
        assert_eq!(parsed.l1_table_offset % cs as u64, 0, "cs={}", cs);
        assert_eq!(parsed.refcount_table_offset % cs as u64, 0, "cs={}", cs);
    }
}

// ---------------------------------------------------------------------------
// The backing reference the rebuild carries
// ---------------------------------------------------------------------------

#[test]
fn a_backing_reference_survives_the_header_rebuild() {
    // The planner rebuilds the whole header cluster, so what it is
    // not handed is what the resized image loses. A resize used to be
    // refused on the host for exactly this reason: the guest passed
    // `backing_file: None` and the overlay would have come out with
    // `backing_file_offset = 0`, orphaning its parent (#1009).
    let (mut bytes, header) = build_starting_image(4 << 20, 65536);
    let mut opts = opts_from_image(&bytes, &header, 8 << 20, Preallocation::Off, false);
    opts.backing_file = Some(b"parent.qcow2");
    opts.backing_format = Some(b"qcow2");

    let mut scratch = vec![0u8; QCOW2_MAX_RESIZE_SCRATCH];
    let plan = plan_resize_qcow2(&opts, &mut scratch).expect("resize plan");
    apply_resize(&mut bytes, &plan);

    let parsed = QcowHeader::parse(&bytes).expect("re-parse after resize");
    assert_eq!(parsed.virtual_size, 8 << 20);
    assert_eq!(parsed.backing_file_size as usize, b"parent.qcow2".len());
    assert_ne!(parsed.backing_file_offset, 0);
    let path_start = parsed.backing_file_offset as usize;
    let path_end = path_start + parsed.backing_file_size as usize;
    assert_eq!(&bytes[path_start..path_end], b"parent.qcow2");
}

#[test]
fn a_backing_reference_too_long_for_the_cluster_is_refused() {
    // The path and the extensions share the header cluster, so a
    // 512-byte cluster cannot hold a 400-byte path. `build_header`
    // refuses rather than overrun the cluster, and the refusal has its
    // own reason: nothing about the guest's staging budget would help,
    // which is what `ScratchTooSmall` would have implied.
    //
    // No image qemu-img writes reaches this -- it puts the path in the
    // header cluster and refuses to record one that does not fit -- so
    // what this guards is an image whose path lives elsewhere in the
    // file, which the format allows.
    let (bytes, header) = build_starting_image(4 << 20, 512);
    let long_path = [b'b'; 400];
    let mut opts = opts_from_image(&bytes, &header, 8 << 20, Preallocation::Off, false);
    opts.backing_file = Some(&long_path);
    opts.backing_format = Some(b"qcow2");

    let mut scratch = vec![0u8; QCOW2_MAX_RESIZE_SCRATCH];
    let err = plan_resize_qcow2(&opts, &mut scratch)
        .expect_err("a path that cannot fit the header cluster must be refused");
    assert_eq!(err, ResizeError::BackingMetadataTooLarge);
}

#[test]
fn grow_preserves_luks_header_across_all_grow_flavours() {
    // Issue #1043: every qcow2 grow path must keep crypt_method = 2
    // and the EXT_ENCRYPT_HEADER pointer. Each case names the flavour
    // it is meant to reach, and the grow query confirms it, so a
    // planner change that moves a case to another flavour fails here
    // rather than quietly leaving that flavour uncovered.
    let cases: [(u64, u64, u32, Qcow2GrowAction); 3] = [
        (1 << 20, 4 << 20, 65536, Qcow2GrowAction::HeaderOnly),
        (1 << 20, 64 << 20, 4096, Qcow2GrowAction::L1Grow),
        (1 << 20, 512 << 20, 512, Qcow2GrowAction::L1AndRefcountGrow),
    ];
    let luks_ptr = (0x4_0000u64, 0x20_0000u64);
    for &(start, target, cs, flavour) in &cases {
        let (mut bytes, header) = build_starting_image(start, cs);
        let mut opts = opts_from_image(&bytes, &header, target, Preallocation::Off, false);
        opts.current_crypt_method = 2;
        opts.luks_header = Some(luks_ptr);
        let query = Qcow2ResizeGrowQuery {
            cluster_size: opts.cluster_size,
            refcount_bits: opts.refcount_bits,
            extended_l2: opts.extended_l2,
            current_virtual_size: opts.current_virtual_size,
            new_virtual_size: opts.new_virtual_size,
            current_file_size: opts.current_file_size,
            current_l1_entries: opts.current_l1_entries,
            current_l1_table_offset: opts.current_l1_table_offset,
            current_refcount_table_offset: opts.current_refcount_table_offset,
            current_refcount_table_clusters: opts.current_refcount_table_clusters,
            current_incompatible_features: opts.current_incompatible_features,
            current_autoclear_features: opts.current_autoclear_features,
            current_crypt_method: opts.current_crypt_method,
            preallocation: opts.preallocation,
            allow_shrink: opts.allow_shrink,
            existing_refcount_table_bytes: opts.existing_refcount_table_bytes,
        };
        let classified = compute_qcow2_grow_query(&query)
            .unwrap_or_else(|e| panic!("query {}->{} cs={}: {:?}", start, target, cs, e))
            .action;
        assert_eq!(classified, flavour, "cs={} reached the wrong flavour", cs);
        let mut scratch = vec![0u8; QCOW2_MAX_RESIZE_SCRATCH];
        let plan = plan_resize_qcow2(&opts, &mut scratch)
            .unwrap_or_else(|e| panic!("{}->{} cs={}: {:?}", start, target, cs, e));
        assert_eq!(plan.action, ResizeAction::Grow);
        apply_resize(&mut bytes, &plan);
        let parsed = QcowHeader::parse(&bytes).expect("re-parse");
        assert_eq!(parsed.virtual_size, target);
        assert_eq!(parsed.crypt_method, 2, "crypt_method lost on {:?}", flavour);
        let exts = qcow2::parse_header_extensions(&bytes, &parsed);
        assert_eq!(
            exts.luks_header_offset, luks_ptr.0,
            "offset on {:?}",
            flavour
        );
        assert_eq!(exts.luks_header_len, luks_ptr.1, "len on {:?}", flavour);
    }
}

#[test]
fn grow_rejects_zero_luks_header_pointer() {
    let (bytes, header) = build_starting_image(1 << 20, 65536);
    for bad in [(0u64, 4096u64), (4096u64, 0u64)] {
        let mut opts = opts_from_image(&bytes, &header, 4 << 20, Preallocation::Off, false);
        opts.current_crypt_method = 2;
        opts.luks_header = Some(bad);
        let mut scratch = vec![0u8; QCOW2_MAX_RESIZE_SCRATCH];
        assert_eq!(
            plan_resize_qcow2(&opts, &mut scratch).unwrap_err(),
            ResizeError::ParseFailed,
            "bad luks_header {:?} must fail",
            bad
        );
    }
}

#[test]
fn grow_refuses_an_l1_slice_shorter_than_the_entry_count() {
    // The grow arms copy only what the L1 slice holds into the
    // rebuilt table, so a short slice would have written zeros over
    // the live entries it was missing. 1 GiB has 2 L1 entries at the
    // default cluster, and 16 GiB needs an L1 grow.
    let (bytes, header) = build_starting_image(1 << 30, 65536);
    let full = opts_from_image(&bytes, &header, 16 << 30, Preallocation::Off, false);
    let opts = Qcow2ResizeOpts {
        existing_l1_bytes: &full.existing_l1_bytes[..8],
        ..full
    };
    let mut scratch = vec![0u8; QCOW2_MAX_RESIZE_SCRATCH];
    assert!(matches!(
        plan_resize_qcow2(&opts, &mut scratch),
        Err(ResizeError::HeaderMismatch)
    ));
}

#[test]
fn grow_refuses_an_l1_table_longer_than_the_target_region() {
    // The mirror of the short-slice case above, and the one the planner used to index past:
    // a header may declare an `l1_size` far larger than its virtual size needs, because the
    // parser bounds it only by qemu's absolute QCOW_MAX_L1_SIZE and qemu itself refuses only
    // a table too *small*. `decide_action` then reaches L1AndRefcountGrow with the refcount
    // tables growing and the L1 not, so the region is sized for the smaller target while the
    // staged table is longer, and the copy overruns it. At 512-byte clusters each L1 entry
    // covers 32 KiB, so 512 MiB needs 16384 entries and one more than that is the smallest
    // table that overruns.
    let (bytes, header) = build_starting_image(1 << 20, 512);
    // (target size, entries the staged table claims). The second case leaves cluster slack:
    // 16380 entries round up to the same 256-cluster region, so 16382 entries fit it
    // byte-wise and the old copy succeeded while the rebuilt header declared fewer, silently
    // orphaning live entries. It is what distinguishes the entry-count bound from a bound on
    // the region.
    for (target_size, oversized_entries) in [
        (512u64 << 20, 16385u32),
        ((512u64 << 20) - 4 * (32 << 10), 16382u32),
    ] {
        // The slice must be as long as the entry count claims, or `plan_resize_qcow2` refuses it
        // for the short-slice reason above and the copy is never reached.
        let l1_off = header.l1_table_offset as usize;
        let l1_len = (header.l1_size as usize) * 8;
        let mut staged_l1 = vec![0u8; (oversized_entries as usize) * 8];
        staged_l1[..l1_len].copy_from_slice(&bytes[l1_off..l1_off + l1_len]);

        let mut opts = opts_from_image(&bytes, &header, target_size, Preallocation::Off, false);
        opts.current_l1_entries = oversized_entries;
        opts.existing_l1_bytes = &staged_l1;

        // Pin the flavour: a planner change that routed this case elsewhere would leave the
        // overrunning copy uncovered while this test still passed.
        let query = Qcow2ResizeGrowQuery {
            cluster_size: opts.cluster_size,
            refcount_bits: opts.refcount_bits,
            extended_l2: opts.extended_l2,
            current_virtual_size: opts.current_virtual_size,
            new_virtual_size: opts.new_virtual_size,
            current_file_size: opts.current_file_size,
            current_l1_entries: opts.current_l1_entries,
            current_l1_table_offset: opts.current_l1_table_offset,
            current_refcount_table_offset: opts.current_refcount_table_offset,
            current_refcount_table_clusters: opts.current_refcount_table_clusters,
            current_incompatible_features: opts.current_incompatible_features,
            current_autoclear_features: opts.current_autoclear_features,
            current_crypt_method: opts.current_crypt_method,
            preallocation: opts.preallocation,
            allow_shrink: opts.allow_shrink,
            existing_refcount_table_bytes: opts.existing_refcount_table_bytes,
        };
        assert_eq!(
            compute_qcow2_grow_query(&query).expect("grow query").action,
            Qcow2GrowAction::L1AndRefcountGrow,
            "the case must still reach the flavour that copies the old L1"
        );

        let mut scratch = vec![0u8; QCOW2_MAX_RESIZE_SCRATCH];
        assert_eq!(
            plan_resize_qcow2(&opts, &mut scratch).unwrap_err(),
            ResizeError::HeaderMismatch,
            "{oversized_entries} entries against target size {target_size}"
        );
    }
}
