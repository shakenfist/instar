//! End-to-end integration tests for the qcow2 shrink planner.
//!
//! Each test builds a starting qcow2 image via crates/create,
//! optionally writes a known cluster (by directly manipulating
//! L2 / refcount bytes — these crate tests run on the host
//! without the guest write operation, so we forge allocations by
//! hand for the tests that need them), calls `plan_resize_qcow2` with
//! `allow_shrink: true`, applies the patch list against the
//! starting bytes, then re-parses with `qcow2::QcowHeader::parse`
//! and asserts the expected post-resize geometry.

use create::{plan_qcow2, MetadataPlan, Qcow2CreateOpts};
use qcow2::QcowHeader;
use resize::{
    plan_resize_qcow2, Preallocation, Qcow2ResizeOpts, ResizeAction, ResizeError, ResizePatch,
    ResizePlan, QCOW2_MAX_RESIZE_SCRATCH,
};
use shared::{be_u64, write_be_u64};

// ---------------------------------------------------------------------------
// Helpers (mirror tests/qcow2_grow.rs)
// ---------------------------------------------------------------------------

fn materialise_create(plan: &MetadataPlan<'_>) -> Vec<u8> {
    let mut buf = vec![0u8; plan.minimum_file_size as usize];
    for w in plan.writes() {
        let start = w.byte_offset as usize;
        let end = start + w.bytes.len();
        buf[start..end].copy_from_slice(w.bytes);
    }
    buf
}

fn apply_resize(file: &mut Vec<u8>, plan: &ResizePlan<'_>) {
    if file.len() < plan.total_file_size as usize {
        file.resize(plan.total_file_size as usize, 0);
    }
    for patch in plan.patches() {
        match patch {
            ResizePatch::Write { byte_offset, bytes }
            | ResizePatch::Append { byte_offset, bytes } => {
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

/// Allocate one data cluster at the end of `bytes` and point
/// L2[l2_index] within L1[l1_index]'s L2 table at it. If
/// L1[l1_index] is currently zero, also allocate an L2 cluster
/// and point L1 at it. Increment refcount entries for any
/// newly-allocated clusters. Returns the host offset of the
/// allocated data cluster.
///
/// This is a deliberately ugly test-only forging helper — the
/// crate tests have no write operation to allocate clusters
/// with, so we build "allocated" images by hand to exercise the
/// shrink planner's discard path.
fn forge_allocated_cluster(
    bytes: &mut Vec<u8>,
    header: &QcowHeader,
    l1_index: u32,
    l2_index: u32,
) -> u64 {
    let cluster_size = header.cluster_size;
    let cluster_size_us = cluster_size as usize;

    // Step 1: locate (or allocate) the L2 table for L1[l1_index].
    let l1_off = header.l1_table_offset as usize + (l1_index as usize) * 8;
    let l1_entry = be_u64(bytes, l1_off);
    let l2_host = if l1_entry == 0 {
        // Append an L2 cluster.
        let off = bytes.len() as u64;
        bytes.extend_from_slice(&vec![0u8; cluster_size_us]);
        // Point L1[i] at it with OFLAG_COPIED.
        write_be_u64(bytes, l1_off, off | (1u64 << 63));
        // Increment refcount for the L2 cluster.
        bump_refcount(bytes, header, off);
        off
    } else {
        l1_entry & qcow2::L2_OFFSET_MASK
    };

    // Step 2: allocate a data cluster.
    let data_host = bytes.len() as u64;
    bytes.extend_from_slice(&vec![0xAB; cluster_size_us]);

    // Step 3: point L2[l2_index] at it with OFLAG_COPIED.
    let l2_entry_off = l2_host as usize + (l2_index as usize) * 8;
    write_be_u64(bytes, l2_entry_off, data_host | (1u64 << 63));

    // Step 4: bump refcount for the new data cluster.
    bump_refcount(bytes, header, data_host);

    data_host
}

/// Forge a zero-plain L2 entry: the qcow2 v3 all-zeroes flag with no
/// host offset, which is what `qemu-io -c 'write -z -u ...'` leaves.
/// The entry is a non-zero L2 word whose masked host offset is 0, so
/// a discard pass that reads the offset without classifying the
/// entry sees cluster 0 — the header.
fn forge_zero_plain_entry(bytes: &mut Vec<u8>, header: &QcowHeader, l1_index: u32, l2_index: u32) {
    let cluster_size_us = header.cluster_size as usize;
    let l1_off = header.l1_table_offset as usize + (l1_index as usize) * 8;
    let l1_entry = be_u64(bytes, l1_off);
    let l2_host = if l1_entry == 0 {
        let off = bytes.len() as u64;
        bytes.extend_from_slice(&vec![0u8; cluster_size_us]);
        write_be_u64(bytes, l1_off, off | (1u64 << 63));
        bump_refcount(bytes, header, off);
        off
    } else {
        l1_entry & qcow2::L2_OFFSET_MASK
    };
    let entry_off = l2_host as usize + (l2_index as usize) * 8;
    write_be_u64(bytes, entry_off, qcow2::QCOW_OFLAG_ZERO);
}

/// Read the 16-bit refcount entry covering `cluster_host_offset`.
fn refcount_of(bytes: &[u8], header: &QcowHeader, cluster_host_offset: u64) -> u16 {
    let cluster_size = header.cluster_size;
    let entries_per_refblock = (cluster_size * 8) / header.refcount_bits as u64;
    let cluster_idx = cluster_host_offset / cluster_size;
    let block_idx = cluster_idx / entries_per_refblock;
    let local_idx = (cluster_idx % entries_per_refblock) as usize;
    let rt_entry_off = header.refcount_table_offset as usize + (block_idx as usize) * 8;
    let block_offset = be_u64(bytes, rt_entry_off) as usize;
    assert_ne!(block_offset, 0, "refcount block {block_idx} not allocated");
    let entry_off = block_offset + local_idx * 2;
    u16::from_be_bytes([bytes[entry_off], bytes[entry_off + 1]])
}

/// Set the refcount entry for `cluster_host_offset` to 1 in the
/// refcount block that covers it.
fn bump_refcount(bytes: &mut [u8], header: &QcowHeader, cluster_host_offset: u64) {
    let cluster_size = header.cluster_size;
    let entries_per_refblock = (cluster_size * 8) / header.refcount_bits as u64;
    let cluster_idx = cluster_host_offset / cluster_size;
    let block_idx = cluster_idx / entries_per_refblock;
    let local_idx = (cluster_idx % entries_per_refblock) as usize;

    let rt_entry_off = header.refcount_table_offset as usize + (block_idx as usize) * 8;
    let block_offset = be_u64(bytes, rt_entry_off);
    if block_offset == 0 {
        panic!(
            "refcount block {} not allocated; forging needs a fully-formed image",
            block_idx
        );
    }
    // Assume 16-bit refcounts (default; what build_starting_image uses).
    let entry_off = block_offset as usize + local_idx * 2;
    bytes[entry_off] = 0x00;
    bytes[entry_off + 1] = 0x01;
}

fn opts_from_image<'a>(
    bytes: &'a [u8],
    header: &QcowHeader,
    new_virtual_size: u64,
    allow_shrink: bool,
    stage_l2_for_l1_indices: &[u32],
) -> Qcow2ResizeOpts<'a> {
    let cluster_size = header.cluster_size as u32;
    let l1_size_bytes = (header.l1_size as usize) * 8;
    let existing_l1_bytes =
        &bytes[header.l1_table_offset as usize..header.l1_table_offset as usize + l1_size_bytes];
    let rt_size_bytes = (header.refcount_table_clusters as usize) * (cluster_size as usize);
    let existing_refcount_table_bytes = &bytes[header.refcount_table_offset as usize
        ..header.refcount_table_offset as usize + rt_size_bytes];

    // Stage every existing refcount block (simpler for tests).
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
    let block_indices: &'static [u64] = Box::leak(block_indices.into_boxed_slice());
    let block_bytes: &'static [u8] = Box::leak(block_bytes.into_boxed_slice());

    // Stage the requested L2 tables.
    let mut l2_indices: Vec<u32> = Vec::new();
    let mut l2_bytes_buf: Vec<u8> = Vec::new();
    for &l1_idx in stage_l2_for_l1_indices {
        let l1_entry = be_u64(existing_l1_bytes, (l1_idx as usize) * 8);
        if l1_entry == 0 {
            continue;
        }
        let l2_host = (l1_entry & qcow2::L2_OFFSET_MASK) as usize;
        l2_indices.push(l1_idx);
        l2_bytes_buf.extend_from_slice(&bytes[l2_host..l2_host + cluster_size as usize]);
    }
    let l2_indices: &'static [u32] = Box::leak(l2_indices.into_boxed_slice());
    let l2_bytes: &'static [u8] = Box::leak(l2_bytes_buf.into_boxed_slice());

    Qcow2ResizeOpts {
        current_virtual_size: header.virtual_size,
        new_virtual_size,
        cluster_size,
        refcount_bits: header.refcount_bits as u8,
        extended_l2: header.extended_l2,
        preallocation: Preallocation::Off,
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
        existing_l2_bytes: l2_bytes,
        existing_l2_indices: l2_indices,
    }
}

// ---------------------------------------------------------------------------
// Positive paths
// ---------------------------------------------------------------------------

#[test]
fn shrink_within_single_l2_entry() {
    // 64 MiB → 32 MiB at default cluster: both fit inside L1[0]'s
    // L2 coverage (512 MiB). L1[0] is zero in a fresh image →
    // no L2 to walk, just rewrite header.
    let (bytes, header) = build_starting_image(64 << 20, 65536);
    let opts = opts_from_image(&bytes, &header, 32 << 20, true, &[]);
    let mut scratch = vec![0u8; QCOW2_MAX_RESIZE_SCRATCH];
    let plan = plan_resize_qcow2(&opts, &mut scratch).expect("shrink plan");
    assert_eq!(plan.action, ResizeAction::Shrink);

    let mut file = bytes.clone();
    apply_resize(&mut file, &plan);
    let parsed = QcowHeader::parse(&file).expect("re-parse");
    assert_eq!(parsed.virtual_size, 32 << 20);
}

#[test]
fn shrink_carries_the_snapshot_table() {
    // #1011, shrink side: the shrink planner builds its header from
    // its own call site, and qemu-img resize --shrink keeps a
    // snapshot-bearing image's snapshots too (measured against
    // 10.0.13), so the rebuild must carry the two fields that address
    // the table rather than zero them.
    let (mut bytes, _) = build_starting_image(64 << 20, 65536);
    bytes[60..64].copy_from_slice(&2u32.to_be_bytes());
    bytes[64..72].copy_from_slice(&0x9_0000u64.to_be_bytes());
    let header = QcowHeader::parse(&bytes).expect("parse starting");
    assert_eq!(header.nb_snapshots, 2);

    let opts = opts_from_image(&bytes, &header, 32 << 20, true, &[]);
    let mut scratch = vec![0u8; QCOW2_MAX_RESIZE_SCRATCH];
    let plan = plan_resize_qcow2(&opts, &mut scratch).expect("shrink plan");
    assert_eq!(plan.action, ResizeAction::Shrink);

    let mut file = bytes.clone();
    apply_resize(&mut file, &plan);
    let parsed = QcowHeader::parse(&file).expect("re-parse");
    assert_eq!(parsed.virtual_size, 32 << 20);
    assert_eq!(parsed.nb_snapshots, 2);
    assert_eq!(parsed.snapshots_offset, 0x9_0000);
}

#[test]
fn shrink_preserves_sub_byte_refcount_width() {
    // Regression for instar #365: the shrink path rebuilds the qcow2
    // header via crates/qcow2::build_header. That writer used to hardcode
    // refcount_order=4, so shrinking a refcount_bits=1/2/4 image produced a
    // header that claimed 16-bit refcounts over sub-byte-packed blocks
    // (qemu-img check ERRORs, exit 0). The rebuilt header must declare the
    // source image's actual refcount width.
    for rb in [1u8, 2, 4] {
        let opts = Qcow2CreateOpts {
            virtual_size: 64 << 20,
            cluster_size: 65536,
            refcount_bits: rb,
            extended_l2: false,
            lazy_refcounts: false,
            compat_v3: true,
            backing: None,
            preallocation: qcow2::create::Preallocation::Off,
        };
        let mut cscratch = vec![0u8; create::QCOW2_MAX_METADATA_SCRATCH];
        let bytes = materialise_create(&plan_qcow2(&opts, &mut cscratch).expect("create plan"));
        let header = QcowHeader::parse(&bytes).expect("parse starting");
        assert_eq!(header.refcount_bits, rb as u32, "starting image width");

        let ropts = opts_from_image(&bytes, &header, 32 << 20, true, &[]);
        let mut scratch = vec![0u8; QCOW2_MAX_RESIZE_SCRATCH];
        let plan = plan_resize_qcow2(&ropts, &mut scratch).expect("shrink plan");
        assert_eq!(plan.action, ResizeAction::Shrink);

        let mut file = bytes.clone();
        apply_resize(&mut file, &plan);
        let parsed = QcowHeader::parse(&file).expect("re-parse");
        assert_eq!(parsed.virtual_size, 32 << 20);
        // The rebuilt header must keep the sub-byte width, not revert to 16.
        assert_eq!(
            parsed.refcount_bits, rb as u32,
            "shrunk image refcount width"
        );
    }
}

#[test]
fn shrink_drops_multiple_l1_entries() {
    // 4 GiB → 1 GiB at default cluster: L1 entries 2..=7 are
    // fully above the boundary, L1[1] straddles. Fresh image
    // has all L1 entries zero so the walk just zeros the L1
    // tail and rewrites the header.
    let (bytes, header) = build_starting_image(4u64 << 30, 65536);
    let opts = opts_from_image(&bytes, &header, 1u64 << 30, true, &[]);
    let mut scratch = vec![0u8; QCOW2_MAX_RESIZE_SCRATCH];
    let plan = plan_resize_qcow2(&opts, &mut scratch).expect("shrink plan");
    assert_eq!(plan.action, ResizeAction::Shrink);

    let mut file = bytes.clone();
    apply_resize(&mut file, &plan);
    let parsed = QcowHeader::parse(&file).expect("re-parse");
    assert_eq!(parsed.virtual_size, 1u64 << 30);
}

#[test]
fn shrink_to_cluster_boundary_no_straddle() {
    // 2 GiB → 512 MiB at default cluster: 512 MiB is the exact
    // L1[1] boundary, so no straddling case — just discard
    // L1[1..3].
    let (bytes, header) = build_starting_image(2u64 << 30, 65536);
    let opts = opts_from_image(&bytes, &header, 512 << 20, true, &[]);
    let mut scratch = vec![0u8; QCOW2_MAX_RESIZE_SCRATCH];
    let plan = plan_resize_qcow2(&opts, &mut scratch).expect("shrink plan");
    assert_eq!(plan.action, ResizeAction::Shrink);

    let mut file = bytes.clone();
    apply_resize(&mut file, &plan);
    let parsed = QcowHeader::parse(&file).expect("re-parse");
    assert_eq!(parsed.virtual_size, 512 << 20);
}

#[test]
fn shrink_keeps_a_size_inside_a_cluster() {
    // Ask for 32 MiB + 4096 and the header records exactly that,
    // as qemu does: measured with qemu-img 10.0.13, a 10 MiB image
    // shrunk to 5 MiB + 4096 reports 5246976, which is not a
    // multiple of the 64 KiB cluster.
    let (bytes, header) = build_starting_image(64 << 20, 65536);
    let opts = opts_from_image(&bytes, &header, (32 << 20) + 4096, true, &[]);
    let mut scratch = vec![0u8; QCOW2_MAX_RESIZE_SCRATCH];
    let plan = plan_resize_qcow2(&opts, &mut scratch).expect("shrink plan");

    let mut file = bytes.clone();
    apply_resize(&mut file, &plan);
    let parsed = QcowHeader::parse(&file).expect("re-parse");
    assert_eq!(parsed.virtual_size, (32 << 20) + 4096);
}

#[test]
fn shrink_keeps_the_cluster_holding_the_last_byte() {
    // A data cluster at guest offset 32 MiB (L1[0] / L2[512] at
    // 64 KiB clusters), shrinking to 32 MiB + 4096. The new last
    // byte is inside that cluster, so it has to survive -- rounding
    // the size down to 32 MiB discarded it along with the bytes the
    // user asked to keep.
    let (mut bytes, header) = build_starting_image(64 << 20, 65536);
    let data_host = forge_allocated_cluster(&mut bytes, &header, 0, 512);

    let opts = opts_from_image(&bytes, &header, (32 << 20) + 4096, true, &[0]);
    let mut scratch = vec![0u8; QCOW2_MAX_RESIZE_SCRATCH];
    let plan = plan_resize_qcow2(&opts, &mut scratch).expect("shrink plan");

    let mut file = bytes.clone();
    apply_resize(&mut file, &plan);

    let parsed = QcowHeader::parse(&file).expect("re-parse");
    assert_eq!(parsed.virtual_size, (32 << 20) + 4096);
    let l1_entry = be_u64(&file, parsed.l1_table_offset as usize);
    let l2_host = l1_entry & qcow2::L2_OFFSET_MASK;
    let l2_entry = be_u64(&file, l2_host as usize + 512 * 8);
    assert_eq!(l2_entry & qcow2::L2_OFFSET_MASK, data_host);
}

#[test]
fn shrink_below_one_cluster() {
    // qemu takes a virtual size smaller than a cluster: measured
    // with qemu-img 10.0.13, --shrink to 4096 on a 64 KiB-cluster
    // image reports a virtual size of 4096. The planner refused it
    // as an invalid new size.
    let (bytes, header) = build_starting_image(10 << 20, 65536);
    let opts = opts_from_image(&bytes, &header, 4096, true, &[]);
    let mut scratch = vec![0u8; QCOW2_MAX_RESIZE_SCRATCH];
    let plan = plan_resize_qcow2(&opts, &mut scratch).expect("shrink plan");

    let mut file = bytes.clone();
    apply_resize(&mut file, &plan);
    let parsed = QcowHeader::parse(&file).expect("re-parse");
    assert_eq!(parsed.virtual_size, 4096);
}

#[test]
fn shrink_to_zero_is_refused() {
    // qemu: "New image size must be positive".
    let (bytes, header) = build_starting_image(64 << 20, 65536);
    let opts = opts_from_image(&bytes, &header, 0, true, &[]);
    let mut scratch = vec![0u8; QCOW2_MAX_RESIZE_SCRATCH];
    assert!(matches!(
        plan_resize_qcow2(&opts, &mut scratch),
        Err(ResizeError::InvalidNewVirtualSize)
    ));
}

#[test]
fn shrink_with_allocated_cluster_below_boundary() {
    // Allocate a data cluster at L1[0] / L2[5] (guest offset
    // 5 * 64K = 320K, well below 32 MiB). Shrink from 64 MiB to
    // 32 MiB. The cluster should survive — its guest offset is
    // < new_virtual_size, so it's not discarded.
    let (mut bytes, header) = build_starting_image(64 << 20, 65536);
    let data_host = forge_allocated_cluster(&mut bytes, &header, 0, 5);

    // L1[0] is now non-zero; stage its L2.
    let opts = opts_from_image(&bytes, &header, 32 << 20, true, &[0]);
    let mut scratch = vec![0u8; QCOW2_MAX_RESIZE_SCRATCH];
    let plan = plan_resize_qcow2(&opts, &mut scratch).expect("shrink plan");

    let mut file = bytes.clone();
    apply_resize(&mut file, &plan);

    // Walk the post-resize L1/L2 and confirm the data cluster
    // is still referenced.
    let parsed = QcowHeader::parse(&file).expect("re-parse");
    assert_eq!(parsed.virtual_size, 32 << 20);
    let l1_entry = be_u64(&file, parsed.l1_table_offset as usize + 0);
    let l2_host = l1_entry & qcow2::L2_OFFSET_MASK;
    let l2_entry = be_u64(&file, l2_host as usize + 5 * 8);
    assert_eq!(l2_entry & qcow2::L2_OFFSET_MASK, data_host);
}

#[test]
fn shrink_does_not_free_a_zero_plain_entrys_cluster() {
    // #794: a zero-plain entry above the new size is a non-zero L2
    // word whose masked host offset is 0. The discard pass read that
    // offset without classifying the entry, so it decremented
    // cluster 0 — the image header — leaving `qemu-img check`
    // reporting "cluster 0 refcount=0 reference=1" on an image that
    // instar had just said it resized. The next allocation that
    // reuses free clusters could then place data over the header.
    //
    // This is the straddling-L2 arm: L1[0]'s coverage spans the new
    // size, so its L2 is walked entry by entry.
    let (mut bytes, header) = build_starting_image(4 << 20, 65536);
    forge_zero_plain_entry(&mut bytes, &header, 0, 48); // guest 3 MiB
    let header_refcount_before = refcount_of(&bytes, &header, 0);
    assert_eq!(header_refcount_before, 1, "header cluster starts at 1");

    let opts = opts_from_image(&bytes, &header, 2 << 20, true, &[0]);
    let mut scratch = vec![0u8; QCOW2_MAX_RESIZE_SCRATCH];
    let plan = plan_resize_qcow2(&opts, &mut scratch).expect("shrink plan");
    let mut file = bytes.clone();
    apply_resize(&mut file, &plan);

    let parsed = QcowHeader::parse(&file).expect("re-parse");
    assert_eq!(parsed.virtual_size, 2 << 20);
    assert_eq!(
        refcount_of(&file, &header, 0),
        1,
        "the header cluster's refcount must be untouched"
    );
    // The entry itself is still cleared: it is above the new size.
    let l1_entry = be_u64(&file, parsed.l1_table_offset as usize);
    let l2_host = l1_entry & qcow2::L2_OFFSET_MASK;
    assert_eq!(be_u64(&file, l2_host as usize + 48 * 8), 0);
}

#[test]
fn shrink_does_not_free_a_zero_plain_entry_in_a_discarded_l2() {
    // The same defect in the other arm: an L2 table whose whole
    // coverage is above the new size is walked by its own helper,
    // which freed `l2e & L2_OFFSET_MASK` for every non-zero word.
    let (mut bytes, header) = build_starting_image(1u64 << 30, 65536);
    forge_zero_plain_entry(&mut bytes, &header, 1, 0); // guest 512 MiB
    assert_eq!(refcount_of(&bytes, &header, 0), 1);

    let opts = opts_from_image(&bytes, &header, 256 << 20, true, &[1]);
    let mut scratch = vec![0u8; QCOW2_MAX_RESIZE_SCRATCH];
    let plan = plan_resize_qcow2(&opts, &mut scratch).expect("shrink plan");
    let mut file = bytes.clone();
    apply_resize(&mut file, &plan);

    assert_eq!(
        QcowHeader::parse(&file).expect("re-parse").virtual_size,
        256 << 20
    );
    assert_eq!(
        refcount_of(&file, &header, 0),
        1,
        "the header cluster's refcount must be untouched"
    );
}

#[test]
fn shrink_still_frees_a_normal_cluster_in_a_straddling_l2() {
    // The guard added for #794 lives in the per-entry walk of a
    // straddling L2 table, so that arm needs its own proof that an
    // entry which *does* name a host cluster is still freed. Without
    // this, a guard that refused every entry would pass: the other
    // freeing tests all go through the wholly-discarded-L2 arm,
    // because their allocation sits in an L1 entry whose entire
    // coverage is above the new size.
    let (mut bytes, header) = build_starting_image(4 << 20, 65536);
    // L1[0] covers 0..512 MiB, so it straddles a 2 MiB boundary.
    // L2[48] is guest offset 3 MiB, above it.
    let data_host = forge_allocated_cluster(&mut bytes, &header, 0, 48);
    assert_eq!(refcount_of(&bytes, &header, data_host), 1);

    let opts = opts_from_image(&bytes, &header, 2 << 20, true, &[0]);
    let mut scratch = vec![0u8; QCOW2_MAX_RESIZE_SCRATCH];
    let plan = plan_resize_qcow2(&opts, &mut scratch).expect("shrink plan");
    let mut file = bytes.clone();
    apply_resize(&mut file, &plan);

    assert_eq!(
        refcount_of(&file, &header, data_host),
        0,
        "the straddling arm must still free a cluster an entry names"
    );
    assert_eq!(refcount_of(&file, &header, 0), 1, "header untouched");
}

#[test]
fn shrink_still_frees_a_zero_alloc_cluster_in_a_straddling_l2() {
    // The pairing #794 is really about, in the arm it was found in:
    // one entry carrying the zero flag with a host offset (freed) and
    // one carrying it without (not freed), in the same L2 walk.
    let (mut bytes, header) = build_starting_image(4 << 20, 65536);
    let data_host = forge_allocated_cluster(&mut bytes, &header, 0, 48);
    let l1_entry = be_u64(&bytes, header.l1_table_offset as usize);
    let l2_host = (l1_entry & qcow2::L2_OFFSET_MASK) as usize;
    let entry_off = l2_host + 48 * 8;
    let entry = be_u64(&bytes, entry_off);
    write_be_u64(&mut bytes, entry_off, entry | qcow2::QCOW_OFLAG_ZERO);
    forge_zero_plain_entry(&mut bytes, &header, 0, 49); // guest 3 MiB + 64K

    let opts = opts_from_image(&bytes, &header, 2 << 20, true, &[0]);
    let mut scratch = vec![0u8; QCOW2_MAX_RESIZE_SCRATCH];
    let plan = plan_resize_qcow2(&opts, &mut scratch).expect("shrink plan");
    let mut file = bytes.clone();
    apply_resize(&mut file, &plan);

    assert_eq!(
        refcount_of(&file, &header, data_host),
        0,
        "the zero-alloc entry's cluster is freed"
    );
    assert_eq!(
        refcount_of(&file, &header, 0),
        1,
        "the zero-plain entry freed nothing"
    );
}

#[test]
fn shrink_still_frees_a_zero_alloc_entrys_cluster() {
    // The other half of the rule: an entry carrying the zero flag
    // AND a real host offset (what `write -P` then `write -z` over
    // the same cluster leaves) does name a cluster, and qemu frees
    // it. The fix must not stop that.
    let (mut bytes, header) = build_starting_image(1u64 << 30, 65536);
    let data_host = forge_allocated_cluster(&mut bytes, &header, 1, 0);
    // Add the zero flag to the entry just forged.
    let l1_entry = be_u64(&bytes, header.l1_table_offset as usize + 8);
    let l2_host = (l1_entry & qcow2::L2_OFFSET_MASK) as usize;
    let entry = be_u64(&bytes, l2_host);
    write_be_u64(&mut bytes, l2_host, entry | qcow2::QCOW_OFLAG_ZERO);
    assert_eq!(refcount_of(&bytes, &header, data_host), 1);

    let opts = opts_from_image(&bytes, &header, 256 << 20, true, &[1]);
    let mut scratch = vec![0u8; QCOW2_MAX_RESIZE_SCRATCH];
    let plan = plan_resize_qcow2(&opts, &mut scratch).expect("shrink plan");
    let mut file = bytes.clone();
    apply_resize(&mut file, &plan);

    assert_eq!(
        refcount_of(&file, &header, data_host),
        0,
        "a zero-alloc entry's cluster is still freed"
    );
    assert_eq!(refcount_of(&file, &header, 0), 1, "header untouched");
}

#[test]
fn shrink_discards_cluster_above_boundary() {
    // Allocate a data cluster at L1[1] / L2[0] (guest offset
    // 512 MiB, which is above a 256 MiB shrink target).
    let (mut bytes, header) = build_starting_image(1u64 << 30, 65536);
    let _data_host = forge_allocated_cluster(&mut bytes, &header, 1, 0);

    let opts = opts_from_image(&bytes, &header, 256 << 20, true, &[1]);
    let mut scratch = vec![0u8; QCOW2_MAX_RESIZE_SCRATCH];
    let plan = plan_resize_qcow2(&opts, &mut scratch).expect("shrink plan");

    let mut file = bytes.clone();
    apply_resize(&mut file, &plan);

    // The L1[1] entry should now be zero (its whole coverage is
    // above the boundary).
    let parsed = QcowHeader::parse(&file).expect("re-parse");
    assert_eq!(parsed.virtual_size, 256 << 20);
    let l1_entry = be_u64(&file, parsed.l1_table_offset as usize + 8);
    assert_eq!(l1_entry, 0, "L1[1] should be zeroed");
}

// ---------------------------------------------------------------------------
// Negative paths
// ---------------------------------------------------------------------------

#[test]
fn shrink_without_flag_when_clusters_above_size() {
    // Forge an allocated cluster above the shrink boundary, then
    // attempt without --shrink → ShrinkBelowAllocated.
    let (mut bytes, header) = build_starting_image(1u64 << 30, 65536);
    forge_allocated_cluster(&mut bytes, &header, 1, 0);
    let opts = opts_from_image(&bytes, &header, 256 << 20, false, &[1]);
    let mut scratch = vec![0u8; QCOW2_MAX_RESIZE_SCRATCH];
    // Without --shrink, the planner rejects up-front based on
    // the size delta; it doesn't even walk to find allocated
    // entries. The user gets ShrinkWithoutFlag in that case
    // (matching qemu's two-stage error).
    assert_eq!(
        plan_resize_qcow2(&opts, &mut scratch).unwrap_err(),
        ResizeError::ShrinkWithoutFlag
    );
}

#[test]
fn shrink_with_flag_proceeds_even_with_allocated_cluster() {
    let (mut bytes, header) = build_starting_image(1u64 << 30, 65536);
    forge_allocated_cluster(&mut bytes, &header, 1, 0);
    let opts = opts_from_image(&bytes, &header, 256 << 20, true, &[1]);
    let mut scratch = vec![0u8; QCOW2_MAX_RESIZE_SCRATCH];
    let plan = plan_resize_qcow2(&opts, &mut scratch).expect("shrink with --shrink");
    assert_eq!(plan.action, ResizeAction::Shrink);
}

#[test]
fn shrink_to_one_sector() {
    // A single sector is a size: the header records 512 and the
    // cluster holding it stays. This used to round down to 0 and be
    // refused as an invalid new size, where qemu-img 10.0.13 shrinks
    // to 512 and its own check passes. qemu refuses only 0 ("New
    // image size must be positive"), which
    // `shrink_to_zero_is_refused` covers. 512 rather than one byte
    // because the host refuses anything that is not a whole sector
    // before the planner sees it.
    let (bytes, header) = build_starting_image(64 << 20, 65536);
    let opts = opts_from_image(&bytes, &header, 512, true, &[]);
    let mut scratch = vec![0u8; QCOW2_MAX_RESIZE_SCRATCH];
    let plan = plan_resize_qcow2(&opts, &mut scratch).expect("shrink plan");

    let mut file = bytes.clone();
    apply_resize(&mut file, &plan);
    let parsed = QcowHeader::parse(&file).expect("re-parse");
    assert_eq!(parsed.virtual_size, 512);
}

/// Give a starting image `count` internal snapshots whose table sits
/// at `offset`, and return the re-parsed header. The table itself is
/// not forged: the planner reads only the two header fields.
fn with_snapshot_fields(bytes: &mut [u8], count: u32, offset: u64) -> QcowHeader {
    bytes[60..64].copy_from_slice(&count.to_be_bytes());
    bytes[64..72].copy_from_slice(&offset.to_be_bytes());
    QcowHeader::parse(bytes).expect("parse with snapshot fields")
}

/// Replace the entry at `l2_index` in L1[l1_index]'s (already
/// allocated) L2 table with a compressed descriptor naming
/// `host_offset`.
fn make_entry_compressed(
    bytes: &mut [u8],
    header: &QcowHeader,
    l1_index: u32,
    l2_index: u32,
    host_offset: u64,
) {
    let l1_entry = be_u64(
        bytes,
        header.l1_table_offset as usize + (l1_index as usize) * 8,
    );
    let l2_host = (l1_entry & qcow2::L2_OFFSET_MASK) as usize;
    let cluster_bits = header.cluster_size.trailing_zeros();
    let entry = qcow2::encode_compressed_l2_entry(host_offset, 1000, cluster_bits);
    write_be_u64(bytes, l2_host + (l2_index as usize) * 8, entry);
}

#[test]
fn shrink_refuses_to_free_a_snapshot_cluster_in_a_straddling_l2() {
    // #1044: a snapshot shares the L2 table and the data cluster, and
    // the planner frees by setting the refcount to 0 and rewrites the
    // straddling table in place, so the snapshot's copy of guest 3 MiB
    // would be lost without either qemu-img check or snapshot -l
    // noticing.
    let (mut bytes, header) = build_starting_image(4 << 20, 65536);
    forge_allocated_cluster(&mut bytes, &header, 0, 48); // guest 3 MiB
    let header = with_snapshot_fields(&mut bytes, 1, 0x9_0000);

    let opts = opts_from_image(&bytes, &header, 2 << 20, true, &[0]);
    let mut scratch = vec![0u8; QCOW2_MAX_RESIZE_SCRATCH];
    assert_eq!(
        plan_resize_qcow2(&opts, &mut scratch).unwrap_err(),
        ResizeError::ShrinkDiscardsSnapshotData
    );
}

#[test]
fn shrink_refuses_to_free_a_snapshot_cluster_in_a_discarded_l2() {
    // The arm where the loss is not silent: L1[1]'s table is freed
    // outright, and the snapshot's own L1 still points at it, which
    // qemu-img check reports as `refcount=0 reference=1`.
    let (mut bytes, header) = build_starting_image(1u64 << 30, 65536);
    forge_allocated_cluster(&mut bytes, &header, 1, 0); // guest 512 MiB
    let header = with_snapshot_fields(&mut bytes, 1, 0x9_0000);

    let opts = opts_from_image(&bytes, &header, 256 << 20, true, &[1]);
    let mut scratch = vec![0u8; QCOW2_MAX_RESIZE_SCRATCH];
    assert_eq!(
        plan_resize_qcow2(&opts, &mut scratch).unwrap_err(),
        ResizeError::ShrinkDiscardsSnapshotData
    );
}

#[test]
fn shrink_refuses_to_free_a_snapshot_l2_table_with_no_data() {
    // The discarded L2 table holds only a zero-plain entry, so no
    // data cluster is freed -- but the table itself is, and the
    // snapshot shares it. The refusal has to cover the table too.
    let (mut bytes, header) = build_starting_image(1u64 << 30, 65536);
    forge_zero_plain_entry(&mut bytes, &header, 1, 0);
    let header = with_snapshot_fields(&mut bytes, 1, 0x9_0000);

    let opts = opts_from_image(&bytes, &header, 256 << 20, true, &[1]);
    let mut scratch = vec![0u8; QCOW2_MAX_RESIZE_SCRATCH];
    assert_eq!(
        plan_resize_qcow2(&opts, &mut scratch).unwrap_err(),
        ResizeError::ShrinkDiscardsSnapshotData
    );
}

#[test]
fn shrink_refuses_to_rewrite_a_snapshot_l2_table_in_place() {
    // A zero-plain entry above the new size frees no cluster, so the
    // refusal in `decrement_cluster` never sees it -- but clearing it
    // rewrites the straddling table, which the snapshot shares, and
    // the snapshot's zeros would read from the backing layer instead.
    let (mut bytes, header) = build_starting_image(4 << 20, 65536);
    forge_zero_plain_entry(&mut bytes, &header, 0, 48); // guest 3 MiB
    let header = with_snapshot_fields(&mut bytes, 1, 0x9_0000);

    let opts = opts_from_image(&bytes, &header, 2 << 20, true, &[0]);
    let mut scratch = vec![0u8; QCOW2_MAX_RESIZE_SCRATCH];
    assert_eq!(
        plan_resize_qcow2(&opts, &mut scratch).unwrap_err(),
        ResizeError::ShrinkDiscardsSnapshotData
    );
}

#[test]
fn shrink_with_snapshots_still_proceeds_below_the_data() {
    // The refusal is about changing what the snapshot shares, not
    // about snapshots: a snapshot-bearing image whose allocated data
    // all sits below the new size still shrinks, keeps its table, and
    // leaves the straddling L2 table the snapshot shares as it was.
    let (mut bytes, header) = build_starting_image(4 << 20, 65536);
    let data_host = forge_allocated_cluster(&mut bytes, &header, 0, 16); // guest 1 MiB
    let header = with_snapshot_fields(&mut bytes, 1, 0x9_0000);
    let l1_entry = be_u64(&bytes, header.l1_table_offset as usize);
    let l2_host = (l1_entry & qcow2::L2_OFFSET_MASK) as usize;
    let l2_before = bytes[l2_host..l2_host + 65536].to_vec();

    let opts = opts_from_image(&bytes, &header, 2 << 20, true, &[0]);
    let mut scratch = vec![0u8; QCOW2_MAX_RESIZE_SCRATCH];
    let plan = plan_resize_qcow2(&opts, &mut scratch).expect("shrink plan");
    let mut file = bytes.clone();
    apply_resize(&mut file, &plan);

    let parsed = QcowHeader::parse(&file).expect("re-parse");
    assert_eq!(parsed.virtual_size, 2 << 20);
    assert_eq!(parsed.nb_snapshots, 1);
    assert_eq!(refcount_of(&file, &header, data_host), 1);
    assert_eq!(
        file[l2_host..l2_host + 65536],
        l2_before[..],
        "the shared straddling L2 table must be unchanged"
    );
}

#[test]
fn shrink_carries_a_snapshot_offset_with_no_snapshots() {
    // qemu writes both fields back as it read them, so a zero count
    // beside a non-zero offset survives a qemu resize. Zeroing the
    // offset would leak the cluster it names.
    let (mut bytes, _) = build_starting_image(64 << 20, 65536);
    let header = with_snapshot_fields(&mut bytes, 0, 0x9_0000);

    let opts = opts_from_image(&bytes, &header, 32 << 20, true, &[]);
    let mut scratch = vec![0u8; QCOW2_MAX_RESIZE_SCRATCH];
    let plan = plan_resize_qcow2(&opts, &mut scratch).expect("shrink plan");
    let mut file = bytes.clone();
    apply_resize(&mut file, &plan);

    let parsed = QcowHeader::parse(&file).expect("re-parse");
    assert_eq!(parsed.nb_snapshots, 0);
    assert_eq!(parsed.snapshots_offset, 0x9_0000);
}

#[test]
fn shrink_refuses_a_compressed_cluster_in_a_straddling_l2() {
    // A compressed entry names a byte range, not a cluster, so the
    // classifier says it names no host cluster -- and skipping it
    // leaked the range. zlib compression sets no incompatible bit, so
    // nothing earlier refuses the image.
    let (mut bytes, header) = build_starting_image(4 << 20, 65536);
    let data_host = forge_allocated_cluster(&mut bytes, &header, 0, 48);
    make_entry_compressed(&mut bytes, &header, 0, 48, data_host);

    let opts = opts_from_image(&bytes, &header, 2 << 20, true, &[0]);
    let mut scratch = vec![0u8; QCOW2_MAX_RESIZE_SCRATCH];
    assert_eq!(
        plan_resize_qcow2(&opts, &mut scratch).unwrap_err(),
        ResizeError::ShrinkDiscardsCompressed
    );
}

#[test]
fn shrink_refuses_a_compressed_cluster_in_a_discarded_l2() {
    let (mut bytes, header) = build_starting_image(1u64 << 30, 65536);
    let data_host = forge_allocated_cluster(&mut bytes, &header, 1, 0);
    make_entry_compressed(&mut bytes, &header, 1, 0, data_host);

    let opts = opts_from_image(&bytes, &header, 256 << 20, true, &[1]);
    let mut scratch = vec![0u8; QCOW2_MAX_RESIZE_SCRATCH];
    assert_eq!(
        plan_resize_qcow2(&opts, &mut scratch).unwrap_err(),
        ResizeError::ShrinkDiscardsCompressed
    );
}

#[test]
fn shrink_keeps_a_compressed_cluster_below_the_new_size() {
    // Compressed data below the boundary is not discarded, so the
    // image shrinks as any other does.
    let (mut bytes, header) = build_starting_image(4 << 20, 65536);
    let data_host = forge_allocated_cluster(&mut bytes, &header, 0, 16); // guest 1 MiB
    make_entry_compressed(&mut bytes, &header, 0, 16, data_host);

    let opts = opts_from_image(&bytes, &header, 2 << 20, true, &[0]);
    let mut scratch = vec![0u8; QCOW2_MAX_RESIZE_SCRATCH];
    let plan = plan_resize_qcow2(&opts, &mut scratch).expect("shrink plan");
    assert_eq!(plan.action, ResizeAction::Shrink);
}

#[test]
fn missing_l2_in_staging_returns_scratch_too_small() {
    // L1[1] is non-zero (forged); we shrink so the L2 walk
    // would need it, but the opts don't stage it.
    let (mut bytes, header) = build_starting_image(1u64 << 30, 65536);
    forge_allocated_cluster(&mut bytes, &header, 1, 0);
    let opts = opts_from_image(&bytes, &header, 256 << 20, true, &[]);
    let mut scratch = vec![0u8; QCOW2_MAX_RESIZE_SCRATCH];
    assert_eq!(
        plan_resize_qcow2(&opts, &mut scratch).unwrap_err(),
        ResizeError::ScratchTooSmall
    );
}

// ---------------------------------------------------------------------------
// Crash-safety invariant
// ---------------------------------------------------------------------------

#[test]
fn shrink_patches_have_no_cleanup_phase() {
    // The shrink planner emits patches in prepare → header
    // order; there are no Append patches and no Writes after
    // the header rewrite.
    let (mut bytes, header) = build_starting_image(1u64 << 30, 65536);
    forge_allocated_cluster(&mut bytes, &header, 1, 0);
    let opts = opts_from_image(&bytes, &header, 256 << 20, true, &[1]);
    let mut scratch = vec![0u8; QCOW2_MAX_RESIZE_SCRATCH];
    let plan = plan_resize_qcow2(&opts, &mut scratch).expect("plan");

    let patches = plan.patches();
    let header_idx = patches
        .iter()
        .position(|p| matches!(p, ResizePatch::Write { byte_offset: 0, .. }))
        .expect("header rewrite present");
    // Header is the LAST patch.
    assert_eq!(
        header_idx,
        patches.len() - 1,
        "shrink has no cleanup phase; header should be the final patch"
    );
    // No Appends in shrink.
    for p in patches {
        assert!(
            !matches!(p, ResizePatch::Append { .. }),
            "shrink shouldn't emit Append patches"
        );
    }
}

#[test]
fn shrink_preserves_luks_header() {
    // Issue #1043: shrink rebuilds cluster 0 via build_header and
    // must keep crypt_method = 2 and the EXT_ENCRYPT_HEADER pointer.
    let (mut bytes, header) = build_starting_image(64 << 20, 65536);
    let luks_ptr = (0x4_0000u64, 0x20_0000u64);
    let mut opts = opts_from_image(&bytes, &header, 32 << 20, true, &[]);
    opts.current_crypt_method = 2;
    opts.luks_header = Some(luks_ptr);
    let mut scratch = vec![0u8; QCOW2_MAX_RESIZE_SCRATCH];
    let plan = plan_resize_qcow2(&opts, &mut scratch).expect("shrink plan");
    assert_eq!(plan.action, ResizeAction::Shrink);

    apply_resize(&mut bytes, &plan);
    let parsed = QcowHeader::parse(&bytes).expect("re-parse");
    assert_eq!(parsed.virtual_size, 32 << 20);
    assert_eq!(parsed.crypt_method, 2);
    let exts = qcow2::parse_header_extensions(&bytes, &parsed);
    assert_eq!(exts.luks_header_offset, luks_ptr.0);
    assert_eq!(exts.luks_header_len, luks_ptr.1);
}

#[test]
fn shrink_refuses_an_l1_slice_shorter_than_the_entry_count() {
    // Issues #911 and #1049: the shrink walk indexed the L1 slice by
    // entry number and panicked past its end. 4 GiB has 8 L1 entries
    // at the default cluster, and the walk visits every one above
    // 1 GiB, so dropping only the last entry is enough to reach it.
    let (bytes, header) = build_starting_image(4u64 << 30, 65536);
    let full = opts_from_image(&bytes, &header, 1u64 << 30, true, &[]);
    let l1_len = full.existing_l1_bytes.len();
    for short in [&full.existing_l1_bytes[..l1_len - 8], &[][..]] {
        let opts = Qcow2ResizeOpts {
            existing_l1_bytes: short,
            ..full
        };
        let mut scratch = vec![0u8; QCOW2_MAX_RESIZE_SCRATCH];
        assert!(matches!(
            plan_resize_qcow2(&opts, &mut scratch),
            Err(ResizeError::HeaderMismatch)
        ));
    }
}

#[test]
fn shrink_refuses_an_l1_table_too_small_for_the_virtual_size() {
    // The straddling L1 entry is indexed from the requested size, not
    // the entry count: 4 GiB with 512 MiB per L1 entry shrunk to
    // 1.5 GiB + 4096 straddles entry 3, past the end of a 2- or
    // 3-entry table whose slice is exactly as long as it claims.
    let (bytes, header) = build_starting_image(4u64 << 30, 65536);
    let full = opts_from_image(&bytes, &header, (3u64 << 29) + 4096, true, &[]);
    // 4 GiB needs 8 entries; 4..=7 keep the straddle in range and are refused only by the
    // coverage comparison against the current size.
    for entries in [2u32, 3, 4, 7] {
        let opts = Qcow2ResizeOpts {
            existing_l1_bytes: &full.existing_l1_bytes[..entries as usize * 8],
            current_l1_entries: entries,
            ..full
        };
        let mut scratch = vec![0u8; QCOW2_MAX_RESIZE_SCRATCH];
        assert!(matches!(
            plan_resize_qcow2(&opts, &mut scratch),
            Err(ResizeError::HeaderMismatch)
        ));
    }
}
