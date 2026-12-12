//! What one extent of a `twoGbMaxExtentSparse` image is planned as.
//!
//! The geometries here are literals rather than calls to
//! [`vmdk::sparse_geometry`], because a test that recomputed the
//! layout would agree with the planner whatever either of them
//! computed. They are the numbers read out of qemu-img's own extents:
//! `tests/golden/qemu-create-pins.json` pins `(21, 278, 640)` for a
//! full 2 GiB extent and `(21, 150, 384)` for a 1 GiB tail, and the
//! host's qemu-img 10.0.13 writes `(21, 26, 128)` for a 2049-sector
//! tail, which no pin covers because every pinned size is a whole
//! number of grains.

use super::*;
use std::vec;

/// The 64 KiB grain every `twoGbMaxExtentSparse` image qemu-img
/// creates uses, and the planner's own default-grain case.
const DEFAULT_GRAIN: u32 = 65536;

/// A 2 GiB extent's capacity, in 512-byte VMDK sectors: the cap
/// the subformat is named for.
const FULL_EXTENT_SECTORS: u64 = 4 * 1024 * 1024;

/// Where a second extent's file begins in the output device, for
/// the tests not about the base itself: a full extent's span plus
/// that extent's own 640 sectors of metadata. Every offset
/// asserted against it is a sum rather than a copy of the
/// geometry, so a planner that ignored `device_offset` would fail
/// them.
const SECOND_EXTENT_BASE: u64 = FULL_EXTENT_SECTORS * 512 + 640 * 512;

fn extent(device_offset: u64, capacity_sectors: u64) -> VmdkSparseExtentOpts {
    VmdkSparseExtentOpts {
        device_offset,
        capacity_sectors,
        grain_size: DEFAULT_GRAIN,
        num_gtes_per_gt: vmdk::DEFAULT_NUM_GTES_PER_GT,
    }
}

/// A scratch slice comfortably larger than any geometry here needs,
/// so that a length refusal only ever comes from a test that asked
/// for one.
fn scratch() -> std::vec::Vec<u8> {
    vec![0u8; 64 * 512]
}

/// The error a refusal returns, discarding the plan a success
/// would have returned. A refusal is compared as an error rather
/// than as a whole `Result`, because [`MetadataPlan`] holds
/// borrowed slices and is deliberately not `PartialEq`.
fn refusal(opts: &VmdkSparseExtentOpts, buf: &mut [u8]) -> Option<CreateError> {
    plan_vmdk_sparse_extent(opts, buf).err()
}

/// The three writes, in the order the planner returns them, with
/// their offsets taken from `base` and a measured
/// `(rgd, gd)` in VMDK sectors.
fn assert_regions(plan: &MetadataPlan<'_>, base: u64, rgd: u64, gd: u64, directory_len: usize) {
    let writes = plan.writes();
    assert_eq!(writes.len(), 3, "an extent is a header and two directories");
    assert_eq!(
        writes[0].byte_offset, base,
        "header is at the extent's base"
    );
    assert_eq!(writes[0].bytes.len(), 512, "the header is one sector");
    assert_eq!(
        writes[1].byte_offset,
        base + rgd * 512,
        "redundant directory"
    );
    assert_eq!(writes[1].bytes.len(), directory_len);
    assert_eq!(writes[2].byte_offset, base + gd * 512, "primary directory");
    assert_eq!(writes[2].bytes.len(), directory_len);

    let sum: u64 = writes.iter().map(|w| w.bytes.len() as u64).sum();
    assert_eq!(plan.total_metadata_bytes, sum);
    let end: u64 = writes
        .iter()
        .map(|w| w.byte_offset + w.bytes.len() as u64)
        .max()
        .unwrap_or(0);
    assert_eq!(plan.minimum_file_size, end);
}

/// The header a plan's first write holds, parsed.
fn header(plan: &MetadataPlan<'_>) -> vmdk::Vmdk4HeaderFull {
    vmdk::Vmdk4HeaderFull::parse(plan.writes()[0].bytes).expect("parse header")
}

/// Directory entry `index` of a plan's write number `write`.
fn entry(plan: &MetadataPlan<'_>, write: usize, index: usize) -> u32 {
    let bytes = plan.writes()[write].bytes;
    let start = index * 4;
    u32::from_le_bytes(bytes[start..start + 4].try_into().expect("four bytes"))
}

#[test]
fn a_full_extent_is_planned_as_the_measured_geometry() {
    let opts = extent(0, FULL_EXTENT_SECTORS);
    let mut buf = scratch();
    let plan = plan_vmdk_sparse_extent(&opts, &mut buf).expect("plan");
    assert_regions(&plan, 0, 21, 278, 512);
    let parsed = header(&plan);
    assert_eq!(parsed.capacity_sectors, FULL_EXTENT_SECTORS);
    assert_eq!(parsed.rgd_offset_sectors, 21);
    assert_eq!(parsed.gd_offset_sectors, 278);
    assert_eq!(parsed.overhead_sectors, 640);
    assert_eq!(parsed.grain_size_sectors, 128);
    assert_eq!(parsed.num_gtes_per_gt, vmdk::DEFAULT_NUM_GTES_PER_GT);
}

#[test]
fn a_gibibyte_tail_extent_is_planned_as_the_measured_geometry() {
    let opts = extent(SECOND_EXTENT_BASE, 2 * 1024 * 1024);
    let mut buf = scratch();
    let plan = plan_vmdk_sparse_extent(&opts, &mut buf).expect("plan");
    assert_regions(&plan, SECOND_EXTENT_BASE, 21, 150, 512);
    let parsed = header(&plan);
    assert_eq!(parsed.capacity_sectors, 2 * 1024 * 1024);
    assert_eq!(parsed.rgd_offset_sectors, 21);
    assert_eq!(parsed.gd_offset_sectors, 150);
    assert_eq!(parsed.overhead_sectors, 384);
}

#[test]
fn an_unaligned_tail_extent_declares_the_raw_remainder() {
    // 2049 sectors is the tail of a 2049 MiB image, and it is not a
    // whole number of 64 KiB grains. qemu-img declares the raw
    // remainder in the header and rounds only `overhead`, so a
    // planner that rounded the capacity up to a grain -- as the
    // monolithic planner does -- would declare 2176.
    let opts = extent(SECOND_EXTENT_BASE, 2049);
    let mut buf = scratch();
    let plan = plan_vmdk_sparse_extent(&opts, &mut buf).expect("plan");
    assert_regions(&plan, SECOND_EXTENT_BASE, 21, 26, 512);
    let parsed = header(&plan);
    assert_eq!(parsed.capacity_sectors, 2049);
    assert_eq!(parsed.overhead_sectors, 128);
}

#[test]
fn the_header_flags_declare_the_redundant_directory() {
    // 3 is what every qemu-created extent of every pinned version
    // carries: a redundant directory and the newline check.
    let opts = extent(0, FULL_EXTENT_SECTORS);
    let mut buf = scratch();
    let plan = plan_vmdk_sparse_extent(&opts, &mut buf).expect("plan");
    let parsed = header(&plan);
    assert_eq!(parsed.flags, vmdk::FLAG_VALID_NEW_LINE | vmdk::FLAG_USE_RGD);
    assert_eq!(parsed.flags, 3);
    assert_ne!(parsed.rgd_offset_sectors, 0);
}

#[test]
fn the_two_directories_hold_different_bytes() {
    let opts = extent(0, FULL_EXTENT_SECTORS);
    let mut buf = scratch();
    let plan = plan_vmdk_sparse_extent(&opts, &mut buf).expect("plan");
    assert_ne!(
        plan.writes()[1].bytes,
        plan.writes()[2].bytes,
        "each copy addresses its own tables, so the bytes differ",
    );
}

#[test]
fn each_directory_addresses_the_tables_that_follow_it() {
    // A 2 GiB extent at the default grain has 64 grain tables of 4
    // sectors each. The redundant copy's tables start at 22, the
    // sector after that directory; the primary copy's at 279. The
    // remaining 64 slots of each one-sector region are padding.
    let opts = extent(0, FULL_EXTENT_SECTORS);
    let mut buf = scratch();
    let plan = plan_vmdk_sparse_extent(&opts, &mut buf).expect("plan");
    for k in 0..64usize {
        assert_eq!(entry(&plan, 1, k), 22 + 4 * k as u32, "redundant entry {k}");
        assert_eq!(entry(&plan, 2, k), 279 + 4 * k as u32, "primary entry {k}");
    }
    for k in 64..128usize {
        assert_eq!(entry(&plan, 1, k), 0, "redundant padding {k}");
        assert_eq!(entry(&plan, 2, k), 0, "primary padding {k}");
    }
}

#[test]
fn no_write_touches_the_descriptor_area_or_the_grain_tables() {
    // The three regions and nothing else: the extent's embedded
    // descriptor area and both grain table regions are left as the
    // zeros the host's `set_len` already put there, which is also
    // what qemu-img leaves them as.
    let opts = extent(SECOND_EXTENT_BASE, FULL_EXTENT_SECTORS);
    let mut buf = scratch();
    let plan = plan_vmdk_sparse_extent(&opts, &mut buf).expect("plan");
    let untouched = [
        (1u64, 21u64), // descriptor area
        (22, 278),     // the redundant directory's tables
        (279, 535),    // the primary directory's tables
        (535, 640),    // the padding up to the first grain
    ];
    for write in plan.writes() {
        for (from, to) in untouched {
            let start = SECOND_EXTENT_BASE + from * 512;
            let end = SECOND_EXTENT_BASE + to * 512;
            let write_end = write.byte_offset + write.bytes.len() as u64;
            assert!(
                write.byte_offset >= end || write_end <= start,
                "write at {} overlaps sectors {from}..{to}",
                write.byte_offset,
            );
        }
    }
}

#[test]
fn the_plans_writes_do_not_overlap() {
    let opts = extent(SECOND_EXTENT_BASE, FULL_EXTENT_SECTORS);
    let mut buf = scratch();
    let plan = plan_vmdk_sparse_extent(&opts, &mut buf).expect("plan");
    let mut sorted: std::vec::Vec<&MetadataWrite<'_>> = plan.writes().iter().collect();
    sorted.sort_by_key(|w| w.byte_offset);
    for pair in sorted.windows(2) {
        assert!(pair[0].byte_offset + pair[0].bytes.len() as u64 <= pair[1].byte_offset);
    }
}

#[test]
fn three_sectors_of_scratch_are_enough_at_the_default_grain() {
    // 1 + 2 * directory_sectors, and a one-sector directory at the
    // 64 KiB grain: 1,536 bytes, whatever the extent's capacity.
    let opts = extent(0, FULL_EXTENT_SECTORS);
    let mut exact = vec![0u8; 3 * 512];
    assert!(plan_vmdk_sparse_extent(&opts, &mut exact).is_ok());
    let mut short = vec![0u8; 3 * 512 - 1];
    assert_eq!(
        refusal(&opts, &mut short),
        Some(CreateError::ScratchTooSmall),
    );
}

#[test]
fn seventeen_sectors_of_scratch_are_enough_at_the_grain_floor() {
    // A 2 GiB extent at the 4 KiB grain floor needs 1024 grain
    // tables, so each directory is eight sectors: 8,704 bytes. The
    // worst case this planner has, and three orders of magnitude
    // inside the guest's scratch budget, because no grain table is
    // staged.
    let mut opts = extent(0, FULL_EXTENT_SECTORS);
    opts.grain_size = 4096;
    let mut exact = vec![0u8; 17 * 512];
    let plan = plan_vmdk_sparse_extent(&opts, &mut exact).expect("plan");
    assert_regions(&plan, 0, 21, 4125, 8 * 512);
    let mut short = vec![0u8; 17 * 512 - 1];
    assert_eq!(
        refusal(&opts, &mut short),
        Some(CreateError::ScratchTooSmall),
    );
}

#[test]
fn a_zero_capacity_extent_is_refused() {
    let opts = extent(0, 0);
    let mut buf = scratch();
    assert_eq!(
        refusal(&opts, &mut buf),
        Some(CreateError::InvalidVirtualSize),
    );
}

#[test]
fn a_grain_outside_the_supported_range_is_refused() {
    // 4097 is the one that says the grain is checked in bytes: in
    // sectors it would arrive as 8 and be accepted as 4096.
    for grain in [0u32, 1024, 4097, 3072, 131072] {
        let mut opts = extent(0, FULL_EXTENT_SECTORS);
        opts.grain_size = grain;
        let mut buf = scratch();
        assert_eq!(
            refusal(&opts, &mut buf),
            Some(CreateError::InvalidGrainSize),
            "grain {grain} should be refused",
        );
    }
}

#[test]
fn a_device_offset_that_is_not_a_whole_sector_is_refused() {
    for offset in [1u64, 511, 513, 512 * 21 + 1] {
        let opts = extent(offset, FULL_EXTENT_SECTORS);
        let mut buf = scratch();
        assert_eq!(
            refusal(&opts, &mut buf),
            Some(CreateError::InvalidExtentLayout),
            "offset {offset} should be refused",
        );
    }
}

#[test]
fn entries_per_grain_table_that_do_not_fill_a_sector_are_refused() {
    // Zero entries, and a count whose 4-byte entries do not fill a
    // whole sector: a 500-entry table would overlap the next table's
    // first sector. Not a user option -- instar writes the format's
    // 512 -- so it is reported as a layout the planner was handed.
    for entries in [0u32, 500] {
        let mut opts = extent(0, FULL_EXTENT_SECTORS);
        opts.num_gtes_per_gt = entries;
        let mut buf = scratch();
        assert_eq!(
            refusal(&opts, &mut buf),
            Some(CreateError::InvalidExtentLayout),
            "{entries} entries per table should be refused",
        );
    }
}

#[test]
fn a_device_offset_whose_regions_would_overflow_is_refused() {
    // A whole sector, so the alignment check passes, and high
    // enough that the redundant directory's own offset does not
    // fit `u64`.
    let opts = extent(u64::MAX - 511, FULL_EXTENT_SECTORS);
    let mut buf = scratch();
    assert_eq!(refusal(&opts, &mut buf), Some(CreateError::Overflow),);
}

#[test]
fn a_capacity_no_directory_can_address_is_refused() {
    // Two separate ceilings, both reported as a size the format
    // cannot express: a metadata region past the 32-bit offset a
    // directory entry holds, and a table count past the 32-bit
    // index a directory is addressed by.
    for capacity in [5_000_000_000_000u64, 20_000_000_000_000] {
        let mut opts = extent(0, capacity);
        opts.grain_size = 4096;
        let mut buf = scratch();
        assert_eq!(
            refusal(&opts, &mut buf),
            Some(CreateError::InvalidVirtualSize),
            "capacity {capacity} should be refused",
        );
    }
}

#[test]
fn an_extent_layout_refusal_is_not_reported_as_a_size_or_an_option() {
    // The three classes of refusal have to stay apart. A zero capacity
    // and a bad grain are things a user passed and can change; an
    // extent base inside a sector and a grain table that does not fill
    // one are not -- instar lays the extent table out and writes the
    // format's 512 entries per table itself. Reported as a size, the
    // host would render "virtual size out of range for format" and
    // send the user to vary the one thing that is not at fault.
    let mut buf = scratch();
    let mut unaligned = extent(511, FULL_EXTENT_SECTORS);
    assert_eq!(
        refusal(&unaligned, &mut buf),
        Some(CreateError::InvalidExtentLayout),
    );
    unaligned.device_offset = 0;
    unaligned.num_gtes_per_gt = 500;
    assert_eq!(
        refusal(&unaligned, &mut buf),
        Some(CreateError::InvalidExtentLayout),
    );

    // And the two that are a user's to fix keep their own names.
    assert_eq!(
        refusal(&extent(0, 0), &mut buf),
        Some(CreateError::InvalidVirtualSize),
    );
    let mut bad_grain = extent(0, FULL_EXTENT_SECTORS);
    bad_grain.grain_size = 4097;
    assert_eq!(
        refusal(&bad_grain, &mut buf),
        Some(CreateError::InvalidGrainSize),
    );
}

#[test]
fn the_scratch_is_untouched_after_every_refusal() {
    // A caller that reuses one buffer across extents must not have
    // a refused extent's half-built header in it, so every refusal
    // is decided before a byte is written.
    let base = extent(0, FULL_EXTENT_SECTORS);
    let mut refusals = vec![
        extent(0, 0),
        extent(511, FULL_EXTENT_SECTORS),
        extent(u64::MAX - 511, FULL_EXTENT_SECTORS),
    ];
    let mut bad_grain = base;
    bad_grain.grain_size = 4097;
    refusals.push(bad_grain);
    let mut bad_entries = base;
    bad_entries.num_gtes_per_gt = 500;
    refusals.push(bad_entries);

    for opts in refusals {
        let mut buf = vec![0xAAu8; 64 * 512];
        assert!(plan_vmdk_sparse_extent(&opts, &mut buf).is_err());
        assert!(
            buf.iter().all(|b| *b == 0xAA),
            "{opts:?} wrote into the scratch before refusing",
        );
    }

    // The short-scratch refusal, which is the one refusal whose
    // buffer is the thing complained about.
    let mut short = vec![0xAAu8; 512];
    assert_eq!(
        refusal(&base, &mut short),
        Some(CreateError::ScratchTooSmall),
    );
    assert!(short.iter().all(|b| *b == 0xAA));
}
