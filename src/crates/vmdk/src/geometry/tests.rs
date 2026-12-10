//! Tests for a sparse extent's metadata geometry.
//!
//! The expected numbers in the first three tests are measured, not
//! derived here: they come from the header fields and file lengths of
//! real qemu-created `twoGbMaxExtentSparse` extents, identical on all
//! 80 pinned qemu-img versions, and they are written out as literals so
//! that a geometry recomputed from a changed formula disagrees with
//! them rather than following it. Checking them against the pin file
//! itself is a `tools/ci` guard's job, not a Rust test's: a test that
//! read its expectations out of the pin would agree with a misreading
//! of the pin, and a test that reads repository source does not survive
//! being run from an installed package.
//!
//! Each expectation is a whole `SparseGeometry` rather than a handful
//! of fields, so the compiler insists every field is stated and a
//! field that silently holds a neighbouring region's value is caught.
//!
//! The two larger geometries are measured from `monolithicSparse`
//! images, which a 2 GiB extent cap cannot reach, and they are here
//! because they are the only measured cases whose directory spans more
//! than one sector.
//!
//! The directory-fill tests hold measured entries too, as literal
//! sector offsets: the entries below were read back out of real
//! qemu-created extents, byte for byte, on every pinned version, and
//! they are written here as the numbers they were rather than as the
//! formula that produces them. Each fill writes into a buffer
//! poisoned with `0xAA`, so an entry the fill leaves alone fails
//! rather than reading as a plausible zero.

use super::*;
use crate::DEFAULT_NUM_GTES_PER_GT;

/// The 64 KiB grain, in VMDK sectors: the only grain qemu-img creates.
const DEFAULT_GRAIN_SECTORS: u64 = 128;

// ========================================================================
// The three measured `twoGbMaxExtentSparse` geometries
// ========================================================================

#[test]
fn measured_1mib_extent() {
    // One table of 512 entries is four sectors, so two single-entry
    // directories and one table each are all the metadata there is --
    // and the grain rounding then pads 31 sectors out to 128.
    assert_eq!(
        sparse_geometry(2048, DEFAULT_GRAIN_SECTORS, DEFAULT_NUM_GTES_PER_GT),
        Ok(SparseGeometry {
            capacity_sectors: 2048,
            grain_size_sectors: 128,
            num_gtes_per_gt: 512,
            grain_count: 16,
            grain_table_count: 1,
            directory_sectors: 1,
            grain_table_sectors: 4,
            grain_table_region_sectors: 4,
            rgd_offset_sectors: 21,
            rgd_tables_offset_sectors: 22,
            gd_offset_sectors: 26,
            gd_tables_offset_sectors: 27,
            metadata_end_sectors: 31,
            overhead_sectors: 128,
            // A freshly created extent allocates no grain, so its
            // whole measured file length is its metadata.
            metadata_len_bytes: 65536,
        })
    );
}

#[test]
fn measured_1gib_extent() {
    assert_eq!(
        sparse_geometry(2097152, DEFAULT_GRAIN_SECTORS, DEFAULT_NUM_GTES_PER_GT),
        Ok(SparseGeometry {
            capacity_sectors: 2097152,
            grain_size_sectors: 128,
            num_gtes_per_gt: 512,
            grain_count: 16384,
            grain_table_count: 32,
            directory_sectors: 1,
            grain_table_sectors: 4,
            grain_table_region_sectors: 128,
            rgd_offset_sectors: 21,
            rgd_tables_offset_sectors: 22,
            gd_offset_sectors: 150,
            gd_tables_offset_sectors: 151,
            metadata_end_sectors: 279,
            overhead_sectors: 384,
            metadata_len_bytes: 196608,
        })
    );
}

#[test]
fn measured_2gib_extent() {
    // The largest extent `twoGbMaxExtentSparse` produces, and so the
    // largest geometry any pin can corroborate.
    assert_eq!(
        sparse_geometry(4194304, DEFAULT_GRAIN_SECTORS, DEFAULT_NUM_GTES_PER_GT),
        Ok(SparseGeometry {
            capacity_sectors: 4194304,
            grain_size_sectors: 128,
            num_gtes_per_gt: 512,
            grain_count: 32768,
            grain_table_count: 64,
            directory_sectors: 1,
            grain_table_sectors: 4,
            grain_table_region_sectors: 256,
            rgd_offset_sectors: 21,
            rgd_tables_offset_sectors: 22,
            gd_offset_sectors: 278,
            gd_tables_offset_sectors: 279,
            metadata_end_sectors: 535,
            overhead_sectors: 640,
            metadata_len_bytes: 327680,
        })
    );
}

// ========================================================================
// Measured geometries whose directory spans more than one sector
// ========================================================================

#[test]
fn measured_5gib_image_directory_spans_two_sectors() {
    // 160 grain tables is not a multiple of the 128 entries a sector
    // holds, so `directory_sectors` is a real ceiling here. Every
    // 2 GiB-capped extent needs 64 entries or fewer and so cannot
    // tell a ceiling from a hardcoded 1; this geometry can, and it is
    // measured rather than derived -- a 5 GiB `monolithicSparse`
    // image puts its primary directory at sector 663 on every pinned
    // version.
    assert_eq!(
        sparse_geometry(10485760, DEFAULT_GRAIN_SECTORS, DEFAULT_NUM_GTES_PER_GT),
        Ok(SparseGeometry {
            capacity_sectors: 10485760,
            grain_size_sectors: 128,
            num_gtes_per_gt: 512,
            grain_count: 81920,
            grain_table_count: 160,
            directory_sectors: 2,
            grain_table_sectors: 4,
            grain_table_region_sectors: 640,
            rgd_offset_sectors: 21,
            rgd_tables_offset_sectors: 23,
            gd_offset_sectors: 663,
            gd_tables_offset_sectors: 665,
            metadata_end_sectors: 1305,
            overhead_sectors: 1408,
            metadata_len_bytes: 720896,
        })
    );
}

#[test]
fn measured_1tib_image_directory_spans_many_sectors() {
    // The largest measured geometry: 256 sectors of directory sit
    // between each directory and the tables it addresses, so the
    // `directory_sectors` term in a directory entry's value is
    // measured rather than assumed.
    assert_eq!(
        sparse_geometry(2147483648, DEFAULT_GRAIN_SECTORS, DEFAULT_NUM_GTES_PER_GT),
        Ok(SparseGeometry {
            capacity_sectors: 2147483648,
            grain_size_sectors: 128,
            num_gtes_per_gt: 512,
            grain_count: 16777216,
            grain_table_count: 32768,
            directory_sectors: 256,
            grain_table_sectors: 4,
            grain_table_region_sectors: 131072,
            rgd_offset_sectors: 21,
            rgd_tables_offset_sectors: 277,
            gd_offset_sectors: 131349,
            gd_tables_offset_sectors: 131605,
            metadata_end_sectors: 262677,
            overhead_sectors: 262784,
            metadata_len_bytes: 134545408,
        })
    );
}

// ========================================================================
// A non-default grain
// ========================================================================

#[test]
fn smallest_grain_2gib_extent_is_instar_only() {
    // Instar-only, and corroborated by no oracle: qemu-img exposes no
    // grain or cluster size option for `vmdk` and refuses one as an
    // invalid parameter, so no pinned image has a grain but 64 KiB.
    // The create planner accepts the whole 4 KiB..=64 KiB range
    // though, and this is that range's far corner -- 1024 grain
    // tables, eight sectors of directory, 2 MiB of tables per copy --
    // which is the geometry a buffer or bound sized for the default
    // would break on.
    let geometry = sparse_geometry(4194304, 8, DEFAULT_NUM_GTES_PER_GT);
    assert_eq!(
        geometry,
        Ok(SparseGeometry {
            capacity_sectors: 4194304,
            grain_size_sectors: 8,
            num_gtes_per_gt: 512,
            grain_count: 524288,
            grain_table_count: 1024,
            directory_sectors: 8,
            // A table is `num_gtes_per_gt` entries whatever the
            // grain, so the tables grow only through their count.
            grain_table_sectors: 4,
            grain_table_region_sectors: 4096,
            rgd_offset_sectors: 21,
            rgd_tables_offset_sectors: 29,
            gd_offset_sectors: 4125,
            gd_tables_offset_sectors: 4133,
            metadata_end_sectors: 8229,
            overhead_sectors: 8232,
            metadata_len_bytes: 4214784,
        })
    );
}

// ========================================================================
// What the geometry refuses
// ========================================================================

#[test]
fn refuses_zero_capacity() {
    assert_eq!(
        sparse_geometry(0, DEFAULT_GRAIN_SECTORS, DEFAULT_NUM_GTES_PER_GT),
        Err(GeometryError::ZeroCapacity)
    );
}

#[test]
fn refuses_zero_grain() {
    assert_eq!(
        sparse_geometry(2048, 0, DEFAULT_NUM_GTES_PER_GT),
        Err(GeometryError::InvalidGrainSize)
    );
}

#[test]
fn refuses_grain_below_the_floor() {
    // 2 KiB: a power of two, but under the 4 KiB floor.
    assert_eq!(
        sparse_geometry(2048, 4, DEFAULT_NUM_GTES_PER_GT),
        Err(GeometryError::InvalidGrainSize)
    );
}

#[test]
fn refuses_grain_above_the_ceiling() {
    // 128 KiB: a power of two, but over the 64 KiB ceiling.
    assert_eq!(
        sparse_geometry(2048, 256, DEFAULT_NUM_GTES_PER_GT),
        Err(GeometryError::InvalidGrainSize)
    );
}

#[test]
fn refuses_grain_that_is_not_a_power_of_two() {
    // 12 KiB: inside the range, and refused anyway.
    assert_eq!(
        sparse_geometry(2048, 24, DEFAULT_NUM_GTES_PER_GT),
        Err(GeometryError::InvalidGrainSize)
    );
}

#[test]
fn refuses_grain_whose_byte_count_overflows() {
    // A grain measured in sectors that cannot be expressed in bytes is
    // refused as the absurd grain it is, not wrapped into a plausible
    // one.
    assert_eq!(
        sparse_geometry(2048, u64::MAX, DEFAULT_NUM_GTES_PER_GT),
        Err(GeometryError::InvalidGrainSize)
    );
}

#[test]
fn refuses_zero_entries_per_table() {
    assert_eq!(
        sparse_geometry(2048, DEFAULT_GRAIN_SECTORS, 0),
        Err(GeometryError::InvalidEntriesPerTable)
    );
}

#[test]
fn refuses_entries_per_table_that_are_not_whole_sectors() {
    // 500 entries is 2000 bytes: a table that would end part way
    // through a sector, so the next table's first sector would hold
    // the tail of this one.
    assert_eq!(
        sparse_geometry(2048, DEFAULT_GRAIN_SECTORS, 500),
        Err(GeometryError::InvalidEntriesPerTable)
    );
}

#[test]
fn refuses_a_capacity_needing_more_tables_than_a_directory_counts() {
    // The largest capacity expressible, at the smallest grain: the
    // table count passes 2^32 long before any offset is derived from
    // it, and truncating the count would declare a directory far
    // smaller than the address space it has to cover.
    assert_eq!(
        sparse_geometry(u64::MAX, 8, DEFAULT_NUM_GTES_PER_GT),
        Err(GeometryError::TooManyGrainTables)
    );
}

#[test]
fn refuses_a_table_a_directory_entry_cannot_address() {
    // 1 PiB at a 4 KiB grain with 128 entries per table: 2^31 tables,
    // which a 32-bit count holds, sitting at sector offsets past
    // `u32::MAX`, which a 4-byte directory entry does not. Distinct
    // from the count bound above, and the bound a growing capacity
    // reaches first.
    assert_eq!(
        sparse_geometry(2199023255552, 8, 128),
        Err(GeometryError::TableUnaddressable)
    );
}

// ========================================================================
// Internal consistency
// ========================================================================

/// Assert every invariant a layout holds whatever its grain or
/// capacity: the four metadata regions tile the space between the
/// descriptor and `metadata_end_sectors` without overlapping or leaving
/// a gap, each directory addresses exactly the tables the capacity
/// needs, and the overhead is the metadata rounded up by less than one
/// grain.
///
/// Shared between the measured geometries below and the grain-and-span
/// matrix at the end of this file, so that the invariants have one
/// statement rather than one per caller: a cell of the matrix is held to
/// the same rules as a geometry a real image was measured for.
fn assert_layout_invariants(label: &str, geometry: &SparseGeometry) {
    let grain = geometry.grain_size_sectors;
    let capacity = geometry.capacity_sectors;
    // The regions in file order, each as its start and its length, so
    // that "they do not overlap" is asserted as the stronger property
    // the format needs: each one begins exactly where the one before it
    // ended, and the first begins after the header and the descriptor.
    // A zero-length region would satisfy a non-overlap test while
    // putting two regions at one offset, so each length is checked too.
    let regions = [
        (
            "the redundant directory",
            geometry.rgd_offset_sectors,
            geometry.directory_sectors,
        ),
        (
            "the redundant grain tables",
            geometry.rgd_tables_offset_sectors,
            geometry.grain_table_region_sectors,
        ),
        (
            "the primary directory",
            geometry.gd_offset_sectors,
            geometry.directory_sectors,
        ),
        (
            "the primary grain tables",
            geometry.gd_tables_offset_sectors,
            geometry.grain_table_region_sectors,
        ),
    ];
    let mut region_end = HEADER_SECTORS + DESC_SECTORS;
    for (name, start, length) in regions {
        assert!(
            length > 0,
            "{label} {capacity}/{grain}: {name} occupies at least one sector"
        );
        assert_eq!(
            start, region_end,
            "{label} {capacity}/{grain}: {name} starts where the region before it ends"
        );
        region_end = start + length;
    }
    assert_eq!(
        geometry.metadata_end_sectors, region_end,
        "{label} {capacity}/{grain}: the metadata ends where the primary grain tables end"
    );

    // Each directory addresses exactly `grain_table_count` tables, and
    // that count is exactly what the capacity needs: every grain has an
    // entry, and dropping one table would leave a grain unaddressed.
    let entries_per_table = u64::from(geometry.num_gtes_per_gt);
    let addressable = geometry.grain_table_count * entries_per_table;
    assert!(
        addressable >= geometry.grain_count,
        "{label} {capacity}/{grain}: every grain has a table entry"
    );
    assert!(
        addressable - entries_per_table < geometry.grain_count,
        "{label} {capacity}/{grain}: no table is addressed that no grain needs"
    );
    assert_eq!(
        geometry.grain_table_region_sectors,
        geometry.grain_table_count * geometry.grain_table_sectors,
        "{label} {capacity}/{grain}: a table region is its tables laid end to end"
    );
    assert_eq!(
        geometry.grain_table_sectors * crate::VMDK_SECTOR,
        entries_per_table * DIRECTORY_ENTRY_LEN,
        "{label} {capacity}/{grain}: a table is its entries rounded to whole sectors"
    );
    // And the directory is exactly as many sectors as those entries
    // need: enough to hold them all, and not one sector more.
    let slots = geometry.directory_sectors * crate::VMDK_SECTOR / DIRECTORY_ENTRY_LEN;
    assert!(
        slots >= geometry.grain_table_count,
        "{label} {capacity}/{grain}: the directory region holds every entry"
    );
    assert!(
        slots - crate::VMDK_SECTOR / DIRECTORY_ENTRY_LEN < geometry.grain_table_count,
        "{label} {capacity}/{grain}: the directory region is no longer than its entries need"
    );

    // Every grain the capacity covers is counted, and no grain beyond
    // it: a partial last grain is whole, and one more would be empty.
    assert!(
        geometry.grain_count * grain >= geometry.capacity_sectors,
        "{label} {capacity}/{grain}: the grains cover the capacity"
    );
    assert!(
        (geometry.grain_count - 1) * grain < geometry.capacity_sectors,
        "{label} {capacity}/{grain}: no grain is counted that the capacity does not reach"
    );

    // `metadata_end_sectors` is inside the overhead, and the padding
    // between them is the grain rounding and nothing more.
    assert!(
        geometry.overhead_sectors >= geometry.metadata_end_sectors,
        "{label} {capacity}/{grain}: the overhead holds the metadata"
    );
    assert!(
        geometry.overhead_sectors - geometry.metadata_end_sectors < grain,
        "{label} {capacity}/{grain}: the padding past the metadata is less than one grain"
    );
    assert_eq!(
        geometry.overhead_sectors % grain,
        0,
        "{label} {capacity}/{grain}: the first grain starts on a grain boundary"
    );
    assert_eq!(
        geometry.metadata_len_bytes,
        geometry.overhead_sectors * crate::VMDK_SECTOR,
        "{label} {capacity}/{grain}: the metadata length is the overhead in bytes"
    );
}

#[test]
fn regions_are_contiguous_and_inside_the_overhead() {
    // The measured geometries, plus two instar-only grains. The whole
    // grain-and-span matrix is held to the same invariants at the end of
    // this file; this case keeps the two measured `monolithicSparse`
    // capacities, which no extent of a split image can reach, inside
    // the same net.
    for (capacity, grain) in [
        (2048, 128),
        (2097152, 128),
        (4194304, 128),
        (10485760, 128),
        (2147483648, 128),
        (4194304, 8),
        (2097152, 16),
        // Not a whole number of grains: 1954 sectors is fifteen whole
        // 128-sector grains and part of a sixteenth. Every other
        // capacity here divides by every grain used, so this is the
        // only case in which rounding the grain count down differs
        // from rounding it up at all.
        (1954, 128),
    ] {
        let geometry = sparse_geometry(capacity, grain, DEFAULT_NUM_GTES_PER_GT).expect("geometry");
        assert_layout_invariants("a measured geometry", &geometry);
    }
}

// ========================================================================
// The grain directories' contents
// ========================================================================

/// One directory sector's worth of buffer, poisoned so that an entry a
/// fill fails to write is a failure rather than a plausible zero.
const POISON: u8 = 0xAA;

/// The directory entry at `index`, as the sector offset it holds.
fn entry_at(buf: &[u8], index: usize) -> u32 {
    let start = index * 4;
    u32::from_le_bytes([buf[start], buf[start + 1], buf[start + 2], buf[start + 3]])
}

/// The first `N` entries of a filled buffer, for comparing against a
/// measured literal run.
fn prefix<const N: usize>(buf: &[u8]) -> [u32; N] {
    let mut entries = [0u32; N];
    for (index, slot) in entries.iter_mut().enumerate() {
        *slot = entry_at(buf, index);
    }
    entries
}

/// Assert that every entry from `from` to the end of `buf` is zero,
/// which is what a directory's slots past its last grain table hold.
fn assert_zero_tail(buf: &[u8], from: usize) {
    let slots = buf.len() / 4;
    for index in from..slots {
        assert_eq!(entry_at(buf, index), 0, "slot {index} is padding");
    }
}

#[test]
fn redundant_directory_of_a_2gib_extent() {
    // Measured: the redundant directory of a 2 GiB extent starts
    // 22, 26, 30, 34 and ends at 274, on every pinned version. The
    // whole 512-byte region is filled in one call, so this also
    // asserts that a buffer which exactly fills the region is
    // accepted.
    let geometry =
        sparse_geometry(4194304, DEFAULT_GRAIN_SECTORS, DEFAULT_NUM_GTES_PER_GT).expect("geometry");
    let mut buf = [POISON; 512];
    assert_eq!(
        fill_grain_directory(&geometry, GrainDirectoryCopy::Redundant, 0, &mut buf),
        Ok(())
    );
    assert_eq!(prefix::<4>(&buf), [22, 26, 30, 34]);
    assert_eq!(entry_at(&buf, 63), 274);
    // 64 grain tables, and 128 slots in the sector that holds them.
    assert_zero_tail(&buf, 64);
}

#[test]
fn primary_directory_of_a_2gib_extent() {
    // Measured: 279, 283, 287, 291 ... 531. Nothing here matches the
    // redundant copy above, which is the point -- each directory
    // addresses the tables immediately following itself.
    let geometry =
        sparse_geometry(4194304, DEFAULT_GRAIN_SECTORS, DEFAULT_NUM_GTES_PER_GT).expect("geometry");
    let mut buf = [POISON; 512];
    assert_eq!(
        fill_grain_directory(&geometry, GrainDirectoryCopy::Primary, 0, &mut buf),
        Ok(())
    );
    assert_eq!(prefix::<4>(&buf), [279, 283, 287, 291]);
    assert_eq!(entry_at(&buf, 63), 531);
    assert_zero_tail(&buf, 64);
}

#[test]
fn redundant_directory_of_a_1gib_extent() {
    // Measured, from the third extent of a 5 GiB split image: 22, 26
    // ... 146. The first entry is the same 22 as the 2 GiB extent --
    // a one-sector directory always starts at sector 22 -- and the
    // last is where the smaller table count puts it.
    let geometry =
        sparse_geometry(2097152, DEFAULT_GRAIN_SECTORS, DEFAULT_NUM_GTES_PER_GT).expect("geometry");
    let mut buf = [POISON; 512];
    assert_eq!(
        fill_grain_directory(&geometry, GrainDirectoryCopy::Redundant, 0, &mut buf),
        Ok(())
    );
    assert_eq!(prefix::<2>(&buf), [22, 26]);
    assert_eq!(entry_at(&buf, 31), 146);
    assert_zero_tail(&buf, 32);
}

#[test]
fn primary_directory_of_a_1gib_extent() {
    // Measured: 151, 155 ... 275.
    let geometry =
        sparse_geometry(2097152, DEFAULT_GRAIN_SECTORS, DEFAULT_NUM_GTES_PER_GT).expect("geometry");
    let mut buf = [POISON; 512];
    assert_eq!(
        fill_grain_directory(&geometry, GrainDirectoryCopy::Primary, 0, &mut buf),
        Ok(())
    );
    assert_eq!(prefix::<2>(&buf), [151, 155]);
    assert_eq!(entry_at(&buf, 31), 275);
    assert_zero_tail(&buf, 32);
}

#[test]
fn single_table_extent_has_one_entry_and_a_zero_tail() {
    // Measured on every one of the 320 sparse extent files the version
    // sweep produced: a 1 MiB extent needs one grain table, so its
    // redundant directory is the single entry 22, its primary
    // directory the single entry 27, and the remaining 127 slots of
    // each sector are zero. A fill that wrote the formula into them
    // would address 127 grain tables that do not exist.
    let geometry =
        sparse_geometry(2048, DEFAULT_GRAIN_SECTORS, DEFAULT_NUM_GTES_PER_GT).expect("geometry");
    assert_eq!(geometry.grain_table_count, 1);

    let mut redundant = [POISON; 512];
    assert_eq!(
        fill_grain_directory(&geometry, GrainDirectoryCopy::Redundant, 0, &mut redundant),
        Ok(())
    );
    assert_eq!(entry_at(&redundant, 0), 22);
    assert_zero_tail(&redundant, 1);

    let mut primary = [POISON; 512];
    assert_eq!(
        fill_grain_directory(&geometry, GrainDirectoryCopy::Primary, 0, &mut primary),
        Ok(())
    );
    assert_eq!(entry_at(&primary, 0), 27);
    assert_zero_tail(&primary, 1);
}

#[test]
fn fill_starting_mid_region() {
    // No state carries between calls, so a caller can start anywhere:
    // entry 32 of the 2 GiB extent's primary directory is 279 + 32 * 4
    // whether or not entries 0 to 31 were ever asked for.
    let geometry =
        sparse_geometry(4194304, DEFAULT_GRAIN_SECTORS, DEFAULT_NUM_GTES_PER_GT).expect("geometry");
    let mut buf = [POISON; 64];
    assert_eq!(
        fill_grain_directory(&geometry, GrainDirectoryCopy::Primary, 32, &mut buf),
        Ok(())
    );
    assert_eq!(prefix::<4>(&buf), [407, 411, 415, 419]);
    // Sixteen entries, so the last is entry 47.
    assert_eq!(entry_at(&buf, 15), 467);
}

#[test]
fn fill_spanning_the_last_table_and_the_padding() {
    // A slot that straddles the end of the meaningful entries: the
    // last four tables, then four zero slots. This is the boundary a
    // fill gets wrong by one in either direction.
    let geometry =
        sparse_geometry(4194304, DEFAULT_GRAIN_SECTORS, DEFAULT_NUM_GTES_PER_GT).expect("geometry");
    let mut buf = [POISON; 32];
    assert_eq!(
        fill_grain_directory(&geometry, GrainDirectoryCopy::Primary, 60, &mut buf),
        Ok(())
    );
    assert_eq!(prefix::<4>(&buf), [519, 523, 527, 531]);
    assert_zero_tail(&buf, 4);
}

#[test]
fn streams_a_multi_sector_directory_through_one_slot() {
    // Instar-only, and the geometry the 64 KiB grain cannot reach: a
    // 2 GiB extent at the 4 KiB grain has 1024 grain tables and so an
    // eight-sector directory, which is the only way a fill sized for a
    // single sector shows up. Streamed a sector at a time, as a guest
    // writing through a bounded slot would.
    let geometry = sparse_geometry(4194304, 8, DEFAULT_NUM_GTES_PER_GT).expect("geometry");
    assert_eq!(geometry.directory_sectors, 8);
    assert_eq!(geometry.grain_table_count, 1024);

    for sector in 0..geometry.directory_sectors {
        let first_entry = sector * 128;
        let mut buf = [POISON; 512];
        assert_eq!(
            fill_grain_directory(
                &geometry,
                GrainDirectoryCopy::Primary,
                first_entry,
                &mut buf
            ),
            Ok(())
        );
        for index in 0..128u64 {
            let table = first_entry + index;
            let expected = geometry.gd_tables_offset_sectors + table * geometry.grain_table_sectors;
            assert_eq!(
                u64::from(entry_at(&buf, index as usize)),
                expected,
                "sector {sector}, entry {table}"
            );
        }
    }
    // Every slot of this region is a real grain table, so the eighth
    // sector ends on the last one and there is no padding.
    let mut buf = [POISON; 512];
    assert_eq!(
        fill_grain_directory(&geometry, GrainDirectoryCopy::Primary, 7 * 128, &mut buf),
        Ok(())
    );
    assert_eq!(entry_at(&buf, 127), 8225);
}

#[test]
fn each_copy_addresses_the_tables_that_follow_it() {
    // The one thing the arithmetic alone does not settle, asserted
    // structurally rather than against a literal: every entry of the
    // redundant copy lands inside the redundant table region, every
    // entry of the primary copy inside the primary one, the stride is
    // the geometry's own `grain_table_sectors`, and the two copies
    // agree at no index at all. A fill that took the far copy's base
    // fails all four.
    for (capacity, grain) in [(2048, 128), (2097152, 128), (4194304, 128), (4194304, 8)] {
        let geometry = sparse_geometry(capacity, grain, DEFAULT_NUM_GTES_PER_GT).expect("geometry");
        let region_bytes = (geometry.directory_sectors * 512) as usize;
        let mut redundant = [POISON; 4096];
        let mut primary = [POISON; 4096];
        let redundant = &mut redundant[..region_bytes];
        let primary = &mut primary[..region_bytes];
        assert_eq!(
            fill_grain_directory(&geometry, GrainDirectoryCopy::Redundant, 0, redundant),
            Ok(())
        );
        assert_eq!(
            fill_grain_directory(&geometry, GrainDirectoryCopy::Primary, 0, primary),
            Ok(())
        );

        for table in 0..geometry.grain_table_count {
            let index = table as usize;
            let in_redundant = u64::from(entry_at(redundant, index));
            let in_primary = u64::from(entry_at(primary, index));
            assert_eq!(
                in_redundant,
                geometry.rgd_tables_offset_sectors + table * geometry.grain_table_sectors,
                "{capacity}/{grain}: redundant entry {table}"
            );
            assert_eq!(
                in_primary,
                geometry.gd_tables_offset_sectors + table * geometry.grain_table_sectors,
                "{capacity}/{grain}: primary entry {table}"
            );
            assert!(
                in_redundant >= geometry.rgd_tables_offset_sectors
                    && in_redundant < geometry.gd_offset_sectors,
                "{capacity}/{grain}: redundant entry {table} is inside the redundant tables"
            );
            assert!(
                in_primary >= geometry.gd_tables_offset_sectors
                    && in_primary < geometry.metadata_end_sectors,
                "{capacity}/{grain}: primary entry {table} is inside the primary tables"
            );
            assert_ne!(
                in_redundant, in_primary,
                "{capacity}/{grain}: the copies differ at entry {table}"
            );
        }
        assert_zero_tail(redundant, geometry.grain_table_count as usize);
        assert_zero_tail(primary, geometry.grain_table_count as usize);
    }
}

// ========================================================================
// What the directory fill refuses
// ========================================================================

#[test]
fn refuses_a_buffer_that_is_not_a_multiple_of_four() {
    // An entry is four bytes, so ten bytes is two entries and a
    // fragment, and a fragment is an entry some other call would have
    // to finish.
    let geometry =
        sparse_geometry(4194304, DEFAULT_GRAIN_SECTORS, DEFAULT_NUM_GTES_PER_GT).expect("geometry");
    let mut buf = [POISON; 10];
    assert_eq!(
        fill_grain_directory(&geometry, GrainDirectoryCopy::Primary, 0, &mut buf),
        Err(GrainDirectoryFillError::UnalignedBuffer)
    );
}

#[test]
fn refuses_a_request_reaching_past_the_region() {
    // The region is one sector, so it has 128 slots: a call that would
    // write slot 128 is refused whether it starts inside the region or
    // at its end, and the directory's own table count is not the bound
    // -- the slots past it are the region's padding and may be asked
    // for.
    let geometry =
        sparse_geometry(4194304, DEFAULT_GRAIN_SECTORS, DEFAULT_NUM_GTES_PER_GT).expect("geometry");
    let mut buf = [POISON; 64];
    assert_eq!(
        fill_grain_directory(&geometry, GrainDirectoryCopy::Primary, 120, &mut buf),
        Err(GrainDirectoryFillError::PastRegion)
    );
    let mut one_entry = [POISON; 4];
    assert_eq!(
        fill_grain_directory(&geometry, GrainDirectoryCopy::Primary, 128, &mut one_entry),
        Err(GrainDirectoryFillError::PastRegion)
    );
    // The last slot the region does hold is accepted.
    assert_eq!(
        fill_grain_directory(&geometry, GrainDirectoryCopy::Primary, 127, &mut one_entry),
        Ok(())
    );
}

#[test]
fn refuses_a_geometry_with_no_grain_table_to_address() {
    // `sparse_geometry` returns neither of these -- a zero capacity is
    // refused outright and a table is always whole sectors -- but
    // `SparseGeometry`'s fields are public, so a caller can assemble
    // one. A zero stride would give every entry the same value, which
    // is a directory pointing 64 times at one table.
    let valid =
        sparse_geometry(4194304, DEFAULT_GRAIN_SECTORS, DEFAULT_NUM_GTES_PER_GT).expect("geometry");
    let mut buf = [POISON; 512];

    let mut no_tables = valid;
    no_tables.grain_table_count = 0;
    assert_eq!(
        fill_grain_directory(&no_tables, GrainDirectoryCopy::Primary, 0, &mut buf),
        Err(GrainDirectoryFillError::DegenerateGeometry)
    );

    let mut no_stride = valid;
    no_stride.grain_table_sectors = 0;
    assert_eq!(
        fill_grain_directory(&no_stride, GrainDirectoryCopy::Primary, 0, &mut buf),
        Err(GrainDirectoryFillError::DegenerateGeometry)
    );
}

#[test]
fn refuses_a_geometry_with_more_tables_than_its_region_holds() {
    // 129 tables and one sector of directory: the 129th entry has
    // nowhere to live, so the region does not describe the extent it
    // claims to.
    let mut geometry =
        sparse_geometry(4194304, DEFAULT_GRAIN_SECTORS, DEFAULT_NUM_GTES_PER_GT).expect("geometry");
    geometry.grain_table_count = 129;
    let mut buf = [POISON; 512];
    assert_eq!(
        fill_grain_directory(&geometry, GrainDirectoryCopy::Primary, 0, &mut buf),
        Err(GrainDirectoryFillError::DegenerateGeometry)
    );
}

#[test]
fn refuses_a_table_a_four_byte_entry_cannot_address() {
    // A geometry whose primary tables sit past `u32::MAX`:
    // `sparse_geometry` refuses to produce one, and a fill handed one
    // refuses rather than truncating the offset into the extent's own
    // metadata. The bound is each copy's own, so the redundant copy of
    // the same geometry is still filled.
    let mut geometry =
        sparse_geometry(4194304, DEFAULT_GRAIN_SECTORS, DEFAULT_NUM_GTES_PER_GT).expect("geometry");
    geometry.gd_offset_sectors = u64::from(u32::MAX);
    let mut buf = [POISON; 512];
    assert_eq!(
        fill_grain_directory(&geometry, GrainDirectoryCopy::Primary, 0, &mut buf),
        Err(GrainDirectoryFillError::TableUnaddressable)
    );
    assert_eq!(
        fill_grain_directory(&geometry, GrainDirectoryCopy::Redundant, 0, &mut buf),
        Ok(())
    );
}

#[test]
fn errors_leave_the_buffer_untouched() {
    // Every refusal is decided before a byte is written, so a caller
    // that ignores the error and writes the buffer out writes what it
    // already had rather than a directory half addressing its tables.
    let valid =
        sparse_geometry(4194304, DEFAULT_GRAIN_SECTORS, DEFAULT_NUM_GTES_PER_GT).expect("geometry");
    let mut degenerate = valid;
    degenerate.grain_table_sectors = 0;
    let mut unaddressable = valid;
    unaddressable.gd_offset_sectors = u64::from(u32::MAX);

    // An unaligned buffer is a length the others cannot have, so it
    // carries its own case.
    let mut unaligned = [POISON; 10];
    assert!(fill_grain_directory(&valid, GrainDirectoryCopy::Primary, 0, &mut unaligned).is_err());
    assert!(
        unaligned.iter().all(|byte| *byte == POISON),
        "an unaligned buffer is untouched"
    );

    for (label, geometry, first_entry) in [
        ("past the region", &valid, 120u64),
        ("a degenerate geometry", &degenerate, 0),
        ("an unaddressable table", &unaddressable, 0),
    ] {
        let mut buf = [POISON; 64];
        assert!(
            fill_grain_directory(geometry, GrainDirectoryCopy::Primary, first_entry, &mut buf)
                .is_err(),
            "{label} is an error"
        );
        assert!(
            buf.iter().all(|byte| *byte == POISON),
            "{label} leaves the buffer untouched"
        );
    }
}

// ========================================================================
// The grain and span matrix
// ========================================================================
//
// Three grain sizes crossed with four extent spans, as twelve expected
// geometries written out in full. The crossing is the point: a buffer or
// bound sized for one geometry passes every test that only ever asks for
// that geometry, and this repository has shipped exactly that defect --
// a staging buffer sized for the default cluster refused every larger
// one, and nothing noticed until a cluster-size matrix was written. So
// this is a correctness criterion rather than extra coverage, and the
// cell that does the work is the 4 KiB grain on a 2 GiB extent: 1024
// grain tables and an eight-sector directory, the only cell where a fill
// sized for a single sector shows up.
//
// The 64 KiB column is the only one with an oracle. It is the grain
// every pinned qemu-img version produces, its numbers are the header
// fields of real qemu-created extents, and
// `tools/ci/check-vmdk-sparse-geometry.py` checks these literals against
// every sparse extent of every pinned version -- which a Rust test
// cannot do, having no JSON parser and no repository around it when the
// suite runs from an installed package.
//
// The 4 KiB and 8 KiB columns are instar-only, and no pin for them can
// ever exist: qemu-img exposes no grain or cluster size option for
// `vmdk` at all, and refuses `grain_size` as an invalid parameter on all
// 80 pinned versions, so there is no qemu-created image at those grains
// to compare against and never will be -- nobody should go looking for
// one. They are not invented geometries either, since the create planner
// accepts any power of two from 4 KiB to 64 KiB, so what they are held
// to is the formula and `assert_layout_invariants` above.
//
// The fourth span is the 1 MiB final extent of a 2049 MiB image, whose
// geometry is a standalone 1 MiB extent's because an extent's geometry is
// a function of that extent's own capacity and not of the image it
// belongs to. The repetition in the table is the assertion, and the last
// test in this file is what reads it that way.

/// One cell of the matrix: a grain and a span, named as the matrix
/// names them, and the geometry the crossing produces.
struct Cell {
    /// The grain, which names the column.
    grain: &'static str,
    /// The extent span, which names the row.
    span: &'static str,
    /// The geometry the two produce, stated in full so that the
    /// compiler insists on every field.
    expected: SparseGeometry,
}

const GRAIN_4K: &str = "4 KiB";
const GRAIN_8K: &str = "8 KiB";
const GRAIN_64K: &str = "64 KiB";

const SPAN_1MIB: &str = "a 1 MiB extent";
const SPAN_1GIB: &str = "a 1 GiB extent";
const SPAN_2GIB: &str = "a 2 GiB extent";
const SPAN_2049MIB_FINAL: &str = "the 1 MiB final extent of a 2049 MiB image";

/// The matrix, grain by grain. A `static` rather than a `const` so a
/// lookup can hand out a reference into it.
static MATRIX: [Cell; 12] = [
    // --- The 4 KiB grain: instar-only, no pin can exist ---------------
    Cell {
        grain: GRAIN_4K,
        span: SPAN_1MIB,
        expected: SparseGeometry {
            capacity_sectors: 2048,
            grain_size_sectors: 8,
            num_gtes_per_gt: 512,
            grain_count: 256,
            grain_table_count: 1,
            directory_sectors: 1,
            grain_table_sectors: 4,
            grain_table_region_sectors: 4,
            rgd_offset_sectors: 21,
            rgd_tables_offset_sectors: 22,
            gd_offset_sectors: 26,
            gd_tables_offset_sectors: 27,
            metadata_end_sectors: 31,
            // The smallest overhead any geometry has: the metadata of
            // the smallest extent, rounded up by the smallest grain.
            overhead_sectors: 32,
            metadata_len_bytes: 16384,
        },
    },
    Cell {
        grain: GRAIN_4K,
        span: SPAN_1GIB,
        expected: SparseGeometry {
            capacity_sectors: 2097152,
            grain_size_sectors: 8,
            num_gtes_per_gt: 512,
            grain_count: 262144,
            grain_table_count: 512,
            directory_sectors: 4,
            grain_table_sectors: 4,
            grain_table_region_sectors: 2048,
            rgd_offset_sectors: 21,
            rgd_tables_offset_sectors: 25,
            gd_offset_sectors: 2073,
            gd_tables_offset_sectors: 2077,
            metadata_end_sectors: 4125,
            overhead_sectors: 4128,
            metadata_len_bytes: 2113536,
        },
    },
    Cell {
        grain: GRAIN_4K,
        span: SPAN_2GIB,
        expected: SparseGeometry {
            capacity_sectors: 4194304,
            grain_size_sectors: 8,
            num_gtes_per_gt: 512,
            grain_count: 524288,
            // The corner of the whole matrix: 1024 tables, so 2 MiB of
            // tables per copy and an eight-sector directory.
            grain_table_count: 1024,
            directory_sectors: 8,
            grain_table_sectors: 4,
            grain_table_region_sectors: 4096,
            rgd_offset_sectors: 21,
            rgd_tables_offset_sectors: 29,
            gd_offset_sectors: 4125,
            gd_tables_offset_sectors: 4133,
            metadata_end_sectors: 8229,
            overhead_sectors: 8232,
            metadata_len_bytes: 4214784,
        },
    },
    Cell {
        grain: GRAIN_4K,
        span: SPAN_2049MIB_FINAL,
        expected: SparseGeometry {
            capacity_sectors: 2048,
            grain_size_sectors: 8,
            num_gtes_per_gt: 512,
            grain_count: 256,
            grain_table_count: 1,
            directory_sectors: 1,
            grain_table_sectors: 4,
            grain_table_region_sectors: 4,
            rgd_offset_sectors: 21,
            rgd_tables_offset_sectors: 22,
            gd_offset_sectors: 26,
            gd_tables_offset_sectors: 27,
            metadata_end_sectors: 31,
            overhead_sectors: 32,
            metadata_len_bytes: 16384,
        },
    },
    // --- The 8 KiB grain: instar-only, no pin can exist ---------------
    Cell {
        grain: GRAIN_8K,
        span: SPAN_1MIB,
        expected: SparseGeometry {
            capacity_sectors: 2048,
            grain_size_sectors: 16,
            num_gtes_per_gt: 512,
            grain_count: 128,
            grain_table_count: 1,
            directory_sectors: 1,
            grain_table_sectors: 4,
            grain_table_region_sectors: 4,
            rgd_offset_sectors: 21,
            rgd_tables_offset_sectors: 22,
            gd_offset_sectors: 26,
            gd_tables_offset_sectors: 27,
            metadata_end_sectors: 31,
            // 31 sectors of metadata rounds to 32 at the 4 KiB grain
            // and to 32 at the 8 KiB grain as well, which is the one
            // coincidence in this column.
            overhead_sectors: 32,
            metadata_len_bytes: 16384,
        },
    },
    Cell {
        grain: GRAIN_8K,
        span: SPAN_1GIB,
        expected: SparseGeometry {
            capacity_sectors: 2097152,
            grain_size_sectors: 16,
            num_gtes_per_gt: 512,
            grain_count: 131072,
            grain_table_count: 256,
            // Two sectors: the only directory size in the matrix that
            // neither the measured column nor the 4 KiB column reaches.
            directory_sectors: 2,
            grain_table_sectors: 4,
            grain_table_region_sectors: 1024,
            rgd_offset_sectors: 21,
            rgd_tables_offset_sectors: 23,
            gd_offset_sectors: 1047,
            gd_tables_offset_sectors: 1049,
            metadata_end_sectors: 2073,
            overhead_sectors: 2080,
            metadata_len_bytes: 1064960,
        },
    },
    Cell {
        grain: GRAIN_8K,
        span: SPAN_2GIB,
        expected: SparseGeometry {
            capacity_sectors: 4194304,
            grain_size_sectors: 16,
            num_gtes_per_gt: 512,
            grain_count: 262144,
            grain_table_count: 512,
            directory_sectors: 4,
            grain_table_sectors: 4,
            grain_table_region_sectors: 2048,
            rgd_offset_sectors: 21,
            rgd_tables_offset_sectors: 25,
            gd_offset_sectors: 2073,
            gd_tables_offset_sectors: 2077,
            metadata_end_sectors: 4125,
            overhead_sectors: 4128,
            metadata_len_bytes: 2113536,
        },
    },
    Cell {
        grain: GRAIN_8K,
        span: SPAN_2049MIB_FINAL,
        expected: SparseGeometry {
            capacity_sectors: 2048,
            grain_size_sectors: 16,
            num_gtes_per_gt: 512,
            grain_count: 128,
            grain_table_count: 1,
            directory_sectors: 1,
            grain_table_sectors: 4,
            grain_table_region_sectors: 4,
            rgd_offset_sectors: 21,
            rgd_tables_offset_sectors: 22,
            gd_offset_sectors: 26,
            gd_tables_offset_sectors: 27,
            metadata_end_sectors: 31,
            overhead_sectors: 32,
            metadata_len_bytes: 16384,
        },
    },
    // --- The 64 KiB grain: measured, and guarded against the pin -----
    Cell {
        grain: GRAIN_64K,
        span: SPAN_1MIB,
        expected: SparseGeometry {
            capacity_sectors: 2048,
            grain_size_sectors: 128,
            num_gtes_per_gt: 512,
            grain_count: 16,
            grain_table_count: 1,
            directory_sectors: 1,
            grain_table_sectors: 4,
            grain_table_region_sectors: 4,
            rgd_offset_sectors: 21,
            rgd_tables_offset_sectors: 22,
            gd_offset_sectors: 26,
            gd_tables_offset_sectors: 27,
            metadata_end_sectors: 31,
            overhead_sectors: 128,
            metadata_len_bytes: 65536,
        },
    },
    Cell {
        grain: GRAIN_64K,
        span: SPAN_1GIB,
        expected: SparseGeometry {
            capacity_sectors: 2097152,
            grain_size_sectors: 128,
            num_gtes_per_gt: 512,
            grain_count: 16384,
            grain_table_count: 32,
            directory_sectors: 1,
            grain_table_sectors: 4,
            grain_table_region_sectors: 128,
            rgd_offset_sectors: 21,
            rgd_tables_offset_sectors: 22,
            gd_offset_sectors: 150,
            gd_tables_offset_sectors: 151,
            metadata_end_sectors: 279,
            overhead_sectors: 384,
            metadata_len_bytes: 196608,
        },
    },
    Cell {
        grain: GRAIN_64K,
        span: SPAN_2GIB,
        expected: SparseGeometry {
            capacity_sectors: 4194304,
            grain_size_sectors: 128,
            num_gtes_per_gt: 512,
            grain_count: 32768,
            grain_table_count: 64,
            directory_sectors: 1,
            grain_table_sectors: 4,
            grain_table_region_sectors: 256,
            rgd_offset_sectors: 21,
            rgd_tables_offset_sectors: 22,
            gd_offset_sectors: 278,
            gd_tables_offset_sectors: 279,
            metadata_end_sectors: 535,
            overhead_sectors: 640,
            metadata_len_bytes: 327680,
        },
    },
    Cell {
        grain: GRAIN_64K,
        span: SPAN_2049MIB_FINAL,
        expected: SparseGeometry {
            capacity_sectors: 2048,
            grain_size_sectors: 128,
            num_gtes_per_gt: 512,
            grain_count: 16,
            grain_table_count: 1,
            directory_sectors: 1,
            grain_table_sectors: 4,
            grain_table_region_sectors: 4,
            rgd_offset_sectors: 21,
            rgd_tables_offset_sectors: 22,
            gd_offset_sectors: 26,
            gd_tables_offset_sectors: 27,
            metadata_end_sectors: 31,
            overhead_sectors: 128,
            metadata_len_bytes: 65536,
        },
    },
];

/// The matrix cell at `grain` crossed with `span`, by the names the
/// table states, so a test naming a cell cannot silently read another.
fn cell(grain: &str, span: &str) -> &'static SparseGeometry {
    let found = MATRIX
        .iter()
        .find(|cell| cell.grain == grain && cell.span == span);
    &found
        .expect("every crossing of the matrix is in the table")
        .expected
}

#[test]
fn every_matrix_cell_is_the_geometry_it_states() {
    for Cell {
        grain,
        span,
        expected,
    } in &MATRIX
    {
        assert_eq!(
            sparse_geometry(
                expected.capacity_sectors,
                expected.grain_size_sectors,
                expected.num_gtes_per_gt
            ),
            Ok(*expected),
            "{grain} grain, {span}"
        );
    }
}

#[test]
fn every_matrix_cell_is_internally_consistent() {
    // What the instar-only columns are held to in place of a pin: the
    // regions tile the metadata without overlapping, each directory
    // addresses exactly the tables the capacity needs, the metadata ends
    // inside the overhead, and the overhead is a whole number of grains.
    for Cell {
        grain,
        span,
        expected,
    } in &MATRIX
    {
        assert_layout_invariants(grain, expected);
        assert!(
            expected.directory_sectors > 0 && expected.grain_table_count > 0,
            "{grain} grain, {span}: the cell describes a real extent"
        );
    }
}

#[test]
fn the_matrix_crosses_four_directory_sizes() {
    // Without this the matrix could be twelve cells of one shape, and
    // every test over it would prove as little as a single geometry
    // does. The measured column cannot reach past a one-sector
    // directory at all -- a 2 GiB extent at the 64 KiB grain needs 64
    // entries -- so these four sizes are what makes a bound sized for
    // the default geometry fail here.
    for want in [1u64, 2, 4, 8] {
        assert!(
            MATRIX
                .iter()
                .any(|cell| cell.expected.directory_sectors == want),
            "the matrix has no cell whose directory is {want} sectors"
        );
    }
    // And the table counts span three orders of magnitude, so the
    // table region is not one size either.
    assert_eq!(
        MATRIX
            .iter()
            .map(|cell| cell.expected.grain_table_count)
            .min(),
        Some(1)
    );
    assert_eq!(
        MATRIX
            .iter()
            .map(|cell| cell.expected.grain_table_count)
            .max(),
        Some(1024)
    );
}

#[test]
fn the_largest_extent_geometry_has_scratch_headroom() {
    // The guest reserves `GUEST_CREATE_SCRATCH_LIMIT` bytes of its
    // scratch for a create's metadata plan, and the largest geometry an
    // extent of a split image can have is the 4 KiB grain on a 2 GiB
    // extent, since the subformat caps an extent at 2 GiB. That corner
    // is 2.00 MiB of grain tables per copy and 4.02 MiB of metadata in
    // all, which fits with very nearly as much again left over.
    //
    // Headroom, not a refusal: no geometry in the range an extent can
    // be asked for exceeds the limit, so there is no over-scratch branch
    // to test and a test written as though there were would be
    // asserting something unreachable.
    let limit = u64::try_from(shared::GUEST_CREATE_SCRATCH_LIMIT).expect("the limit fits a u64");
    assert_eq!(limit, 8 * 1024 * 1024, "the limit this headroom is against");

    let corner = cell(GRAIN_4K, SPAN_2GIB);
    assert_eq!(corner.grain_table_count, 1024);
    assert_eq!(
        corner.grain_table_region_sectors * crate::VMDK_SECTOR,
        2 * 1024 * 1024,
        "2.00 MiB of grain tables per copy"
    );
    assert_eq!(corner.metadata_len_bytes, 4214784, "4.02 MiB in all");
    assert!(
        corner.metadata_len_bytes < limit,
        "the largest geometry fits inside the guest's scratch"
    );
    // Room to spare rather than a near miss: what is left over is as
    // large again as the metadata itself.
    assert_eq!(
        limit - corner.metadata_len_bytes,
        4173824,
        "bytes of headroom"
    );

    // And it really is the largest cell, so the headroom above is the
    // matrix's worst case rather than one row's.
    assert_eq!(
        MATRIX
            .iter()
            .map(|cell| cell.expected.metadata_len_bytes)
            .max(),
        Some(corner.metadata_len_bytes)
    );
    for Cell {
        grain,
        span,
        expected,
    } in &MATRIX
    {
        assert!(
            expected.metadata_len_bytes <= limit,
            "{grain} grain, {span}: the metadata fits the guest's scratch"
        );
    }
}

#[test]
fn every_matrix_cell_streams_both_directories_through_one_slot() {
    // The fill is handed one sector at a time, as a guest writing
    // through a bounded slot would, for all twelve geometries and both
    // copies. A fill whose region bound, stride or base were sized for
    // the default geometry passes this for the 64 KiB column and fails
    // it for the 4 KiB one.
    const SLOTS_PER_SECTOR: u64 = 128;
    for Cell {
        grain,
        span,
        expected,
    } in &MATRIX
    {
        let geometry = sparse_geometry(
            expected.capacity_sectors,
            expected.grain_size_sectors,
            expected.num_gtes_per_gt,
        )
        .expect("geometry");
        for copy in [GrainDirectoryCopy::Redundant, GrainDirectoryCopy::Primary] {
            let base = match copy {
                GrainDirectoryCopy::Redundant => geometry.rgd_tables_offset_sectors,
                GrainDirectoryCopy::Primary => geometry.gd_tables_offset_sectors,
            };
            for sector in 0..geometry.directory_sectors {
                let first_entry = sector * SLOTS_PER_SECTOR;
                let mut buf = [POISON; 512];
                assert_eq!(
                    fill_grain_directory(&geometry, copy, first_entry, &mut buf),
                    Ok(()),
                    "{grain} grain, {span}: sector {sector} of {copy:?}"
                );
                for slot in 0..SLOTS_PER_SECTOR {
                    let index = first_entry + slot;
                    let want = if index < geometry.grain_table_count {
                        base + index * geometry.grain_table_sectors
                    } else {
                        0
                    };
                    assert_eq!(
                        u64::from(entry_at(&buf, slot as usize)),
                        want,
                        "{grain} grain, {span}: entry {index} of {copy:?}"
                    );
                }
            }
            // The slot after the last sector of the region is refused,
            // so the region bound tracks this geometry rather than the
            // one sector the measured column needs.
            let mut past = [POISON; 4];
            assert_eq!(
                fill_grain_directory(
                    &geometry,
                    copy,
                    geometry.directory_sectors * SLOTS_PER_SECTOR,
                    &mut past
                ),
                Err(GrainDirectoryFillError::PastRegion),
                "{grain} grain, {span}: one entry past {copy:?}"
            );
        }
    }
}

#[test]
fn the_final_extent_of_a_2049_mib_image_is_an_extent_in_its_own_right() {
    // A 2049 MiB image is two extents, measured: a full 2 GiB extent of
    // 4194304 sectors with its overhead at 640, and a 1 MiB remainder of
    // 2048 sectors with its overhead at 128, on every pinned version.
    // The remainder is where a geometry that took the image's capacity
    // instead of the extent's would show up -- it would put a 2049 MiB
    // image's directory in both -- so the matrix states the final extent
    // as its own row, and this is the test that reads the repetition as
    // the assertion it is.
    const IMAGE_SECTORS: u64 = 4196352;
    let first = sparse_geometry(4194304, DEFAULT_GRAIN_SECTORS, DEFAULT_NUM_GTES_PER_GT)
        .expect("the first extent");
    let final_extent =
        sparse_geometry(2048, DEFAULT_GRAIN_SECTORS, DEFAULT_NUM_GTES_PER_GT).expect("the last");
    assert_eq!(
        first.capacity_sectors + final_extent.capacity_sectors,
        IMAGE_SECTORS
    );
    assert_eq!(first.overhead_sectors, 640);
    assert_eq!(final_extent.overhead_sectors, 128);
    assert_ne!(first, final_extent);

    // At every grain, including the two no qemu-created image can
    // corroborate, the final extent's row and the standalone 1 MiB row
    // hold the same numbers.
    for grain in [GRAIN_4K, GRAIN_8K, GRAIN_64K] {
        assert_eq!(
            cell(grain, SPAN_2049MIB_FINAL),
            cell(grain, SPAN_1MIB),
            "{grain} grain: a final extent is just an extent of its own capacity"
        );
    }
}
