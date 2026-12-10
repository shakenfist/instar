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

#[test]
fn regions_are_contiguous_and_inside_the_overhead() {
    for (capacity, grain) in [
        (2048, 128),
        (2097152, 128),
        (4194304, 128),
        (10485760, 128),
        (4194304, 8),
        (2097152, 16),
    ] {
        let geometry = sparse_geometry(capacity, grain, DEFAULT_NUM_GTES_PER_GT).expect("geometry");
        assert_eq!(
            geometry.rgd_tables_offset_sectors,
            geometry.rgd_offset_sectors + geometry.directory_sectors,
            "{capacity}/{grain}: redundant tables follow their directory"
        );
        assert_eq!(
            geometry.gd_offset_sectors,
            geometry.rgd_tables_offset_sectors + geometry.grain_table_region_sectors,
            "{capacity}/{grain}: the primary directory follows the redundant tables"
        );
        assert_eq!(
            geometry.gd_tables_offset_sectors,
            geometry.gd_offset_sectors + geometry.directory_sectors,
            "{capacity}/{grain}: primary tables follow their directory"
        );
        assert_eq!(
            geometry.metadata_end_sectors,
            geometry.gd_tables_offset_sectors + geometry.grain_table_region_sectors,
            "{capacity}/{grain}: the metadata ends after the primary tables"
        );
        assert!(
            geometry.overhead_sectors >= geometry.metadata_end_sectors,
            "{capacity}/{grain}: the overhead holds the metadata"
        );
        assert_eq!(
            geometry.overhead_sectors % grain,
            0,
            "{capacity}/{grain}: the first grain starts on a grain boundary"
        );
        // The directory addresses exactly the tables that exist: every
        // grain the capacity covers has an entry, and no table is
        // addressed that no grain needs.
        let addressable = geometry.grain_table_count * u64::from(DEFAULT_NUM_GTES_PER_GT);
        assert!(
            addressable >= geometry.grain_count,
            "{capacity}/{grain}: every grain has a table entry"
        );
        assert!(
            addressable - u64::from(DEFAULT_NUM_GTES_PER_GT) < geometry.grain_count,
            "{capacity}/{grain}: no table is addressed that no grain needs"
        );
        assert_eq!(
            geometry.metadata_len_bytes,
            geometry.overhead_sectors * crate::VMDK_SECTOR,
            "{capacity}/{grain}: the metadata length is the overhead in bytes"
        );
    }
}
