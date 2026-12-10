//! Where a sparse VMDK extent's metadata regions sit.
//!
//! A sparse extent reserves room for four metadata regions before any
//! grain data: a redundant grain directory, that directory's grain
//! tables, the primary grain directory, and its grain tables, in that
//! order. Every boundary follows from three numbers -- the extent's
//! capacity, its grain size and the entries in one grain table -- so
//! one function answers for every caller that needs the layout: the
//! create planner that writes it, the host that reserves the extent's
//! run in a file, `measure` which must answer without creating
//! anything, and the baseline generator.
//!
//! The order and the arithmetic are measured, not read out of a format
//! document: they reproduce every `twoGbMaxExtentSparse` extent of
//! every pinned qemu-img version, 6.0.0 through 10.2.0, and the same
//! formula reproduces `monolithicSparse` as well. There is no version
//! boundary in it. The directories' *contents* were read back out of
//! real images too, and each directory addresses the tables that
//! immediately follow it rather than the far copy -- which is what
//! makes the two `*_tables_offset_sectors` fields below two different
//! numbers rather than one repeated.
//!
//! Every grain table a freshly created extent holds is zero, since
//! nothing is allocated at create time. So there is no table to
//! compute: a caller writes `grain_table_region_sectors` of zeros
//! twice, and the only per-index content in the metadata is the two
//! directories.
//!
//! # Sectors
//!
//! A VMDK counts in 512-byte sectors whatever the sector size of the
//! device it is read from or written to, and the guest writes through a
//! device whose sector size is commonly 65536. The two do not divide
//! each other, so every field here is named `*_sectors` and means a
//! VMDK sector; turning these boundaries into device-sector-aligned
//! writes is the caller's job, and `metadata_len_bytes` is the one
//! field that is not a sector count.

use crate::{DESC_SECTORS, VMDK_SECTOR};

/// The sparse extent header occupies the extent file's first sector,
/// and the descriptor region follows it, so the first metadata region
/// a geometry places starts after both.
const HEADER_SECTORS: u64 = 1;

/// One grain directory entry, and one grain table entry: a 32-bit
/// sector offset. Half the width of a qcow2 or VHDX table entry, which
/// is why a directory this wide can fail to address a table that a
/// 64-bit offset would reach ([`GeometryError::TableUnaddressable`]).
pub const DIRECTORY_ENTRY_LEN: u64 = 4;

/// The smallest grain, in bytes, a sparse geometry will compute for.
/// qemu-img creates only 64 KiB grains -- it exposes no grain or
/// cluster size option for `vmdk` at all -- but instar's create
/// planner accepts any power of two in this range, so the geometry
/// has to express the whole range it accepts.
pub const MIN_GRAIN_SIZE: u64 = 4096;

/// The largest grain, in bytes, a sparse geometry will compute for,
/// and the one every pinned qemu-img version produces.
pub const MAX_GRAIN_SIZE: u64 = 65536;

/// Why [`sparse_geometry`] returned no layout.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum GeometryError {
    /// The capacity is zero, so the extent has no grains to address
    /// and no geometry to describe. An extent of no capacity is not a
    /// degenerate layout to compute: it is an extent that should never
    /// have been asked for, and saying so here keeps every later field
    /// non-zero.
    ZeroCapacity,
    /// The grain is zero, is not a power of two, or is outside
    /// [`MIN_GRAIN_SIZE`]..=[`MAX_GRAIN_SIZE`]. The same three
    /// conditions the create planner refuses, so a geometry cannot be
    /// computed for a grain no image would be created with.
    InvalidGrainSize,
    /// The entries per grain table are zero, or do not fill a whole
    /// number of sectors. A grain table is placed and addressed by
    /// sector, so a table of 500 entries would overlap the next
    /// table's first sector.
    InvalidEntriesPerTable,
    /// The extent needs more grain tables than a directory can count.
    /// The directory is a flat array indexed by a 32-bit entry number,
    /// so the count must fit `u32`; truncating it would declare a
    /// directory smaller than the address space it has to cover.
    TooManyGrainTables,
    /// A grain table would sit at a sector offset a 4-byte directory
    /// entry cannot hold. Distinct from [`Self::TooManyGrainTables`]:
    /// the count fits, but the metadata region has grown past the
    /// 32-bit offset the entry pointing into it is stored as. Reached
    /// well before the count bound does, since the tables are several
    /// sectors each.
    TableUnaddressable,
    /// A count or offset did not fit `u64`. With a capacity and grain
    /// this function accepts, the bounds above are reached first, so
    /// this is a backstop that keeps the arithmetic checked rather
    /// than an answer any real extent gets.
    Overflow,
}

/// Where a sparse extent's metadata regions sit, in VMDK 512-byte
/// sectors, and how long the metadata is in bytes.
///
/// Every field is a position or a count in the extent's own file,
/// measured from its first sector. The regions are contiguous in the
/// order the fields are declared, and the layout a reader walks is
/// recoverable from the header fields three of them are written to:
/// `rgd_offset_sectors`, `gd_offset_sectors` and `overhead_sectors`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct SparseGeometry {
    /// The extent's capacity in VMDK sectors, as asked for.
    pub capacity_sectors: u64,
    /// The grain size in VMDK sectors, as asked for: 128 for the
    /// 64 KiB grain qemu-img creates.
    pub grain_size_sectors: u64,
    /// The entries in one grain table, as asked for. A header field in
    /// its own right (`numGTEsPerGT`), which is why it is `u32` here.
    pub num_gtes_per_gt: u32,
    /// The grains the capacity covers, `ceil(capacity / grain)`. The
    /// last grain is whole even when the capacity ends inside it.
    pub grain_count: u64,
    /// The grain tables needed to address every grain, and so the
    /// entries each directory holds.
    pub grain_table_count: u64,
    /// The sectors one grain directory occupies: `grain_table_count`
    /// 4-byte entries rounded up to a whole sector. One sector for
    /// every extent qemu-img creates, since a 2 GiB extent at the
    /// 64 KiB grain needs only 64 entries, but a real ceiling -- a
    /// 5 GiB single-extent image needs 160 entries and so two sectors.
    pub directory_sectors: u64,
    /// The sectors one grain table occupies: four at the default 512
    /// entries per table, and a function of the entry count rather
    /// than a constant.
    pub grain_table_sectors: u64,
    /// The sectors one copy of the grain tables occupies, all
    /// `grain_table_count` of them laid end to end. A create writes
    /// this many sectors of zeros, twice.
    pub grain_table_region_sectors: u64,
    /// Where the redundant grain directory starts: the sector after
    /// the header and the descriptor region, so 21, for every extent
    /// of every pinned version. Written to the header's
    /// `rgdOffset`.
    pub rgd_offset_sectors: u64,
    /// Where the redundant directory's own grain tables start, which
    /// is the sector after that directory ends. Entry `k` of the
    /// redundant directory holds
    /// `rgd_tables_offset_sectors + k * grain_table_sectors`.
    pub rgd_tables_offset_sectors: u64,
    /// Where the primary grain directory starts, after the redundant
    /// directory and its tables. Written to the header's `gdOffset`.
    pub gd_offset_sectors: u64,
    /// Where the primary directory's own grain tables start. Entry `k`
    /// of the primary directory holds
    /// `gd_tables_offset_sectors + k * grain_table_sectors`, so the
    /// two directories hold different values -- each addresses the
    /// copy that follows it.
    pub gd_tables_offset_sectors: u64,
    /// The first sector past the metadata, before the grain-boundary
    /// rounding below. Not a header field: it is the length a caller
    /// has to have written by the time it starts rounding, and the
    /// sectors between it and `overhead_sectors` are padding zeros.
    pub metadata_end_sectors: u64,
    /// Where the first grain can start: `metadata_end_sectors` rounded
    /// up to a grain boundary, because a grain's file offset must be a
    /// multiple of the grain size for a reader to address it. Written
    /// to the header's `overhead`, and it is also a freshly created
    /// extent's whole file length, since no grain is allocated.
    pub overhead_sectors: u64,
    /// The metadata's length in **bytes**, `overhead_sectors` in
    /// 512-byte sectors: the room an extent needs in a file beyond its
    /// own span. The one field here that is not a sector count, and
    /// deliberately not named `*_sectors`.
    pub metadata_len_bytes: u64,
}

/// Compute where a sparse extent's metadata regions sit.
///
/// `capacity_sectors` is the extent's capacity and `grain_size_sectors`
/// its grain, both in VMDK 512-byte sectors; `num_gtes_per_gt` is the
/// entries in one grain table, [`crate::DEFAULT_NUM_GTES_PER_GT`] for
/// every image qemu-img creates.
///
/// The arithmetic, with `C` the capacity, `g` the grain and `E` the
/// entries per table, all in sectors except `E`:
///
/// ```text
/// grain_count         = ceil(C / g)
/// grain_table_count   = ceil(grain_count / E)
/// directory_sectors   = ceil(grain_table_count * 4 / 512)
/// grain_table_sectors = E * 4 / 512
/// table_region        = grain_table_count * grain_table_sectors
/// rgd                 = 1 + DESC_SECTORS
/// rgd_tables          = rgd + directory_sectors
/// gd                  = rgd_tables + table_region
/// gd_tables           = gd + directory_sectors
/// metadata_end        = gd_tables + table_region
/// overhead            = round_up(metadata_end, g)
/// ```
///
/// Each directory sits immediately before the tables it addresses,
/// which is the one thing here that a reader could get backwards and
/// that the arithmetic alone does not settle. It was settled by reading
/// the directory bytes out of real qemu-created extents: the primary
/// directory's entries never match the redundant tables' addresses, nor
/// the reverse.
///
/// Every operation is checked and nothing panics, and every refusal is
/// decided before a geometry is returned, so a caller never receives a
/// partly computed layout. The refusals are exhaustively the variants
/// of [`GeometryError`]; in particular a capacity or grain this
/// function will not compute for is refused rather than clamped,
/// because a clamped geometry is an image whose header disagrees with
/// its own tables.
pub fn sparse_geometry(
    capacity_sectors: u64,
    grain_size_sectors: u64,
    num_gtes_per_gt: u32,
) -> Result<SparseGeometry, GeometryError> {
    if capacity_sectors == 0 {
        return Err(GeometryError::ZeroCapacity);
    }
    // The grain is validated in bytes, the units the create planner
    // refuses in, so the two cannot drift apart. A sector count is a
    // power of two exactly when its byte count is, since the sector
    // itself is one.
    let grain_bytes = grain_size_sectors
        .checked_mul(VMDK_SECTOR)
        .ok_or(GeometryError::InvalidGrainSize)?;
    if !grain_bytes.is_power_of_two() || !(MIN_GRAIN_SIZE..=MAX_GRAIN_SIZE).contains(&grain_bytes) {
        return Err(GeometryError::InvalidGrainSize);
    }
    let entries_per_table = u64::from(num_gtes_per_gt);
    if entries_per_table == 0 {
        return Err(GeometryError::InvalidEntriesPerTable);
    }
    let table_bytes = entries_per_table
        .checked_mul(DIRECTORY_ENTRY_LEN)
        .ok_or(GeometryError::Overflow)?;
    if !table_bytes.is_multiple_of(VMDK_SECTOR) {
        return Err(GeometryError::InvalidEntriesPerTable);
    }
    let grain_table_sectors = table_bytes / VMDK_SECTOR;

    // A partial last grain is still a whole grain, and a partial last
    // table still needs a directory entry, so both counts round up.
    let grain_count = capacity_sectors.div_ceil(grain_size_sectors);
    let grain_table_count = grain_count.div_ceil(entries_per_table);
    // The directory is indexed by a 32-bit entry number, so a count
    // that does not fit one is refused before any offset is derived
    // from it.
    if u32::try_from(grain_table_count).is_err() {
        return Err(GeometryError::TooManyGrainTables);
    }
    let directory_bytes = grain_table_count
        .checked_mul(DIRECTORY_ENTRY_LEN)
        .ok_or(GeometryError::Overflow)?;
    let directory_sectors = directory_bytes.div_ceil(VMDK_SECTOR);
    let grain_table_region_sectors = grain_table_count
        .checked_mul(grain_table_sectors)
        .ok_or(GeometryError::Overflow)?;

    let rgd_offset_sectors = HEADER_SECTORS
        .checked_add(DESC_SECTORS)
        .ok_or(GeometryError::Overflow)?;
    let rgd_tables_offset_sectors = rgd_offset_sectors
        .checked_add(directory_sectors)
        .ok_or(GeometryError::Overflow)?;
    let gd_offset_sectors = rgd_tables_offset_sectors
        .checked_add(grain_table_region_sectors)
        .ok_or(GeometryError::Overflow)?;
    let gd_tables_offset_sectors = gd_offset_sectors
        .checked_add(directory_sectors)
        .ok_or(GeometryError::Overflow)?;
    let metadata_end_sectors = gd_tables_offset_sectors
        .checked_add(grain_table_region_sectors)
        .ok_or(GeometryError::Overflow)?;

    // The last entry of the primary directory is the furthest sector
    // offset either directory holds, so if it fits a 4-byte entry,
    // every entry in both copies does.
    let last_table_offset = grain_table_count
        .checked_sub(1)
        .and_then(|last| last.checked_mul(grain_table_sectors))
        .and_then(|from_start| gd_tables_offset_sectors.checked_add(from_start))
        .ok_or(GeometryError::Overflow)?;
    if u32::try_from(last_table_offset).is_err() {
        return Err(GeometryError::TableUnaddressable);
    }

    // A grain is addressed by its file offset in grains, so the first
    // one cannot start part way through a grain.
    let overhead_sectors = metadata_end_sectors
        .div_ceil(grain_size_sectors)
        .checked_mul(grain_size_sectors)
        .ok_or(GeometryError::Overflow)?;
    let metadata_len_bytes = overhead_sectors
        .checked_mul(VMDK_SECTOR)
        .ok_or(GeometryError::Overflow)?;

    Ok(SparseGeometry {
        capacity_sectors,
        grain_size_sectors,
        num_gtes_per_gt,
        grain_count,
        grain_table_count,
        directory_sectors,
        grain_table_sectors,
        grain_table_region_sectors,
        rgd_offset_sectors,
        rgd_tables_offset_sectors,
        gd_offset_sectors,
        gd_tables_offset_sectors,
        metadata_end_sectors,
        overhead_sectors,
        metadata_len_bytes,
    })
}

#[cfg(test)]
mod tests;
