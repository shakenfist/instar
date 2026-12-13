//! One extent of a `twoGbMaxExtentSparse` VMDK.
//!
//! A split sparse image is a descriptor file plus up to 64 extent
//! files, each a sparse VMDK in its own right covering only its own
//! span. The planners in [`crate`] each describe one file and return
//! one [`MetadataPlan`], so none of them can describe such an image;
//! this module plans one extent at a time instead, and the caller
//! walks the output extent table that tells it where each extent's
//! file begins in the output device.
//!
//! An extent is three writes -- its header and its two grain
//! directories -- and the reasoning for why its grain tables and its
//! embedded descriptor are not among them is on
//! [`plan_vmdk_sparse_extent`].

use crate::{CreateError, MetadataPlan, MetadataWrite};

/// Options for [`plan_vmdk_sparse_extent`]: one extent of a
/// `twoGbMaxExtentSparse` image.
///
/// Everything here is about that one extent -- its own capacity, its
/// own grain, and where its file begins in the output device's address
/// space. The image's total size appears nowhere, because an extent's
/// metadata does not depend on it, which is what lets a caller plan 64
/// extents one at a time.
#[derive(Debug, Clone, Copy)]
pub struct VmdkSparseExtentOpts {
    /// Byte offset of this extent's file within the output device,
    /// which is `shared::OutputExtent::device_offset`. The returned
    /// plan's writes are device-absolute, so this is added to each of
    /// them: the output stays one device whose address space is the
    /// extent files laid end to end, while an extent's own metadata
    /// offsets are counted from its file's first byte.
    ///
    /// Must be a whole [`shared::VMDK_SECTOR_SIZE`] sector. A sound
    /// output extent table makes every entry's offset one by
    /// construction -- the first is zero and each later one is the
    /// running sum of whole-sector reserved lengths -- so the check
    /// here is a second opinion rather than the only one.
    pub device_offset: u64,
    /// This extent's capacity in 512-byte VMDK sectors: the sector
    /// count the image's descriptor states for it, and the capacity
    /// the extent's own header declares.
    ///
    /// In **sectors**, the unit [`vmdk::sparse_geometry`] computes in
    /// and the unit the header field holds; `device_offset` above is
    /// the one byte quantity in this structure. A caller holding the
    /// extent's span in bytes divides by 512, and a sound output
    /// extent table makes that span a whole sector.
    ///
    /// Not rounded up to a grain, unlike [`crate::plan_vmdk`]'s capacity: a
    /// last extent whose span ends inside a grain declares the raw
    /// remainder, which is what qemu-img writes at every capacity
    /// measured, and only `overhead_sectors` rounds to a grain
    /// boundary.
    pub capacity_sectors: u64,
    /// Grain size in bytes: a power of two in `4 KiB..=64 KiB`.
    ///
    /// In bytes, and `u32`, to match [`crate::VmdkCreateOpts::grain_size`],
    /// which is where a caller's value comes from. Taken in sectors it
    /// would arrive already divided, and a grain of 4097 bytes would
    /// be accepted as 4096 -- the power-of-two check has to see the
    /// bytes the user asked for.
    pub grain_size: u32,
    /// Entries in one grain table, the header's `numGTEsPerGT`:
    /// [`vmdk::DEFAULT_NUM_GTES_PER_GT`] for every image qemu-img
    /// creates. Stated rather than assumed because the header, the
    /// geometry and both grain directories have to agree on it, and a
    /// planner that held it privately would be the one place the value
    /// a reader needs was not visible.
    pub num_gtes_per_gt: u32,
}

/// Map a [`vmdk::GeometryError`] onto the planner's own error.
///
/// A zero capacity and a grain outside the supported range are what
/// the caller asked for, and arrive as themselves. A table count that
/// outgrows a 32-bit directory index, or a metadata region that
/// outgrows the 32-bit offset an entry pointing into it is stored as,
/// is a capacity the format cannot express -- which is what
/// [`CreateError::InvalidVirtualSize`] says of a size past a format's
/// maximum.
///
/// The entries per grain table are the one geometry input that is not
/// a user option: instar writes the format's 512. So a count that
/// does not fill a whole sector is an extent layout handed to the
/// planner rather than a size or an option anyone can vary, and it is
/// [`CreateError::InvalidExtentLayout`] rather than the nearest
/// size-shaped variant.
fn map_geometry_error(e: vmdk::GeometryError) -> CreateError {
    match e {
        vmdk::GeometryError::ZeroCapacity => CreateError::InvalidVirtualSize,
        vmdk::GeometryError::InvalidGrainSize => CreateError::InvalidGrainSize,
        vmdk::GeometryError::InvalidEntriesPerTable => CreateError::InvalidExtentLayout,
        vmdk::GeometryError::TooManyGrainTables | vmdk::GeometryError::TableUnaddressable => {
            CreateError::InvalidVirtualSize
        }
        vmdk::GeometryError::Overflow => CreateError::Overflow,
    }
}

/// Map a [`vmdk::GrainDirectoryFillError`] onto the planner's own
/// error.
///
/// None of these is reachable from [`plan_vmdk_sparse_extent`], which
/// hands the fill the whole of one directory region sized from the
/// same geometry the header declares, and that geometry came from
/// [`vmdk::sparse_geometry`], which refuses the layouts the degenerate
/// and unaddressable variants describe. So every one of them is an
/// extent layout this planner should not have assembled, not a size
/// or an option the user can change, and they all arrive as
/// [`CreateError::InvalidExtentLayout`]. They are mapped rather than
/// discarded because the alternative is a plan whose directory write
/// points at a buffer the fill declined to write.
fn map_directory_fill_error(e: vmdk::GrainDirectoryFillError) -> CreateError {
    match e {
        vmdk::GrainDirectoryFillError::UnalignedBuffer
        | vmdk::GrainDirectoryFillError::PastRegion
        | vmdk::GrainDirectoryFillError::DegenerateGeometry
        | vmdk::GrainDirectoryFillError::TableUnaddressable
        | vmdk::GrainDirectoryFillError::Overflow => CreateError::InvalidExtentLayout,
    }
}

/// A metadata region's device-absolute byte offset: the extent's own
/// base plus a VMDK sector count, checked.
fn extent_region_offset(device_offset: u64, sectors: u64) -> Result<u64, CreateError> {
    sectors
        .checked_mul(shared::VMDK_SECTOR_SIZE)
        .and_then(|bytes| device_offset.checked_add(bytes))
        .ok_or(CreateError::Overflow)
}

/// Build a metadata plan for one sparse extent of a
/// `twoGbMaxExtentSparse` VMDK.
///
/// A split-sparse image is a descriptor file plus up to 64 extent
/// files, each a sparse VMDK in its own right covering only its own
/// span. [`crate::plan_vmdk`] cannot describe one and is not taught to: a
/// [`MetadataPlan`] holds at most [`crate::MAX_METADATA_WRITES`] writes and
/// describes a single file, where 64 extents need 192 writes across 64
/// files. So this plans one extent per call and the caller walks the
/// output extent table, which is also what gives each plan the base to
/// write at.
///
/// Three writes come back, at device-absolute byte offsets:
///
/// 1. the 512-byte sparse header, at `opts.device_offset`;
/// 2. the redundant grain directory, at
///    `device_offset + rgd_offset_sectors * 512`;
/// 3. the primary grain directory, at
///    `device_offset + gd_offset_sectors * 512`.
///
/// **Not the grain tables, and not the extent's embedded descriptor.**
/// Every grain table a freshly created extent holds is zero, because
/// no grain is allocated yet, and an extent of a multi-extent image
/// carries descriptor offset and size fields with the descriptor area
/// itself left zeroed. The host extends each extent file to its whole
/// reserved run before the guest writes anything, so both regions
/// already hold the zeros they have to hold, and writing them would
/// push up to 4 MiB of zeros per extent through the guest for no byte
/// of difference. It is also what qemu-img does: a qemu-created 2 GiB
/// extent has three 4 KiB blocks allocated -- the header, the
/// redundant directory and the primary directory -- and the table
/// regions are holes in its own output, so leaving them alone is
/// parity rather than a departure from it.
///
/// The two directories hold different bytes, because each addresses
/// the grain tables that immediately follow itself rather than the far
/// copy's. That was settled by reading real qemu-created extents and
/// it is what [`vmdk::GrainDirectoryCopy`] selects; a plan that passed
/// one copy twice would write an image whose primary directory points
/// into the redundant copy's tables.
///
/// `scratch` must hold `1 + 2 * directory_sectors` 512-byte sectors:
/// 1,536 bytes at the 64 KiB grain qemu-img creates, and 8,704 bytes
/// at the 4 KiB grain floor, for a 2 GiB extent. The per-format
/// [`crate::VMDK_MAX_METADATA_SCRATCH`] is not the bound here and nothing is
/// sized from it; a shorter slice is [`CreateError::ScratchTooSmall`].
///
/// Every refusal is decided before a byte of `scratch` is touched, so
/// a caller never receives a partly built plan and never has a
/// half-written buffer to write out. Refused rather than clamped:
/// whatever [`vmdk::sparse_geometry`] refuses, a `device_offset` that
/// is not a whole 512-byte sector, a scratch slice that is too short,
/// three regions that would overlap, and any arithmetic that would
/// overflow. A clamped geometry is an image whose header disagrees
/// with its own directories, which no reader of the result can
/// notice.
///
/// The refusals that are about the extent's layout rather than about
/// something the caller chose are [`CreateError::InvalidExtentLayout`]
/// and not a size or an option, so that a rendered message never
/// sends a user to vary a figure instar computed for them.
pub fn plan_vmdk_sparse_extent<'a>(
    opts: &VmdkSparseExtentOpts,
    scratch: &'a mut [u8],
) -> Result<MetadataPlan<'a>, CreateError> {
    const SECTOR: u64 = shared::VMDK_SECTOR_SIZE;

    // The grain is checked in the bytes the caller asked for, before
    // the division to sectors: 4097 bytes is not a grain any image is
    // created with, and dividing first would accept it as 4096.
    if opts.grain_size == 0
        || !opts.grain_size.is_power_of_two()
        || u64::from(opts.grain_size) < vmdk::MIN_GRAIN_SIZE
        || u64::from(opts.grain_size) > vmdk::MAX_GRAIN_SIZE
    {
        return Err(CreateError::InvalidGrainSize);
    }
    // Every write in the plan is this offset plus a VMDK sector count,
    // and the guest writes through the device in whole sectors, so an
    // extent whose file does not begin on one has metadata regions no
    // write can land on.
    if !opts.device_offset.is_multiple_of(SECTOR) {
        return Err(CreateError::InvalidExtentLayout);
    }
    let grain_size_sectors = u64::from(opts.grain_size) / SECTOR;
    // One geometry answers for the header and both directories, so the
    // layout the header declares and the entries the directories hold
    // cannot come from two different readings of the same extent.
    let geometry = vmdk::sparse_geometry(
        opts.capacity_sectors,
        grain_size_sectors,
        opts.num_gtes_per_gt,
    )
    .map_err(map_geometry_error)?;

    let directory_bytes = geometry
        .directory_sectors
        .checked_mul(SECTOR)
        .ok_or(CreateError::Overflow)?;
    let required = directory_bytes
        .checked_mul(2)
        .and_then(|both| both.checked_add(SECTOR))
        .ok_or(CreateError::Overflow)?;
    let required = usize::try_from(required).map_err(|_| CreateError::ScratchTooSmall)?;
    let directory_len =
        usize::try_from(directory_bytes).map_err(|_| CreateError::ScratchTooSmall)?;
    if scratch.len() < required {
        return Err(CreateError::ScratchTooSmall);
    }

    let header_offset = opts.device_offset;
    let header_end = header_offset
        .checked_add(SECTOR)
        .ok_or(CreateError::Overflow)?;
    let rgd_offset = extent_region_offset(opts.device_offset, geometry.rgd_offset_sectors)?;
    let rgd_end = rgd_offset
        .checked_add(directory_bytes)
        .ok_or(CreateError::Overflow)?;
    let gd_offset = extent_region_offset(opts.device_offset, geometry.gd_offset_sectors)?;
    // The primary directory's end is the plan's furthest byte.
    // Checked and discarded, so that an extent whose last write would
    // run past `u64` is refused before anything is staged rather than
    // by `MetadataPlan::push` afterwards.
    gd_offset
        .checked_add(directory_bytes)
        .ok_or(CreateError::Overflow)?;
    // A geometry from `sparse_geometry` places the header in sector 0,
    // the redundant directory after the descriptor area and the
    // primary directory after the redundant directory's own tables, so
    // these cannot overlap -- but the offsets are read out of public
    // fields, and three overlapping writes are a header or a directory
    // silently overwritten by a later write in the same plan.
    if rgd_offset < header_end || gd_offset < rgd_end {
        return Err(CreateError::InvalidExtentLayout);
    }

    // In range: the length check above established
    // `scratch.len() >= 512 + 2 * directory_len`.
    let (header_region, rest) = scratch.split_at_mut(SECTOR as usize);
    let (rgd_region, rest) = rest.split_at_mut(directory_len);
    let (gd_region, _) = rest.split_at_mut(directory_len);

    header_region.fill(0);
    // The real redundant directory offset, not zero: it sets
    // `FLAG_USE_RGD` alongside `FLAG_VALID_NEW_LINE`, giving the flags
    // field of 3 that every qemu-created extent of every pinned
    // version has. Zero would write a header declaring no redundant
    // directory over an extent that has one.
    vmdk::build_sparse_header(
        header_region,
        geometry.capacity_sectors,
        geometry.grain_size_sectors,
        geometry.num_gtes_per_gt,
        geometry.gd_offset_sectors,
        geometry.overhead_sectors,
        geometry.rgd_offset_sectors,
    );

    // Each copy is filled for itself. The entries differ, and a copy
    // filled as the other one addresses tables that belong to the far
    // copy.
    vmdk::fill_grain_directory(
        &geometry,
        vmdk::GrainDirectoryCopy::Redundant,
        0,
        rgd_region,
    )
    .map_err(map_directory_fill_error)?;
    vmdk::fill_grain_directory(&geometry, vmdk::GrainDirectoryCopy::Primary, 0, gd_region)
        .map_err(map_directory_fill_error)?;

    let mut plan = MetadataPlan::new();
    plan.push(MetadataWrite {
        byte_offset: header_offset,
        bytes: header_region,
    })?;
    plan.push(MetadataWrite {
        byte_offset: rgd_offset,
        bytes: rgd_region,
    })?;
    plan.push(MetadataWrite {
        byte_offset: gd_offset,
        bytes: gd_region,
    })?;
    Ok(plan)
}

#[cfg(test)]
mod tests;
