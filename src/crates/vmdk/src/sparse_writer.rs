//! Writing one sparse VMDK extent in a single forward pass.
//!
//! [`sparse_geometry`] reserves an extent's four metadata regions in
//! front of its grain data. Converting into one leaves two questions
//! per grain, and this module is both answers:
//!
//! * **Where the grain goes.** The `n`th grain an extent allocates sits
//!   at sector `overhead_sectors + n * grain_size_sectors`, and a grain
//!   that is all zeros takes no room at all. The extent's file
//!   therefore ends at `overhead_sectors + allocated *
//!   grain_size_sectors`, exactly.
//! * **What the grain tables hold.** Entry `g` of each copy is grain
//!   `g`'s sector, or 0 for a grain that was never allocated, and the
//!   two copies are identical entry for entry.
//!
//! Neither is a choice. Both were parsed out of the extents qemu-img's
//! own `twoGbMaxExtentSparse` convert writes, and they are the same at
//! every pinned version, 6.0.0 through 10.2.0; the tests hold the
//! measured entries as literals.
//!
//! # One bit per grain
//!
//! The grains arrive in order, so allocation order is grain order and
//! placing one needs nothing but a count. The tables are what need
//! remembering, and they cannot be streamed out as each one fills: the
//! device may have sectors as large as 64 KiB, a sector can only be
//! written whole, and the sector holding the last redundant tables
//! also holds the primary directory and the *first* primary tables. So
//! no metadata sector can be composed before the extent's last grain is
//! decided, and composing them then needs every entry again.
//!
//! What is kept is one bit per grain, from which any entry is its
//! grain's rank among the allocated ones. That is 4 KiB for a 2 GiB
//! extent at the 64 KiB grain and 64 KiB at the 4 KiB grain, where one
//! copy of the tables would be 128 KiB and 2 MiB. The caller supplies
//! the bitmap, so the bound on an extent's size is the caller's buffer
//! and an extent past it is refused rather than truncated.
//!
//! # Device sectors
//!
//! Everything in the extent is addressed in 512-byte VMDK sectors, and
//! none of it is written in them: the output device's sector may be
//! anything up to 64 KiB. [`SparseExtentWriter`] is the translation,
//! and its rule is that **every device sector is written exactly
//! once**. Grains smaller than a device sector are assembled into one
//! before it is written. Where the metadata ends part way through a
//! device sector -- which a grain smaller than the device sector makes
//! possible, since the overhead is a whole number of grains and not of
//! device sectors -- that one sector is held back until the metadata
//! tail it starts with is known, and written once with the tail and
//! the first grains' bytes together. Writing it twice would need the
//! first write read back, and a sector re-written from a stale copy is
//! how a grain comes to be half zeros.

use crate::{
    build_sparse_header, fill_grain_directory, sparse_geometry, GeometryError, GrainDirectoryCopy,
    GrainDirectoryFillError, SparseGeometry, DIRECTORY_ENTRY_LEN, VMDK_SECTOR,
};

/// A VMDK sector as a buffer length.
const SECTOR_LEN: usize = VMDK_SECTOR as usize;

/// A grain table entry as a buffer length: a 32-bit sector offset.
const ENTRY_LEN: usize = DIRECTORY_ENTRY_LEN as usize;

/// The grain table entries one VMDK sector holds.
const ENTRIES_PER_SECTOR: u64 = VMDK_SECTOR / DIRECTORY_ENTRY_LEN;

/// The length of the scratch buffer a [`SparseExtentWriter`] assembles
/// device sectors in: the largest device sector there is, so that a
/// device sector of any size divides it and the metadata can be
/// composed a buffer at a time whatever the device.
pub const SPARSE_WRITER_SCRATCH_LEN: usize = shared::MAX_SECTOR_SIZE;

/// Why a [`GrainPlacement`] or a [`SparseExtentWriter`] refused.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum SparseWriteError {
    /// The extent has no sparse geometry: see [`GeometryError`].
    Geometry(GeometryError),
    /// The bitmap is shorter than one bit per grain. This is the bound
    /// on how large an extent can be written, and it is refused rather
    /// than worked around: grains past the bitmap would be placed and
    /// then missing from the tables, which reads back as zeros.
    BitmapTooSmall,
    /// The extent's last grain could sit at a sector a 4-byte table
    /// entry cannot hold.
    GrainUnaddressable,
    /// A grain was placed after the extent's last one.
    PastLastGrain,
    /// The metadata was asked for before every grain was placed. An
    /// entry composed early is written once and never corrected, so a
    /// table missing its later grains is refused rather than written.
    GrainsOutstanding,
    /// A buffer is not a whole number of VMDK sectors.
    UnalignedBuffer,
    /// A metadata fill would run past the overhead boundary, into the
    /// sectors that hold grains.
    PastMetadata,
    /// The device sector is not a power of two between a VMDK sector
    /// and [`SPARSE_WRITER_SCRATCH_LEN`].
    InvalidDeviceSector,
    /// The extent's run does not start and end on device sectors, or
    /// is too short to hold the metadata and every grain of the span.
    /// The grains count whole: a span ending inside a grain still
    /// allocates all of it, so the room needed can exceed the metadata
    /// plus the span.
    InvalidRun,
    /// The scratch or straddle buffer is shorter than the writer needs.
    ScratchTooSmall,
    /// A grain's bytes are not exactly one grain long.
    WrongGrainLength,
    /// The extent was already finished.
    AlreadyFinished,
    /// The sink refused a sector. `device_sector` is the one it
    /// refused, counted from the start of the device.
    WriteFailed {
        /// The device sector the sink refused.
        device_sector: u64,
    },
    /// A grain directory would not fill. Unreachable, since the
    /// geometry filled from is one [`sparse_geometry`] produced; it is
    /// carried rather than dropped so that a directory sector the fill
    /// declined is never written out as though it had been filled.
    Directory(GrainDirectoryFillError),
    /// A count or offset did not fit `u64`. Unreachable for a geometry
    /// [`sparse_geometry`] accepts; it keeps the arithmetic checked.
    Overflow,
}

/// Which grains of one extent were allocated, and so where each one
/// went and what both copies of the grain tables hold.
///
/// Grains are placed strictly in order, each exactly once, as
/// allocated or as a hole. Nothing here does I/O: [`Self::allocate`]
/// says where a grain's bytes belong and [`Self::fill_metadata`]
/// produces the metadata sectors, and the caller writes both.
pub struct GrainPlacement<'a> {
    geometry: SparseGeometry,
    /// One bit per grain, least significant bit first, set for an
    /// allocated grain. Exactly as long as the grains need, so no bit
    /// past the last grain exists to be counted.
    bitmap: &'a mut [u8],
    /// Grains placed so far, which is also the next grain's index.
    placed: u64,
    /// Grains placed as allocated.
    allocated: u64,
}

impl<'a> GrainPlacement<'a> {
    /// The bitmap bytes an extent of `geometry` needs: one bit per
    /// grain. `None` when that does not fit `usize`.
    pub fn bitmap_len(geometry: &SparseGeometry) -> Option<usize> {
        usize::try_from(geometry.grain_count.div_ceil(8)).ok()
    }

    /// Start placing the grains of an extent of `capacity_sectors`.
    ///
    /// The geometry is computed here rather than taken, so the offsets
    /// the tables are filled with cannot come from a layout other than
    /// the one [`sparse_geometry`] gives these three numbers.
    /// `bitmap` may be longer than the extent needs; only
    /// [`Self::bitmap_len`] bytes of it are used, and they are zeroed.
    pub fn new(
        capacity_sectors: u64,
        grain_size_sectors: u64,
        num_gtes_per_gt: u32,
        bitmap: &'a mut [u8],
    ) -> Result<Self, SparseWriteError> {
        let geometry = sparse_geometry(capacity_sectors, grain_size_sectors, num_gtes_per_gt)
            .map_err(SparseWriteError::Geometry)?;
        let needed = Self::bitmap_len(&geometry).ok_or(SparseWriteError::BitmapTooSmall)?;
        let bitmap = bitmap
            .get_mut(..needed)
            .ok_or(SparseWriteError::BitmapTooSmall)?;
        // The furthest sector any entry can hold is the last grain's
        // when every grain is allocated, so if that fits a 4-byte entry
        // every entry does and no fill can fail part way through.
        geometry
            .grain_count
            .checked_sub(1)
            .and_then(|last| last.checked_mul(geometry.grain_size_sectors))
            .and_then(|from_overhead| geometry.overhead_sectors.checked_add(from_overhead))
            .ok_or(SparseWriteError::Overflow)
            .and_then(|sector| {
                u32::try_from(sector).map_err(|_| SparseWriteError::GrainUnaddressable)
            })?;
        bitmap.fill(0);
        Ok(Self {
            geometry,
            bitmap,
            placed: 0,
            allocated: 0,
        })
    }

    /// The layout this extent is written with.
    pub fn geometry(&self) -> &SparseGeometry {
        &self.geometry
    }

    /// Place the next grain as allocated, returning the VMDK sector of
    /// the extent's file its bytes belong at: the overhead boundary
    /// plus one grain for every grain allocated before it.
    pub fn allocate(&mut self) -> Result<u64, SparseWriteError> {
        if self.placed >= self.geometry.grain_count {
            return Err(SparseWriteError::PastLastGrain);
        }
        let sector = self.length_sectors();
        // In range: `placed < grain_count`, and the bitmap holds a bit
        // for every grain.
        self.bitmap[(self.placed / 8) as usize] |= 1 << (self.placed % 8);
        self.placed += 1;
        self.allocated += 1;
        Ok(sector)
    }

    /// Place the next grain as a hole: it takes no room in the file
    /// and its entry in both tables stays 0.
    pub fn skip(&mut self) -> Result<(), SparseWriteError> {
        if self.placed >= self.geometry.grain_count {
            return Err(SparseWriteError::PastLastGrain);
        }
        self.placed += 1;
        Ok(())
    }

    /// Whether every grain of the extent has been placed.
    pub fn is_complete(&self) -> bool {
        self.placed == self.geometry.grain_count
    }

    /// Grains placed as allocated so far.
    pub fn allocated_grains(&self) -> u64 {
        self.allocated
    }

    /// The length of the extent's file in VMDK sectors, given the
    /// grains allocated so far: the metadata and one grain for each.
    /// Once every grain is placed this is the file's final length.
    pub fn length_sectors(&self) -> u64 {
        // Cannot overflow: `new` established that the last grain's
        // sector fits `u32` with every grain allocated.
        self.geometry.overhead_sectors + self.allocated * self.geometry.grain_size_sectors
    }

    /// Whether grain `grain` was placed as allocated.
    fn is_allocated(&self, grain: u64) -> bool {
        grain < self.placed && self.bitmap[(grain / 8) as usize] & (1 << (grain % 8)) != 0
    }

    /// How many grains before `grain` were allocated. `grain` is a
    /// multiple of eight wherever this is asked, so whole bytes are
    /// counted; one past the last grain's byte counts them all.
    fn allocated_before(&self, grain: u64) -> u64 {
        let bytes = usize::try_from(grain / 8)
            .unwrap_or(usize::MAX)
            .min(self.bitmap.len());
        self.bitmap[..bytes]
            .iter()
            .map(|byte| u64::from(byte.count_ones()))
            .sum()
    }

    /// Fill `out` with the extent's metadata sectors from
    /// `first_sector` onwards: the header, the zeroed descriptor area,
    /// both grain directories, both copies of the grain tables, and
    /// the zero padding up to the overhead boundary.
    ///
    /// Every sector is a pure function of the geometry and the placed
    /// grains, so the metadata can be composed in pieces of any whole
    /// number of sectors, in any order. `out` must lie wholly inside
    /// the metadata, and every grain must have been placed first. Both
    /// are checked before a byte is written, and nothing after that
    /// can fail for a geometry [`sparse_geometry`] produced.
    pub fn fill_metadata(&self, first_sector: u64, out: &mut [u8]) -> Result<(), SparseWriteError> {
        if !self.is_complete() {
            return Err(SparseWriteError::GrainsOutstanding);
        }
        if !out.len().is_multiple_of(SECTOR_LEN) {
            return Err(SparseWriteError::UnalignedBuffer);
        }
        let count =
            u64::try_from(out.len() / SECTOR_LEN).map_err(|_| SparseWriteError::Overflow)?;
        let end = first_sector
            .checked_add(count)
            .ok_or(SparseWriteError::Overflow)?;
        let geometry = &self.geometry;
        if end > geometry.overhead_sectors {
            return Err(SparseWriteError::PastMetadata);
        }

        // Where the table fill has got to, carried from one sector to
        // the next so that a run of table sectors counts the bitmap
        // once rather than once each. `u64::MAX` is no grain, so the
        // first table sector of a run always counts for itself -- as
        // does the first of the second copy, which starts again at
        // grain 0.
        let mut next_grain = u64::MAX;
        let mut rank = 0u64;
        let (sectors, _) = out.as_chunks_mut::<SECTOR_LEN>();
        for (sector_bytes, sector) in sectors.iter_mut().zip(first_sector..end) {
            sector_bytes.fill(0);
            let (copy, directory, tables) = if sector < geometry.gd_offset_sectors {
                (
                    GrainDirectoryCopy::Redundant,
                    geometry.rgd_offset_sectors,
                    geometry.rgd_tables_offset_sectors,
                )
            } else {
                (
                    GrainDirectoryCopy::Primary,
                    geometry.gd_offset_sectors,
                    geometry.gd_tables_offset_sectors,
                )
            };
            if sector == 0 {
                // The real redundant directory offset, which is what
                // sets the flags to the 3 every qemu-written extent
                // has. The descriptor area the header points at is
                // left zeroed: a split image's text descriptor is a
                // file of its own.
                build_sparse_header(
                    sector_bytes,
                    geometry.capacity_sectors,
                    geometry.grain_size_sectors,
                    geometry.num_gtes_per_gt,
                    geometry.gd_offset_sectors,
                    geometry.overhead_sectors,
                    geometry.rgd_offset_sectors,
                );
            } else if sector < directory {
                // The descriptor area, which only precedes the
                // redundant directory.
            } else if sector < tables {
                fill_grain_directory(
                    geometry,
                    copy,
                    (sector - directory) * ENTRIES_PER_SECTOR,
                    sector_bytes,
                )
                .map_err(SparseWriteError::Directory)?;
            } else if sector - tables < geometry.grain_table_region_sectors {
                let first_grain = (sector - tables) * ENTRIES_PER_SECTOR;
                if first_grain != next_grain {
                    next_grain = first_grain;
                    rank = self.allocated_before(first_grain);
                }
                let (entries, _) = sector_bytes.as_chunks_mut::<ENTRY_LEN>();
                for entry in entries {
                    if self.is_allocated(next_grain) {
                        let grain_sector =
                            geometry.overhead_sectors + rank * geometry.grain_size_sectors;
                        let grain_sector = u32::try_from(grain_sector)
                            .map_err(|_| SparseWriteError::GrainUnaddressable)?;
                        *entry = grain_sector.to_le_bytes();
                        rank += 1;
                    }
                    next_grain += 1;
                }
            }
            // Anything else is the padding between the last table and
            // the overhead boundary, which is zeros.
        }
        Ok(())
    }
}

/// Where a [`SparseExtentWriter`] sends whole device sectors.
///
/// A trait rather than the call table, so that the rule the writer
/// exists for -- no device sector written twice -- can be held to by a
/// test that counts the writes.
pub trait SectorSink {
    /// Write `bytes`, exactly one device sector, as sector
    /// `device_sector` of the output device. `false` is a failed
    /// write.
    fn write_sector(&mut self, device_sector: u64, bytes: &[u8]) -> bool;
}

/// Where one extent sits on the output device, and what it is.
#[derive(Copy, Clone, Debug)]
pub struct SparseExtentOpts {
    /// Byte offset of the extent's file within the output device.
    pub device_offset: u64,
    /// Bytes of the device reserved for the extent's file.
    pub run_length: u64,
    /// The extent's capacity in VMDK sectors.
    pub capacity_sectors: u64,
    /// The grain size in VMDK sectors.
    pub grain_size_sectors: u64,
    /// Entries in one grain table.
    pub num_gtes_per_gt: u32,
    /// The output device's sector size in bytes.
    pub device_sector_size: usize,
}

/// The buffers a [`SparseExtentWriter`] works in. None of them is
/// read before it is written, so they need not arrive zeroed.
pub struct SparseExtentBuffers<'a> {
    /// One bit per grain: at least [`GrainPlacement::bitmap_len`]
    /// bytes. Its length is the bound on the extent's grain count.
    pub bitmap: &'a mut [u8],
    /// At least [`SPARSE_WRITER_SCRATCH_LEN`] bytes: a device sector
    /// of grain data while it is assembled, and then the metadata as
    /// it is composed.
    pub scratch: &'a mut [u8],
    /// At least one device sector, for the sector the metadata's end
    /// shares with the first grains. Only used when there is one.
    pub straddle: &'a mut [u8],
}

/// Writes one sparse extent through a device whose sectors need not be
/// VMDK sectors: the grains as they arrive, then the metadata.
///
/// The caller gives every grain of the extent's span, in order, to
/// [`Self::write_grain`] or [`Self::skip_grain`], and then calls
/// [`Self::finish`]. The metadata is written last because none of it
/// can be composed sooner (see the module documentation), so an extent
/// that is abandoned part way has grains and no header.
pub struct SparseExtentWriter<'a> {
    placement: GrainPlacement<'a>,
    /// The device sector the extent's file starts at.
    base_sector: u64,
    device_sector: usize,
    grain_len: usize,
    overhead_bytes: u64,
    /// Bytes of metadata at the start of the straddling sector: the
    /// overhead's remainder over a device sector. Zero when the
    /// metadata ends on a device sector, which it does whenever the
    /// grain is at least as large as one.
    straddle_len: usize,
    scratch: &'a mut [u8],
    straddle: &'a mut [u8],
    /// Grain bytes accepted so far. The next one belongs at
    /// `overhead_bytes + data_bytes` in the extent's file.
    data_bytes: u64,
    /// Bytes held of the device sector being assembled.
    held: usize,
    /// The sector being assembled is the straddling one, in
    /// `straddle`, which is kept until [`Self::finish`] rather than
    /// written when it fills.
    in_straddle: bool,
    finished: bool,
}

impl<'a> SparseExtentWriter<'a> {
    /// Start an extent, refusing anything that would let a later write
    /// land outside its run or on part of a device sector.
    pub fn new(
        opts: &SparseExtentOpts,
        buffers: SparseExtentBuffers<'a>,
    ) -> Result<Self, SparseWriteError> {
        let device_sector = opts.device_sector_size;
        if !device_sector.is_power_of_two()
            || !(SECTOR_LEN..=SPARSE_WRITER_SCRATCH_LEN).contains(&device_sector)
        {
            return Err(SparseWriteError::InvalidDeviceSector);
        }
        let device_sector_bytes =
            u64::try_from(device_sector).map_err(|_| SparseWriteError::Overflow)?;

        let placement = GrainPlacement::new(
            opts.capacity_sectors,
            opts.grain_size_sectors,
            opts.num_gtes_per_gt,
            buffers.bitmap,
        )?;
        let geometry = placement.geometry();
        let grain_bytes = geometry
            .grain_size_sectors
            .checked_mul(VMDK_SECTOR)
            .ok_or(SparseWriteError::Overflow)?;
        let overhead_bytes = geometry.metadata_len_bytes;
        // Every grain whole, because a span ending inside a grain
        // still allocates all of it.
        let longest = geometry
            .grain_count
            .checked_mul(grain_bytes)
            .and_then(|grains| overhead_bytes.checked_add(grains))
            .ok_or(SparseWriteError::Overflow)?;
        // The run's ends are device sector boundaries and it holds the
        // longest file the extent can become, so rounding the last
        // write up to a device sector cannot leave it either.
        if !opts.device_offset.is_multiple_of(device_sector_bytes)
            || !opts.run_length.is_multiple_of(device_sector_bytes)
            || opts.device_offset.checked_add(opts.run_length).is_none()
            || longest > opts.run_length
        {
            return Err(SparseWriteError::InvalidRun);
        }

        let grain_len = usize::try_from(grain_bytes).map_err(|_| SparseWriteError::Overflow)?;
        let straddle_len = usize::try_from(overhead_bytes % device_sector_bytes)
            .map_err(|_| SparseWriteError::Overflow)?;
        if buffers.scratch.len() < SPARSE_WRITER_SCRATCH_LEN
            || (straddle_len != 0 && buffers.straddle.len() < device_sector)
        {
            return Err(SparseWriteError::ScratchTooSmall);
        }
        if straddle_len != 0 {
            // The grains may never fill the sector, and what they do
            // not reach has to read as zeros.
            buffers.straddle[..device_sector].fill(0);
        }

        Ok(Self {
            placement,
            base_sector: opts.device_offset / device_sector_bytes,
            device_sector,
            grain_len,
            overhead_bytes,
            straddle_len,
            scratch: buffers.scratch,
            straddle: buffers.straddle,
            data_bytes: 0,
            held: straddle_len,
            in_straddle: straddle_len != 0,
            finished: false,
        })
    }

    /// The layout this extent is written with.
    pub fn geometry(&self) -> &SparseGeometry {
        self.placement.geometry()
    }

    /// Grains written so far.
    pub fn allocated_grains(&self) -> u64 {
        self.placement.allocated_grains()
    }

    /// Write one device sector of the extent's file, `file_offset`
    /// bytes into it.
    fn emit<S: SectorSink + ?Sized>(
        sink: &mut S,
        base_sector: u64,
        device_sector: usize,
        file_offset: u64,
        bytes: &[u8],
    ) -> Result<(), SparseWriteError> {
        let sector = base_sector + file_offset / device_sector as u64;
        if sink.write_sector(sector, bytes) {
            Ok(())
        } else {
            Err(SparseWriteError::WriteFailed {
                device_sector: sector,
            })
        }
    }

    /// The next grain of the span is allocated and these are its
    /// bytes, exactly one grain of them.
    ///
    /// A grain at least as large as a device sector is written
    /// straight through. A smaller one is assembled with its
    /// neighbours into a device sector, which is written when it is
    /// full -- unless it is the straddling one, which waits for
    /// [`Self::finish`].
    pub fn write_grain<S: SectorSink + ?Sized>(
        &mut self,
        sink: &mut S,
        grain: &[u8],
    ) -> Result<(), SparseWriteError> {
        if self.finished {
            return Err(SparseWriteError::AlreadyFinished);
        }
        if grain.len() != self.grain_len {
            return Err(SparseWriteError::WrongGrainLength);
        }
        self.placement.allocate()?;

        let device_sector = self.device_sector;
        let mut rest = grain;
        while !rest.is_empty() {
            let file_offset = self.overhead_bytes + self.data_bytes;
            let taken = if self.held == 0 && rest.len() >= device_sector {
                Self::emit(
                    sink,
                    self.base_sector,
                    device_sector,
                    file_offset,
                    &rest[..device_sector],
                )?;
                device_sector
            } else {
                let taken = (device_sector - self.held).min(rest.len());
                let sector = if self.in_straddle {
                    &mut self.straddle[..device_sector]
                } else {
                    &mut self.scratch[..device_sector]
                };
                sector[self.held..self.held + taken].copy_from_slice(&rest[..taken]);
                self.held += taken;
                if self.held == device_sector {
                    if !self.in_straddle {
                        // `file_offset` is inside the sector that has
                        // just filled, so it names it.
                        Self::emit(sink, self.base_sector, device_sector, file_offset, sector)?;
                    }
                    self.in_straddle = false;
                    self.held = 0;
                }
                taken
            };
            self.data_bytes += taken as u64;
            rest = &rest[taken..];
        }
        Ok(())
    }

    /// The next grain of the span is all zeros and is left out.
    pub fn skip_grain(&mut self) -> Result<(), SparseWriteError> {
        if self.finished {
            return Err(SparseWriteError::AlreadyFinished);
        }
        self.placement.skip()
    }

    /// Write what is left of the grain data and then the metadata,
    /// returning the length of the extent's file in bytes.
    ///
    /// That length is the format's: the metadata and one grain for
    /// each one allocated. The last device sector written can reach
    /// past it, padded with zeros, when a grain is smaller than a
    /// device sector, and it is the caller's to trim the file back.
    pub fn finish<S: SectorSink + ?Sized>(
        &mut self,
        sink: &mut S,
    ) -> Result<u64, SparseWriteError> {
        if self.finished {
            return Err(SparseWriteError::AlreadyFinished);
        }
        if !self.placement.is_complete() {
            return Err(SparseWriteError::GrainsOutstanding);
        }
        let device_sector = self.device_sector;
        let length = self.overhead_bytes + self.data_bytes;

        // A last device sector the grains did not fill. The straddling
        // sector is not this one: it is written below, with its
        // metadata.
        if !self.in_straddle && self.held != 0 {
            self.scratch[self.held..device_sector].fill(0);
            Self::emit(
                sink,
                self.base_sector,
                device_sector,
                length,
                &self.scratch[..device_sector],
            )?;
            self.held = 0;
        }

        // The metadata that has device sectors to itself, a scratch
        // buffer at a time. Every piece is whole device sectors: the
        // scratch is a multiple of any device sector, and so is what
        // the straddling sector leaves.
        let whole = self.overhead_bytes - self.straddle_len as u64;
        let mut offset = 0u64;
        while offset < whole {
            let len = (whole - offset).min(SPARSE_WRITER_SCRATCH_LEN as u64) as usize;
            self.placement
                .fill_metadata(offset / VMDK_SECTOR, &mut self.scratch[..len])?;
            for sector in self.scratch[..len].chunks_exact(device_sector) {
                Self::emit(sink, self.base_sector, device_sector, offset, sector)?;
                offset += device_sector as u64;
            }
        }

        // The straddling sector, once: the metadata's tail in front of
        // the grain bytes that have been waiting behind it.
        if self.straddle_len != 0 {
            self.placement
                .fill_metadata(whole / VMDK_SECTOR, &mut self.straddle[..self.straddle_len])?;
            Self::emit(
                sink,
                self.base_sector,
                device_sector,
                whole,
                &self.straddle[..device_sector],
            )?;
        }

        self.finished = true;
        Ok(length)
    }
}

#[cfg(test)]
mod tests;
