//! Tests for writing one sparse extent: where its grains go, what its
//! grain tables hold, and which device sectors carry them.
//!
//! The expectations in the `measured_*` tests are qemu-img's, not
//! derived here. They were parsed out of the extents its own
//! `twoGbMaxExtentSparse` convert writes -- identical at every pinned
//! version, 6.0.0 through 10.2.0, for the two whole-gigabyte extents,
//! and from 10.0.13 for the span that ends inside a grain -- and they
//! are written as literals so that a placement rule that changed
//! disagrees with them rather than following itself.
//!
//! The other tests compare the writer against [`reference_extent`],
//! which builds the same file the plain way: whole, in memory, with no
//! bitmap and no device sectors. That is what lets a sweep say the
//! writer's output does not depend on the device's sector size, and
//! [`Device`] counts the writes, because the rule the writer exists
//! for is that no device sector is written twice.

extern crate std;

use std::vec;
use std::vec::Vec;

use super::*;
use crate::DEFAULT_NUM_GTES_PER_GT;

/// The 64 KiB grain, in VMDK sectors: the only one qemu-img writes.
const DEFAULT_GRAIN: u64 = 128;
/// The 4 KiB grain, in VMDK sectors: the smallest instar accepts.
const SMALLEST_GRAIN: u64 = 8;
/// A 2 GiB extent, in VMDK sectors: every extent of a split image but
/// possibly the last.
const TWO_GIB: u64 = 4_194_304;
/// A 1 GiB extent, in VMDK sectors.
const ONE_GIB: u64 = 2_097_152;
/// The output device sector convert defaults to.
const DEFAULT_DEVICE_SECTOR: usize = 65536;
/// What an unwritten byte of a [`Device`] or a fill target holds, so
/// that a byte nothing wrote is not mistaken for a zero something did.
const POISON: u8 = 0xEE;

fn le_u32_at(bytes: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes(bytes[offset..offset + 4].try_into().unwrap())
}

fn le_u64_at(bytes: &[u8], offset: usize) -> u64 {
    u64::from_le_bytes(bytes[offset..offset + 8].try_into().unwrap())
}

/// The bytes of grain `grain`: different for every grain and for every
/// position in one, so a grain in the wrong place or a sector of one
/// out of order cannot compare equal.
fn grain_bytes(grain: u64, len: usize) -> Vec<u8> {
    (0..len)
        .map(|i| (grain.wrapping_mul(131) as usize).wrapping_add(i.wrapping_mul(7)) as u8 | 1)
        .collect()
}

/// Place every grain of `placement`'s extent, allocating the ones in
/// `runs`, each `(first_grain, count)`.
fn place(placement: &mut GrainPlacement<'_>, runs: &[(u64, u64)]) {
    for grain in 0..placement.geometry().grain_count {
        if runs
            .iter()
            .any(|&(first, count)| grain >= first && grain < first + count)
        {
            placement.allocate().unwrap();
        } else {
            placement.skip().unwrap();
        }
    }
}

/// The whole metadata of a completely placed extent, filled over
/// poison so that every byte of it is one the fill wrote.
fn metadata(placement: &GrainPlacement<'_>) -> Vec<u8> {
    let mut out = vec![POISON; placement.geometry().metadata_len_bytes as usize];
    placement.fill_metadata(0, &mut out).unwrap();
    out
}

/// Fold one copy of the grain tables into runs of
/// `(first_grain, count, first_sector, step)`, the shape the qemu pin
/// records them in. `tables_sector` is where the copy starts and
/// `entries` how many it holds, padding included.
fn table_runs(metadata: &[u8], tables_sector: u64, entries: u64) -> Vec<(u64, u64, u32, u32)> {
    let entry = |grain: u64| le_u32_at(metadata, (tables_sector * 512 + grain * 4) as usize);
    let mut runs: Vec<(u64, u64, u32, u32)> = Vec::new();
    for grain in 0..entries {
        let value = entry(grain);
        if let Some(run) = runs.last_mut() {
            let expected = run.2 + run.3 * (grain - run.0) as u32;
            let hole = run.2 == 0 && run.3 == 0;
            if (hole && value == 0) || (!hole && value == expected) {
                run.1 += 1;
                continue;
            }
            // A run of one allocated grain has no step yet: the second
            // grain sets it.
            if !hole && run.1 == 1 && value > run.2 {
                run.3 = value - run.2;
                run.1 += 1;
                continue;
            }
        }
        runs.push((grain, 1, value, 0));
    }
    runs
}

// ========================================================================
// Measured placements
// ========================================================================

/// Data at 8, 24 and 48 MiB of a 2 GiB extent, which is the source the
/// pinned `vmdk-convert-sparse-*` cases convert: grains 128..256,
/// 384..512 and 768..896.
const MEASURED_RUNS: [(u64, u64); 3] = [(128, 128), (384, 128), (768, 128)];

#[test]
fn measured_grains_of_a_2gib_extent() {
    let mut bitmap = vec![POISON; 4096];
    let mut placement =
        GrainPlacement::new(TWO_GIB, DEFAULT_GRAIN, DEFAULT_NUM_GTES_PER_GT, &mut bitmap).unwrap();

    // The nth allocated grain sits n grains past the overhead boundary
    // whatever holes came before it: 640, then 17 024 after 128 grains,
    // then 33 408 after 256.
    let mut sectors = Vec::new();
    for grain in 0..32768u64 {
        if MEASURED_RUNS
            .iter()
            .any(|&(first, count)| grain >= first && grain < first + count)
        {
            sectors.push(placement.allocate().unwrap());
        } else {
            placement.skip().unwrap();
        }
    }
    assert_eq!(sectors.len(), 384);
    assert_eq!(sectors[0], 640);
    assert_eq!(sectors[1], 768);
    assert_eq!(sectors[128], 17_024);
    assert_eq!(sectors[256], 33_408);
    for (n, sector) in sectors.iter().enumerate() {
        assert_eq!(*sector, 640 + n as u64 * 128, "allocated grain {n}");
    }

    // The file is its metadata and one grain for each allocated, and
    // nothing else: qemu's first extent is 25 493 504 bytes.
    assert!(placement.is_complete());
    assert_eq!(placement.allocated_grains(), 384);
    assert_eq!(placement.length_sectors(), 49_792);
    assert_eq!(placement.length_sectors() * 512, 25_493_504);
}

#[test]
fn measured_metadata_of_a_2gib_extent() {
    let mut bitmap = vec![POISON; 4096];
    let mut placement =
        GrainPlacement::new(TWO_GIB, DEFAULT_GRAIN, DEFAULT_NUM_GTES_PER_GT, &mut bitmap).unwrap();
    place(&mut placement, &MEASURED_RUNS);
    let metadata = metadata(&placement);
    assert_eq!(metadata.len(), 640 * 512);

    // The header: magic, version 1, flags 3, and the layout.
    assert_eq!(le_u32_at(&metadata, 0), 0x564d_444b);
    assert_eq!(le_u32_at(&metadata, 4), 1);
    assert_eq!(le_u32_at(&metadata, 8), 3);
    assert_eq!(le_u64_at(&metadata, 12), 4_194_304);
    assert_eq!(le_u64_at(&metadata, 20), 128);
    assert_eq!(le_u64_at(&metadata, 28), 1);
    assert_eq!(le_u64_at(&metadata, 36), 20);
    assert_eq!(le_u32_at(&metadata, 44), 512);
    assert_eq!(le_u64_at(&metadata, 48), 21);
    assert_eq!(le_u64_at(&metadata, 56), 278);
    assert_eq!(le_u64_at(&metadata, 64), 640);
    assert_eq!(&metadata[72..80], b"\0\n \r\n\0\0\0");
    assert!(metadata[80..512].iter().all(|b| *b == 0));

    // The descriptor area the header points at is zeros: a split
    // image's descriptor is a file of its own.
    assert!(metadata[512..21 * 512].iter().all(|b| *b == 0));

    // Each directory addresses the 64 tables that follow it, four
    // sectors apart, and the rest of its sector is zeros.
    for k in 0..128usize {
        let (redundant, primary) = if k < 64 {
            (22 + 4 * k as u32, 279 + 4 * k as u32)
        } else {
            (0, 0)
        };
        assert_eq!(le_u32_at(&metadata, 21 * 512 + 4 * k), redundant, "rgd {k}");
        assert_eq!(le_u32_at(&metadata, 278 * 512 + 4 * k), primary, "gd {k}");
    }

    // Both copies of the tables, as the pin folds them into runs. A
    // hole's entry is 0 in both.
    let measured = [
        (0, 128, 0, 0),
        (128, 128, 640, 128),
        (256, 128, 0, 0),
        (384, 128, 17_024, 128),
        (512, 256, 0, 0),
        (768, 128, 33_408, 128),
        (896, 31_872, 0, 0),
    ];
    assert_eq!(table_runs(&metadata, 22, 32768), measured);
    assert_eq!(table_runs(&metadata, 279, 32768), measured);
    assert!(metadata[22 * 512..278 * 512] == metadata[279 * 512..535 * 512]);

    // The last table ends at sector 535 and the grains start at 640.
    assert!(metadata[535 * 512..].iter().all(|b| *b == 0));
}

#[test]
fn measured_metadata_of_a_1gib_extent() {
    // The remainder extent of a 5 GiB image: half the tables, so the
    // primary directory is at 150 and the overhead is 384.
    let mut bitmap = vec![POISON; 2048];
    let mut placement =
        GrainPlacement::new(ONE_GIB, DEFAULT_GRAIN, DEFAULT_NUM_GTES_PER_GT, &mut bitmap).unwrap();
    place(&mut placement, &MEASURED_RUNS);
    let metadata = metadata(&placement);
    assert_eq!(metadata.len(), 384 * 512);
    assert_eq!(le_u64_at(&metadata, 12), 2_097_152);
    assert_eq!(le_u64_at(&metadata, 56), 150);
    assert_eq!(le_u64_at(&metadata, 64), 384);
    assert_eq!(le_u32_at(&metadata, 21 * 512), 22);
    assert_eq!(le_u32_at(&metadata, 150 * 512), 151);

    let measured = [
        (0, 128, 0, 0),
        (128, 128, 384, 128),
        (256, 128, 0, 0),
        (384, 128, 16_768, 128),
        (512, 256, 0, 0),
        (768, 128, 33_152, 128),
        (896, 15_488, 0, 0),
    ];
    assert_eq!(table_runs(&metadata, 22, 16384), measured);
    assert_eq!(table_runs(&metadata, 151, 16384), measured);
    assert_eq!(placement.length_sectors() * 512, 25_362_432);
}

#[test]
fn measured_span_ending_inside_a_grain() {
    // A 3 MiB + 4 KiB image with data in grains 1, 16 and in its last
    // 4 KiB. qemu-img 10.0.13 declares the raw 6 152 sectors, counts 49
    // grains, and allocates the last one whole: entries 128, 256 and
    // 384, in a file of exactly 262 144 bytes.
    let mut bitmap = vec![POISON; 7];
    let mut placement =
        GrainPlacement::new(6152, DEFAULT_GRAIN, DEFAULT_NUM_GTES_PER_GT, &mut bitmap).unwrap();
    assert_eq!(placement.geometry().grain_count, 49);
    place(&mut placement, &[(1, 1), (16, 1), (48, 1)]);
    let metadata = metadata(&placement);

    assert_eq!(le_u64_at(&metadata, 12), 6152);
    assert_eq!(le_u64_at(&metadata, 48), 21);
    assert_eq!(le_u64_at(&metadata, 56), 26);
    assert_eq!(le_u64_at(&metadata, 64), 128);
    assert_eq!(le_u32_at(&metadata, 21 * 512), 22);
    assert_eq!(le_u32_at(&metadata, 26 * 512), 27);
    for (grain, sector) in [
        (0u64, 0u32),
        (1, 128),
        (2, 0),
        (16, 256),
        (47, 0),
        (48, 384),
    ] {
        assert_eq!(
            le_u32_at(&metadata, (22 * 512 + grain * 4) as usize),
            sector,
            "rgd {grain}"
        );
        assert_eq!(
            le_u32_at(&metadata, (27 * 512 + grain * 4) as usize),
            sector,
            "gd {grain}"
        );
    }
    // The table has room for 512 grains and the extent has 49: the
    // rest are padding and hold nothing.
    assert_eq!(
        table_runs(&metadata, 27, 512),
        [
            (0, 1, 0, 0),
            (1, 1, 128, 0),
            (2, 14, 0, 0),
            (16, 1, 256, 0),
            (17, 31, 0, 0),
            (48, 1, 384, 0),
            (49, 463, 0, 0),
        ]
    );
    assert_eq!(placement.length_sectors() * 512, 262_144);
}

// ========================================================================
// Placement
// ========================================================================

#[test]
fn a_hole_stays_zero_in_both_tables_and_takes_no_room() {
    // Sixteen grains, every other one a hole.
    let mut bitmap = [POISON; 2];
    let mut placement =
        GrainPlacement::new(2048, DEFAULT_GRAIN, DEFAULT_NUM_GTES_PER_GT, &mut bitmap).unwrap();
    for grain in 0..16 {
        if grain % 2 == 0 {
            placement.skip().unwrap();
            // A hole does not move where the next grain goes.
            assert_eq!(placement.length_sectors(), 128 + (grain / 2) * 128);
        } else {
            assert_eq!(placement.allocate().unwrap(), 128 + (grain / 2) * 128);
        }
    }
    assert_eq!(placement.allocated_grains(), 8);
    assert_eq!(placement.length_sectors(), 128 + 8 * 128);

    let metadata = metadata(&placement);
    for grain in 0..512u64 {
        let expected = if grain < 16 && grain % 2 == 1 {
            128 + (grain / 2) as u32 * 128
        } else {
            0
        };
        // The fill wrote over poison, so a zero here is one it wrote.
        assert_eq!(
            le_u32_at(&metadata, (22 * 512 + grain * 4) as usize),
            expected
        );
        assert_eq!(
            le_u32_at(&metadata, (27 * 512 + grain * 4) as usize),
            expected
        );
    }
}

#[test]
fn an_extent_with_nothing_allocated_is_its_metadata() {
    let mut bitmap = vec![POISON; 4096];
    let mut placement =
        GrainPlacement::new(TWO_GIB, DEFAULT_GRAIN, DEFAULT_NUM_GTES_PER_GT, &mut bitmap).unwrap();
    place(&mut placement, &[]);
    assert_eq!(placement.length_sectors(), 640);
    let metadata = metadata(&placement);
    assert!(metadata[22 * 512..278 * 512].iter().all(|b| *b == 0));
    assert!(metadata[279 * 512..].iter().all(|b| *b == 0));
}

#[test]
fn table_sizes_at_the_default_and_the_smallest_grain() {
    // A 2 GiB extent at the 64 KiB grain: 64 tables of 2 048 bytes,
    // 128 KiB a copy, remembered in 4 KiB of bitmap.
    let mut bitmap = vec![0u8; 65536];
    let placement =
        GrainPlacement::new(TWO_GIB, DEFAULT_GRAIN, DEFAULT_NUM_GTES_PER_GT, &mut bitmap).unwrap();
    let geometry = *placement.geometry();
    assert_eq!(geometry.grain_count, 32_768);
    assert_eq!(geometry.grain_table_count, 64);
    assert_eq!(geometry.grain_table_sectors * 512, 2048);
    assert_eq!(geometry.grain_table_region_sectors * 512, 131_072);
    assert_eq!(geometry.metadata_len_bytes, 327_680);
    assert_eq!(GrainPlacement::bitmap_len(&geometry), Some(4096));

    // At the 4 KiB grain: 1 024 tables, 2 MiB a copy, and 64 KiB of
    // bitmap -- with an overhead that ends 20 480 bytes into a 64 KiB
    // device sector.
    let placement = GrainPlacement::new(
        TWO_GIB,
        SMALLEST_GRAIN,
        DEFAULT_NUM_GTES_PER_GT,
        &mut bitmap,
    )
    .unwrap();
    let geometry = *placement.geometry();
    assert_eq!(geometry.grain_count, 524_288);
    assert_eq!(geometry.grain_table_count, 1024);
    assert_eq!(geometry.grain_table_sectors * 512, 2048);
    assert_eq!(geometry.grain_table_region_sectors * 512, 2_097_152);
    assert_eq!(geometry.metadata_len_bytes, 4_214_784);
    assert_eq!(geometry.metadata_len_bytes % 65536, 20_480);
    assert_eq!(GrainPlacement::bitmap_len(&geometry), Some(65536));
}

#[test]
fn the_bitmap_bounds_the_extent() {
    // One bit per grain, rounded up to a byte: 49 grains need seven.
    let mut bitmap = [0u8; 7];
    assert!(GrainPlacement::new(6152, DEFAULT_GRAIN, DEFAULT_NUM_GTES_PER_GT, &mut bitmap).is_ok());
    assert_eq!(
        GrainPlacement::new(
            6152,
            DEFAULT_GRAIN,
            DEFAULT_NUM_GTES_PER_GT,
            &mut bitmap[..6]
        )
        .err(),
        Some(SparseWriteError::BitmapTooSmall)
    );

    // 64 KiB of bitmap is a 2 GiB extent at the smallest grain exactly,
    // and one grain more is refused rather than left out of the tables.
    let mut bitmap = vec![0u8; 65536];
    assert!(GrainPlacement::new(
        TWO_GIB,
        SMALLEST_GRAIN,
        DEFAULT_NUM_GTES_PER_GT,
        &mut bitmap
    )
    .is_ok());
    assert_eq!(
        GrainPlacement::new(
            TWO_GIB + 1,
            SMALLEST_GRAIN,
            DEFAULT_NUM_GTES_PER_GT,
            &mut bitmap
        )
        .err(),
        Some(SparseWriteError::BitmapTooSmall)
    );
}

#[test]
fn placement_refuses_what_it_cannot_describe() {
    let mut bitmap = [0u8; 2];
    assert_eq!(
        GrainPlacement::new(0, DEFAULT_GRAIN, DEFAULT_NUM_GTES_PER_GT, &mut bitmap).err(),
        Some(SparseWriteError::Geometry(GeometryError::ZeroCapacity))
    );
    assert_eq!(
        GrainPlacement::new(2048, 3, DEFAULT_NUM_GTES_PER_GT, &mut bitmap).err(),
        Some(SparseWriteError::Geometry(GeometryError::InvalidGrainSize))
    );

    let mut placement =
        GrainPlacement::new(2048, DEFAULT_GRAIN, DEFAULT_NUM_GTES_PER_GT, &mut bitmap).unwrap();
    let mut out = vec![POISON; 512];

    // Metadata composed before the last grain is placed would be
    // written once and never corrected.
    for _ in 0..15 {
        placement.allocate().unwrap();
        assert_eq!(
            placement.fill_metadata(0, &mut out),
            Err(SparseWriteError::GrainsOutstanding)
        );
    }
    placement.skip().unwrap();
    assert!(out.iter().all(|b| *b == POISON), "a refused fill wrote");

    // The extent has sixteen grains and no seventeenth.
    assert_eq!(placement.allocate(), Err(SparseWriteError::PastLastGrain));
    assert_eq!(placement.skip(), Err(SparseWriteError::PastLastGrain));
    assert_eq!(placement.allocated_grains(), 15);

    // A fill is whole sectors and stays inside the metadata.
    assert_eq!(
        placement.fill_metadata(0, &mut out[..500]),
        Err(SparseWriteError::UnalignedBuffer)
    );
    assert_eq!(
        placement.fill_metadata(128, &mut out),
        Err(SparseWriteError::PastMetadata)
    );
    assert_eq!(
        placement.fill_metadata(u64::MAX, &mut out),
        Err(SparseWriteError::Overflow)
    );
    assert!(out.iter().all(|b| *b == POISON), "a refused fill wrote");
    assert_eq!(placement.fill_metadata(127, &mut out), Ok(()));
}

#[test]
fn metadata_composes_the_same_in_pieces_as_whole() {
    // The tables are regenerated from the bitmap wherever a piece
    // starts, so a piece beginning in the middle of a copy, or holding
    // the end of one copy and the start of the other, has to agree with
    // the whole. Grain 8 and a scattered allocation, so both copies
    // span many sectors and the counts differ along them.
    let mut bitmap = vec![POISON; 4096];
    let mut placement = GrainPlacement::new(
        131_072,
        SMALLEST_GRAIN,
        DEFAULT_NUM_GTES_PER_GT,
        &mut bitmap,
    )
    .unwrap();
    for grain in 0..placement.geometry().grain_count {
        if grain % 3 == 0 || grain % 7 == 5 || (4000..4500).contains(&grain) {
            placement.allocate().unwrap();
        } else {
            placement.skip().unwrap();
        }
    }
    let whole = metadata(&placement);
    let sectors = whole.len() / 512;

    for piece in [1usize, 3, 8, 128, 129] {
        let mut composed = vec![POISON; whole.len()];
        let mut first = 0;
        while first < sectors {
            let count = piece.min(sectors - first);
            placement
                .fill_metadata(
                    first as u64,
                    &mut composed[first * 512..(first + count) * 512],
                )
                .unwrap();
            first += count;
        }
        assert!(composed == whole, "pieces of {piece} sectors");
    }

    // And out of order: the last sector first.
    let mut composed = vec![POISON; whole.len()];
    for sector in (0..sectors).rev() {
        placement
            .fill_metadata(
                sector as u64,
                &mut composed[sector * 512..(sector + 1) * 512],
            )
            .unwrap();
    }
    assert!(composed == whole, "sectors in reverse");
}

// ========================================================================
// Device sectors
// ========================================================================

/// An output device that counts how often each of its sectors is
/// written, and refuses one if asked to. It is only as long as the
/// test expects the writes to reach, and a write past its end fails
/// the test.
struct Device {
    sector_size: usize,
    bytes: Vec<u8>,
    writes: Vec<u32>,
    /// The sectors written, in the order they were.
    order: Vec<u64>,
    fail_at: Option<u64>,
}

impl Device {
    fn new(sector_size: usize, sectors: usize) -> Self {
        Self {
            sector_size,
            bytes: vec![POISON; sector_size * sectors],
            writes: vec![0; sectors],
            order: Vec::new(),
            fail_at: None,
        }
    }
}

impl SectorSink for Device {
    fn write_sector(&mut self, device_sector: u64, bytes: &[u8]) -> bool {
        assert_eq!(
            bytes.len(),
            self.sector_size,
            "a write is one whole device sector"
        );
        if self.fail_at == Some(device_sector) {
            return false;
        }
        let index = device_sector as usize;
        assert!(
            index < self.writes.len(),
            "a write past the end of the device"
        );
        self.writes[index] += 1;
        self.order.push(device_sector);
        self.bytes[index * self.sector_size..(index + 1) * self.sector_size].copy_from_slice(bytes);
        true
    }
}

/// The extent's file built the plain way: whole, with no bitmap and no
/// device sectors. `allocated[g]` says whether grain `g` is written.
fn reference_extent(capacity: u64, grain: u64, allocated: &[bool]) -> Vec<u8> {
    let geometry = sparse_geometry(capacity, grain, DEFAULT_NUM_GTES_PER_GT).unwrap();
    assert_eq!(allocated.len() as u64, geometry.grain_count);
    let grain_len = (grain * 512) as usize;
    let count = allocated.iter().filter(|a| **a).count();
    let mut image = vec![0u8; geometry.metadata_len_bytes as usize + count * grain_len];

    crate::build_sparse_header(
        &mut image[..512],
        capacity,
        grain,
        DEFAULT_NUM_GTES_PER_GT,
        geometry.gd_offset_sectors,
        geometry.overhead_sectors,
        geometry.rgd_offset_sectors,
    );
    let mut put = |sector: u64, index: u64, value: u64| {
        let at = (sector * 512 + index * 4) as usize;
        image[at..at + 4].copy_from_slice(&(value as u32).to_le_bytes());
    };
    for table in 0..geometry.grain_table_count {
        let from_first = table * geometry.grain_table_sectors;
        put(
            geometry.rgd_offset_sectors,
            table,
            geometry.rgd_tables_offset_sectors + from_first,
        );
        put(
            geometry.gd_offset_sectors,
            table,
            geometry.gd_tables_offset_sectors + from_first,
        );
    }
    let mut next = geometry.overhead_sectors;
    let mut data = Vec::new();
    for (index, allocated) in allocated.iter().enumerate() {
        if *allocated {
            put(geometry.rgd_tables_offset_sectors, index as u64, next);
            put(geometry.gd_tables_offset_sectors, index as u64, next);
            data.push((next, index as u64));
            next += grain;
        }
    }
    for (sector, index) in data {
        let at = (sector * 512) as usize;
        image[at..at + grain_len].copy_from_slice(&grain_bytes(index, grain_len));
    }
    image
}

/// Scratch for one writer.
struct Buffers {
    bitmap: Vec<u8>,
    scratch: Vec<u8>,
    straddle: Vec<u8>,
}

impl Buffers {
    fn new() -> Self {
        Self {
            bitmap: vec![POISON; 65536],
            scratch: vec![POISON; SPARSE_WRITER_SCRATCH_LEN],
            straddle: vec![POISON; 65536],
        }
    }

    fn lend(&mut self) -> SparseExtentBuffers<'_> {
        SparseExtentBuffers {
            bitmap: &mut self.bitmap,
            scratch: &mut self.scratch,
            straddle: &mut self.straddle,
        }
    }
}

/// Options for an extent `base_sectors` device sectors into a device,
/// with a run exactly long enough for every grain, rounded up to a
/// device sector.
fn opts(capacity: u64, grain: u64, device_sector: usize, base_sectors: u64) -> SparseExtentOpts {
    let geometry = sparse_geometry(capacity, grain, DEFAULT_NUM_GTES_PER_GT).unwrap();
    let longest = geometry.metadata_len_bytes + geometry.grain_count * grain * 512;
    SparseExtentOpts {
        device_offset: base_sectors * device_sector as u64,
        run_length: longest.next_multiple_of(device_sector as u64),
        capacity_sectors: capacity,
        grain_size_sectors: grain,
        num_gtes_per_gt: DEFAULT_NUM_GTES_PER_GT,
        device_sector_size: device_sector,
    }
}

/// Write an extent through a fresh [`Device`] and hold the result to
/// everything the writer promises: the length it reports, the bytes it
/// leaves, no sector written twice and none written outside the run.
fn write_and_check(
    capacity: u64,
    grain: u64,
    device_sector: usize,
    allocated: &[bool],
) -> (Device, u64) {
    const BASE_SECTORS: u64 = 3;
    let opts = opts(capacity, grain, device_sector, BASE_SECTORS);
    let expected = reference_extent(capacity, grain, allocated);
    // As long as the file rounded up to a device sector, and two
    // sectors more that must stay untouched.
    let file_sectors = expected.len().div_ceil(device_sector);
    let mut device = Device::new(device_sector, BASE_SECTORS as usize + file_sectors + 2);
    let mut buffers = Buffers::new();
    let mut writer = SparseExtentWriter::new(&opts, buffers.lend()).unwrap();
    let grain_len = (grain * 512) as usize;
    for (index, allocated) in allocated.iter().enumerate() {
        if *allocated {
            writer
                .write_grain(&mut device, &grain_bytes(index as u64, grain_len))
                .unwrap();
        } else {
            writer.skip_grain().unwrap();
        }
    }
    let length = writer.finish(&mut device).unwrap();

    let label = std::format!("capacity {capacity} grain {grain} device sector {device_sector}");
    assert_eq!(length, expected.len() as u64, "{label}: reported length");
    let count = allocated.iter().filter(|a| **a).count() as u64;
    assert_eq!(writer.allocated_grains(), count, "{label}");
    assert_eq!(
        length,
        writer.geometry().metadata_len_bytes + count * grain * 512,
        "{label}: the metadata and one grain for each allocated"
    );

    assert!(
        device.writes.iter().all(|n| *n <= 1),
        "{label}: a device sector was written twice"
    );
    let base = BASE_SECTORS as usize * device_sector;
    assert!(
        device.bytes[..base].iter().all(|b| *b == POISON),
        "{label}: wrote before the run"
    );
    assert!(
        device.bytes[base..base + expected.len()] == expected[..],
        "{label}: the extent's bytes"
    );
    // Past the file's end the last device sector is zero padding, and
    // past that nothing was written at all.
    let written_end = base + expected.len().next_multiple_of(device_sector);
    assert!(
        device.bytes[base + expected.len()..written_end]
            .iter()
            .all(|b| *b == 0),
        "{label}: padding after the last grain"
    );
    assert!(
        device.bytes[written_end..].iter().all(|b| *b == POISON),
        "{label}: wrote past the last device sector the file reaches"
    );
    (device, length)
}

#[test]
fn the_measured_extent_through_the_default_device_sector() {
    // qemu's 3 MiB + 4 KiB extent again, this time as bytes on a device:
    // four 64 KiB sectors, one of metadata and one per grain, each
    // written once, and the last grain whole.
    let mut allocated = [false; 49];
    for grain in [1, 16, 48] {
        allocated[grain] = true;
    }
    let (device, length) = write_and_check(6152, DEFAULT_GRAIN, DEFAULT_DEVICE_SECTOR, &allocated);
    assert_eq!(length, 262_144);
    // Grains go straight through as they arrive, and the metadata is
    // last because it cannot be known sooner.
    assert_eq!(device.order, [4, 5, 6, 3]);
}

#[test]
fn metadata_writes_at_the_default_and_the_smallest_grain() {
    // With nothing allocated the only writes are the metadata's. At the
    // default grain that is five device sectors.
    let (device, length) = write_and_check(
        TWO_GIB,
        DEFAULT_GRAIN,
        DEFAULT_DEVICE_SECTOR,
        &[false; 32768],
    );
    assert_eq!(length, 327_680);
    assert_eq!(device.order, [3, 4, 5, 6, 7]);

    // At the smallest it is 64 whole ones and the one the grains would
    // share, which is written all the same.
    let (device, length) = write_and_check(
        TWO_GIB,
        SMALLEST_GRAIN,
        DEFAULT_DEVICE_SECTOR,
        &vec![false; 524_288],
    );
    assert_eq!(length, 4_214_784);
    assert_eq!(device.order, (3..3 + 65).collect::<Vec<u64>>());
}

#[test]
fn the_straddling_sector_is_written_once_with_metadata_and_grains_together() {
    // A 2 GiB extent at the 4 KiB grain on a 64 KiB device sector: the
    // metadata ends 20 480 bytes into device sector 64 of the extent,
    // and the first eleven grains fill the rest of it.
    let straddling = 3 + 64u64;
    let mut write_counts = Vec::new();
    for count in [0usize, 1, 10, 11, 12, 27, 28, 300] {
        let mut allocated = vec![false; 524_288];
        // Scattered, so the eleven that share the sector are not the
        // extent's first eleven grains.
        for n in 0..count {
            allocated[n * 1009 + 5] = true;
        }
        let (device, length) =
            write_and_check(TWO_GIB, SMALLEST_GRAIN, DEFAULT_DEVICE_SECTOR, &allocated);
        assert_eq!(length, 4_214_784 + count as u64 * 4096, "{count} grains");

        // Once, and last: after every sector of grains behind it and
        // every sector of metadata in front of it.
        assert_eq!(device.writes[straddling as usize], 1, "{count} grains");
        assert_eq!(device.order.last(), Some(&straddling), "{count} grains");

        // The metadata's tail, then the grains, in the one sector.
        let sector = &device.bytes[straddling as usize * 65536..(straddling as usize + 1) * 65536];
        let reference = reference_extent(TWO_GIB, SMALLEST_GRAIN, &allocated);
        let in_sector = (reference.len() - 64 * 65536).min(65536);
        assert!(sector[..in_sector] == reference[64 * 65536..64 * 65536 + in_sector]);
        assert!(sector[in_sector..].iter().all(|b| *b == 0));
        if count > 0 {
            assert_eq!(&sector[20_480..20_480 + 4096], &grain_bytes(5, 4096)[..]);
        }
        write_counts.push(device.order.len());
    }
    // Device sectors written: 64 of metadata, the straddling one, and
    // one for every sixteen grains past the eleven that share it.
    assert_eq!(write_counts, [65, 65, 65, 65, 66, 66, 67, 84]);
}

#[test]
fn every_device_sector_size_writes_the_same_extent() {
    // The file must not depend on the device it was written through,
    // and no device sector may be written twice on any of them.
    let patterns: [fn(u64, u64) -> bool; 6] = [
        |_, _| false,
        |_, _| true,
        |grain, _| grain % 2 == 0,
        |grain, _| grain == 0,
        |grain, count| grain + 1 == count,
        |grain, _| (grain * 2_654_435_761) % 5 < 2,
    ];
    // Spans that are whole grains, that end inside one, that are
    // smaller than one, and that need more than one grain table.
    for capacity in [1u64, 8, 100, 2048, 6152, 70_000] {
        for grain in [8u64, 16, 64, 128] {
            let grains = capacity.div_ceil(grain);
            for device_sector in [512usize, 4096, 32768, 65536] {
                for pattern in patterns {
                    let allocated: Vec<bool> = (0..grains).map(|g| pattern(g, grains)).collect();
                    write_and_check(capacity, grain, device_sector, &allocated);
                }
            }
        }
    }
}

#[test]
fn a_grain_no_smaller_than_the_device_sector_is_never_held() {
    // Nothing to assemble: each grain is written as it arrives, in
    // whole device sectors, and the metadata follows.
    let (device, _) = write_and_check(2048, DEFAULT_GRAIN, 4096, &[true; 16]);
    let metadata_sectors = 65536 / 4096;
    let first_grain = 3 + metadata_sectors as u64;
    let grains: Vec<u64> = (first_grain..first_grain + 16 * 16).collect();
    assert_eq!(device.order[..16 * 16], grains[..]);
    assert_eq!(device.order.len(), 16 * 16 + metadata_sectors);
}

// ========================================================================
// Refusals
// ========================================================================

#[test]
fn the_writer_refuses_a_device_sector_it_cannot_compose() {
    for device_sector in [0usize, 256, 1000, 3 * 512, 131_072] {
        let mut buffers = Buffers::new();
        let opts = SparseExtentOpts {
            device_sector_size: device_sector,
            ..opts(2048, DEFAULT_GRAIN, 512, 0)
        };
        assert_eq!(
            SparseExtentWriter::new(&opts, buffers.lend()).err(),
            Some(SparseWriteError::InvalidDeviceSector),
            "device sector {device_sector}"
        );
    }
}

#[test]
fn the_writer_refuses_a_run_that_cannot_hold_every_grain_whole() {
    let mut buffers = Buffers::new();
    let sound = opts(6152, DEFAULT_GRAIN, 512, 4);
    assert!(SparseExtentWriter::new(&sound, buffers.lend()).is_ok());
    // The metadata and 49 whole grains: one grain more than the span,
    // because the span ends 4 KiB into the last.
    assert_eq!(sound.run_length, 65536 + 49 * 65536);

    // A run sized for the metadata and the span is 60 KiB short of the
    // last grain, and the bytes past it would be the next extent's.
    let for_the_span = SparseExtentOpts {
        run_length: 65536 + 6152 * 512,
        ..sound
    };
    assert_eq!(
        SparseExtentWriter::new(&for_the_span, buffers.lend()).err(),
        Some(SparseWriteError::InvalidRun)
    );
    let one_sector_short = SparseExtentOpts {
        run_length: sound.run_length - 512,
        ..sound
    };
    assert_eq!(
        SparseExtentWriter::new(&one_sector_short, buffers.lend()).err(),
        Some(SparseWriteError::InvalidRun)
    );

    // A run that starts or ends inside a device sector has a sector no
    // write can reach without touching its neighbour.
    let device = opts(6152, DEFAULT_GRAIN, 65536, 4);
    assert!(SparseExtentWriter::new(&device, buffers.lend()).is_ok());
    for (device_offset, run_length) in [
        (device.device_offset + 512, device.run_length),
        (device.device_offset, device.run_length + 512),
        (u64::MAX - 65535, device.run_length),
    ] {
        let unsound = SparseExtentOpts {
            device_offset,
            run_length,
            ..device
        };
        assert_eq!(
            SparseExtentWriter::new(&unsound, buffers.lend()).err(),
            Some(SparseWriteError::InvalidRun),
            "offset {device_offset} length {run_length}"
        );
    }
}

#[test]
fn the_writer_refuses_buffers_too_short_to_work_in() {
    // The straddle buffer is only needed when there is a straddling
    // sector, which the default grain never has.
    let mut bitmap = vec![0u8; 65536];
    let mut scratch = vec![0u8; SPARSE_WRITER_SCRATCH_LEN];
    let aligned = opts(2048, DEFAULT_GRAIN, 65536, 0);
    assert!(SparseExtentWriter::new(
        &aligned,
        SparseExtentBuffers {
            bitmap: &mut bitmap,
            scratch: &mut scratch,
            straddle: &mut [],
        },
    )
    .is_ok());
    assert_eq!(
        SparseExtentWriter::new(
            &aligned,
            SparseExtentBuffers {
                bitmap: &mut bitmap,
                scratch: &mut scratch[..SPARSE_WRITER_SCRATCH_LEN - 1],
                straddle: &mut [],
            },
        )
        .err(),
        Some(SparseWriteError::ScratchTooSmall)
    );

    let straddling = opts(2048, SMALLEST_GRAIN, 65536, 0);
    let mut straddle = vec![0u8; 65536];
    assert_eq!(
        SparseExtentWriter::new(
            &straddling,
            SparseExtentBuffers {
                bitmap: &mut bitmap,
                scratch: &mut scratch,
                straddle: &mut straddle[..65535],
            },
        )
        .err(),
        Some(SparseWriteError::ScratchTooSmall)
    );
    assert_eq!(
        SparseExtentWriter::new(
            &straddling,
            SparseExtentBuffers {
                bitmap: &mut bitmap[..31],
                scratch: &mut scratch,
                straddle: &mut straddle,
            },
        )
        .err(),
        Some(SparseWriteError::BitmapTooSmall)
    );
}

#[test]
fn the_writer_takes_each_grain_once_and_finishes_once() {
    let opts = opts(2048, DEFAULT_GRAIN, 65536, 0);
    let mut device = Device::new(65536, 20);
    let mut buffers = Buffers::new();
    let mut writer = SparseExtentWriter::new(&opts, buffers.lend()).unwrap();
    let grain = grain_bytes(0, 65536);

    assert_eq!(
        writer.write_grain(&mut device, &grain[..65535]),
        Err(SparseWriteError::WrongGrainLength)
    );
    // A refused grain was not placed.
    assert_eq!(writer.allocated_grains(), 0);

    for _ in 0..15 {
        writer.write_grain(&mut device, &grain).unwrap();
        assert_eq!(
            writer.finish(&mut device),
            Err(SparseWriteError::GrainsOutstanding)
        );
    }
    writer.skip_grain().unwrap();
    assert_eq!(
        writer.write_grain(&mut device, &grain),
        Err(SparseWriteError::PastLastGrain)
    );
    assert_eq!(writer.skip_grain(), Err(SparseWriteError::PastLastGrain));

    // Nothing but the fifteen grains has been written: no metadata
    // went out for an extent that was not complete.
    assert_eq!(device.order, (1..16).collect::<Vec<u64>>());
    assert_eq!(writer.finish(&mut device), Ok(65536 + 15 * 65536));
    assert_eq!(device.order.len(), 16);

    assert_eq!(
        writer.finish(&mut device),
        Err(SparseWriteError::AlreadyFinished)
    );
    assert_eq!(writer.skip_grain(), Err(SparseWriteError::AlreadyFinished));
    assert_eq!(
        writer.write_grain(&mut device, &grain),
        Err(SparseWriteError::AlreadyFinished)
    );
    assert!(device.writes.iter().all(|n| *n <= 1));
}

#[test]
fn a_refused_write_names_its_device_sector() {
    // The extent starts two device sectors in, so the sector named is
    // the device's and not the extent's own.
    let allocated = [true; 16];
    for (fail_at, what) in [(3u64, "the first grain"), (2, "the metadata")] {
        let opts = opts(2048, DEFAULT_GRAIN, 65536, 2);
        let mut device = Device::new(65536, 24);
        device.fail_at = Some(fail_at);
        let mut buffers = Buffers::new();
        let mut writer = SparseExtentWriter::new(&opts, buffers.lend()).unwrap();
        let mut result = Ok(());
        for (index, allocated) in allocated.iter().enumerate() {
            if *allocated && result.is_ok() {
                result = writer.write_grain(&mut device, &grain_bytes(index as u64, 65536));
            }
        }
        let result = result.and_then(|()| writer.finish(&mut device).map(|_| ()));
        assert_eq!(
            result,
            Err(SparseWriteError::WriteFailed {
                device_sector: fail_at
            }),
            "{what}"
        );
    }
}
