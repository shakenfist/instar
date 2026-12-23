//! Coverage-guided fuzzing for the per-extent metadata planner of a
//! `twoGbMaxExtentSparse` VMDK.
//!
//! `fuzz_create_emitters` drives the four planners that each describe
//! one whole file -- `plan_qcow2`, `plan_vmdk`, `plan_vhd`,
//! `plan_vhdx`. A split sparse image has no such planner: `plan_vmdk`
//! refuses both split subformats, correctly, because one
//! `MetadataPlan` cannot describe 64 files, and the metadata is
//! planned one extent at a time by `plan_vmdk_sparse_extent` instead.
//! That left the split-sparse create path with a metadata planner no
//! fuzz target reached while the four beside it were covered.
//!
//! The oracle is agreement with `vmdk::sparse_geometry`, not a
//! re-parse of an assembled image. `fuzz_create_emitters` assembles
//! its writes and reads the result back, capped at a 16 MiB buffer,
//! and a 2 GiB extent's `minimum_file_size` is past that cap. The
//! geometry is the better oracle anyway: the planner computes one
//! geometry and builds a header and two directories from it, so the
//! question worth asking is whether what it staged says what that
//! geometry says. Every field is read back out of the staged bytes at
//! the public header offsets, and every directory entry is checked
//! against the formula the geometry documents -- entry `k` of a copy
//! is that copy's own tables offset plus `k` table-sectors, which is
//! what makes the two copies differ and what a plan that filled one
//! copy twice would get wrong.
//!
//! What the planner refuses is an outcome rather than a failure, and
//! the refusals are asserted in the one direction that can be: a
//! geometry `sparse_geometry` refuses must be refused here too. The
//! converse does not hold -- the planner has refusals of its own, for
//! a `device_offset` that is not a whole sector, a scratch slice too
//! short for `1 + 2 * directory_sectors`, and arithmetic that would
//! overflow `u64` -- so an error where the geometry succeeded is
//! checked for its *kind* against the condition that produced it.
//!
//! **The capacity is bounded, and the huge draws are paired with a
//! small scratch.** Nothing inside the planner bounds the directory:
//! a capacity of 2^40 sectors at the 4 KiB grain needs 2^28 grain
//! tables and so a gibibyte of grain directory, twice, which this
//! target would have to allocate before the planner could fill it.
//! Unbounded draws would not crash, they would swap. So the capacity
//! is drawn inside an envelope a little above the 2 GiB extent span
//! that split create uses, and a separate draw mode pairs a capacity
//! drawn across the whole of `u64` with a fixed small scratch, which
//! reaches the overflow and `ScratchTooSmall` arms without asking for
//! the memory.

#![no_main]
use libfuzzer_sys::fuzz_target;

use create::{plan_vmdk_sparse_extent, CreateError, VmdkSparseExtentOpts};

/// Bytes the draw needs: eight for the capacity, four for the grain,
/// four for the entries per table, eight for the device offset and two
/// for the mode selectors.
const HEADER_BYTES: usize = 26;

/// Sector size every VMDK offset and length is counted in.
const SECTOR: u64 = 512;

/// Sectors one extent of a split image spans, which is what the host
/// asks this planner for: 2 GiB less a sector, as qemu-img lays out
/// `twoGbMaxExtent*`.
const SPLIT_EXTENT_SECTORS: u64 = 4_193_664;

/// The largest capacity drawn in the bounded mode: a little above a
/// full extent, so the last-extent remainder and the grain rounding
/// are reached from both sides without the directory growing past a
/// few kibibytes.
const CAPACITY_ENVELOPE: u64 = SPLIT_EXTENT_SECTORS + 4096;

/// The scratch given in the unbounded mode. Enough for a header and
/// two single-sector directories, so a small capacity still plans, and
/// far too little for anything the unbounded draw reaches.
const SMALL_SCRATCH: usize = 3 * SECTOR as usize;

/// The largest scratch this target will allocate, which bounds the
/// bounded mode's capacity as much as the envelope does.
const MAX_SCRATCH: usize = 1 << 20;

/// What scratch is filled with before the planner writes into it, so
/// that a region the planner left alone can be told from one it
/// filled with zeros -- which the header and both directories legally
/// do in part.
const SENTINEL: u8 = 0x5a;

fuzz_target!(|data: &[u8]| {
    if data.len() < HEADER_BYTES {
        return;
    }
    let raw_capacity = u64::from_le_bytes(data[0..8].try_into().unwrap());
    let raw_grain = u32::from_le_bytes(data[8..12].try_into().unwrap());
    let raw_gtes = u32::from_le_bytes(data[12..16].try_into().unwrap());
    let raw_offset = u64::from_le_bytes(data[16..24].try_into().unwrap());
    let selector = data[24];
    // A second byte, because every bit of the first is taken; bit 0 picks
    // exact or one byte short for the scratch.
    let scratch_selector = data[25];

    // Four grain draws. Three of them are grains the planner accepts,
    // because a target that spent most of its iterations on
    // InvalidGrainSize would never reach the layout arithmetic; the
    // fourth is the raw draw, which is how the refusal and the
    // 4097-is-not-4096 case are reached at all.
    let grain_size = match selector & 3 {
        0 => 65536,
        1 => 4096,
        2 => 1u32 << (12 + (raw_grain % 5)),
        _ => raw_grain,
    };
    // Likewise for the entries per table: the format's 512, a drawn
    // power of two, and the raw draw for the refusals.
    let num_gtes_per_gt = match (selector >> 2) & 3 {
        0 => vmdk::DEFAULT_NUM_GTES_PER_GT,
        1 => 128u32 << (raw_gtes % 4),
        _ => raw_gtes,
    };
    // Zero, which is the first extent; a whole-sector offset, which is
    // what a sound output extent table hands over; a deliberately
    // unaligned one, which is the refusal; and one within a few
    // sectors of u64::MAX, aligned one time in 512, which is the only
    // way the planner's Overflow refusals are reached.
    let device_offset = match (selector >> 4) & 3 {
        0 => 0,
        1 => (raw_offset % (1 << 40)) / SECTOR * SECTOR,
        2 => raw_offset % (1 << 40) | 1,
        _ => u64::MAX - (raw_offset % (4 * SECTOR)),
    };

    let bounded = selector & 0x40 == 0;
    let capacity_sectors = if bounded {
        // Two draws inside the envelope: flat, and on or beside a
        // grain boundary, where the grain rounding in
        // `overhead_sectors` changes answer.
        if selector & 0x80 == 0 {
            raw_capacity % (CAPACITY_ENVELOPE + 1)
        } else {
            let grains = raw_capacity % 64;
            // The grain is not validated until after the capacity is drawn; the
            // clamp keeps a zero or sub-sector draw from degenerating this arm.
            let grain_sectors = u64::from(grain_size.max(SECTOR as u32)) / SECTOR;
            let delta = (raw_capacity >> 8) % 3;
            (grains * grain_sectors + delta).min(CAPACITY_ENVELOPE)
        }
    } else {
        raw_capacity
    };

    let opts = VmdkSparseExtentOpts {
        device_offset,
        capacity_sectors,
        grain_size,
        num_gtes_per_gt,
    };

    // The grain is the one input the geometry cannot be asked about,
    // because asking costs the answer: the planner validates the bytes
    // the caller gave, and a grain of 4097 divided to sectors first is
    // 4096, which the geometry accepts. So the byte-level contract is
    // asserted here, before the geometry is consulted at all.
    let grain_bytes = u64::from(grain_size);
    let grain_ok = grain_size != 0
        && grain_size.is_power_of_two()
        && (vmdk::MIN_GRAIN_SIZE..=vmdk::MAX_GRAIN_SIZE).contains(&grain_bytes);
    if !grain_ok {
        let mut probe = vec![SENTINEL; SMALL_SCRATCH];
        let refused = plan_vmdk_sparse_extent(&opts, &mut probe).err();
        assert_eq!(
            refused,
            Some(CreateError::InvalidGrainSize),
            "a grain of {grain_size} bytes is not a power of two in {}..={}, \
             and the planner answered {refused:?}",
            vmdk::MIN_GRAIN_SIZE,
            vmdk::MAX_GRAIN_SIZE,
        );
        return;
    }

    // What the planner's own geometry call will answer, computed here
    // from the same inputs. This is the oracle: everything the plan
    // states about the extent has to be this geometry's.
    let grain_size_sectors = grain_bytes / SECTOR;
    let geometry = vmdk::sparse_geometry(capacity_sectors, grain_size_sectors, num_gtes_per_gt);

    let directory_sectors = geometry.as_ref().map(|g| g.directory_sectors).unwrap_or(0);
    let required = SECTOR
        .checked_mul(1 + 2 * directory_sectors)
        .and_then(|bytes| usize::try_from(bytes).ok());
    // Exact and one byte short, so that the length check is reached
    // from both sides; and the fixed small slice for the
    // unbounded mode, which must not allocate from a drawn figure.
    let scratch_len = match (bounded, required, scratch_selector & 1) {
        (false, _, _) => SMALL_SCRATCH,
        (true, Some(need), _) if need > MAX_SCRATCH => SMALL_SCRATCH,
        (true, Some(need), 0) => need,
        (true, Some(need), _) => need.saturating_sub(1),
        (true, None, _) => SMALL_SCRATCH,
    };
    let mut scratch = vec![SENTINEL; scratch_len];

    let planned = plan_vmdk_sparse_extent(&opts, &mut scratch);

    if geometry.is_err() {
        assert!(
            planned.is_err(),
            "sparse_geometry refused capacity {capacity_sectors}, grain {grain_size}, \
             {num_gtes_per_gt} entries per table, and the planner returned a plan anyway",
        );
        return;
    }

    let plan = match planned {
        Ok(plan) => plan,
        Err(error) => {
            // The planner's refusal ladder, in its order. This half is
            // deliberately a mirror of the implementation rather than
            // an independent oracle: what it pins is which refusal
            // comes first, since a scratch slice too short for an
            // extent whose offset is also unaligned has one right
            // answer and the caller acts on it. The independent oracle
            // is everything check_plan asserts about an accepted plan.
            let expected = refusal(&opts, required, scratch_len, geometry.as_ref().ok());
            assert_eq!(
                Some(error),
                expected,
                "the planner refused with {error:?} where {expected:?} was due, for \
                 offset {device_offset}, capacity {capacity_sectors}, grain \
                 {grain_size} and {scratch_len} bytes of scratch against \
                 {required:?} needed",
            );
            return;
        }
    };

    check_plan(&plan, &opts, geometry.as_ref().expect("a geometry checked above"));
});

/// Which refusal the planner owes these inputs, or `None` if it owes a
/// plan. Only reached for a grain the planner accepts.
fn refusal(
    opts: &VmdkSparseExtentOpts,
    required: Option<usize>,
    scratch_len: usize,
    geometry: Option<&vmdk::SparseGeometry>,
) -> Option<CreateError> {
    if !opts.device_offset.is_multiple_of(SECTOR) {
        return Some(CreateError::InvalidExtentLayout);
    }
    // A geometry refusal arrives mapped, and which variant it maps to
    // is the planner's business; this is only reached when the mapping
    // has to produce something.
    let geometry = geometry?;
    let Some(directory_bytes) = geometry.directory_sectors.checked_mul(SECTOR) else {
        return Some(CreateError::Overflow);
    };
    let Some(required) = required else {
        return Some(CreateError::Overflow);
    };
    if scratch_len < required {
        return Some(CreateError::ScratchTooSmall);
    }
    // Each region's furthest byte, in the order the planner takes
    // them. Any of these overflowing is an extent whose last write
    // would run past u64.
    let regions = [
        geometry.rgd_offset_sectors,
        geometry.gd_offset_sectors,
    ];
    for start in regions {
        let past = start
            .checked_mul(SECTOR)
            .and_then(|bytes| opts.device_offset.checked_add(bytes))
            .and_then(|at| at.checked_add(directory_bytes));
        if past.is_none() {
            return Some(CreateError::Overflow);
        }
    }
    if opts.device_offset.checked_add(SECTOR).is_none() {
        return Some(CreateError::Overflow);
    }
    None
}

/// Everything the plan has to say about an extent it accepted.
fn check_plan(
    plan: &create::MetadataPlan<'_>,
    opts: &VmdkSparseExtentOpts,
    geometry: &vmdk::SparseGeometry,
) {
    // An accepted extent begins on a whole sector. Without this the
    // alignment refusal is unreachable from here: every write is
    // device_offset plus a sector count, so an unaligned offset the
    // planner stopped refusing would produce writes this target still
    // agreed with, and the regions no write could land on would be
    // nobody's finding.
    assert!(
        opts.device_offset.is_multiple_of(SECTOR),
        "the planner accepted an extent whose file begins at {}, which is not \
         a whole sector",
        opts.device_offset,
    );

    let writes = plan.writes();
    assert_eq!(
        writes.len(),
        3,
        "an accepted extent is a header and two grain directories, not {} writes",
        writes.len(),
    );
    let directory_bytes = geometry.directory_sectors * SECTOR;
    let expected = [
        (opts.device_offset, SECTOR),
        (
            opts.device_offset + geometry.rgd_offset_sectors * SECTOR,
            directory_bytes,
        ),
        (
            opts.device_offset + geometry.gd_offset_sectors * SECTOR,
            directory_bytes,
        ),
    ];
    for (index, (offset, length)) in expected.iter().enumerate() {
        assert_eq!(
            writes[index].byte_offset, *offset,
            "write {index} lands at {} where the geometry puts it at {offset}",
            writes[index].byte_offset,
        );
        assert_eq!(
            writes[index].bytes.len() as u64,
            *length,
            "write {index} is {} bytes where the geometry makes it {length}",
            writes[index].bytes.len(),
        );
    }
    // Ascending and disjoint. Three overlapping writes are a header or
    // a directory silently overwritten by a later write of the same
    // plan, which no reader of the result could notice.
    for pair in writes.windows(2) {
        let end = pair[0].byte_offset + pair[0].bytes.len() as u64;
        assert!(
            pair[1].byte_offset >= end,
            "a write at {} overlaps the one ending at {end}",
            pair[1].byte_offset,
        );
    }

    check_header(writes[0].bytes, geometry);
    check_directory(
        writes[1].bytes,
        geometry,
        geometry.rgd_tables_offset_sectors,
        "redundant",
    );
    check_directory(
        writes[2].bytes,
        geometry,
        geometry.gd_tables_offset_sectors,
        "primary",
    );
}

/// The header states the geometry it was built from.
fn check_header(header: &[u8], geometry: &vmdk::SparseGeometry) {
    assert_eq!(
        read_u64(header, vmdk::CAPACITY_OFFSET),
        geometry.capacity_sectors,
        "the header's capacity is not the geometry's",
    );
    assert_eq!(
        read_u64(header, vmdk::GRAIN_SIZE_OFFSET),
        geometry.grain_size_sectors,
        "the header's grain size is not the geometry's",
    );
    assert_eq!(
        read_u32(header, vmdk::NUM_GTES_PER_GT_OFFSET),
        geometry.num_gtes_per_gt,
        "the header's numGTEsPerGT is not the geometry's",
    );
    assert_eq!(
        read_u64(header, vmdk::RGD_OFFSET_OFFSET),
        geometry.rgd_offset_sectors,
        "the header's rgdOffset is not the geometry's",
    );
    assert_eq!(
        read_u64(header, vmdk::GD_OFFSET_OFFSET),
        geometry.gd_offset_sectors,
        "the header's gdOffset is not the geometry's",
    );
    assert_eq!(
        read_u64(header, vmdk::OVERHEAD_OFFSET),
        geometry.overhead_sectors,
        "the header's overhead is not the geometry's",
    );
    // A redundant directory is declared, so FLAG_USE_RGD is set
    // alongside FLAG_VALID_NEW_LINE: the flags field of 3 that every
    // extent of every pinned qemu-img version carries. A header
    // claiming no redundant copy over an extent that has one is a
    // reader sent to the wrong place.
    let flags = read_u32(header, vmdk::FLAGS_OFFSET);
    assert_eq!(
        flags,
        vmdk::FLAG_USE_RGD | vmdk::FLAG_VALID_NEW_LINE,
        "the header does not declare its redundant directory (flags {flags:#x})",
    );
    // The descriptor area is declared, at sector 1 and DESC_SECTORS
    // long, and the area itself is left zeroed: a split image's
    // descriptor is its own file, but the extent still reserves the
    // room qemu-img reserves, and the geometry counts it in
    // rgd_offset_sectors. A header declaring a shorter area than the
    // geometry skipped would put the redundant directory inside it.
    assert_eq!(
        read_u64(header, vmdk::DESC_OFFSET_OFFSET),
        1,
        "the header does not put its descriptor area at sector 1",
    );
    assert_eq!(
        read_u64(header, vmdk::DESC_SIZE_OFFSET),
        vmdk::DESC_SECTORS,
        "the header's descriptor area is not the reserved length",
    );
    assert!(
        geometry.rgd_offset_sectors >= 1 + vmdk::DESC_SECTORS,
        "the redundant directory at sector {} starts inside the declared \
         descriptor area",
        geometry.rgd_offset_sectors,
    );
}

/// Each directory entry addresses the tables of its own copy.
fn check_directory(
    directory: &[u8],
    geometry: &vmdk::SparseGeometry,
    tables_offset_sectors: u64,
    copy: &str,
) {
    for index in 0..geometry.grain_table_count {
        let at = usize::try_from(index * 4).expect("a directory this target allocated");
        let entry = u64::from(read_u32(directory, at));
        let want = tables_offset_sectors + index * geometry.grain_table_sectors;
        assert_eq!(
            entry, want,
            "{copy} entry {index} points at sector {entry}, where its own tables put it at {want}",
        );
        // Inside the metadata, so a reader following the entry lands
        // in the table region and not in a grain.
        assert!(
            entry + geometry.grain_table_sectors <= geometry.overhead_sectors,
            "{copy} entry {index} points at sector {entry}, past the {} sector overhead",
            geometry.overhead_sectors,
        );
    }
    // Every entry past the table count is zero: the directory is a
    // whole sector and the tail is padding.
    let tail = usize::try_from(geometry.grain_table_count * 4).expect("a bounded table count");
    assert!(
        directory[tail..].iter().all(|byte| *byte == 0),
        "the {copy} directory's padding past entry {} is not zero",
        geometry.grain_table_count,
    );
}

/// Read a little-endian u64 out of a staged header.
fn read_u64(bytes: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(bytes[at..at + 8].try_into().expect("a 512-byte header"))
}

/// Read a little-endian u32 out of staged bytes.
fn read_u32(bytes: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(bytes[at..at + 4].try_into().expect("four bytes in range"))
}
