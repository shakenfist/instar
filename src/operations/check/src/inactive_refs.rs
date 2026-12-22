//! The clusters a qcow2 image references from outside its active L1 table.
//!
//! The leak scan counts a cluster that has a refcount and that nothing
//! the walk reached references as leaked. Internal snapshots and
//! persistent dirty bitmaps hold references the active L1 walk never
//! sees, so their clusters are marked here, before the scan runs. An
//! unmarked cluster is reported as a leak, and the leaks tier of
//! `--repair` would free it while a bitmap still names it (issue #1143).
//!
//! These structures are walked for their references only. Their
//! contents are not validated, so a fault in a snapshot's tables is not
//! reported; a pointer that leaves the file is skipped and the walk
//! reported incomplete instead.

use qcow2::bitmap::{
    decode_bitmap_table_entry, for_each_bitmap_entry, BitmapTableEntry, AUTOCLEAR_BITMAPS_BIT,
};
use qcow2::{
    autoclear_features, for_each_snapshot_entry, parse_compressed_l2_entry,
    parse_header_extensions, read_u64_be_cached, QcowHeader, L1_OFFSET_MASK, L2_OFFSET_MASK,
    OFLAG_COMPRESSED,
};
use shared::{
    bitmap::{BitmapContext, BitmapSetResult},
    CallTable, MAX_SECTOR_SIZE,
};

/// What [`mark_inactive_references`] found and marked.
pub struct InactiveReferences {
    /// Every snapshot's table entry, L1 table, L2 tables and data
    /// clusters were marked.
    pub snapshots_complete: bool,
    /// The image carries persistent bitmaps: its bitmaps extension is
    /// present, or its autoclear bitmaps bit is set. Either way some
    /// cluster may belong to a bitmap.
    pub has_bitmaps: bool,
    /// Every bitmap's directory, table and data clusters were marked.
    /// False when [`Self::has_bitmaps`] holds but the extension could not
    /// be read or walked, and for bitmaps whose autoclear bit is clear,
    /// which qemu does not count and so are not marked.
    pub bitmaps_complete: bool,
}

/// Where the image's clusters are, for the walks below.
pub struct Geometry {
    pub cluster_size: u64,
    pub cluster_bits: u32,
    pub extended_l2: bool,
    /// Standard data clusters live in the external data file, not in
    /// this one, so they are not marked.
    pub has_external_data: bool,
    pub sector_size: usize,
    pub input_capacity: u64,
    pub actual_size: u64,
}

/// An L1 table larger than this is not walked; the same limit the
/// active walk applies.
const MAX_L1_ENTRIES: u32 = 16 * 1024 * 1024;

/// Spend one table entry from the walk's read budget, returning false
/// once it is exhausted.
///
/// Every table entry a sound image holds is eight bytes of a table that
/// lives in the file, so the file's own length bounds how many entries
/// there can be, and the budget is `actual_size / 8`. Nothing else
/// bounds these walks: a snapshot's L1 table is read in full for every
/// snapshot that names it, and a bitmap's table for every bitmap, so
/// thousands of snapshots or bitmaps pointing at one 16M-entry table
/// drive ~10^10 reads that are each legitimate -- a hang on an image of
/// a hundred megabytes. The budget is strictly larger than any sound
/// image needs, since its header and refcounts are not tables, so
/// exhausting it means a crafted image or one dominated by snapshot-only
/// L2 tables; the walk then reports itself incomplete, which refuses
/// repair.
fn spend(budget: &mut u64) -> bool {
    if *budget == 0 {
        return false;
    }
    *budget -= 1;
    true
}

/// Mark the clusters covering `len` bytes at `offset`. False, marking
/// nothing, when the range is empty or leaves the file.
unsafe fn mark_range(bmp: &BitmapContext, geo: &Geometry, offset: u64, len: u64) -> bool {
    let end = match offset.checked_add(len) {
        Some(end) if len > 0 && end <= geo.actual_size => end,
        _ => return false,
    };
    for cluster in offset / geo.cluster_size..=(end - 1) / geo.cluster_size {
        bmp.set(cluster);
    }
    true
}

/// Mark the snapshot table, and everything each snapshot references.
unsafe fn mark_snapshots(
    call_table: &CallTable,
    hdr: &QcowHeader,
    geo: &Geometry,
    bmp: &BitmapContext,
    bytes_read: &mut u64,
    budget: &mut u64,
) -> bool {
    let mut table_cache = [0u8; MAX_SECTOR_SIZE];
    let mut l1_cache = [0u8; MAX_SECTOR_SIZE];
    let mut l2_cache = [0u8; MAX_SECTOR_SIZE];
    let mut l1_cached_sector = u64::MAX;
    let mut l2_cached_sector = u64::MAX;
    // The callback cannot borrow `bytes_read` while the iterator holds it.
    let mut walked_bytes: u64 = 0;
    let mut table_len: u64 = 0;
    let mut complete = true;

    let visited = for_each_snapshot_entry(
        call_table,
        0,
        hdr.nb_snapshots,
        hdr.snapshots_offset,
        geo.sector_size,
        geo.input_capacity,
        table_cache.as_mut_ptr(),
        bytes_read,
        |entry| {
            // The entry's length as the iterator advances by it: a fixed
            // 40 bytes, the extra data, the id and the name, padded to 8.
            let entry_len =
                40u64 + entry.extra_data_size as u64 + entry.id_len as u64 + entry.name_len as u64;
            table_len = table_len.saturating_add((entry_len + 7) & !7);
            complete &= mark_l1_table(
                call_table,
                geo,
                bmp,
                entry.l1_table_offset,
                entry.l1_size,
                &mut l1_cached_sector,
                l1_cache.as_mut_ptr(),
                &mut l2_cached_sector,
                l2_cache.as_mut_ptr(),
                &mut walked_bytes,
                budget,
            );
            // Walking on with no budget left would read every remaining
            // snapshot's L1 table for nothing: the answer is already
            // incomplete.
            *budget > 0
        },
    );
    *bytes_read = bytes_read.saturating_add(walked_bytes);
    // Marked for as far as the iterator advanced, and unconditionally:
    // the table's own clusters are referenced however the snapshots it
    // names walked, and leaving them unmarked reported them as leaks on
    // top of the ones an unwalked snapshot already causes.
    let table_marked = mark_range(bmp, geo, hdr.snapshots_offset, table_len);
    visited && complete && table_marked
}

/// Mark a snapshot's L1 table, its L2 tables and the data they map.
///
/// An L2 table whose cluster is already marked is not walked again.
/// Snapshots share the L2 tables of every region neither has written
/// since, with each other and with the active image, whose walk has
/// already marked what such a table maps, so walking each distinct
/// table once is both sufficient and much the cheaper. A cluster
/// already marked as something else is an overlap the active walk
/// reports, so skipping it costs only a leak report on an image already
/// reported corrupt. What bounds the work on a crafted image is
/// `budget`, which the repeated reads of one L1 table spend; see
/// [`spend`].
#[allow(clippy::too_many_arguments)]
unsafe fn mark_l1_table(
    call_table: &CallTable,
    geo: &Geometry,
    bmp: &BitmapContext,
    l1_offset: u64,
    l1_size: u32,
    l1_cached_sector: &mut u64,
    l1_cache: *mut u8,
    l2_cached_sector: &mut u64,
    l2_cache: *mut u8,
    bytes_read: &mut u64,
    budget: &mut u64,
) -> bool {
    if l1_size == 0 {
        return true;
    }
    if l1_size > MAX_L1_ENTRIES || !mark_range(bmp, geo, l1_offset, l1_size as u64 * 8) {
        return false;
    }
    let l2_entry_size: u64 = if geo.extended_l2 { 16 } else { 8 };
    let l2_entries = geo.cluster_size / l2_entry_size;
    let mut complete = true;

    for i in 0..l1_size as u64 {
        if !spend(budget) {
            return false;
        }
        let l1_entry = match read_u64_be_cached(
            call_table,
            0,
            l1_offset + i * 8,
            geo.sector_size,
            geo.input_capacity,
            l1_cached_sector,
            l1_cache,
            bytes_read,
        ) {
            Some(v) => v,
            None => return false,
        };
        let l2_offset = l1_entry & L1_OFFSET_MASK;
        if l2_offset == 0 {
            continue;
        }
        if l2_offset % geo.cluster_size != 0
            || l2_offset
                .checked_add(geo.cluster_size)
                .is_none_or(|end| end > geo.actual_size)
        {
            complete = false;
            continue;
        }
        if matches!(
            bmp.set(l2_offset / geo.cluster_size),
            BitmapSetResult::AlreadySet
        ) {
            continue;
        }
        for j in 0..l2_entries {
            if !spend(budget) {
                return false;
            }
            let l2_entry = match read_u64_be_cached(
                call_table,
                0,
                l2_offset + j * l2_entry_size,
                geo.sector_size,
                geo.input_capacity,
                l2_cached_sector,
                l2_cache,
                bytes_read,
            ) {
                Some(v) => v,
                None => return false,
            };
            if l2_entry & OFLAG_COMPRESSED != 0 {
                complete &= match parse_compressed_l2_entry(l2_entry, geo.cluster_bits) {
                    Some((offset, len)) => mark_range(bmp, geo, offset, len),
                    None => false,
                };
            } else if !geo.has_external_data {
                // A zero-flagged entry that keeps its offset still holds
                // a reference to the cluster, as qemu counts it.
                let data_offset = l2_entry & L2_OFFSET_MASK;
                if data_offset != 0 {
                    complete &= mark_range(bmp, geo, data_offset, geo.cluster_size);
                }
            }
        }
    }
    complete
}

/// Mark the bitmap directory, and every bitmap's table and data.
unsafe fn mark_bitmaps(
    call_table: &CallTable,
    nb_bitmaps: u32,
    directory_offset: u64,
    directory_size: u64,
    geo: &Geometry,
    bmp: &BitmapContext,
    bytes_read: &mut u64,
    budget: &mut u64,
) -> bool {
    if !mark_range(bmp, geo, directory_offset, directory_size) {
        return false;
    }
    let mut directory_cache = [0u8; MAX_SECTOR_SIZE];
    let mut table_cache = [0u8; MAX_SECTOR_SIZE];
    let mut table_cached_sector = u64::MAX;
    let mut walked_bytes: u64 = 0;
    let mut complete = true;

    let visited = for_each_bitmap_entry(
        call_table,
        0,
        nb_bitmaps,
        directory_offset,
        directory_size,
        geo.sector_size,
        geo.input_capacity,
        directory_cache.as_mut_ptr(),
        bytes_read,
        |entry| {
            let entries = entry.bitmap_table_size as u64;
            if entries == 0 {
                return true;
            }
            if !mark_range(bmp, geo, entry.bitmap_table_offset, entries * 8) {
                complete = false;
                return true;
            }
            for k in 0..entries {
                if !spend(budget) {
                    complete = false;
                    return false;
                }
                let raw = match read_u64_be_cached(
                    call_table,
                    0,
                    entry.bitmap_table_offset + k * 8,
                    geo.sector_size,
                    geo.input_capacity,
                    &mut table_cached_sector,
                    table_cache.as_mut_ptr(),
                    &mut walked_bytes,
                ) {
                    Some(v) => v,
                    None => {
                        complete = false;
                        return true;
                    }
                };
                match decode_bitmap_table_entry(raw) {
                    Some(BitmapTableEntry::Allocated(offset)) => {
                        complete &= mark_range(bmp, geo, offset, geo.cluster_size);
                    }
                    Some(BitmapTableEntry::AllZeroes | BitmapTableEntry::AllOnes) => {}
                    None => complete = false,
                }
            }
            true
        },
    );
    *bytes_read = bytes_read.saturating_add(walked_bytes);
    visited && complete
}

/// Mark in `bmp` every cluster a snapshot or a persistent bitmap
/// references. Call after the active walk, whose overlap detection
/// would otherwise see these clusters as already referenced.
///
/// `header` is the buffer `hdr` was parsed from. Bitmaps are marked only
/// when the autoclear bitmaps bit is set, because qemu counts them only
/// then: with the bit clear it treats the bitmaps as absent, and its own
/// check reports their clusters as leaked too.
pub unsafe fn mark_inactive_references(
    call_table: &CallTable,
    header: &[u8],
    hdr: &QcowHeader,
    geo: &Geometry,
    bmp: &BitmapContext,
    bytes_read: &mut u64,
) -> InactiveReferences {
    // One budget for both walks: their tables occupy distinct bytes of
    // the same file, so the bound holds across the pair.
    let mut budget = geo.actual_size / 8;

    let snapshots_complete =
        hdr.nb_snapshots == 0 || mark_snapshots(call_table, hdr, geo, bmp, bytes_read, &mut budget);

    let extensions = parse_header_extensions(header, hdr);
    let autoclear_bit = autoclear_features(header, hdr) & AUTOCLEAR_BITMAPS_BIT != 0;
    let has_bitmaps =
        autoclear_bit || extensions.bitmaps_present || extensions.bitmaps_inconsistent;
    let bitmaps_complete = if !has_bitmaps {
        true
    } else if extensions.bitmaps_present {
        mark_bitmaps(
            call_table,
            extensions.bitmap_nb_bitmaps,
            extensions.bitmap_directory_offset,
            extensions.bitmap_directory_size,
            geo,
            bmp,
            bytes_read,
            &mut budget,
        )
    } else {
        false
    };

    InactiveReferences {
        snapshots_complete,
        has_bitmaps,
        bitmaps_complete,
    }
}
