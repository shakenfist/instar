//! Raw disk image format validation.
//!
//! Provides MBR and GPT partition table detection for validating that a
//! file is a legitimate raw disk image (not an arbitrary file). This is
//! a key security feature: without a recognized format header, a file
//! must have a valid partition table to be accepted as a raw disk image.

#![no_std]

// MBR constants
const MBR_SIGNATURE_OFFSET: usize = 510;
const MBR_SIGNATURE: u16 = 0xAA55; // Little-endian: bytes 0x55, 0xAA
const MBR_PARTITION_TABLE_OFFSET: usize = 0x1BE; // 446
const MBR_PARTITION_ENTRY_SIZE: usize = 16;
const MBR_BOOT_INACTIVE: u8 = 0x00;
const MBR_BOOT_ACTIVE: u8 = 0x80;

// GPT constants
const GPT_PROTECTIVE_MBR_TYPE: u8 = 0xEE;

/// Partition table type for RAW image validation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PartitionTableType {
    /// No valid partition table found
    None,
    /// MBR (Master Boot Record) partition table
    Mbr,
    /// GPT (GUID Partition Table) with protective MBR
    Gpt,
}

/// Compute an allocation summary for a raw image.
///
/// Raw images carry no allocation metadata — every byte in the
/// virtual range is treated as allocated. This mirrors how
/// `qemu-img measure` treats raw input: it reports
/// `fully-allocated == virtual_size`.
///
/// `target_unit_size` is the unit size of the target format (qcow2
/// cluster, vhd/vhdx block, vmdk grain) so that the measure
/// calculators can compute `data_units_required` directly without
/// re-deriving it from `allocated_bytes`. Pass `0` to skip
/// `target_units_with_data` population (callers that don't yet pass
/// a target unit size). See bug #286.
pub fn scan_allocation(virtual_size: u64, target_unit_size: u64) -> shared::AllocationSummary {
    let target_units_with_data = if target_unit_size == 0 || virtual_size == 0 {
        0
    } else {
        virtual_size.saturating_add(target_unit_size - 1) / target_unit_size
    };
    shared::AllocationSummary {
        virtual_size,
        allocated_bytes: virtual_size,
        target_units_with_data,
    }
}

/// A raw source's own length in bytes.
///
/// `declared` is what the host stat'd and put in the operation's
/// config; zero means it did not say, and the length falls back to
/// the virtio device's capacity as it did before #907. That fallback
/// is the padded answer -- the capacity counts input sectors, 64 KiB
/// by default -- so it is a floor for a source whose real length
/// nobody stated, not a second opinion about one that was.
///
/// Two inputs state zero rather than nothing, and the sentinel cannot
/// tell them from "did not say" -- but neither reaches here with a
/// wrong answer, because the capacity is derived from the same
/// `std::fs::metadata(..).len()` the declared length is. For an empty
/// file and for a block or character device (whose length that call
/// reports as zero) the capacity is zero too, so the fallback is zero
/// rather than a padded size, and the operation fails to read the
/// device at all. Measured on `/dev/zero` and on a zero-length file:
/// `instar map`, `measure` and `info` all error, where qemu-img
/// 10.0.13 answers `0`. That divergence predates #907 and is issue
/// #1030; what matters here is that the sentinel cannot make a device
/// look 64 KiB long.
///
/// If a caller ever does need "nothing" and "zero" distinguished --
/// because the host learned a device's real length from
/// `BLKGETSIZE64`, say -- the length wants a "this is authoritative"
/// flag bit in `MapConfig`/`MeasureConfig` rather than a wider
/// sentinel.
pub fn source_byte_length(declared: u64, input_capacity: u64, sector_size: usize) -> Option<u64> {
    if declared != 0 {
        return Some(declared);
    }
    input_capacity.checked_mul(sector_size as u64)
}

/// A raw source's virtual size: [`source_byte_length`] rounded up to
/// a 512-byte sector, which is what qemu-img reports for a raw image
/// and what `instar info` prints for one. A capacity-derived length
/// is already a multiple of 512, so the rounding only bites when the
/// host stated a real one.
pub fn source_virtual_size(declared: u64, input_capacity: u64, sector_size: usize) -> Option<u64> {
    source_byte_length(declared, input_capacity, sector_size)?.checked_next_multiple_of(512)
}

/// Emit the extent map for a raw source image of `byte_length`
/// bytes, whose virtual size is that length rounded up to a
/// 512-byte sector.
///
/// Raw images carry no allocation metadata, so the file's own bytes
/// are one Data extent at file offset 0. When the length is not a
/// whole sector, the bytes between it and the virtual size are the
/// padding the block layer reads as zeroes, and qemu-img reports
/// them as a second extent: present, zero, not data, and carrying
/// an offset. Measured on qemu-img 10.0.13 against a 1025-byte file:
///
/// ```text
/// [{ "start": 0, "length": 1025, ... "zero": false, "data": true, "offset": 0},
///  { "start": 1025, "length": 511, ... "zero": true, "data": false, "offset": 1025}]
/// ```
///
/// `byte_length == 0` emits nothing.
///
/// The qemu-img map command probes `SEEK_HOLE` / `SEEK_DATA` on
/// raw inputs to split sparse files into multiple extents; the
/// no_std raw parser cannot do this from inside the guest. The
/// host-side SEEK_HOLE prepass is tracked as future work in
/// docs/map.md's future-work list.
///
/// Returns `Some(())` on a successful walk (including early
/// termination via `emit` returning `false`). Raw is infallible:
/// there is no I/O.
pub fn map_extents<F: FnMut(shared::MapExtent) -> bool>(
    byte_length: u64,
    emit: &mut F,
) -> Option<()> {
    if byte_length == 0 {
        return Some(());
    }
    if !emit(shared::MapExtent {
        start: 0,
        length: byte_length,
        state: shared::MapExtentState::Data { file_offset: 0 },
    }) {
        return Some(());
    }
    // The tail of the final partial sector. `virtual_size` is the
    // length rounded up, so this is empty for every file that is a
    // whole number of sectors, which is almost all of them.
    let tail = byte_length % 512;
    if tail != 0 {
        let _ = emit(shared::MapExtent {
            start: byte_length,
            length: 512 - tail,
            state: shared::MapExtentState::ZeroAllocatedAt {
                file_offset: byte_length,
            },
        });
    }
    Some(())
}

/// Detect partition table type from the first sector.
///
/// Detection logic:
/// 1. Check for MBR signature (0x55AA at offset 510)
/// 2. Check for GPT protective MBR (partition type 0xEE)
/// 3. Validate MBR boot indicators (must be 0x00 or 0x80)
///
/// `buffer` must contain at least 512 bytes (the first sector).
pub fn detect_partition_table(buffer: &[u8]) -> PartitionTableType {
    if buffer.len() < 512 {
        return PartitionTableType::None;
    }

    let signature = u16::from_le_bytes([
        buffer[MBR_SIGNATURE_OFFSET],
        buffer[MBR_SIGNATURE_OFFSET + 1],
    ]);

    if signature != MBR_SIGNATURE {
        return PartitionTableType::None;
    }

    let mut valid_mbr = false;
    let mut has_gpt_protective = false;

    for i in 0..4 {
        let entry_offset = MBR_PARTITION_TABLE_OFFSET + (i * MBR_PARTITION_ENTRY_SIZE);
        let boot_indicator = buffer[entry_offset];
        let partition_type = buffer[entry_offset + 4];

        if partition_type == 0x00 {
            continue;
        }

        if partition_type == GPT_PROTECTIVE_MBR_TYPE {
            has_gpt_protective = true;
        }

        if boot_indicator != MBR_BOOT_INACTIVE && boot_indicator != MBR_BOOT_ACTIVE {
            return PartitionTableType::None;
        }

        valid_mbr = true;
    }

    if has_gpt_protective {
        return PartitionTableType::Gpt;
    }

    if valid_mbr {
        return PartitionTableType::Mbr;
    }

    // Valid MBR signature but no partition entries - boot sector
    PartitionTableType::Mbr
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Helper: build a 512-byte sector buffer with MBR signature.
    fn mbr_sector() -> [u8; 512] {
        let mut buf = [0u8; 512];
        // MBR signature 0x55AA at offset 510 (little-endian)
        buf[510] = 0x55;
        buf[511] = 0xAA;
        buf
    }

    // ---- scan_allocation ----

    #[test]
    fn raw_scan_zero() {
        let s = scan_allocation(0, 0);
        assert_eq!(s.virtual_size, 0);
        assert_eq!(s.allocated_bytes, 0);
    }

    #[test]
    fn raw_scan_one_sector() {
        let s = scan_allocation(512, 0);
        assert_eq!(s.allocated_bytes, 512);
    }

    #[test]
    fn raw_scan_one_gib() {
        let s = scan_allocation(1024 * 1024 * 1024, 0);
        assert_eq!(s.virtual_size, s.allocated_bytes);
        assert_eq!(s.allocated_bytes, 1 << 30);
    }

    #[test]
    fn raw_scan_max_u64() {
        // raw treats every byte as allocated, so the calculation is
        // saturating-safe even at u64::MAX.
        let s = scan_allocation(u64::MAX, 0);
        assert_eq!(s.virtual_size, u64::MAX);
        assert_eq!(s.allocated_bytes, u64::MAX);
    }

    // ---- map_extents ----

    fn collect_extents(byte_length: u64) -> ([shared::MapExtent; 4], usize) {
        let mut buf = [shared::MapExtent {
            start: 0,
            length: 0,
            state: shared::MapExtentState::Hole,
        }; 4];
        let mut count = 0usize;
        let mut emit = |e: shared::MapExtent| -> bool {
            assert!(
                count < buf.len(),
                "raw map_extents emitted too many extents"
            );
            buf[count] = e;
            count += 1;
            true
        };
        let result = map_extents(byte_length, &mut emit);
        assert!(result.is_some());
        (buf, count)
    }

    #[test]
    fn raw_source_sizes_come_from_the_declared_length() {
        // A stated length wins, and the virtual size is it rounded up
        // to a sector: qemu-img reports 1536 for a 1025-byte file, and
        // so does `instar info`.
        assert_eq!(source_byte_length(1025, 1, 65536), Some(1025));
        assert_eq!(source_virtual_size(1025, 1, 65536), Some(1536));
        assert_eq!(source_virtual_size(1536, 1, 65536), Some(1536));
        // Zero means the host did not state one, so the capacity
        // stands in as it did before #907. It counts input sectors, so
        // it is already a multiple of 512.
        assert_eq!(source_byte_length(0, 1, 65536), Some(65536));
        assert_eq!(source_virtual_size(0, 1, 65536), Some(65536));
        assert_eq!(source_virtual_size(0, 0, 65536), Some(0));
        // Neither answer may wrap.
        assert_eq!(source_virtual_size(u64::MAX, 0, 512), None);
        assert_eq!(source_byte_length(0, u64::MAX, 65536), None);
    }

    #[test]
    fn raw_map_extents_pads_a_short_file_with_a_zero_extent() {
        // Measured on qemu-img 10.0.13 against a 1025-byte raw file:
        // 1025 bytes of data, then the 511 bytes of the final partial
        // sector as present-but-zero, carrying an offset.
        let (buf, count) = collect_extents(1025);
        assert_eq!(count, 2);
        assert_eq!(buf[0].start, 0);
        assert_eq!(buf[0].length, 1025);
        assert_eq!(
            buf[0].state,
            shared::MapExtentState::Data { file_offset: 0 }
        );
        assert_eq!(buf[1].start, 1025);
        assert_eq!(buf[1].length, 511);
        assert_eq!(
            buf[1].state,
            shared::MapExtentState::ZeroAllocatedAt { file_offset: 1025 }
        );
        // A whole number of sectors has no tail, which is the case
        // every existing baseline covers.
        let (_, count) = collect_extents(1536);
        assert_eq!(count, 1);
        // One byte: one byte of data and 511 of padding.
        let (buf, count) = collect_extents(1);
        assert_eq!(count, 2);
        assert_eq!(buf[0].length, 1);
        assert_eq!(buf[1].length, 511);
    }

    #[test]
    fn raw_map_extents_zero_emits_nothing() {
        let (_, count) = collect_extents(0);
        assert_eq!(count, 0);
    }

    #[test]
    fn raw_map_extents_one_sector() {
        let (buf, count) = collect_extents(512);
        assert_eq!(count, 1);
        assert_eq!(buf[0].start, 0);
        assert_eq!(buf[0].length, 512);
        assert_eq!(
            buf[0].state,
            shared::MapExtentState::Data { file_offset: 0 }
        );
    }

    #[test]
    fn raw_map_extents_one_gib() {
        let (buf, count) = collect_extents(1 << 30);
        assert_eq!(count, 1);
        assert_eq!(buf[0].length, 1 << 30);
    }

    #[test]
    fn raw_map_extents_emitter_abort_still_returns_some() {
        // Emitter returning false on the first (only) call must
        // still leave map_extents returning Some(()); raw has no
        // further work to do.
        let mut count = 0;
        let mut emit = |_: shared::MapExtent| -> bool {
            count += 1;
            false
        };
        let result = map_extents(4096, &mut emit);
        assert!(result.is_some());
        assert_eq!(count, 1);
    }

    #[test]
    fn raw_map_extents_emits_exact_fields() {
        let (buf, count) = collect_extents(8192);
        assert_eq!(count, 1);
        let want = shared::MapExtent {
            start: 0,
            length: 8192,
            state: shared::MapExtentState::Data { file_offset: 0 },
        };
        assert_eq!(buf[0], want);
    }

    // ---- Buffer too short ----

    #[test]
    fn too_short_returns_none() {
        assert_eq!(
            detect_partition_table(&[0u8; 511]),
            PartitionTableType::None
        );
        assert_eq!(detect_partition_table(&[]), PartitionTableType::None);
    }

    // ---- No MBR signature ----

    #[test]
    fn no_signature_returns_none() {
        let buf = [0u8; 512];
        assert_eq!(detect_partition_table(&buf), PartitionTableType::None);
    }

    #[test]
    fn wrong_signature_returns_none() {
        let mut buf = [0u8; 512];
        buf[510] = 0xAA;
        buf[511] = 0x55; // Reversed — wrong endianness
        assert_eq!(detect_partition_table(&buf), PartitionTableType::None);
    }

    // ---- Valid MBR (boot sector with signature but no partitions) ----

    #[test]
    fn signature_only_is_mbr() {
        let buf = mbr_sector();
        // All partition entries are zeroed → "boot sector" path
        assert_eq!(detect_partition_table(&buf), PartitionTableType::Mbr);
    }

    // ---- Valid MBR with active partition ----

    #[test]
    fn mbr_with_active_partition() {
        let mut buf = mbr_sector();
        let entry = MBR_PARTITION_TABLE_OFFSET;
        buf[entry] = MBR_BOOT_ACTIVE; // boot indicator
        buf[entry + 4] = 0x83; // Linux partition type
        assert_eq!(detect_partition_table(&buf), PartitionTableType::Mbr);
    }

    #[test]
    fn mbr_with_inactive_partition() {
        let mut buf = mbr_sector();
        let entry = MBR_PARTITION_TABLE_OFFSET;
        buf[entry] = MBR_BOOT_INACTIVE;
        buf[entry + 4] = 0x07; // NTFS
        assert_eq!(detect_partition_table(&buf), PartitionTableType::Mbr);
    }

    // ---- Invalid boot indicator ----

    #[test]
    fn invalid_boot_indicator_returns_none() {
        let mut buf = mbr_sector();
        let entry = MBR_PARTITION_TABLE_OFFSET;
        buf[entry] = 0x42; // Not 0x00 or 0x80
        buf[entry + 4] = 0x83; // Non-empty partition type
        assert_eq!(detect_partition_table(&buf), PartitionTableType::None);
    }

    // ---- GPT protective MBR ----

    #[test]
    fn gpt_protective_mbr() {
        let mut buf = mbr_sector();
        let entry = MBR_PARTITION_TABLE_OFFSET;
        buf[entry] = MBR_BOOT_INACTIVE;
        buf[entry + 4] = GPT_PROTECTIVE_MBR_TYPE; // 0xEE
        assert_eq!(detect_partition_table(&buf), PartitionTableType::Gpt);
    }

    // ---- Multiple partitions ----

    #[test]
    fn multiple_valid_partitions() {
        let mut buf = mbr_sector();
        for i in 0..4 {
            let entry = MBR_PARTITION_TABLE_OFFSET + i * MBR_PARTITION_ENTRY_SIZE;
            buf[entry] = MBR_BOOT_INACTIVE;
            buf[entry + 4] = 0x83;
        }
        assert_eq!(detect_partition_table(&buf), PartitionTableType::Mbr);
    }

    #[test]
    fn second_partition_invalid_boot_indicator() {
        let mut buf = mbr_sector();
        // First partition valid
        let e0 = MBR_PARTITION_TABLE_OFFSET;
        buf[e0] = MBR_BOOT_INACTIVE;
        buf[e0 + 4] = 0x83;
        // Second partition has invalid boot indicator
        let e1 = MBR_PARTITION_TABLE_OFFSET + MBR_PARTITION_ENTRY_SIZE;
        buf[e1] = 0xFF;
        buf[e1 + 4] = 0x07;
        assert_eq!(detect_partition_table(&buf), PartitionTableType::None);
    }
}
