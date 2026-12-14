//! Converting into a split sparse VMDK (`twoGbMaxExtentSparse`).
//!
//! The output device is the image's extent files laid end to end, and
//! the output extent table says where each one begins. Every extent is
//! a sparse VMDK in its own right, so this walks the table and writes
//! them one after another: the grains of the extent's span as they are
//! read, packed from the overhead boundary in input order, and then
//! the header, both grain directories and both copies of the grain
//! tables at the offsets `vmdk::sparse_geometry` reserves for them.
//!
//! That is qemu-img's layout, byte for byte, and it is the reverse of
//! the single-file writer's, whose grain tables go wherever the data
//! left room. The two cannot share a writer: this one's metadata
//! offsets are fixed before any grain is read, and that one's are
//! decided by the grains.
//!
//! The placement rule and the composition of device sectors are
//! `vmdk::SparseExtentWriter`'s, where they are unit tested. What is
//! here is the walk over the table, the reads, and the reporting.

use shared::{
    is_all_zeros, should_report_progress, CallTable, ChainConfig, OutputExtent, ALLOC_HEAP_BASE,
    MAX_CHAIN_DEVICES, MAX_CLUSTER_SIZE, MAX_SECTOR_SIZE, VMDK_SECTOR_SIZE,
};

use super::{ScratchLayout, HEAP_POS};

/// Bytes of grain bitmap: one bit for each grain of one extent, which
/// is all the writer keeps of an extent's grain tables.
///
/// This is the bound on an extent. 64 KiB of bits is 524 288 grains:
/// a 2 GiB extent, the size a split image is cut at, at the smallest
/// 4 KiB grain, and 32 GiB at the default 64 KiB one. An extent with
/// more grains is refused before anything is written.
const BITMAP_LEN: usize = MAX_SECTOR_SIZE;

/// Where the bitmap starts: after everything the chain reader uses,
/// which is where the single-file writer keeps its grain directory.
/// The sector the metadata's end can share with the first grains
/// follows it.
const fn bitmap_addr(layout: &ScratchLayout, input_device_count: usize) -> usize {
    layout.staging_buf_addr(input_device_count) + MAX_CLUSTER_SIZE
}

// Both buffers end below the allocator's heap for the longest input
// chain `_start` accepts, so there is no chain for which they have to
// be refused at run time.
const _: () = assert!(
    bitmap_addr(&ScratchLayout::new(MAX_SECTOR_SIZE), MAX_CHAIN_DEVICES)
        + BITMAP_LEN
        + MAX_SECTOR_SIZE
        <= ALLOC_HEAP_BASE,
    "no scratch left for the split sparse VMDK writer's bitmap and straddling sector"
);

/// The output device, taking the whole sectors the extent writer
/// composes.
struct OutputDevice<'a> {
    call_table: &'a CallTable,
    /// The device's length in its own sectors.
    capacity: u64,
}

impl vmdk::SectorSink for OutputDevice<'_> {
    fn write_sector(&mut self, device_sector: u64, bytes: &[u8]) -> bool {
        // SAFETY: the call table is the one `_start` validated, and
        // `bytes` is one whole device sector of initialised memory.
        device_sector < self.capacity
            && unsafe {
                (self.call_table.write_output_sector)(device_sector, bytes.as_ptr(), bytes.len())
            }
    }
}

/// The writer's three buffers, over scratch nothing else uses while a
/// VMDK is being written.
///
/// # Safety
///
/// At most one set may be alive at a time, and `layout.buf_multipurpose`
/// must not be in use by anything else for as long as it is.
unsafe fn extent_buffers<'a>(
    layout: &ScratchLayout,
    input_device_count: usize,
) -> vmdk::SparseExtentBuffers<'a> {
    let bitmap = bitmap_addr(layout, input_device_count);
    vmdk::SparseExtentBuffers {
        bitmap: core::slice::from_raw_parts_mut(bitmap as *mut u8, BITMAP_LEN),
        scratch: core::slice::from_raw_parts_mut(
            layout.buf_multipurpose as *mut u8,
            vmdk::SPARSE_WRITER_SCRATCH_LEN,
        ),
        straddle: core::slice::from_raw_parts_mut(
            (bitmap + BITMAP_LEN) as *mut u8,
            MAX_SECTOR_SIZE,
        ),
    }
}

/// What the extent writer is told about one entry of the output extent
/// table.
fn extent_opts(
    extent: &OutputExtent,
    grain_size_bytes: u64,
    device_sector_size: usize,
) -> vmdk::SparseExtentOpts {
    vmdk::SparseExtentOpts {
        device_offset: extent.device_offset,
        run_length: extent.reserved_length,
        // Exact: a sound table holds every span to whole VMDK sectors.
        capacity_sectors: extent.virtual_span / VMDK_SECTOR_SIZE,
        grain_size_sectors: grain_size_bytes / VMDK_SECTOR_SIZE,
        num_gtes_per_gt: vmdk::DEFAULT_NUM_GTES_PER_GT,
        device_sector_size,
    }
}

/// Report a failed conversion and return the bytes read so far.
///
/// A sector the device refused is an I/O failure and is reported as
/// one. Everything else is a layout this writer will not write, which
/// is the host disagreeing with itself rather than anything about the
/// input, and gets the line that says which rule it broke.
///
/// # Safety
///
/// `call_table` must be valid.
unsafe fn fail(call_table: &CallTable, error: vmdk::SparseWriteError, bytes_read: u64) -> u64 {
    let reason: &[u8] = match error {
        vmdk::SparseWriteError::WriteFailed { device_sector } => {
            (call_table.send_error)(
                shared::IoFailure::OPERATION_C.as_ptr(),
                b"output\0".as_ptr(),
                device_sector,
                0,
            );
            b"convert: split sparse vmdk write failed\n\0"
        }
        vmdk::SparseWriteError::Geometry(_) | vmdk::SparseWriteError::GrainUnaddressable => {
            b"convert: split sparse vmdk extent has no sparse geometry\n\0"
        }
        vmdk::SparseWriteError::BitmapTooSmall => {
            b"convert: split sparse vmdk extent has more grains than the writer tracks\n\0"
        }
        vmdk::SparseWriteError::InvalidDeviceSector => {
            b"convert: split sparse vmdk needs an output sector of 512 bytes to 64 KiB\n\0"
        }
        vmdk::SparseWriteError::InvalidRun => {
            b"convert: split sparse vmdk extent run has no room for its metadata and grains\n\0"
        }
        _ => b"convert: split sparse vmdk writer refused its own layout\n\0",
    };
    (call_table.debug_print)(reason.as_ptr());
    (call_table.send_complete)(b"convert\0".as_ptr(), bytes_read, false);
    bytes_read
}

/// Report a refusal that is not the extent writer's, and return the
/// bytes read so far.
///
/// # Safety
///
/// `call_table` must be valid and `reason` NUL-terminated.
unsafe fn refuse(call_table: &CallTable, reason: &[u8], bytes_read: u64) -> u64 {
    (call_table.debug_print)(reason.as_ptr());
    (call_table.send_complete)(b"convert\0".as_ptr(), bytes_read, false);
    bytes_read
}

/// Convert the input into the extents of a split sparse VMDK.
///
/// `[read_start, read_start + out_vsize)` is the input window copied to
/// output offset 0, and `declared_size` the size the image declares,
/// as for `convert_to_vmdk`. The extents' spans must add up to it,
/// because the host cut the image and will write the descriptor that
/// states those spans. They do not when the host could not know the
/// size: a LUKS container wrapping a qcow2 image is sized by its
/// payload on the host and by the inner image's virtual size here, and
/// is refused rather than given a descriptor for a disk it is not.
///
/// Every refusal is made before a byte is written. Each extent's
/// writer is built once and discarded just to ask whether it would
/// refuse -- the run too short for its grains, more grains than the
/// bitmap holds, a device sector it cannot compose -- so an image is
/// not left with its first extents written and a later one declined.
///
/// A grain is read whole, or as much of it as lies inside both the
/// extent's span and the input window, and the rest of it is zeros. An
/// all-zero grain is left out when `skip_zeros` is set and written
/// like any other when it is not.
///
/// `#[inline(never)]` because a large per-format runner inlined into
/// `_start` has miscompiled before on `x86_64-unknown-none`.
///
/// # Safety
///
/// `call_table` must be valid, with the input devices of
/// `input_device_count` and the output device attached, and
/// `input_device_count` no more than `MAX_CHAIN_DEVICES`. Nothing else
/// may be using `scratch_layout.buf_multipurpose` or
/// `scratch_layout.buf_data`.
#[inline(never)]
#[allow(clippy::too_many_arguments)]
pub(crate) unsafe fn convert_to_vmdk_split_sparse(
    call_table: &CallTable,
    chain_config: &ChainConfig,
    chain_states: &mut qcow2::ChainStates,
    input_device_count: usize,
    read_start: u64,
    out_vsize: u64,
    declared_size: u64,
    sector_size: usize,
    skip_zeros: bool,
    aes_key: Option<&[u8; 16]>,
    luks_key: Option<&[u8]>,
    luks_sector_size: u64,
    grain_size_bytes: u64,
    bytes_read: &mut u64,
    scratch_layout: &ScratchLayout,
) -> u64 {
    (call_table.verbose_print)(b"convert: starting split sparse vmdk conversion\n\0".as_ptr());

    // The table is the only thing that says where an extent's file
    // begins on the device. The gate prints which of its rules a table
    // it declines broke.
    let output = match shared::verify_output_config(call_table) {
        Some(output) => output,
        None => {
            return refuse(
                call_table,
                b"convert: split sparse vmdk has no sound output extent table\n\0",
                *bytes_read,
            )
        }
    };
    let device_sector_size = (call_table.get_output_sector_size)();
    let mut device = OutputDevice {
        call_table,
        capacity: (call_table.get_output_capacity)(),
    };
    let progress_interval = (call_table.get_progress_interval)();

    let mut total_grains: u64 = 0;
    let mut total_span: u64 = 0;
    for extent in output.extents() {
        // A flat entry is a table laid out for a different image: its
        // file would get a sparse header the descriptor does not
        // expect, or none where it expects one.
        if extent.kind != OutputExtent::KIND_SPARSE {
            return refuse(
                call_table,
                b"convert: split sparse vmdk output extent is not a sparse extent\n\0",
                *bytes_read,
            );
        }
        let opts = extent_opts(extent, grain_size_bytes, device_sector_size);
        match vmdk::SparseExtentWriter::new(
            &opts,
            extent_buffers(scratch_layout, input_device_count),
        ) {
            Ok(writer) => total_grains += writer.geometry().grain_count,
            Err(error) => return fail(call_table, error, *bytes_read),
        }
        // Cannot overflow: a sound table's spans sum without it.
        total_span += extent.virtual_span;
    }
    if total_span != declared_size.div_ceil(VMDK_SECTOR_SIZE) * VMDK_SECTOR_SIZE {
        return refuse(
            call_table,
            b"convert: split sparse vmdk extents do not add up to the image size\n\0",
            *bytes_read,
        );
    }

    let buf_data = scratch_layout.buf_data as *mut u8;
    let staging_buf = scratch_layout.staging_buf_addr(input_device_count) as *mut u8;
    let mut staging_cluster_offset: u64 = u64::MAX;
    // A grain is at most 64 KiB, which the data buffer always holds.
    let grain_len = grain_size_bytes as usize;
    let mut grains_done: u64 = 0;
    let mut last_percent: u32 = 0;
    // Where in the output's virtual disk the extent being written
    // begins: the spans lie end to end in table order.
    let mut span_start: u64 = 0;

    for extent in output.extents() {
        let opts = extent_opts(extent, grain_size_bytes, device_sector_size);
        let mut writer = match vmdk::SparseExtentWriter::new(
            &opts,
            extent_buffers(scratch_layout, input_device_count),
        ) {
            Ok(writer) => writer,
            Err(error) => return fail(call_table, error, *bytes_read),
        };

        for grain in 0..writer.geometry().grain_count {
            let within = grain * grain_size_bytes;
            let virtual_offset = span_start + within;
            // Clamped to the span as well as to the window: the last
            // grain of a span that ends inside it must not carry the
            // next extent's first bytes in its tail.
            let wanted = grain_size_bytes
                .min(extent.virtual_span - within)
                .min(out_vsize.saturating_sub(virtual_offset));

            // The chain reader's decompressors allocate, and nothing
            // they allocated outlives the read.
            HEAP_POS.store(0, core::sync::atomic::Ordering::Relaxed);
            if wanted > 0
                && !qcow2::read_chain_virtual_range(
                    call_table,
                    0,
                    input_device_count,
                    read_start + virtual_offset,
                    buf_data,
                    wanted,
                    sector_size,
                    chain_config,
                    chain_states,
                    scratch_layout.buf_compressed as *mut u8,
                    staging_buf,
                    &mut staging_cluster_offset,
                    aes_key,
                    luks_key,
                    luks_sector_size,
                    bytes_read,
                )
            {
                (call_table.send_error)(
                    shared::IoFailure::OPERATION_C.as_ptr(),
                    b"input\0".as_ptr(),
                    (read_start + virtual_offset) / sector_size as u64,
                    0,
                );
                (call_table.send_complete)(b"convert\0".as_ptr(), *bytes_read, false);
                return *bytes_read;
            }
            core::ptr::write_bytes(
                buf_data.add(wanted as usize),
                0,
                grain_len - wanted as usize,
            );

            let data = core::slice::from_raw_parts(buf_data, grain_len);
            let placed = if skip_zeros && is_all_zeros(data, grain_len) {
                writer.skip_grain()
            } else {
                writer.write_grain(&mut device, data)
            };
            if let Err(error) = placed {
                return fail(call_table, error, *bytes_read);
            }

            grains_done += 1;
            let percent = (grains_done * 100 / total_grains) as u32;
            if should_report_progress(progress_interval, percent, last_percent, grains_done) {
                (call_table.send_progress)(
                    b"convert\0".as_ptr(),
                    grains_done,
                    total_grains,
                    percent,
                );
                last_percent = percent;
            }
        }

        // The extent's metadata, which could not be composed until its
        // last grain was placed.
        if let Err(error) = writer.finish(&mut device) {
            return fail(call_table, error, *bytes_read);
        }
        span_start += extent.virtual_span;
    }

    (call_table.send_complete)(b"convert\0".as_ptr(), *bytes_read, true);
    (call_table.verbose_print)(b"convert: done\n\0".as_ptr());
    *bytes_read
}
