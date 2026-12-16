//! Measure operation: predict the file size required to convert a
//! source image (or a hypothetical empty image of given size) to a
//! target format.
//!
//! This operation reads `MeasureConfig` at `OPERATION_CONFIG_ADDR`.
//! If `virtual_size_override` is non-zero no source scan is performed
//! and the calculator runs on `(virtual_size = override, allocated = 0)`.
//! Otherwise the source format is detected via the first sector and
//! the matching parser's `scan_allocation` walks the metadata to
//! produce an `AllocationSummary`. The `crates/measure` calculator
//! then returns `required + fully_allocated` bytes for the target
//! format. The result is sent via `send_measure_result`.
//!
//! Out of scope:
//! - Backing-chain composition (single-device source only).
//! - LUKS source decryption.
//! - Snapshot extraction.
//!
//! If the source format is unrecognised the result reports
//! `ERROR_INVALID_SIZE` so the host can render a clear error
//! message.

#![no_std]
#![no_main]

use core::panic::PanicInfo;

use shared::{
    format_detection::detect_format_from_header, validate_call_table, AllocationSummary, CallTable,
    DifferencingRefusal, ImageFormat, MeasureConfig, MeasureResult, CALL_TABLE_ADDR,
    MAX_SECTOR_SIZE, OPERATION_CONFIG_ADDR, SCRATCH_MEM_BASE,
};

use measure::{
    measure_qcow2, measure_raw, measure_vhd, measure_vhdx, measure_vmdk, MeasureError,
    MeasureOutput, Preallocation, Qcow2Opts, VhdOpts, VhdSubformat, VhdxOpts, VhdxSubformat,
    VmdkOpts, VmdkSubformat,
};

/// Scratch memory layout for measure: one header buffer plus four
/// per-parser cache buffers (each `MAX_SECTOR_SIZE` bytes).
///
/// Parser cache requirements:
/// - qcow2: L1 + L2 cache (uses CACHE_A + CACHE_B).
/// - vmdk:  GD + GT cache (uses CACHE_A + CACHE_B).
/// - vhd:   BAT + data cache (uses CACHE_A + CACHE_B).
/// - vhdx:  BAT + data cache (uses CACHE_A + CACHE_B).
///
/// Only one parser runs per measure invocation so reusing two
/// buffers across parsers is safe.
const HEADER_BUF: usize = SCRATCH_MEM_BASE;
const CACHE_BUF_A: usize = HEADER_BUF + MAX_SECTOR_SIZE;
const CACHE_BUF_B: usize = CACHE_BUF_A + MAX_SECTOR_SIZE;

fn get_call_table() -> &'static CallTable {
    unsafe { &*(CALL_TABLE_ADDR as *const CallTable) }
}

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    loop {}
}

/// Entry point. Returns the number of bytes read from the source
/// device, matching the convention of the other operation binaries.
///
/// # Safety
///
/// Called by `core.bin` after the VMM has:
/// - Written a populated [`CallTable`] at [`CALL_TABLE_ADDR`].
/// - Written a populated [`MeasureConfig`] at
///   [`OPERATION_CONFIG_ADDR`].
/// - Initialised at least input device 0 (or a stub for `--size`
///   mode) and routed virtio-block I/O through the call table.
///
/// These invariants hold by construction of the host-side VMM
/// (`src/vmm/src/main.rs::run_measure`); no other caller is
/// architecturally possible.
#[no_mangle]
pub unsafe extern "C" fn _start() -> u64 {
    let call_table = get_call_table();
    validate_call_table!(call_table, "measure");

    (call_table.verbose_print)(b"measure: start\n\0".as_ptr());

    let config = &*(OPERATION_CONFIG_ADDR as *const MeasureConfig);
    // `is_valid` only checks the magic field; explicitly validate
    // `sector_size` too. The host (`src/vmm/src/main.rs`) is the only
    // legitimate writer and already enforces this, but defence-in-depth
    // against a corrupted or malicious MeasureConfig: a zero
    // `sector_size` would produce zero-length slices and confuse the
    // capacity arithmetic in `detect_and_scan`.
    let sector_size_ok = config.sector_size >= 512
        && config.sector_size as usize <= MAX_SECTOR_SIZE
        && config.sector_size.is_power_of_two();
    if !config.is_valid() || !sector_size_ok {
        send_result(
            call_table,
            ImageFormat::Unknown as u32,
            0,
            Err(MeasureError::InvalidOption),
        );
        (call_table.send_complete)(b"measure\0".as_ptr(), 0, false);
        return 0;
    }

    // Track bytes read across the entire scan so the value can be
    // surfaced via send_complete (mirrors info/check semantics).
    let mut bytes_read: u64 = 0;

    // 1. Build AllocationSummary, and resolve the target unit size for it.
    // Target unit size is the cluster/block/grain size of the chosen
    // target format. The source scanner needs it to correctly count
    // *target* units that contain allocated source data — without it,
    // a fragmented source would be collapsed into one contiguous run
    // and under-count required data clusters (bug #286). A VHDX
    // target's default block size depends on the virtual size, so the
    // unit is resolved once that size is known: from the override
    // here, or inside `detect_and_scan` once the source's format arm
    // has read it, before the scan. Resolving it before the size is
    // known would count, and size, a large source in the 8 MiB blocks
    // of a small one.
    //
    // Which failure `detect_and_scan` reports if it returns `None`.
    // Almost every way the scan can fail really is "this is not an
    // image measure can read", which is what `ERROR_INVALID_SIZE`
    // renders; the one that is not overwrites this.
    let mut scan_error = MeasureResult::ERROR_INVALID_SIZE;
    let (summary, unit) = if config.virtual_size_override != 0 {
        let summary = AllocationSummary {
            virtual_size: config.virtual_size_override,
            allocated_bytes: 0,
            target_units_with_data: 0,
        };
        (
            summary,
            target_unit_size_for(config, config.virtual_size_override),
        )
    } else {
        match detect_and_scan(call_table, config, &mut bytes_read, &mut scan_error) {
            Some(scanned) => scanned,
            None => {
                send_error_result(call_table, config.target_format, scan_error);
                (call_table.send_complete)(b"measure\0".as_ptr(), bytes_read, false);
                return bytes_read;
            }
        }
    };

    // 2. Compute output for the target format. `unit` is the one value
    // resolved in step 1, so the unit the scan counted in, the unit the
    // calculator sizes with and the unit the result reports are the
    // same. Only a VHDX target's unit depends on the size; for the
    // others `target_unit_size_for` returns what their options say.
    let target = ImageFormat::from_u32(config.target_format);
    let out: Result<MeasureOutput, MeasureError> = match target {
        ImageFormat::Raw => measure_raw(summary.virtual_size),
        ImageFormat::Qcow2 => measure_qcow2(&summary, &qcow2_opts_from(config)),
        ImageFormat::Vmdk4 => vmdk_opts_from(config).and_then(|opts| measure_vmdk(&summary, &opts)),
        ImageFormat::Vhd => measure_vhd(&summary, &vhd_opts_from(config)),
        ImageFormat::Vhdx => measure_vhdx(
            &summary,
            &VhdxOpts {
                subformat: if config.vhdx_fixed() {
                    VhdxSubformat::Fixed
                } else {
                    VhdxSubformat::Dynamic
                },
                block_size: unit,
            },
        ),
        _ => Err(MeasureError::InvalidOption),
    };

    // 3. Send result and signal completion.
    let success = out.is_ok();
    send_result(call_table, config.target_format, unit, out);
    (call_table.send_complete)(b"measure\0".as_ptr(), bytes_read, success);
    bytes_read
}

fn map_error(e: MeasureError) -> u32 {
    match e {
        MeasureError::Overflow => MeasureResult::ERROR_OVERFLOW,
        MeasureError::InvalidOption => MeasureResult::ERROR_INVALID_OPTION,
        MeasureError::InvalidSize => MeasureResult::ERROR_INVALID_SIZE,
        MeasureError::TooLarge => MeasureResult::ERROR_TOO_LARGE,
    }
}

/// Build a [`MeasureResult`] and emit it through the call table.
///
/// # Safety
///
/// `call_table` must be a valid initialised [`CallTable`] — the
/// architectural invariant established by `_start` (see its
/// `Safety` doc).
unsafe fn send_result(
    call_table: &CallTable,
    target: u32,
    unit: u32,
    out: Result<MeasureOutput, MeasureError>,
) {
    match out {
        Ok(o) => {
            let result = MeasureResult {
                magic: MeasureResult::MAGIC,
                target_format: target,
                required: o.required,
                fully_allocated: o.fully_allocated,
                resolved_unit_size: unit,
                error: MeasureResult::ERROR_OK,
            };
            (call_table.send_measure_result)(&result);
        }
        Err(e) => send_error_result(call_table, target, map_error(e)),
    }
}

/// Emit a failing [`MeasureResult`] carrying `error` verbatim.
///
/// [`send_result`] covers every failure the size calculator itself
/// produces, which is what [`MeasureError`] enumerates. A scan can
/// fail for a reason the calculator never sees -- an unreadable
/// source, or one whose block table contradicts its own region table
/// -- and those codes have no `MeasureError` to be mapped from, so
/// they arrive here directly rather than being forced through an
/// enum that would have to grow a variant no `measure_*` function can
/// return.
///
/// # Safety
///
/// `call_table` must be a valid initialised [`CallTable`] -- the
/// architectural invariant established by `_start` (see its
/// `Safety` doc).
unsafe fn send_error_result(call_table: &CallTable, target: u32, error: u32) {
    let result = MeasureResult {
        magic: MeasureResult::MAGIC,
        target_format: target,
        required: 0,
        fully_allocated: 0,
        resolved_unit_size: 0,
        error,
    };
    (call_table.send_measure_result)(&result);
}

fn qcow2_opts_from(c: &MeasureConfig) -> Qcow2Opts {
    let mut opts = Qcow2Opts::default();
    if c.qcow2_cluster_size != 0 {
        opts.cluster_size = c.qcow2_cluster_size;
    }
    if c.qcow2_refcount_bits != 0 {
        opts.refcount_bits = c.qcow2_refcount_bits;
    }
    opts.extended_l2 = (c.flags & MeasureConfig::FLAG_EXTENDED_L2) != 0;
    opts.lazy_refcounts = (c.flags & MeasureConfig::FLAG_LAZY_REFCOUNTS) != 0;
    // FLAG_COMPAT_V3 default-on: when the bit is clear we still default
    // to v3 (matches qemu-img). The flag is treated as "override to v2"
    // semantics by the host; here we just translate the bit directly.
    opts.compat_v3 = (c.flags & MeasureConfig::FLAG_COMPAT_V3) != 0
        // If the host never set any preallocation / compat flag the
        // entire flags word can be zero. Treat that as "use default
        // (compat_v3 = true)" so callers do not need to know the
        // wire-level encoding to get sane behaviour.
        || c.flags == 0;
    opts.compress = (c.flags & MeasureConfig::FLAG_COMPRESS) != 0;
    opts.preallocation = match c.preallocation() {
        MeasureConfig::PREALLOC_METADATA => Preallocation::Metadata,
        MeasureConfig::PREALLOC_FALLOC => Preallocation::Falloc,
        MeasureConfig::PREALLOC_FULL => Preallocation::Full,
        _ => Preallocation::Off,
    };
    if c.luks_header_overhead != 0 {
        opts.luks_header_overhead = Some(c.luks_header_overhead);
    }
    opts
}

/// The VMDK grain size a target measures with: the one the config asks
/// for, or the crate's default. Independent of the sub-format, which is
/// why it is resolved on its own — `target_unit_size_for` needs the
/// grain size for a sub-format number it is not in a position to
/// refuse, and must not be made fallible to reach it.
fn vmdk_grain_size_for(c: &MeasureConfig) -> u32 {
    if c.vmdk_grain_size != 0 {
        c.vmdk_grain_size
    } else {
        VmdkOpts::default().grain_size
    }
}

/// The VMDK options a target measures with, or `InvalidOption` for a
/// sub-format number this operation has no model for.
///
/// Every number the host assigns is named here. A number that is not
/// must be refused rather than measured as some other sub-format: an
/// answer for the wrong layout, reported as a success, is worse than no
/// answer at all. This matches on the config byte rather than on the
/// sub-format type, so a sub-format added without a number here is
/// refused at run time rather than caught by the compiler; the arms
/// over the type, which do stop compiling, are in the measure crate.
fn vmdk_opts_from(c: &MeasureConfig) -> Result<VmdkOpts, MeasureError> {
    let subformat = match c.vmdk_subformat {
        0 => VmdkSubformat::MonolithicSparse,
        1 => VmdkSubformat::StreamOptimized,
        2 => VmdkSubformat::MonolithicFlat,
        3 => VmdkSubformat::TwoGbMaxExtentSparse,
        4 => VmdkSubformat::TwoGbMaxExtentFlat,
        _ => return Err(MeasureError::InvalidOption),
    };
    Ok(VmdkOpts {
        subformat,
        grain_size: vmdk_grain_size_for(c),
    })
}

fn vhd_opts_from(c: &MeasureConfig) -> VhdOpts {
    let mut opts = VhdOpts {
        subformat: match c.vhd_subformat {
            1 => VhdSubformat::Fixed,
            _ => VhdSubformat::Dynamic,
        },
        block_size: VhdOpts::default().block_size,
    };
    if c.block_size != 0 {
        opts.block_size = c.block_size;
    }
    opts
}

/// The VHDX block size for a target of `virtual_size` bytes: the one
/// the user asked for, or qemu's default for the size, which is what
/// convert writes when it is given none (`vhdx::default_block_size`: 8,
/// 16, 32 or 64 MiB). qemu chooses from the size rounded up to 512
/// bytes, and every threshold is a multiple of 512, so the unrounded
/// size chooses the same block size.
fn vhdx_block_size_for(c: &MeasureConfig, virtual_size: u64) -> u32 {
    if c.block_size != 0 {
        c.block_size
    } else {
        vhdx::default_block_size(virtual_size)
    }
}

/// Resolve the target unit size (qcow2 cluster, vhd/vhdx block, vmdk
/// grain) for the configured target format and a source of
/// `virtual_size` bytes. Returned to the source scanner so it can
/// populate `AllocationSummary::target_units_with_data` — see bug
/// #286 — and then used by the calculator and reported in the result.
/// Returns `0` when the target format has no per-cluster sizing (raw, a
/// fixed VHD, or unknown / unsupported). Only the VHDX target reads
/// `virtual_size`.
fn target_unit_size_for(c: &MeasureConfig, virtual_size: u64) -> u32 {
    match ImageFormat::from_u32(c.target_format) {
        ImageFormat::Qcow2 => qcow2_opts_from(c).cluster_size,
        ImageFormat::Vmdk4 => vmdk_grain_size_for(c),
        ImageFormat::Vhd => {
            let opts = vhd_opts_from(c);
            match opts.subformat {
                VhdSubformat::Fixed => 0,
                VhdSubformat::Dynamic => opts.block_size,
            }
        }
        ImageFormat::Vhdx => vhdx_block_size_for(c, virtual_size),
        _ => 0,
    }
}

/// Raise the differencing-image read refusal on `send_error`.
///
/// `detect_and_scan` reports failure as `None`, which the caller turns
/// into `MeasureResult::ERROR_INVALID_SIZE` ("source image is
/// unsupported format") -- true but useless. Raising the refusal first
/// lets the host render the specific reason instead. The channel is
/// the one every op shares for this refusal: `send_error` with the
/// reserved [`DifferencingRefusal`] operation marker and a status
/// naming the format, which the host captures once and renders in
/// place of its generic failure text. A per-op result code would not
/// do, because several ops have no result struct or error constants
/// to carry one.
///
/// # Safety
///
/// `call_table` must be a valid initialised [`CallTable`].
unsafe fn refuse_differencing(call_table: &CallTable, status: u32) {
    (call_table.debug_print)(b"measure: differencing source refused\n\0".as_ptr());
    (call_table.send_error)(
        DifferencingRefusal::OPERATION_C.as_ptr(),
        b"input\0".as_ptr(),
        0,
        status,
    );
}

/// Detect the source format on device 0 and run the matching parser's
/// `scan_allocation` to produce an [`AllocationSummary`], with the
/// target unit size resolved for the source's virtual size
/// ([`target_unit_size_for`]). Each format arm resolves the unit once
/// it has read the virtual size and before it scans, because the scan
/// counts target units in it. Returns `None` if the format is
/// unrecognised or the parser rejects the image.
///
/// On `None`, `scan_error` names the [`MeasureResult`] error code to
/// report. The caller sets it to `ERROR_INVALID_SIZE` beforehand,
/// which covers every failure that genuinely means "this is not an
/// image measure can read"; an arm overwrites it only where that
/// would be a lie about a recognised image.
///
/// # Safety
///
/// `call_table` must be a valid initialised [`CallTable`] — the
/// architectural invariant established by `_start` (see its
/// `Safety` doc). Input device 0 must be attached and have a
/// non-zero capacity; the function delegates to each parser
/// crate's `*State::init` + `scan_allocation` which carry their
/// own safety preconditions on the cache buffers passed in.
unsafe fn detect_and_scan(
    call_table: &CallTable,
    config: &MeasureConfig,
    bytes_read: &mut u64,
    scan_error: &mut u32,
) -> Option<(AllocationSummary, u32)> {
    let sector_size = config.sector_size as usize;
    let input_capacity = (call_table.get_input_capacity)(0);

    // Read first sector for format detection.
    //
    // A source with no bytes -- an empty regular file, or a node whose
    // length the host could not measure -- has no sector to read and
    // nothing to fail at. qemu-img measures such a source as 0 and
    // exits 0, so reporting "source image is unsupported format" here
    // was a refusal of an input the reference implementation handles
    // (issue #1030). The zeroed header detects as raw, which is the
    // only thing a source with no bytes can be.
    let header_ptr = HEADER_BUF as *mut u8;
    if input_capacity > 0 {
        if !(call_table.read_input_sector)(0, 0, header_ptr, sector_size) {
            return None;
        }
        *bytes_read += sector_size as u64;
    } else {
        core::ptr::write_bytes(header_ptr, 0, sector_size);
    }

    let header = core::slice::from_raw_parts(header_ptr, sector_size);
    // `extra_detail = false`: only formats supported by measure
    // (raw, qcow2, vmdk, vhd, vhdx) need to be recognised here.
    let format = detect_format_from_header(header, sector_size, false);

    let cache_a = CACHE_BUF_A as *mut u8;
    let cache_b = CACHE_BUF_B as *mut u8;

    match format {
        ImageFormat::Raw => {
            // Raw images carry no allocation metadata — treat every byte
            // as allocated. The virtual size is the file's own length
            // rounded up to a 512-byte sector, which the host states in
            // the config: the device capacity is counted in 64 KiB input
            // sectors and pads a short file (#907).
            let virtual_size =
                raw::source_virtual_size(config.input_byte_length, input_capacity, sector_size)?;
            let unit = target_unit_size_for(config, virtual_size);
            Some((raw::scan_allocation(virtual_size, u64::from(unit)), unit))
        }
        ImageFormat::Qcow2 => {
            // Parse the header from the sector we already read to
            // recover the virtual size (Qcow2State does not store it).
            let parsed = qcow2::QcowHeader::parse(header)?;
            let unit = target_unit_size_for(config, parsed.virtual_size);
            let mut state = qcow2::Qcow2State::init(
                call_table,
                0,
                sector_size,
                input_capacity,
                cache_a,
                cache_b,
                bytes_read,
            )?;
            let summary = state.scan_allocation(
                call_table,
                sector_size,
                input_capacity,
                parsed.virtual_size,
                u64::from(unit),
                bytes_read,
            )?;
            Some((summary, unit))
        }
        ImageFormat::Vmdk4 => {
            // VMDK init needs an approximation of the actual file size
            // for footer lookup in stream-optimized images.
            let actual_file_size = input_capacity.checked_mul(sector_size as u64)?;
            let mut state = vmdk::VmdkState::init(
                call_table,
                0,
                sector_size,
                input_capacity,
                actual_file_size,
                cache_a,
                cache_b,
                bytes_read,
            )?;
            // The same size the scan reports (`capacity_sectors` of 512
            // bytes). This scanner does not count target units yet
            // (#286), so only the calculator reads the unit.
            let unit = target_unit_size_for(config, state.capacity_sectors.checked_mul(512)?);
            let summary =
                state.scan_allocation(call_table, sector_size, input_capacity, bytes_read)?;
            Some((summary, unit))
        }
        ImageFormat::Vhd => {
            let mut state = vhd::VhdState::init(
                call_table,
                0,
                sector_size,
                input_capacity,
                cache_a,
                cache_b,
                bytes_read,
            )?;
            // `VhdState::init` accepts a differencing image on purpose, so
            // the policy check is here: measuring one would count only the
            // child's own blocks and silently under- or over-report a size
            // for content that is not all present.
            if state.disk_type == vhd::DISK_TYPE_DIFFERENCING {
                refuse_differencing(call_table, DifferencingRefusal::STATUS_VHD);
                return None;
            }
            // As for VMDK: the size the scan reports, and a unit only the
            // calculator reads.
            let unit = target_unit_size_for(config, state.virtual_size);
            let summary =
                state.scan_allocation(call_table, sector_size, input_capacity, bytes_read);
            // The BAT walk refuses an image whose allocated block lands
            // on the image's own structure, which is the condition the
            // chain readers refuse a read on. Say which failure it was,
            // as the VHDX arm below does: the default
            // `ERROR_INVALID_SIZE` tells the user their format is
            // unsupported when it was understood well enough to have
            // found the contradiction (issue #909).
            if summary.is_none() && state.block_table_malformed {
                *scan_error = MeasureResult::ERROR_MALFORMED_BLOCK_TABLE;
            }
            Some((summary?, unit))
        }
        ImageFormat::Vhdx => {
            let mut state = vhdx::VhdxState::init(
                call_table,
                0,
                sector_size,
                input_capacity,
                cache_a,
                cache_b,
                bytes_read,
            )?;
            // Same policy as the VHD arm. `VhdxState::init` used to refuse
            // this itself; it now reports `has_parent` so the refusal can
            // say which format and why.
            if state.has_parent {
                refuse_differencing(call_table, DifferencingRefusal::STATUS_VHDX);
                return None;
            }
            // As for VMDK: the size the scan reports, and a unit only the
            // calculator reads.
            let unit = target_unit_size_for(config, state.virtual_disk_size);
            let summary =
                state.scan_allocation(call_table, sector_size, input_capacity, bytes_read);
            // The BAT walk refuses an image whose present payload
            // block sits at file offset zero or overlaps a region the
            // image declares, which are the two conditions the chain
            // readers refuse a read on: without this, `measure`
            // reported a size that counted a block `convert` will not
            // read. Say which failure it was, or the default
            // `ERROR_INVALID_SIZE` tells the user their format is
            // unsupported when it is understood well enough to have
            // found the contradiction.
            if summary.is_none() && state.block_table_malformed {
                *scan_error = MeasureResult::ERROR_MALFORMED_BLOCK_TABLE;
            }
            Some((summary?, unit))
        }
        _ => None,
    }
}
