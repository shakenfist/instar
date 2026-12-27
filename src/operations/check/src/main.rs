//! Check operation: validate image structural integrity.
//!
//! This operation reads the image and validates its internal structures,
//! similar to `qemu-img check`. Supported formats:
//!
//! **QCOW2:** Header, L1/L2 full walk, overlap detection, refcount
//! validation (all widths 1-64 bit), leak detection, dirty/corrupt
//! flags, extended L2 subclusters, external data files.
//!
//! **VMDK:** Header, GD/GT walk, overlap detection, compressed grain
//! marker validation (LBA + size), RGD cross-check, fragmentation.
//!
//! **VHD:** Footer/dynamic header checksums, version/feature validation,
//! BAT walk, overlap detection, fragmentation, fixed VHD size check,
//! footer copy consistency.
//!
//! **VHDX:** File identifier, dual header CRC-32C, region table 1+2
//! cross-validation, metadata parsing, BAT walk, block offsets clear
//! of the image's own structure, overlap detection, fragmentation,
//! dirty log detection.
//!
//! When `--chain` is enabled, the operation also validates the backing
//! chain: format consistency, virtual size consistency across layers,
//! and basic QCOW2 header validation for each backing image.
//!
//! Refcount validation supports all standard QCOW2 refcount widths
//! (1, 2, 4, 8, 16, 32, and 64 bits).
//!
//! Results are sent via protobuf CheckResultMessage over the serial
//! command channel.

#![no_std]
#![no_main]

mod inactive_refs;

use core::panic::PanicInfo;

use shared::{
    bitmap::{BitmapContext, BitmapSetResult},
    format_detection::{
        detect_format_from_header, detect_vhd_footer, vhd_footer_location, QCOW2_MAGIC,
        VHD_FOOTER_SIZE,
    },
    validate_call_table, CallTable, ChainConfig, ChainExtent, CheckConfig, CheckResult,
    DifferencingRefusal, ImageFormat, CALL_TABLE_ADDR, MAX_SECTOR_SIZE,
};

/// Record that the source is a differencing image, and mark the check
/// incomplete rather than clean or corrupt.
///
/// A differencing image is **not corrupt** -- it is structurally
/// valid. But `check` validates the structure of one image, and a
/// differencing child's own structure is almost always intact while
/// the image as a whole is unusable without a parent this operation
/// does not open. Before this, `check_vhdx` incremented `corruptions`
/// and set `FLAG_HAS_CORRUPTIONS`, telling a user their intact image
/// was damaged; and even "no errors" would have described only the
/// child's own blocks as though they were the whole image.
/// `FLAG_INCOMPLETE` is the honest classification: the check stopped
/// short of a verdict it cannot give completely.
///
/// The refusal itself travels on `send_error` because `CheckResult`
/// has no error-code field to carry it; the host renders the captured
/// reason and exits non-zero, which is what keeps "refused"
/// distinguishable from "clean".
///
/// # Safety
///
/// `call_table` must be a valid initialised [`CallTable`].
unsafe fn refuse_differencing(result: &mut CheckResult, call_table: &CallTable, status: u32) {
    result.flags |= CheckResult::FLAG_INCOMPLETE;
    (call_table.debug_print)(b"check: differencing source refused\n\0".as_ptr());
    (call_table.send_error)(
        DifferencingRefusal::OPERATION_C.as_ptr(),
        b"input\0".as_ptr(),
        0,
        status,
    );
}

// ---------------------------------------------------------------------------
// Repair scratch layout (qcow2 --repair leaks tier)
// ---------------------------------------------------------------------------
//
// The leaks-tier repair pass (repair_leaks_qcow2) stages one whole
// refcount block (refblock) cluster at a time and writes it back via a
// sector read-modify-write bounce. These two buffers live at the TOP of
// the scratch region (just below the bump-allocator heap), because the
// overlap-detection bitmap (BitmapContext::init_in_scratch) grows
// FORWARD from SCRATCH_MEM_BASE and must stay live throughout repair
// (the is_referenced predicate tests it). Anchoring the repair buffers
// at the top keeps them clear of the bitmap; repair_leaks_qcow2 still
// runtime-guards that the bitmap does not extend up into them before
// touching the image (see the bmp.size check there).
//
// Sized to the maximum qcow2 cluster (2 MiB): one refblock is exactly
// one cluster, so the buffer must hold a full cluster's worth of
// refcount entries. The RMW bounce is one sector for partial-sector
// write-back.

/// Maximum qcow2 cluster size (cluster_bits maxes at 21 -> 2 MiB).
/// A refblock is one cluster, so this bounds the staging buffer.
const REPAIR_REFBLOCK_LIMIT: usize = 2 * 1024 * 1024;

/// Sector-sized read-modify-write bounce for partial-sector write-back.
const REPAIR_RMW_BOUNCE_LIMIT: usize = MAX_SECTOR_SIZE;

/// RMW bounce buffer base — placed flush against the allocator heap.
const REPAIR_RMW_BOUNCE: usize = shared::ALLOC_HEAP_BASE - REPAIR_RMW_BOUNCE_LIMIT;

/// Refblock staging buffer base — sits below the RMW bounce.
const REPAIR_REFBLOCK_BUF: usize = REPAIR_RMW_BOUNCE - REPAIR_REFBLOCK_LIMIT;

// Compile-time guard: the repair staging region must fit between
// SCRATCH_MEM_BASE and the allocator heap (no overlap with the heap,
// and not below the scratch base). The bitmap's dynamic extent is
// checked at runtime in repair_leaks_qcow2.
const _: () = assert!(
    REPAIR_REFBLOCK_BUF >= shared::SCRATCH_MEM_BASE,
    "repair refblock buffer is below SCRATCH_MEM_BASE"
);
const _: () = assert!(
    REPAIR_RMW_BOUNCE + REPAIR_RMW_BOUNCE_LIMIT <= shared::ALLOC_HEAP_BASE,
    "repair scratch layout overlaps the allocator heap"
);

// ---------------------------------------------------------------------------
// All-tier repair scratch layout (qcow2 --repair=all COPIED pass)
// ---------------------------------------------------------------------------
//
// The all-tier COPIED reconciliation pass (repair_all_qcow2 step 3)
// needs the active L1 table and its referenced L2 tables resident at
// once so reconcile_copied_flags_for_l1 can rewrite COPIED across the
// whole active mapping. These two regions extend the top-anchored
// leaks-tier layout DOWNWARD (toward SCRATCH_MEM_BASE), staying clear
// of the forward-growing reference bitmap, exactly like the refblock
// staging above; the refcount-correction pass (step 2) reuses the
// leaks-tier REPAIR_REFBLOCK_BUF refblock staging, so no new buffer is
// needed for it.
//
// The L2 staging region mirrors snapshot's L2_STAGING / MAX_STAGED_L2:
// one cluster per staged L2 (indexed by L1 index), bounded by
// REPAIR_ALL_MAX_STAGED_L2. The active-L1 buffer mirrors snapshot's
// ACTIVE_L1 region (64 KiB). Images whose active L1 or L2 set exceed
// these bounds are refused (INCOMPLETE), never partially written.

/// Maximum bytes of the active L1 table the all tier will stage. A
/// 64 KiB L1 holds 8192 entries — a 512 GiB image at 64 KiB clusters
/// — well past the bounded v1 scope. Mirrors snapshot's ACTIVE_L1
/// limit.
const REPAIR_ALL_L1_LIMIT: usize = 64 * 1024;

/// Upper bound on staged active-L2 tables (one qcow2 cluster each),
/// matching snapshot's MAX_STAGED_L2. 256 covers a 128 GiB image at
/// 64 KiB clusters.
const REPAIR_ALL_MAX_STAGED_L2: usize = 256;

/// Maximum bytes of the L2 staging arena (one cluster per staged L2,
/// up to the maximum 2 MiB cluster). Mirrors snapshot's
/// L2_STAGING_LIMIT.
const REPAIR_ALL_L2_STAGING_LIMIT: usize = 2 * 1024 * 1024;

/// Active-L1 staging buffer base — sits just below the leaks-tier
/// refblock staging buffer.
const REPAIR_ALL_L1_BUF: usize = REPAIR_REFBLOCK_BUF - REPAIR_ALL_L1_LIMIT;

/// Active-L2 staging arena base — sits below the active-L1 buffer.
/// This is the LOWEST all-tier scratch address; the runtime
/// bmp-extent guard checks the bitmap does not grow up into it.
const REPAIR_ALL_L2_STAGING: usize = REPAIR_ALL_L1_BUF - REPAIR_ALL_L2_STAGING_LIMIT;

/// The arena the all tier stages active L2 tables in, as the shared
/// predicate describes it. `repair_all_qcow2` asks it where the next
/// cluster goes and refuses the image when it answers nowhere.
const REPAIR_ALL_L2_STAGING_ARENA: shared::l2_staging::L2StagingArena =
    shared::l2_staging::L2StagingArena::new(
        REPAIR_ALL_L2_STAGING,
        REPAIR_ALL_L2_STAGING_LIMIT,
        REPAIR_ALL_MAX_STAGED_L2,
    );

// Compile-time guards: the all-tier staging extends the leaks-tier
// layout downward and must stay above SCRATCH_MEM_BASE and below the
// leaks-tier refblock buffer (no overlap with the refblock staging, the
// RMW bounce, or the allocator heap). The bitmap's dynamic extent is
// checked at runtime in repair_all_qcow2.
const _: () = assert!(
    REPAIR_ALL_L2_STAGING >= shared::SCRATCH_MEM_BASE,
    "all-tier L2 staging is below SCRATCH_MEM_BASE"
);
const _: () = assert!(
    REPAIR_ALL_L1_BUF + REPAIR_ALL_L1_LIMIT <= REPAIR_REFBLOCK_BUF,
    "all-tier L1 buffer overlaps the leaks-tier refblock staging"
);
const _: () = assert!(
    REPAIR_ALL_L2_STAGING + REPAIR_ALL_L2_STAGING_LIMIT <= REPAIR_ALL_L1_BUF,
    "all-tier L2 staging overlaps the all-tier L1 buffer"
);

/// Entry point called by core after devices are initialized.
///
/// Returns the number of bytes read/checked.
#[no_mangle]
pub unsafe extern "C" fn _start() -> u64 {
    let call_table = get_call_table();

    validate_call_table!(call_table, "check");

    (call_table.verbose_print)(b"check: start\n\0".as_ptr());

    // Get operation config (optional)
    let config_result = (call_table.get_operation_config)();
    let config = &*(config_result.ptr as *const CheckConfig);
    // Quiet mode is handled on the VMM side (suppressing output);
    // the guest operation only needs the unsafe_quirks flag.
    let unsafe_quirks = if config.is_valid() {
        config.unsafe_quirks_enabled()
    } else {
        false
    };
    // Repair tier selection (qcow2 only; honoured inside check_qcow2).
    // should_repair() => the safe leaks tier; should_repair_all() => the
    // lossy all tier (refcount recount + COPIED reconciliation under the
    // crash-safe corrupt-bit ordering, for snapshot-free/uncompressed/
    // single-file/structurally-sound images; otherwise it falls back to
    // the leaks tier and reports INCOMPLETE).
    let repair = if config.is_valid() {
        config.should_repair()
    } else {
        false
    };
    let repair_all = if config.is_valid() {
        config.should_repair_all()
    } else {
        false
    };

    // Get device parameters (device 0 = primary input)
    let input_capacity = (call_table.get_input_capacity)(0);
    let input_sector_size = (call_table.get_input_sector_size)(0);

    // Defense-in-depth: re-check the host-configured sector size in-guest
    // so check carries the same backstop as map/measure before it sizes
    // reads into the MAX_SECTOR_SIZE buffer (issue #448).
    let sector_size_ok = input_sector_size >= 512
        && input_sector_size <= MAX_SECTOR_SIZE
        && input_sector_size.is_power_of_two();
    if !sector_size_ok {
        (call_table.send_error)(b"check\0".as_ptr(), b"input\0".as_ptr(), 0, 1);
        return 0;
    }

    // Calculate actual file size
    let actual_size = input_capacity.saturating_mul(input_sector_size as u64);
    // The file's own length. `actual_size` is the device's, rounded up to a
    // whole input sector, so a footer counted back from it lands in padding.
    // Both trailing footers are found from it: a streamOptimized VMDK's
    // (issue #1141) and a fixed VHD's (issue #1162).
    let file_length = config.file_length(actual_size);

    (call_table.verbose_print)(b"check: reading header\n\0".as_ptr());

    // Buffer for reading data
    let mut buffer = [0u8; MAX_SECTOR_SIZE];

    // Read sector 0. An empty device has none; zeros detect as raw, as qemu-img's probe.
    if input_capacity > 0
        && !(call_table.read_input_sector)(0, 0, buffer.as_mut_ptr(), input_sector_size)
    {
        (call_table.send_error)(b"check\0".as_ptr(), b"input\0".as_ptr(), 0, 1);
        return 0;
    }

    let mut bytes_read = input_capacity.min(1) * input_sector_size as u64;

    // Initialize result structure
    let mut result = CheckResult::new();

    // Detect format based on magic numbers
    // If unsafe_quirks is enabled, only detect QCOW2 (qemu-img compatible behavior)
    // Otherwise, detect all supported formats
    let mut format = if unsafe_quirks {
        // qemu-img check only recognizes QCOW2, treats everything else as raw
        detect_qcow2_only(&buffer, input_sector_size)
    } else {
        // Secure mode: detect all formats properly
        detect_format_from_header(&buffer, input_sector_size, false)
    };

    // If format is still Raw and we're not in unsafe_quirks mode, check for
    // a VHD footer: a fixed VHD's is the file's last 512 bytes, which is
    // the start of the device's last sector only when the file ends 512
    // bytes into it. It is found from the file's length, and shifted to the
    // front of the buffer so that `detect_vhd_footer` takes it as it takes
    // the copy a dynamic VHD keeps at offset 0 (issue #1162).
    if format == ImageFormat::Raw && !unsafe_quirks && input_capacity > 0 {
        if let Some((footer_sector, offset_in_sector)) =
            vhd_footer_location(file_length, input_capacity, input_sector_size)
        {
            let mut footer_buffer = [0u8; MAX_SECTOR_SIZE];
            if (call_table.read_input_sector)(
                0,
                footer_sector,
                footer_buffer.as_mut_ptr(),
                input_sector_size,
            ) {
                bytes_read += input_sector_size as u64;
                if offset_in_sector > 0 {
                    footer_buffer
                        .copy_within(offset_in_sector..offset_in_sector + VHD_FOOTER_SIZE, 0);
                }
                format = detect_vhd_footer(&footer_buffer);
            }
        }
    }

    result.format = format as u32;

    (call_table.verbose_print)(b"check: detected format\n\0".as_ptr());

    // Determine external data file size from chain config (if available).
    // When a QCOW2 has an external data file, standard cluster offsets
    // point into the data device, not the metadata device. The check
    // operation must skip bounds/overlap/refcount validation for those
    // clusters against the metadata file.
    let data_file_size: u64 = {
        let chain_result = (call_table.get_chain_config)();
        if !chain_result.ptr.is_null() && chain_result.len > 0 {
            let cc = &*(chain_result.ptr as *const ChainConfig);
            if cc.is_valid() {
                if let Some(dev0) = cc.get(0) {
                    if dev0.has_external_data_device() {
                        let data_idx = dev0.data_device_idx as usize;
                        if let Some(data_dev) = cc.get(data_idx) {
                            data_dev.actual_size
                        } else {
                            0
                        }
                    } else {
                        0
                    }
                } else {
                    0
                }
            } else {
                0
            }
        } else {
            0
        }
    };

    // Whether device 0 is a VMDK descriptor, whether its first extent is
    // sparse, whether every extent is flat, and the extents themselves.
    //
    // This comes from the chain config rather than from the bytes,
    // because a descriptor's device is its extent files laid end to end
    // and its own text is not in the device at all. The header read
    // above is therefore the first extent's first sector, which for a
    // flat extent of zeros detects as raw -- and check reported that
    // detection, answering "This image format (raw) does not support
    // checks" for an image `info` calls vmdk and `qemu-img check`
    // passes (issue #822). The format a device entry carries is the
    // host's statement about which file it opened, not a claim the
    // image made, so taking the descriptor case from it reads nothing
    // the image chose.
    //
    // When device 0 is a descriptor, the table is checked as a whole
    // as well, and in secure mode an unsound one is refused. A device
    // entry naming extents is a descriptor and nothing else is, and the
    // host writes every field involved, so a table that breaks its own
    // rule is the two sides disagreeing about the layout rather than a
    // corruption in the image: refuse it, as the chain reader does.
    // A table whose device 0 is not a descriptor is not checked here:
    // it describes a descriptor further down the chain, whose extents
    // check does not walk, and the override below is the only thing the
    // table decides. Under `--unsafe-quirks` the table decides nothing
    // -- the payload is answered for as raw -- so it is not refused
    // there either.
    //
    // A descriptor whose *first* extent is sparse is left to the
    // detection, though. Its device starts with that extent's own VMDK4
    // header, which detects as vmdk, and `check_sparse_extents` then
    // walks every sparse extent it names, as `qemu-img check` does.
    // Overriding it would trade that walk for a not-supported answer,
    // so only a flat-led descriptor has its format taken from the table.
    let (
        descriptor_source,
        descriptor_led_by_sparse,
        descriptor_all_flat,
        descriptor_table_sound,
        descriptor_extents,
    ) = {
        let chain_result = (call_table.get_chain_config)();
        if chain_result.ptr.is_null() || chain_result.len == 0 {
            (false, false, false, true, &[][..])
        } else {
            let cc = &*(chain_result.ptr as *const ChainConfig);
            let is_descriptor = cc.is_valid()
                && matches!(
                    cc.get(0).map(|dev| dev.detected_format()),
                    Some(ImageFormat::VmdkDescriptor)
                );
            if is_descriptor {
                let flat = |e: &ChainExtent| e.kind == ChainExtent::KIND_FLAT;
                let extents = cc.device_extents(0);
                let all_flat = !extents.is_empty() && extents.iter().all(flat);
                let led_by_sparse = extents
                    .first()
                    .is_some_and(|e| e.kind == ChainExtent::KIND_SPARSE);
                // A descriptor names at least one extent, so an empty
                // table is the host and guest disagreeing, like any other
                // unsound one -- not a descriptor with no flat lead.
                let sound = !extents.is_empty() && cc.extents_are_sound(cc.device_count as usize);
                (true, led_by_sparse, all_flat, sound, extents)
            } else {
                (false, false, false, true, &[][..])
            }
        }
    };

    // `--unsafe-quirks` is the "accept any file as raw" compatibility
    // mode, so it goes on answering for the extent payload it detected.
    if descriptor_source && !unsafe_quirks {
        if !descriptor_table_sound {
            (call_table.send_error)(b"check\0".as_ptr(), b"input\0".as_ptr(), 0, 1);
            return 0;
        }
        if !descriptor_led_by_sparse {
            format = ImageFormat::VmdkDescriptor;
            result.format = format as u32;
        }
    }

    // Perform format-specific validation
    match format {
        ImageFormat::Qcow2 => {
            bytes_read += check_qcow2(
                &buffer,
                &mut result,
                call_table,
                input_sector_size,
                actual_size,
                data_file_size,
                repair,
                repair_all,
            );
        }
        ImageFormat::Vmdk4 => {
            if unsafe_quirks {
                (call_table.verbose_print)(b"check: vmdk not supported (quirks)\n\0".as_ptr());
                result.flags |= CheckResult::FLAG_NOT_SUPPORTED;
                result.image_end_offset = actual_size;
            } else if descriptor_led_by_sparse {
                bytes_read += check_sparse_extents(
                    &mut result,
                    call_table,
                    input_sector_size,
                    descriptor_extents,
                );
            } else {
                bytes_read += check_vmdk(
                    &buffer,
                    &mut result,
                    call_table,
                    input_sector_size,
                    actual_size,
                    file_length,
                    0,
                );
            }
        }
        ImageFormat::Vmdk3 => {
            // VMDK version 3 is a legacy format; no detailed
            // structural checking support
            (call_table.verbose_print)(b"check: vmdk3 format detected\n\0".as_ptr());
            result.flags |= CheckResult::FLAG_NOT_SUPPORTED;
            result.image_end_offset = actual_size;
        }
        ImageFormat::Vhdx => {
            if unsafe_quirks {
                (call_table.verbose_print)(b"check: vhdx not supported (quirks)\n\0".as_ptr());
                result.flags |= CheckResult::FLAG_NOT_SUPPORTED;
                result.image_end_offset = actual_size;
            } else {
                // Validate VHDX structure
                bytes_read += check_vhdx(&mut result, call_table, input_sector_size, actual_size);
                // check_vhdx sets image_end_offset; fall back to actual_size
                if result.image_end_offset == 0 {
                    result.image_end_offset = actual_size;
                }
            }
        }
        ImageFormat::Vhd => {
            if unsafe_quirks {
                (call_table.verbose_print)(b"check: vhd not supported (quirks)\n\0".as_ptr());
                result.flags |= CheckResult::FLAG_NOT_SUPPORTED;
                result.image_end_offset = actual_size;
            } else {
                bytes_read += check_vhd(
                    &buffer,
                    &mut result,
                    call_table,
                    input_sector_size,
                    actual_size,
                    file_length,
                );
                // check_vhd sets image_end_offset; fall back to actual_size
                if result.image_end_offset == 0 {
                    result.image_end_offset = actual_size;
                }
            }
        }
        ImageFormat::Raw => {
            // Raw format has no metadata to check
            (call_table.verbose_print)(b"check: raw format, no metadata\n\0".as_ptr());
            result.flags |= CheckResult::FLAG_NOT_SUPPORTED;
            result.image_end_offset = actual_size;
        }
        ImageFormat::VmdkDescriptor => {
            // A flat extent is its sectors byte for byte, so there is
            // no grain directory, no grain table and no overlap to
            // find: reporting clean is the whole of the answer, and it
            // is what `qemu-img check` answers for such an image. The
            // descriptor's own structure -- its extent lines, each
            // line's kind and declared span, and the bound on how many
            // of them there may be -- was parsed on the host before
            // this guest started, and a descriptor that failed any of
            // it never reached here.
            //
            // A span declared longer than the file behind it is not a
            // corruption: the bytes past the file's end are served as
            // zeros, which is what the extent's kind means, and
            // `qemu-img check` passes such an image too (measured
            // against qemu-img 10.0.13 on a flat extent truncated to a
            // quarter of its declared span).
            //
            // A descriptor led by a sparse extent never reaches this
            // arm: its first sector is that extent's VMDK4 header, and
            // `check_sparse_extents` walks every sparse extent it names
            // (see `descriptor_led_by_sparse` above). What does reach
            // it with a sparse extent is a descriptor led by a flat one
            // and naming a sparse one later, whose sparse extent
            // carries grain metadata check does not walk from here.
            // Such a descriptor keeps the not-supported answer and
            // gains only the right format name.
            if descriptor_all_flat {
                (call_table.verbose_print)(
                    b"check: vmdk flat descriptor, extents hold no metadata\n\0".as_ptr(),
                );
            } else {
                (call_table.verbose_print)(
                    b"check: vmdk descriptor names a sparse extent, not checked\n\0".as_ptr(),
                );
                result.flags |= CheckResult::FLAG_NOT_SUPPORTED;
            }
            result.image_end_offset = actual_size;
        }
        _ => {
            // Other formats: mark as not supported
            // Note: We still detect the correct format, but don't validate it yet
            (call_table.verbose_print)(b"check: format not supported\n\0".as_ptr());
            result.flags |= CheckResult::FLAG_NOT_SUPPORTED;
            result.image_end_offset = actual_size;
        }
    }

    // Chain validation (if --chain flag was set)
    let chain_enabled = if config.is_valid() {
        config.chain_enabled()
    } else {
        false
    };
    if chain_enabled {
        let chain_result = (call_table.get_chain_config)();
        if !chain_result.ptr.is_null() && chain_result.len > 0 {
            let chain_config = &*(chain_result.ptr as *const ChainConfig);
            if chain_config.is_valid() && chain_config.device_count > 1 {
                (call_table.verbose_print)(b"check: validating backing chain\n\0".as_ptr());
                bytes_read += validate_chain(call_table, chain_config, &mut result);
            }
        }
    }

    // Set VALID flag if no corruptions or refcount errors.
    // Leaks (unreferenced allocated clusters) intentionally do NOT prevent
    // FLAG_VALID from being set: the image data is intact and usable, leaks
    // just waste space and are fixable with `qemu-img check -r leaks`.
    // This matches qemu-img behavior where leaks produce exit code 3
    // (check found leaks) rather than exit code 2 (check found errors).
    //
    // Note: leaks still increment total_errors, so the VMM will still
    // report a non-zero exit code for leak-only images via check_passed
    // (which requires both FLAG_VALID and total_errors == 0).
    if result.corruptions == 0 && result.refcount_errors == 0 && result.chain_errors == 0 {
        result.flags |= CheckResult::FLAG_VALID;
    }

    // Send result via protobuf over serial
    (call_table.send_check_result)(&result);

    (call_table.send_complete)(b"check\0".as_ptr(), bytes_read, result.total_errors == 0);
    (call_table.verbose_print)(b"check: done\n\0".as_ptr());

    bytes_read
}

/// Detect only QCOW2 format (for unsafe_quirks mode, matching qemu-img behavior)
///
/// qemu-img check only recognizes QCOW2 format. All other formats are treated as raw.
fn detect_qcow2_only(buffer: &[u8], len: usize) -> ImageFormat {
    if len < 8 {
        return ImageFormat::Unknown;
    }

    // Check QCOW2 magic (big-endian) - use shared constant
    let magic_be = u32::from_be_bytes([buffer[0], buffer[1], buffer[2], buffer[3]]);
    if magic_be == QCOW2_MAGIC {
        return ImageFormat::Qcow2;
    }

    // qemu-img treats everything else as raw
    ImageFormat::Raw
}

/// Read the GD offset from a streamOptimized VMDK footer.
///
/// The footer is a copy of the VMDK4 header located at EOF - 1024
/// bytes (between the footer marker and EOS marker). `base` and
/// `file_length` place the image's file in device 0, so the footer is
/// found from the end of that file and not of the device. The length
/// must be the file's own: one rounded up to a device sector puts the
/// footer in the padding.
unsafe fn read_vmdk_footer_gd_offset(
    call_table: &CallTable,
    sector_size: usize,
    base: u64,
    file_length: u64,
    input_capacity: u64,
    bytes_read: &mut u64,
) -> Option<u64> {
    let footer_byte_offset = base.checked_add(file_length.checked_sub(1024)?)?;
    let footer_sector = footer_byte_offset / sector_size as u64;
    let offset_in_sector = (footer_byte_offset % sector_size as u64) as usize;

    if footer_sector >= input_capacity {
        return None;
    }

    let mut buf = [0u8; MAX_SECTOR_SIZE];
    if !(call_table.read_input_sector)(0, footer_sector, buf.as_mut_ptr(), sector_size) {
        return None;
    }
    *bytes_read += sector_size as u64;

    // Footer must fit within this sector
    if offset_in_sector + vmdk::HEADER_FULL_SIZE > sector_size {
        return None;
    }
    let footer = &buf[offset_in_sector..];

    // Validate footer magic
    let magic = u32::from_le_bytes([
        footer[vmdk::MAGIC_OFFSET],
        footer[vmdk::MAGIC_OFFSET + 1],
        footer[vmdk::MAGIC_OFFSET + 2],
        footer[vmdk::MAGIC_OFFSET + 3],
    ]);
    if magic != vmdk::VMDK4_MAGIC {
        return None;
    }

    // Read GD offset from footer
    let gd_offset = u64::from_le_bytes([
        footer[vmdk::GD_OFFSET_OFFSET],
        footer[vmdk::GD_OFFSET_OFFSET + 1],
        footer[vmdk::GD_OFFSET_OFFSET + 2],
        footer[vmdk::GD_OFFSET_OFFSET + 3],
        footer[vmdk::GD_OFFSET_OFFSET + 4],
        footer[vmdk::GD_OFFSET_OFFSET + 5],
        footer[vmdk::GD_OFFSET_OFFSET + 6],
        footer[vmdk::GD_OFFSET_OFFSET + 7],
    ]);
    if gd_offset == vmdk::GD_AT_END {
        return None; // Footer should have the real offset
    }
    Some(gd_offset)
}

/// Count extent description lines in a VMDK descriptor buffer.
///
/// Scans for lines starting with "RW " or "RDONLY " which indicate
/// disk extents. Multi-extent VMDKs have more than one such line.
fn count_extent_lines(desc: &[u8]) -> u32 {
    let end = desc.iter().position(|&b| b == 0).unwrap_or(desc.len());
    let text = &desc[..end];
    let mut count = 0u32;
    let mut pos = 0;
    while pos < text.len() {
        let line_end = text[pos..]
            .iter()
            .position(|&b| b == b'\n')
            .map(|p| pos + p)
            .unwrap_or(text.len());
        let line = &text[pos..line_end];
        if line.starts_with(b"RW ") || line.starts_with(b"RDONLY ") {
            count += 1;
        }
        pos = line_end + 1;
    }
    count
}

/// Read the little-endian u32 `offset` bytes into the sparse image
/// whose file begins `base` bytes into device 0.
///
/// A sparse image counts every offset it holds from the start of its
/// own file, so this is the one place `base` is added to turn such an
/// offset into one the device is read at.
#[allow(clippy::too_many_arguments)]
unsafe fn read_image_u32(
    call_table: &CallTable,
    base: u64,
    offset: u64,
    sector_size: usize,
    input_capacity: u64,
    cached_sector: &mut u64,
    cache_buf: *mut u8,
    bytes_read: &mut u64,
) -> Option<u32> {
    vmdk::read_u32_le_cached(
        call_table,
        0,
        base.checked_add(offset)?,
        sector_size,
        input_capacity,
        cached_sector,
        cache_buf,
        bytes_read,
    )
}

/// How many bytes of device 0 a sparse extent's file is taken to occupy:
/// its length in whole sectors, as a single-file image gets from its
/// device's capacity. What follows is the next extent's, so an offset at
/// or past this is not the extent's own.
/// Rounded to the device sector, not the host's 512-byte run, so a cut-off
/// grain stays accepted as in a single-file image; do not tighten it.
fn extent_bound(extent: &ChainExtent, sector_size: usize) -> u64 {
    extent
        .file_length
        .checked_next_multiple_of(sector_size as u64)
        .unwrap_or(u64::MAX)
}

/// Check every sparse extent of the VMDK descriptor on device 0.
///
/// The extents are the descriptor's files laid end to end behind the
/// one device, each a sparse image at its `device_offset` and walked by
/// `check_vmdk` there. A flat extent has no metadata to walk.
///
/// The first extent is walked into `result`, whose statistics (clusters
/// checked, allocated and fragmented, image end) are what the JSON report
/// carries for a descriptor; the human report prints none for a VMDK. A later extent is walked into a result of
/// its own and adds only its errors, so a sound image reports what it
/// always has.
unsafe fn check_sparse_extents(
    result: &mut CheckResult,
    call_table: &CallTable,
    sector_size: usize,
    extents: &[ChainExtent],
) -> u64 {
    let mut bytes_read: u64 = 0;
    let mut first = true;
    for extent in extents {
        if extent.kind != ChainExtent::KIND_SPARSE {
            continue;
        }
        let bound = extent_bound(extent, sector_size);

        // The extent's header begins its file, which need not begin a
        // device sector. The host lays extents out on 512-byte
        // boundaries, so at least 512 of the 79 header bytes are always
        // in this sector; a short slice is a parse failure, not unsound.
        let sector = extent.device_offset / sector_size as u64;
        let within = (extent.device_offset % sector_size as u64) as usize;
        let mut buffer = [0u8; MAX_SECTOR_SIZE];
        let header_read =
            (call_table.read_input_sector)(0, sector, buffer.as_mut_ptr(), sector_size);
        let header = buffer.get(within..sector_size).unwrap_or(&[]);

        let mut found = CheckResult::new();
        let walked = if first { &mut *result } else { &mut found };
        if header_read {
            bytes_read += sector_size as u64;
            bytes_read += check_vmdk(
                header,
                walked,
                call_table,
                sector_size,
                bound,
                extent.file_length,
                extent.device_offset,
            );
        } else {
            walked.corruptions += 1;
            walked.total_errors += 1;
            walked.flags |= CheckResult::FLAG_HAS_CORRUPTIONS;
            (call_table.debug_print)(b"check: vmdk extent header unreadable\n\0".as_ptr());
        }
        if !first {
            result.corruptions = result.corruptions.saturating_add(found.corruptions);
            result.total_errors = result.total_errors.saturating_add(found.total_errors);
            // A later extent that was not walked ("not supported") is
            // unvalidated, so it counts as an error rather than a clean skip.
            if found.flags & CheckResult::FLAG_NOT_SUPPORTED != 0 {
                result.corruptions = result.corruptions.saturating_add(1);
                result.total_errors = result.total_errors.saturating_add(1);
                result.flags |= CheckResult::FLAG_HAS_CORRUPTIONS;
            }
            result.flags |= found.flags & CheckResult::FLAG_HAS_CORRUPTIONS;
        }
        first = false;
    }
    bytes_read
}

/// Check VMDK4 image structural integrity.
///
/// Validates:
/// - Full header parsing (version, capacity, grain size, flags)
/// - Descriptor bounds and multi-extent detection
/// - Grain directory offset within file bounds
/// - Grain table offsets (referenced by GD entries)
/// - Grain data offsets (referenced by GT entries)
/// - Overlap detection via 1-bit-per-grain bitmap
/// - streamOptimized footer validation
/// - Compressed grain marker validation (LBA, compressed size, bounds)
/// - Redundant Grain Directory (RGD) cross-check when FLAG_USE_RGD set
/// - Fragmentation measurement
///
/// `base` is where the image's file begins in device 0 and `actual_size`
/// how many bytes of it the file occupies: zero and the whole device for
/// a single-file image, an extent's `device_offset` and bound for one
/// extent of a descriptor. Offsets inside the image count from its own
/// file and are checked against `actual_size`; `base` is added only
/// where the device is read. `actual_size` is the file rounded up to a
/// whole device sector (see `extent_bound`), so an entry more than one
/// device sector past the file's end is an error, while one inside that
/// padding reads padding or the next extent's first bytes, as in a
/// single-file image. `file_length` is the file's own, unrounded
/// length, which a streamOptimized footer is counted back from.
unsafe fn check_vmdk(
    header: &[u8],
    result: &mut CheckResult,
    call_table: &CallTable,
    sector_size: usize,
    actual_size: u64,
    file_length: u64,
    base: u64,
) -> u64 {
    let mut bytes_read: u64 = 0;
    // The device's capacity, not the image's: reads land at `base` plus
    // an offset.
    let input_capacity = (call_table.get_input_capacity)(0);

    // Parse full header
    let hdr = match vmdk::Vmdk4HeaderFull::parse(header) {
        Some(h) => h,
        None => {
            result.corruptions += 1;
            result.total_errors += 1;
            result.flags |= CheckResult::FLAG_HAS_CORRUPTIONS;
            (call_table.debug_print)(b"check: invalid vmdk header\n\0".as_ptr());
            result.image_end_offset = actual_size;
            return bytes_read;
        }
    };

    // Validate version
    if hdr.version == 0 || hdr.version > 3 {
        result.corruptions += 1;
        result.total_errors += 1;
        result.flags |= CheckResult::FLAG_HAS_CORRUPTIONS;
        result.image_end_offset = actual_size;
        return bytes_read;
    }

    // Validate capacity
    if hdr.capacity_sectors == 0 {
        result.corruptions += 1;
        result.total_errors += 1;
        result.flags |= CheckResult::FLAG_HAS_CORRUPTIONS;
        result.image_end_offset = actual_size;
        return bytes_read;
    }

    // Validate grain size (must be power of 2)
    if hdr.grain_size_sectors == 0 || (hdr.grain_size_sectors & (hdr.grain_size_sectors - 1)) != 0 {
        result.corruptions += 1;
        result.total_errors += 1;
        result.flags |= CheckResult::FLAG_HAS_CORRUPTIONS;
        result.image_end_offset = actual_size;
        return bytes_read;
    }

    // Validate descriptor bounds
    if hdr.desc_offset_sectors > 0 {
        let desc_end = hdr.desc_offset_sectors.checked_mul(512).and_then(|off| {
            hdr.desc_size_sectors
                .checked_mul(512)
                .and_then(|sz| off.checked_add(sz))
        });
        match desc_end {
            None => {
                result.corruptions += 1;
                result.total_errors += 1;
                result.flags |= CheckResult::FLAG_HAS_CORRUPTIONS;
                result.image_end_offset = actual_size;
                return bytes_read;
            }
            Some(end) if end > actual_size => {
                result.corruptions += 1;
                result.total_errors += 1;
                result.flags |= CheckResult::FLAG_HAS_CORRUPTIONS;
                result.image_end_offset = actual_size;
                return bytes_read;
            }
            Some(_) => {}
        }
    }

    // Parse descriptor for multi-extent detection
    if hdr.desc_offset_sectors > 0 && hdr.desc_size_sectors > 0 {
        let desc_byte_offset = base.saturating_add(hdr.desc_offset_sectors * 512);
        let desc_sector = desc_byte_offset / sector_size as u64;
        if desc_sector < input_capacity {
            let mut desc_buf = [0u8; MAX_SECTOR_SIZE];
            if (call_table.read_input_sector)(0, desc_sector, desc_buf.as_mut_ptr(), sector_size) {
                bytes_read += sector_size as u64;
                let offset_in_sector = (desc_byte_offset % sector_size as u64) as usize;
                let desc_data = &desc_buf[offset_in_sector..sector_size];
                let extent_count = count_extent_lines(desc_data);
                if extent_count > 1 {
                    (call_table.debug_print)(
                        b"check: multi-extent vmdk not supported\n\0".as_ptr(),
                    );
                    result.flags |= CheckResult::FLAG_NOT_SUPPORTED;
                    result.image_end_offset = actual_size;
                    return bytes_read;
                }
            }
        }
    }

    // Validate num_gtes_per_gt
    if hdr.num_gtes_per_gt == 0 {
        result.corruptions += 1;
        result.total_errors += 1;
        result.flags |= CheckResult::FLAG_HAS_CORRUPTIONS;
        result.image_end_offset = actual_size;
        return bytes_read;
    }

    // Calculate number of GD entries
    let num_gd_entries = match hdr.num_gd_entries() {
        Some(n) if n > 0 => n,
        _ => {
            result.corruptions += 1;
            result.total_errors += 1;
            result.flags |= CheckResult::FLAG_HAS_CORRUPTIONS;
            result.image_end_offset = actual_size;
            return bytes_read;
        }
    };

    // Resolve GD offset (handle streamOptimized)
    let is_stream_optimized = hdr.gd_offset_sectors == vmdk::GD_AT_END;
    let gd_offset_sectors = if is_stream_optimized {
        match read_vmdk_footer_gd_offset(
            call_table,
            sector_size,
            base,
            file_length,
            input_capacity,
            &mut bytes_read,
        ) {
            Some(off) => off,
            None => {
                result.corruptions += 1;
                result.total_errors += 1;
                result.flags |= CheckResult::FLAG_HAS_CORRUPTIONS;
                (call_table.debug_print)(b"check: invalid vmdk footer\n\0".as_ptr());
                result.image_end_offset = actual_size;
                return bytes_read;
            }
        }
    } else {
        hdr.gd_offset_sectors
    };

    // Validate GD offset within file
    let gd_byte_offset = match gd_offset_sectors.checked_mul(512) {
        Some(off) if off < actual_size => off,
        _ => {
            result.corruptions += 1;
            result.total_errors += 1;
            result.flags |= CheckResult::FLAG_HAS_CORRUPTIONS;
            (call_table.debug_print)(b"check: GD offset out of bounds\n\0".as_ptr());
            result.image_end_offset = actual_size;
            return bytes_read;
        }
    };

    // Validate GD doesn't extend beyond file
    let gd_size_bytes = match (num_gd_entries as u64).checked_mul(4) {
        Some(sz) => sz,
        None => {
            result.corruptions += 1;
            result.total_errors += 1;
            result.flags |= CheckResult::FLAG_HAS_CORRUPTIONS;
            result.image_end_offset = actual_size;
            return bytes_read;
        }
    };
    let gd_end = match gd_byte_offset.checked_add(gd_size_bytes) {
        Some(end) if end <= actual_size => end,
        _ => {
            result.corruptions += 1;
            result.total_errors += 1;
            result.flags |= CheckResult::FLAG_HAS_CORRUPTIONS;
            (call_table.debug_print)(b"check: GD extends beyond file\n\0".as_ptr());
            result.image_end_offset = actual_size;
            return bytes_read;
        }
    };

    (call_table.verbose_print)(b"check: vmdk header valid\n\0".as_ptr());

    // ---- Initialize overlap-detection bitmap ----
    let grain_size_bytes = hdr.grain_size_bytes;
    let total_host_grains = (actual_size + grain_size_bytes - 1) / grain_size_bytes;
    let bmp = BitmapContext::init_in_scratch(total_host_grains);

    (call_table.verbose_print)(b"check: vmdk bitmap initialized\n\0".as_ptr());

    // ---- Mark metadata regions in bitmap ----
    if bmp.can_track {
        // Header grain (grain 0)
        bmp.set(0);

        // Descriptor grains
        if hdr.desc_offset_sectors > 0 {
            let desc_start = hdr.desc_offset_sectors * 512;
            let desc_end_b = desc_start + hdr.desc_size_sectors * 512;
            let first = desc_start / grain_size_bytes;
            let last = desc_end_b.saturating_sub(1) / grain_size_bytes;
            for g in first..=last {
                bmp.set(g);
            }
        }

        // Grain directory grains
        let gd_first = gd_byte_offset / grain_size_bytes;
        let gd_last = gd_end.saturating_sub(1) / grain_size_bytes;
        for g in gd_first..=gd_last {
            bmp.set(g);
        }
    }

    // ---- Cache buffers for GD/GT reads ----
    let mut gd_cached_sector: u64 = u64::MAX;
    let mut gd_cache = [0u8; MAX_SECTOR_SIZE];
    let mut gt_cached_sector: u64 = u64::MAX;
    let mut gt_cache = [0u8; MAX_SECTOR_SIZE];
    // Separate cache for grain marker reads (compressed grains)
    let mut marker_cached_sector: u64 = u64::MAX;
    let mut marker_cache = [0u8; MAX_SECTOR_SIZE];

    // ---- Track statistics ----
    let mut max_offset = gd_end;
    result.clusters_checked = 0;
    result.clusters_allocated = 0;
    let mut last_data_offset: u64 = 0;
    let mut fragmented_entries: u64 = 0;
    let mut compressed_grains: u64 = 0;
    let mut zero_grains: u64 = 0;
    let gt_size_bytes = (hdr.num_gtes_per_gt as u64) * 4;

    // ---- Walk grain directory ----
    for gd_idx in 0..num_gd_entries {
        let gd_byte_off = match (gd_idx as u64)
            .checked_mul(4)
            .and_then(|v| gd_byte_offset.checked_add(v))
        {
            Some(off) => off,
            None => {
                result.corruptions += 1;
                result.total_errors += 1;
                break;
            }
        };

        let gd_entry = match read_image_u32(
            call_table,
            base,
            gd_byte_off,
            sector_size,
            input_capacity,
            &mut gd_cached_sector,
            gd_cache.as_mut_ptr(),
            &mut bytes_read,
        ) {
            Some(v) => v,
            None => {
                result.corruptions += 1;
                result.total_errors += 1;
                (call_table.debug_print)(b"check: GD read error\n\0".as_ptr());
                break;
            }
        };

        result.clusters_checked += 1;

        if gd_entry == 0 {
            continue;
        }

        // Validate GT offset
        let gt_byte_off = match (gd_entry as u64).checked_mul(512) {
            Some(off) if off < actual_size => off,
            _ => {
                result.corruptions += 1;
                result.total_errors += 1;
                (call_table.debug_print)(b"check: GT offset out of bounds\n\0".as_ptr());
                continue;
            }
        };

        // Validate GT doesn't extend beyond file
        let gt_end = match gt_byte_off.checked_add(gt_size_bytes) {
            Some(end) if end <= actual_size => end,
            _ => {
                result.corruptions += 1;
                result.total_errors += 1;
                continue;
            }
        };

        result.clusters_allocated += 1;

        // Mark GT grains as metadata in the bitmap.
        // GT and GD grains may colocate in the same host grain
        // (especially in small streamOptimized VMDKs), so we mark
        // without checking AlreadySet — same as header/descriptor/GD.
        if bmp.can_track {
            let first_grain = gt_byte_off / grain_size_bytes;
            let last_grain = gt_end.saturating_sub(1) / grain_size_bytes;
            for g in first_grain..=last_grain {
                bmp.set(g);
            }
        }

        // Update max offset
        if gt_end > max_offset {
            max_offset = gt_end;
        }

        // ---- Walk grain table entries ----
        for gt_idx in 0..hdr.num_gtes_per_gt {
            let gte_byte_off = match (gt_idx as u64)
                .checked_mul(4)
                .and_then(|v| gt_byte_off.checked_add(v))
            {
                Some(off) => off,
                None => {
                    result.corruptions += 1;
                    result.total_errors += 1;
                    break;
                }
            };

            let gte = match read_image_u32(
                call_table,
                base,
                gte_byte_off,
                sector_size,
                input_capacity,
                &mut gt_cached_sector,
                gt_cache.as_mut_ptr(),
                &mut bytes_read,
            ) {
                Some(v) => v,
                None => {
                    result.corruptions += 1;
                    result.total_errors += 1;
                    break;
                }
            };

            result.clusters_checked += 1;

            if gte == vmdk::GTE_UNALLOCATED {
                continue;
            }

            if hdr.has_zero_grain && gte == vmdk::GTE_ZEROED {
                zero_grains += 1;
                continue;
            }

            // Validate grain offset
            let grain_off = match (gte as u64).checked_mul(512) {
                Some(off) => off,
                None => {
                    result.corruptions += 1;
                    result.total_errors += 1;
                    continue;
                }
            };

            if grain_off >= actual_size {
                result.corruptions += 1;
                result.total_errors += 1;
                (call_table.debug_print)(b"check: grain offset out of bounds\n\0".as_ptr());
                continue;
            }

            if hdr.is_compressed {
                // Compressed grain: GTE points to a 12-byte grain marker
                // (u64 LE lba + u32 LE compressed_size) followed by the
                // compressed data. Validate the marker structure.
                result.clusters_allocated += 1;
                compressed_grains += 1;

                // Validate marker fits in file
                if grain_off + vmdk::GRAIN_MARKER_SIZE as u64 > actual_size {
                    result.corruptions += 1;
                    result.total_errors += 1;
                    (call_table.debug_print)(
                        b"check: grain marker extends beyond file\n\0".as_ptr(),
                    );
                } else {
                    // Read marker LBA (u64 LE at marker offset)
                    let marker_lba = read_image_u32(
                        call_table,
                        base,
                        grain_off,
                        sector_size,
                        input_capacity,
                        &mut marker_cached_sector,
                        marker_cache.as_mut_ptr(),
                        &mut bytes_read,
                    );
                    let marker_lba_hi = read_image_u32(
                        call_table,
                        base,
                        grain_off + 4,
                        sector_size,
                        input_capacity,
                        &mut marker_cached_sector,
                        marker_cache.as_mut_ptr(),
                        &mut bytes_read,
                    );
                    // Read compressed size (u32 LE at marker offset + 8)
                    let marker_csize = read_image_u32(
                        call_table,
                        base,
                        grain_off + 8,
                        sector_size,
                        input_capacity,
                        &mut marker_cached_sector,
                        marker_cache.as_mut_ptr(),
                        &mut bytes_read,
                    );

                    if let (Some(lba_lo), Some(lba_hi), Some(csize)) =
                        (marker_lba, marker_lba_hi, marker_csize)
                    {
                        let marker_lba_val = lba_lo as u64 | ((lba_hi as u64) << 32);

                        // Validate compressed size > 0
                        if csize == 0 {
                            result.corruptions += 1;
                            result.total_errors += 1;
                            (call_table.debug_print)(
                                b"check: grain marker has zero compressed size\n\0".as_ptr(),
                            );
                        }

                        // Deflate expands data it cannot compress, so a
                        // grain of incompressible data is stored larger
                        // than the grain. qemu's vmdk_read_cluster reads
                        // two grains' worth and refuses only a size past
                        // that. The marker is read into the same
                        // buffer, so the size it declares has to leave
                        // room for it: measured against qemu-img 10.0.13,
                        // a grain of 2 x 65536 - 11 bytes is refused with
                        // EINVAL and one of 2 x 65536 - 12 is read.
                        let max_compressed = grain_size_bytes
                            .saturating_mul(2)
                            .saturating_sub(vmdk::GRAIN_MARKER_SIZE as u64);
                        if (csize as u64) > max_compressed {
                            result.corruptions += 1;
                            result.total_errors += 1;
                            (call_table.debug_print)(
                                b"check: compressed grain overflows the read buffer\n\0".as_ptr(),
                            );
                        }

                        // Validate marker + compressed data fits in file
                        if let Some(marker_end) = grain_off
                            .checked_add(vmdk::GRAIN_MARKER_SIZE as u64)
                            .and_then(|v| v.checked_add(csize as u64))
                        {
                            if marker_end > actual_size {
                                result.corruptions += 1;
                                result.total_errors += 1;
                                (call_table.debug_print)(
                                    b"check: grain marker+data beyond file\n\0".as_ptr(),
                                );
                            }
                            if marker_end > max_offset {
                                max_offset = marker_end;
                            }
                        } else {
                            result.corruptions += 1;
                            result.total_errors += 1;
                        }

                        // Validate LBA matches expected virtual offset
                        let expected_lba =
                            (gd_idx as u64) * (hdr.num_gtes_per_gt as u64) * hdr.grain_size_sectors
                                + (gt_idx as u64) * hdr.grain_size_sectors;
                        if marker_lba_val != expected_lba {
                            result.corruptions += 1;
                            result.total_errors += 1;
                            (call_table.debug_print)(
                                b"check: grain marker LBA mismatch\n\0".as_ptr(),
                            );
                        }
                    } else {
                        result.corruptions += 1;
                        result.total_errors += 1;
                        (call_table.debug_print)(b"check: grain marker read failed\n\0".as_ptr());
                    }
                }

                // Mark host grain in bitmap (overlaps expected for compressed)
                if bmp.can_track {
                    bmp.set(grain_off / grain_size_bytes);
                }
            } else {
                // Standard grain: validate full grain within file
                let grain_end = match grain_off.checked_add(grain_size_bytes) {
                    Some(end) => end,
                    None => {
                        result.corruptions += 1;
                        result.total_errors += 1;
                        continue;
                    }
                };

                if grain_end > actual_size {
                    result.corruptions += 1;
                    result.total_errors += 1;
                    continue;
                }

                result.clusters_allocated += 1;

                // Overlap detection
                if bmp.can_track {
                    let gidx = grain_off / grain_size_bytes;
                    if matches!(bmp.set(gidx), BitmapSetResult::AlreadySet) {
                        result.corruptions += 1;
                        result.total_errors += 1;
                        (call_table.debug_print)(b"check: grain overlap\n\0".as_ptr());
                    }
                }

                // Fragmentation tracking
                if last_data_offset != 0 {
                    if let Some(expected) = last_data_offset.checked_add(grain_size_bytes) {
                        if grain_off != expected {
                            fragmented_entries += 1;
                        }
                    } else {
                        fragmented_entries += 1;
                    }
                }
                last_data_offset = grain_off;

                // Update max offset
                if grain_end > max_offset {
                    max_offset = grain_end;
                }
            }
        }
    }

    (call_table.verbose_print)(b"check: vmdk GD/GT walk complete\n\0".as_ptr());

    // ---- RGD (Redundant Grain Directory) validation ----
    let has_rgd = (hdr.flags & vmdk::FLAG_USE_RGD) != 0;
    if has_rgd {
        if hdr.rgd_offset_sectors == 0 {
            // FLAG_USE_RGD set but no RGD offset
            result.corruptions += 1;
            result.total_errors += 1;
            (call_table.debug_print)(b"check: FLAG_USE_RGD set but rgd_offset=0\n\0".as_ptr());
        } else {
            let rgd_byte_offset = match hdr.rgd_offset_sectors.checked_mul(512) {
                Some(off) if off < actual_size => off,
                _ => {
                    result.corruptions += 1;
                    result.total_errors += 1;
                    (call_table.debug_print)(b"check: RGD offset out of bounds\n\0".as_ptr());
                    0 // sentinel: skip RGD walk
                }
            };

            if rgd_byte_offset > 0 {
                // Validate RGD doesn't extend beyond file
                let rgd_end = rgd_byte_offset
                    .checked_add(gd_size_bytes)
                    .filter(|&end| end <= actual_size);
                match rgd_end {
                    None => {
                        result.corruptions += 1;
                        result.total_errors += 1;
                        (call_table.debug_print)(b"check: RGD extends beyond file\n\0".as_ptr());
                    }
                    Some(rgd_end_off) => {
                        // Mark RGD grains in bitmap.  RGD metadata shares
                        // host grains with other metadata (header, descriptor,
                        // GD, GT) in small VMDKs, so mark without overlap
                        // checking — same treatment as GT grains.
                        if bmp.can_track {
                            let rgd_first = rgd_byte_offset / grain_size_bytes;
                            let rgd_last = rgd_end_off.saturating_sub(1) / grain_size_bytes;
                            for g in rgd_first..=rgd_last {
                                bmp.set(g);
                            }
                        }

                        // Cross-validate RGD against primary GD.
                        //
                        // GD and RGD entries are sector offsets to separate
                        // grain table copies — they naturally differ.  The
                        // correct check is: both must agree on allocation
                        // state (both zero or both non-zero), and when both
                        // are allocated the grain table *contents* must match.
                        let mut rgd_cached_sector: u64 = u64::MAX;
                        let mut rgd_cache = [0u8; MAX_SECTOR_SIZE];
                        let mut rgd_gt_cached_sector: u64 = u64::MAX;
                        let mut rgd_gt_cache = [0u8; MAX_SECTOR_SIZE];
                        // Reset GD/GT caches for clean re-reads
                        gd_cached_sector = u64::MAX;
                        gt_cached_sector = u64::MAX;

                        for gd_idx_r in 0..num_gd_entries {
                            let primary_off = match (gd_idx_r as u64)
                                .checked_mul(4)
                                .and_then(|v| gd_byte_offset.checked_add(v))
                            {
                                Some(off) => off,
                                None => break,
                            };
                            let rgd_off = match (gd_idx_r as u64)
                                .checked_mul(4)
                                .and_then(|v| rgd_byte_offset.checked_add(v))
                            {
                                Some(off) => off,
                                None => break,
                            };

                            let gd_val = read_image_u32(
                                call_table,
                                base,
                                primary_off,
                                sector_size,
                                input_capacity,
                                &mut gd_cached_sector,
                                gd_cache.as_mut_ptr(),
                                &mut bytes_read,
                            );
                            let rgd_val = read_image_u32(
                                call_table,
                                base,
                                rgd_off,
                                sector_size,
                                input_capacity,
                                &mut rgd_cached_sector,
                                rgd_cache.as_mut_ptr(),
                                &mut bytes_read,
                            );

                            match (gd_val, rgd_val) {
                                (Some(g), Some(r)) => {
                                    // Both zero (unallocated) — agree
                                    if g == 0 && r == 0 {
                                        continue;
                                    }
                                    // Allocation state mismatch
                                    if (g == 0) != (r == 0) {
                                        result.corruptions += 1;
                                        result.total_errors += 1;
                                        (call_table.debug_print)(
                                            b"check: RGD alloc state mismatch\n\0".as_ptr(),
                                        );
                                        continue;
                                    }
                                    // Both allocated — compare GT contents
                                    let gd_gt_off = match (g as u64).checked_mul(512) {
                                        Some(off) if off < actual_size => off,
                                        _ => {
                                            // Primary GT out of bounds (already flagged)
                                            continue;
                                        }
                                    };
                                    let rgd_gt_off = match (r as u64).checked_mul(512) {
                                        Some(off) if off < actual_size => off,
                                        _ => {
                                            result.corruptions += 1;
                                            result.total_errors += 1;
                                            (call_table.debug_print)(
                                                b"check: RGD GT offset out of bounds\n\0".as_ptr(),
                                            );
                                            continue;
                                        }
                                    };

                                    // Mark RGD GT grains in bitmap (no overlap check)
                                    if bmp.can_track {
                                        let rgd_gt_end = rgd_gt_off.saturating_add(gt_size_bytes);
                                        let first = rgd_gt_off / grain_size_bytes;
                                        let last = rgd_gt_end.saturating_sub(1) / grain_size_bytes;
                                        for gg in first..=last {
                                            bmp.set(gg);
                                        }
                                    }

                                    // Compare each GTE in the primary vs redundant GT
                                    for gt_idx_r in 0..hdr.num_gtes_per_gt {
                                        let p_gte_off = match (gt_idx_r as u64)
                                            .checked_mul(4)
                                            .and_then(|v| gd_gt_off.checked_add(v))
                                        {
                                            Some(off) => off,
                                            None => break,
                                        };
                                        let r_gte_off = match (gt_idx_r as u64)
                                            .checked_mul(4)
                                            .and_then(|v| rgd_gt_off.checked_add(v))
                                        {
                                            Some(off) => off,
                                            None => break,
                                        };

                                        let p_gte = read_image_u32(
                                            call_table,
                                            base,
                                            p_gte_off,
                                            sector_size,
                                            input_capacity,
                                            &mut gt_cached_sector,
                                            gt_cache.as_mut_ptr(),
                                            &mut bytes_read,
                                        );
                                        let r_gte = read_image_u32(
                                            call_table,
                                            base,
                                            r_gte_off,
                                            sector_size,
                                            input_capacity,
                                            &mut rgd_gt_cached_sector,
                                            rgd_gt_cache.as_mut_ptr(),
                                            &mut bytes_read,
                                        );

                                        match (p_gte, r_gte) {
                                            (Some(pv), Some(rv)) if pv != rv => {
                                                result.corruptions += 1;
                                                result.total_errors += 1;
                                                (call_table.debug_print)(
                                                    b"check: RGD GT entry mismatch\n\0".as_ptr(),
                                                );
                                            }
                                            (None, _) | (_, None) => {
                                                result.corruptions += 1;
                                                result.total_errors += 1;
                                                (call_table.debug_print)(
                                                    b"check: RGD GT read error\n\0".as_ptr(),
                                                );
                                                break;
                                            }
                                            _ => {}
                                        }
                                    }
                                }
                                _ => {
                                    result.corruptions += 1;
                                    result.total_errors += 1;
                                    (call_table.debug_print)(b"check: RGD read error\n\0".as_ptr());
                                    break;
                                }
                            }
                        }
                        (call_table.verbose_print)(
                            b"check: vmdk RGD validation complete\n\0".as_ptr(),
                        );
                    }
                }
            }
        }
    }

    result.clusters_fragmented = fragmented_entries;
    result.clusters_compressed = compressed_grains;

    // Set image end offset
    if is_stream_optimized {
        result.image_end_offset = actual_size;
    } else {
        result.image_end_offset = max_offset;
    }

    // Set flags
    if result.corruptions > 0 {
        result.flags |= CheckResult::FLAG_HAS_CORRUPTIONS;
    }

    bytes_read
}

/// Check VHDX image integrity.
///
/// Validates:
/// - File identifier signature at offset 0 ("vhdxfile")
/// - Header 1 and Header 2: signature, CRC-32C checksum, active header
///   selection via sequence_number
/// - Dirty log detection (non-zero log_guid in active header)
/// - Region table 1: signature, CRC-32C, entry count, BAT/metadata
///   region presence
/// - Region table 2: cross-validation against region table 1
/// - Metadata: table signature, required items (FileParameters,
///   VirtualDiskSize, LogicalSectorSize, PhysicalSectorSize)
/// - Differencing disk detection (has_parent → refused as
///   unsupported, not as a corruption)
/// - BAT entries: allocated block offsets within file bounds, 1MB
///   alignment, overlap detection via BitmapContext
/// - Allocated block offsets must not name the image's own structure:
///   not file offset zero, and not overlapping any region the region
///   table declares, which is the same pair of tests the chain-walking
///   readers apply before they read a block
/// - Fragmentation tracking (non-sequential block allocation)
unsafe fn check_vhdx(
    result: &mut CheckResult,
    call_table: &CallTable,
    sector_size: usize,
    actual_size: u64,
) -> u64 {
    let mut bytes_read: u64 = 0;
    let input_capacity = (call_table.get_input_capacity)(0);

    // Need at least space for region table 2 + region table size
    if actual_size < vhdx::REGION_TABLE2_OFFSET + 65536 {
        result.corruptions += 1;
        result.total_errors += 1;
        result.flags |= CheckResult::FLAG_HAS_CORRUPTIONS;
        (call_table.debug_print)(b"check: VHDX too small for headers\n\0".as_ptr());
        return bytes_read;
    }

    // --- Validate file identifier (offset 0) ---
    {
        let mut id_buf = [0u8; MAX_SECTOR_SIZE];
        if (call_table.read_input_sector)(0, 0, id_buf.as_mut_ptr(), sector_size) {
            bytes_read += sector_size as u64;
            let sig = u64::from_le_bytes([
                id_buf[0], id_buf[1], id_buf[2], id_buf[3], id_buf[4], id_buf[5], id_buf[6],
                id_buf[7],
            ]);
            if sig != vhdx::FILE_IDENTIFIER_SIGNATURE {
                result.corruptions += 1;
                result.total_errors += 1;
                (call_table.debug_print)(
                    b"check: VHDX file identifier signature missing\n\0".as_ptr(),
                );
            }
        }
    }

    // --- Validate headers ---
    // Read and validate Header 1 (0x10000)
    let header1 = read_vhdx_header(
        call_table,
        vhdx::HEADER1_OFFSET,
        sector_size,
        input_capacity,
        &mut bytes_read,
    );
    // Read and validate Header 2 (0x20000)
    let header2 = read_vhdx_header(
        call_table,
        vhdx::HEADER2_OFFSET,
        sector_size,
        input_capacity,
        &mut bytes_read,
    );

    let header = match (&header1, &header2) {
        (Some(h1), Some(h2)) => {
            if h1.sequence_number >= h2.sequence_number {
                h1
            } else {
                h2
            }
        }
        (Some(h1), None) => {
            // Header 2 is invalid — warn but continue with header 1
            result.corruptions += 1;
            result.total_errors += 1;
            (call_table.debug_print)(b"check: VHDX header 2 invalid\n\0".as_ptr());
            h1
        }
        (None, Some(h2)) => {
            // Header 1 is invalid — warn but continue with header 2
            result.corruptions += 1;
            result.total_errors += 1;
            (call_table.debug_print)(b"check: VHDX header 1 invalid\n\0".as_ptr());
            h2
        }
        (None, None) => {
            result.corruptions += 1;
            result.total_errors += 1;
            result.flags |= CheckResult::FLAG_HAS_CORRUPTIONS;
            (call_table.debug_print)(b"check: both VHDX headers invalid\n\0".as_ptr());
            return bytes_read;
        }
    };

    // Dirty log detection
    if header.log_guid != [0u8; 16] {
        result.flags |= CheckResult::FLAG_DIRTY;
        (call_table.debug_print)(b"check: VHDX has dirty log\n\0".as_ptr());
    }

    // --- Validate region table 1 ---
    // Read the full 64KB region table for CRC-32C validation.
    // We read it in 64KB/sector_size chunks into scratch memory.
    let rt_start_sector = vhdx::REGION_TABLE1_OFFSET / sector_size as u64;
    let rt_sectors = 65536 / sector_size;

    // Use scratch memory for the 64KB region table
    let rt_buf = shared::SCRATCH_MEM_BASE as *mut u8;
    if shared::SCRATCH_MEM_BASE + 65536 > shared::ALLOC_HEAP_BASE {
        // Not enough scratch memory
        result.corruptions += 1;
        result.total_errors += 1;
        result.flags |= CheckResult::FLAG_HAS_CORRUPTIONS;
        (call_table.debug_print)(b"check: not enough scratch for VHDX RT\n\0".as_ptr());
        return bytes_read;
    }

    for i in 0..rt_sectors {
        let sector = rt_start_sector + i as u64;
        if sector >= input_capacity {
            result.corruptions += 1;
            result.total_errors += 1;
            result.flags |= CheckResult::FLAG_HAS_CORRUPTIONS;
            return bytes_read;
        }
        if !(call_table.read_input_sector)(0, sector, rt_buf.add(i * sector_size), sector_size) {
            result.corruptions += 1;
            result.total_errors += 1;
            result.flags |= CheckResult::FLAG_HAS_CORRUPTIONS;
            return bytes_read;
        }
        bytes_read += sector_size as u64;
    }

    let rt_slice = core::slice::from_raw_parts(rt_buf, 65536);
    let (regions, entry_count) = match vhdx::parse_region_table(rt_slice) {
        Some(r) => r,
        None => {
            result.corruptions += 1;
            result.total_errors += 1;
            result.flags |= CheckResult::FLAG_HAS_CORRUPTIONS;
            (call_table.debug_print)(b"check: VHDX region table invalid\n\0".as_ptr());
            return bytes_read;
        }
    };

    // Every entry the region table declares as `(file_offset,
    // length)`, recognised or not, for the test the BAT walk below
    // runs against each allocated block's byte range.
    //
    // `parse_region_table` hands back only the two entries it
    // recognises, and that is not enough: a block landing inside an
    // unrecognised region is as malformed as one inside the BAT or the
    // metadata, and an unrecognised region's bytes are just as much
    // this image's structure. `entry_count.min(8)` is the cap
    // `VhdxState::init` applies to the same scan, so the reader and
    // `check` test a block against the same set of regions rather than
    // two different ones; SPEC(VHDX) allows up to 2047 entries, and
    // what a longer table can keep out of the test is an unrecognised
    // region only -- `parse_region_table` returns `None` when the BAT
    // or metadata entry is not among the first eight.
    //
    // Copied onto the stack here rather than read from `rt_slice`
    // where it is needed: `rt_slice` points at `SCRATCH_MEM_BASE`,
    // which `BitmapContext::init_in_scratch` below overwrites before
    // the BAT walk starts. Eight `(u64, u32)` pairs is 128 bytes of a
    // 4 MiB guest stack, and no scratch at all, which is the budget
    // this operation is tight on.
    let mut declared_regions: [(u64, u32); 8] = [(0, 0); 8];
    let mut declared_region_count: usize = 0;
    for i in 0..entry_count.min(8) as usize {
        let eoff = vhdx::REGION_TABLE_HEADER_SIZE + i * vhdx::REGION_TABLE_ENTRY_SIZE;
        if eoff + vhdx::REGION_TABLE_ENTRY_SIZE > rt_slice.len() {
            break;
        }
        declared_regions[declared_region_count] = (
            shared::le_u64(rt_slice, eoff + 16),
            shared::le_u32(rt_slice, eoff + 24),
        );
        declared_region_count += 1;
    }

    // regions[0] = BAT, regions[1] = Metadata
    let bat_offset = regions[0].file_offset;
    let bat_length = regions[0].length;
    let metadata_offset = regions[1].file_offset;
    // The metadata region's declared Length. It bounds where a
    // metadata item may live, which `parse_metadata` needs in order to
    // refuse a parent locator entry pointing outside the region.
    let metadata_length = regions[1].length;

    // --- Validate region table 2 (cross-check with RT1) ---
    {
        let rt2_start_sector = vhdx::REGION_TABLE2_OFFSET / sector_size as u64;
        let rt2_buf = (shared::SCRATCH_MEM_BASE + 65536) as *mut u8;
        if shared::SCRATCH_MEM_BASE + 131072 <= shared::ALLOC_HEAP_BASE {
            let mut rt2_ok = true;
            for i in 0..rt_sectors {
                let sector = rt2_start_sector + i as u64;
                if sector >= input_capacity {
                    rt2_ok = false;
                    break;
                }
                if !(call_table.read_input_sector)(
                    0,
                    sector,
                    rt2_buf.add(i * sector_size),
                    sector_size,
                ) {
                    rt2_ok = false;
                    break;
                }
                bytes_read += sector_size as u64;
            }
            if rt2_ok {
                let rt2_slice = core::slice::from_raw_parts(rt2_buf, 65536);
                match vhdx::parse_region_table(rt2_slice) {
                    Some((regions2, _)) => {
                        // Cross-check: BAT and metadata regions must match
                        if regions2[0].file_offset != bat_offset
                            || regions2[0].length != bat_length
                            || regions2[1].file_offset != metadata_offset
                        {
                            result.corruptions += 1;
                            result.total_errors += 1;
                            (call_table.debug_print)(
                                b"check: VHDX region tables inconsistent\n\0".as_ptr(),
                            );
                        }
                    }
                    None => {
                        // RT2 invalid but RT1 is valid — report corruption
                        result.corruptions += 1;
                        result.total_errors += 1;
                        (call_table.debug_print)(
                            b"check: VHDX region table 2 invalid\n\0".as_ptr(),
                        );
                    }
                }
            }
        }
    }

    // Validate region offsets are within file
    if bat_offset >= actual_size || metadata_offset >= actual_size {
        result.corruptions += 1;
        result.total_errors += 1;
        result.flags |= CheckResult::FLAG_HAS_CORRUPTIONS;
        (call_table.debug_print)(b"check: VHDX region offset out of bounds\n\0".as_ptr());
        return bytes_read;
    }

    // Validate region offsets are 1MB-aligned
    if bat_offset % vhdx::MB_ALIGN != 0 || metadata_offset % vhdx::MB_ALIGN != 0 {
        result.corruptions += 1;
        result.total_errors += 1;
        (call_table.debug_print)(b"check: VHDX region not 1MB-aligned\n\0".as_ptr());
    }

    // --- Validate metadata ---
    let metadata = match vhdx::parse_metadata(
        call_table,
        0,
        metadata_offset,
        metadata_length,
        sector_size,
        input_capacity,
        &mut bytes_read,
    ) {
        Some(m) => m,
        None => {
            result.corruptions += 1;
            result.total_errors += 1;
            result.flags |= CheckResult::FLAG_HAS_CORRUPTIONS;
            (call_table.debug_print)(b"check: VHDX metadata invalid\n\0".as_ptr());
            return bytes_read;
        }
    };

    // Differencing disk: not corrupt, but refused rather than checked.
    // check validates one image's structure, and a child's BAT
    // describes only the blocks it owns -- a clean verdict here would
    // describe that partial view as though it covered the whole
    // image, which is exactly what check exists to catch rather than
    // produce.
    if metadata.has_parent {
        refuse_differencing(result, call_table, DifferencingRefusal::STATUS_VHDX);
        return bytes_read;
    }

    // Validate sector sizes
    if metadata.logical_sector_size != 512 && metadata.logical_sector_size != 4096 {
        result.corruptions += 1;
        result.total_errors += 1;
        (call_table.debug_print)(b"check: VHDX invalid logical sector size\n\0".as_ptr());
    }

    // --- Validate BAT ---
    let block_size = metadata.block_size;
    let virtual_disk_size = metadata.virtual_disk_size;
    let logical_sector_size = metadata.logical_sector_size;

    // Calculate chunk_ratio
    let chunk_ratio = if block_size > 0 && logical_sector_size > 0 {
        ((1u64 << 23) * logical_sector_size as u64) / block_size as u64
    } else {
        result.corruptions += 1;
        result.total_errors += 1;
        result.flags |= CheckResult::FLAG_HAS_CORRUPTIONS;
        return bytes_read;
    };

    if chunk_ratio == 0 {
        result.corruptions += 1;
        result.total_errors += 1;
        result.flags |= CheckResult::FLAG_HAS_CORRUPTIONS;
        (call_table.debug_print)(b"check: VHDX chunk ratio is zero\n\0".as_ptr());
        return bytes_read;
    }

    // Total BAT entries: the payload entries and the sector bitmap
    // entries interleaved between them, counted by the one rule the
    // readers and writers share. The image has no parent here: a
    // differencing image was refused above.
    let total_payload_blocks = virtual_disk_size.div_ceil(block_size as u64);
    let bat_entries_and_bytes = u32::try_from(chunk_ratio)
        .ok()
        .and_then(|cr| vhdx::bat_entry_count(total_payload_blocks, cr, false))
        .and_then(|entries| entries.checked_mul(8).map(|bytes| (entries, bytes)));
    let (total_bat_entries, needed_bat_bytes) = match bat_entries_and_bytes {
        Some(v) => v,
        None => {
            // A geometry whose count does not fit the arithmetic
            // cannot be backed by any BAT region. Its own message,
            // so that it is not mistaken for a region that is merely
            // shorter than the count it must hold.
            result.corruptions += 1;
            result.total_errors += 1;
            result.flags |= CheckResult::FLAG_HAS_CORRUPTIONS;
            (call_table.debug_print)(b"check: VHDX BAT entry count overflows\n\0".as_ptr());
            return bytes_read;
        }
    };

    // Validate BAT region can hold all entries
    if needed_bat_bytes > bat_length as u64 {
        result.corruptions += 1;
        result.total_errors += 1;
        result.flags |= CheckResult::FLAG_HAS_CORRUPTIONS;
        (call_table.debug_print)(b"check: VHDX BAT region too small\n\0".as_ptr());
        return bytes_read;
    }

    // Set up overlap detection bitmap.
    // Each slot represents one block_size worth of file space in MB units.
    let total_file_mb = actual_size.div_ceil(vhdx::MB_ALIGN);
    let block_mb = (block_size as u64).div_ceil(vhdx::MB_ALIGN);
    let total_block_slots = if block_mb > 0 {
        total_file_mb.div_ceil(block_mb)
    } else {
        0
    };
    let bmp = BitmapContext::init_in_scratch(total_block_slots);

    // Set up cached BAT read
    shared::cached_read!(read_u64_le_cached, u64, le, 8);

    let bat_cache_start = shared::SCRATCH_MEM_BASE + bmp.size;
    let bat_cache_buf = bat_cache_start as *mut u8;
    // Verify we have room for the cache buffer
    if bat_cache_start + MAX_SECTOR_SIZE > shared::ALLOC_HEAP_BASE {
        // Not enough memory for BAT cache; skip BAT validation
        if result.corruptions > 0 {
            result.flags |= CheckResult::FLAG_HAS_CORRUPTIONS;
        }
        return bytes_read;
    }

    let mut bat_cached_sector: u64 = u64::MAX;
    let mut allocated_blocks: u64 = 0;
    let mut payload_block_idx: u64 = 0;
    let mut max_block_offset: u64 = 0;
    let mut last_block_offset: u64 = 0;
    let mut fragmented_blocks: u64 = 0;

    for bat_idx in 0..total_bat_entries {
        // Determine if this is a sector bitmap entry (skip it)
        // SB entries appear at indices: chunk_ratio, 2*chunk_ratio+1,
        // 3*chunk_ratio+2, etc.
        // A payload block's BAT index = payload_block_idx +
        //     (payload_block_idx / chunk_ratio)
        // If bat_idx doesn't match the next expected payload index,
        // it's a SB entry.
        let expected_payload_bat_idx = payload_block_idx + (payload_block_idx / chunk_ratio);
        if bat_idx != expected_payload_bat_idx {
            // This is a sector bitmap entry; skip it
            continue;
        }

        // This is a payload BAT entry
        let bat_byte_offset = bat_offset + bat_idx * 8;

        let bat_entry = match read_u64_le_cached(
            call_table,
            0,
            bat_byte_offset,
            sector_size,
            input_capacity,
            &mut bat_cached_sector,
            bat_cache_buf,
            &mut bytes_read,
        ) {
            Some(v) => v,
            None => {
                result.corruptions += 1;
                result.total_errors += 1;
                (call_table.debug_print)(b"check: VHDX BAT read failed\n\0".as_ptr());
                payload_block_idx += 1;
                continue;
            }
        };

        let state = bat_entry & vhdx::BAT_ENTRY_STATE_MASK;
        let file_offset = bat_entry & vhdx::BAT_ENTRY_OFFSET_MASK;

        match state {
            vhdx::PAYLOAD_BLOCK_NOT_PRESENT
            | vhdx::PAYLOAD_BLOCK_ZERO
            | vhdx::PAYLOAD_BLOCK_UNMAPPED
            | vhdx::PAYLOAD_BLOCK_UNDEFINED => {
                // Unallocated or zero; no host offset to validate
            }
            vhdx::PAYLOAD_BLOCK_FULLY_PRESENT => {
                // Counted before it is validated, so a block the
                // checks below reject is still in the allocation and
                // fragmentation counts. That matches the
                // out-of-bounds arm, which has always counted first,
                // and the consistency is the point: these are
                // informational statistics about what the BAT claims,
                // on an image this function is about to report as
                // corrupt and exit 2 over. Moving the increment below
                // the checks for the two structural grounds only
                // would make the stats disagree with the
                // longest-standing arm about what "allocated" means.
                allocated_blocks += 1;

                // How much of the file this block occupies: a whole
                // block, except that the last payload block ends with
                // the virtual disk, so when the virtual size is not a
                // multiple of the block size it holds only the
                // remainder. qemu allocates a fixed image's partial
                // last block only that far, so requiring the whole
                // block would call qemu's own fixed images truncated
                // (#797).
                //
                // The length is taken from the payload index, which
                // counts virtual-disk blocks. qemu's
                // vhdx_check_bat_entries (block/vhdx.c:884-960 in
                // qemu 7.0.0) means to allow the same thing ("Allow
                // that the last block exists only partially"), but
                // computes the length from the BAT index, which also
                // counts the interleaved sector bitmap slots. The two
                // agree only inside the first chunk; past it the BAT
                // index times the block size exceeds the virtual size,
                // the unsigned subtraction wraps, and qemu requires the
                // whole block. It runs that check on every open, so
                // qemu refuses a fixed `block_state_zero=off` image it
                // has just written whenever the partial block lies past
                // the first chunk (measured on every qemu-img build
                // from 6.0.0 to 10.2.0 at 4608.5M with 1 MiB blocks).
                // Every byte the virtual disk needs is in such a file,
                // so it is not corrupt, and this check accepts it.
                //
                // The loop visits payload indices below
                // ceil(virtual_disk_size / block_size) only, so the
                // block always starts inside the virtual disk and the
                // subtraction cannot underflow. That is a property of
                // the loop bound rather than of the image, so an
                // underflow is still counted as a corruption rather
                // than assumed away.
                let block_len = match payload_block_idx
                    .checked_mul(block_size as u64)
                    .and_then(|start| virtual_disk_size.checked_sub(start))
                {
                    Some(remaining) => remaining.min(block_size as u64),
                    None => {
                        result.corruptions += 1;
                        result.total_errors += 1;
                        (call_table.debug_print)(
                            b"check: VHDX block past the end of the virtual disk\n\0".as_ptr(),
                        );
                        payload_block_idx += 1;
                        continue;
                    }
                };

                // Validate the block is within file bounds. It must
                // start inside the file, and the file must hold all of
                // its length; only the last block can be short, and
                // only by the virtual disk's own arithmetic, so a file
                // cut anywhere inside or before a block still fails
                // here. The start test is implied by the end test
                // while every length is at least one byte, which the
                // loop bound gives, and is stated anyway so that a
                // block at end of file is refused without relying on
                // that.
                let block_end = match file_offset.checked_add(block_len) {
                    Some(end) if file_offset < actual_size && end <= actual_size => end,
                    _ => {
                        result.corruptions += 1;
                        result.total_errors += 1;
                        (call_table.debug_print)(
                            b"check: VHDX block offset out of bounds\n\0".as_ptr(),
                        );
                        payload_block_idx += 1;
                        continue;
                    }
                };

                // A block's own bytes must not be the image's own
                // structure. Two separate statements rather than one,
                // because they catch different things and either can
                // be lost without the other noticing.
                //
                // Offset zero is where the file identifier and the
                // headers live. A BAT entry's offset is always a whole
                // megabyte, so zero is exactly what a zeroed or
                // truncated entry that still reads as present names --
                // and in the layouts qemu-img writes, a 1 MiB block
                // there ends precisely where the first declared region
                // begins, so the two touch without overlapping and the
                // region test below provably cannot catch it.
                //
                // Overlapping a declared region means the block's
                // bytes are the BAT's, the metadata's, or those of a
                // region this build does not recognise. SPEC(VHDX)
                // does not require a region to precede the blocks it
                // coexists with, so this has to be an overlap test
                // against each declared range rather than a low-water
                // mark: a region a writer legally declared after every
                // block would otherwise refuse a well-formed image.
                //
                // Both are counted corruptions rather than a refusal.
                // The chain-walking readers answer such a block by
                // failing the read, which is right for them -- there
                // is nothing to hand back -- but reporting a malformed
                // image is what this operation is for, so it says so
                // and exits 2. Measured before these two existed, on
                // an image whose first payload BAT entry was repointed
                // at the metadata region, at the BAT region, and at
                // offset zero: `convert` failed, `map` and `measure`
                // refused by name, and `check` printed "No errors were
                // found on the image." and exited 0 for all three. A
                // clean verdict on an image no reader will open is the
                // one answer this operation must never give.
                //
                // `continue` rather than falling through, matching the
                // out-of-bounds arm above: once the offset is known to
                // name structure, feeding it to the fragmentation,
                // alignment and overlap-bitmap statistics below only
                // adds noise about an offset the image should not have
                // named at all.
                if file_offset == 0 {
                    result.corruptions += 1;
                    result.total_errors += 1;
                    (call_table.debug_print)(b"check: VHDX block at file offset zero\n\0".as_ptr());
                    payload_block_idx += 1;
                    continue;
                }
                // The overlap test uses the whole block size, not the
                // short length the end-of-file bound uses. A partial
                // last block's data ends with the virtual disk, but
                // its slot is still a whole block: a dynamic grow
                // makes that block whole in place, so a region
                // declared in the slot's unused tail would then have
                // virtual-disk data written over it.
                if declared_regions[..declared_region_count].iter().any(
                    |&(region_offset, region_length)| {
                        vhdx::ranges_overlap(
                            file_offset,
                            block_size as u64,
                            region_offset,
                            region_length,
                        )
                    },
                ) {
                    result.corruptions += 1;
                    result.total_errors += 1;
                    (call_table.debug_print)(
                        b"check: VHDX block inside a declared region\n\0".as_ptr(),
                    );
                    payload_block_idx += 1;
                    continue;
                }

                // Track max offset
                if block_end > max_block_offset {
                    max_block_offset = block_end;
                }

                // Fragmentation tracking
                if last_block_offset != 0 {
                    let expected = last_block_offset + block_size as u64;
                    if file_offset != expected {
                        fragmented_blocks += 1;
                    }
                }
                last_block_offset = file_offset;

                // Validate 1MB alignment
                if file_offset % vhdx::MB_ALIGN != 0 {
                    result.corruptions += 1;
                    result.total_errors += 1;
                    (call_table.debug_print)(b"check: VHDX block not 1MB-aligned\n\0".as_ptr());
                }

                // Overlap detection
                if bmp.can_track && block_mb > 0 {
                    let slot = file_offset / (block_mb * vhdx::MB_ALIGN);
                    match bmp.set(slot) {
                        BitmapSetResult::AlreadySet => {
                            result.corruptions += 1;
                            result.total_errors += 1;
                            (call_table.debug_print)(
                                b"check: VHDX overlapping blocks\n\0".as_ptr(),
                            );
                        }
                        BitmapSetResult::NewBit => {}
                        BitmapSetResult::BeyondCapacity => {}
                    }
                }
            }
            vhdx::PAYLOAD_BLOCK_PARTIALLY_PRESENT => {
                // Only valid for differencing disks, which we rejected
                result.corruptions += 1;
                result.total_errors += 1;
                (call_table.debug_print)(b"check: VHDX partially present in non-diff\n\0".as_ptr());
            }
            _ => {
                // Unknown BAT entry state
                result.corruptions += 1;
                result.total_errors += 1;
                (call_table.debug_print)(b"check: VHDX unknown BAT entry state\n\0".as_ptr());
            }
        }

        payload_block_idx += 1;
    }

    result.clusters_allocated = allocated_blocks;
    result.clusters_checked = total_payload_blocks;

    result.clusters_fragmented = fragmented_blocks;

    // Set image_end_offset (VHDX data is MB-aligned, use max block or file size)
    if max_block_offset > 0 {
        result.image_end_offset = max_block_offset;
    }

    if result.corruptions > 0 {
        result.flags |= CheckResult::FLAG_HAS_CORRUPTIONS;
    }

    bytes_read
}

/// Read and validate a VHDX header at the given byte offset.
///
/// Returns `Some(VhdxHeader)` if valid (signature + CRC-32C match),
/// `None` otherwise. Reads the full 4KB header.
unsafe fn read_vhdx_header(
    call_table: &CallTable,
    header_offset: u64,
    sector_size: usize,
    input_capacity: u64,
    bytes_read: &mut u64,
) -> Option<vhdx::VhdxHeader> {
    // The header is 4KB. Read enough sectors to cover it.
    let start_sector = header_offset / sector_size as u64;
    let sectors_needed = vhdx::HEADER_SIZE.div_ceil(sector_size);

    // Use a stack buffer — 4KB is enough for the header
    let mut header_buf = [0u8; vhdx::HEADER_SIZE];

    for i in 0..sectors_needed {
        let sector = start_sector + i as u64;
        if sector >= input_capacity {
            return None;
        }
        // Read into the appropriate offset in header_buf
        let buf_offset = i * sector_size;
        let remaining = vhdx::HEADER_SIZE - buf_offset;
        let copy_len = if remaining < sector_size {
            remaining
        } else {
            sector_size
        };
        // We need a sector-aligned temporary buffer for the read
        let mut tmp = [0u8; MAX_SECTOR_SIZE];
        if !(call_table.read_input_sector)(0, sector, tmp.as_mut_ptr(), sector_size) {
            return None;
        }
        *bytes_read += sector_size as u64;
        header_buf[buf_offset..buf_offset + copy_len].copy_from_slice(&tmp[..copy_len]);
    }

    vhdx::VhdxHeader::parse(&header_buf)
}

/// Check VHD image integrity.
///
/// Validates:
/// - Footer cookie and checksum (from first or last sector)
/// - Disk type validity (2=fixed, 3=dynamic, 4=differencing)
/// - Format version (must be 1.0)
/// - Features (FEATURES_RESERVED bit must be set)
/// - For fixed VHDs:
///   - data_offset must be 0xFFFFFFFFFFFFFFFF
///   - File size must accommodate virtual size + footer
/// - For dynamic VHDs:
///   - Dynamic header cookie, checksum, and version
///   - BAT offset within file bounds
///   - BAT entries: allocated block offsets within file bounds
///   - Overlap detection (no two BAT entries reference same block)
///   - Fragmentation tracking (non-sequential block allocation)
///   - Footer copy consistency (start vs end of file)
unsafe fn check_vhd(
    header: &[u8],
    result: &mut CheckResult,
    call_table: &CallTable,
    sector_size: usize,
    actual_size: u64,
    file_length: u64,
) -> u64 {
    let mut bytes_read: u64 = 0;
    let input_capacity = (call_table.get_input_capacity)(0);

    // Try parsing footer from first sector (dynamic VHDs)
    let start_footer = vhd::VhdFooter::parse(header);

    // SAFETY: the else branch below always returns early, so `footer_buf`
    // is only used after this block when it equals `header` (the caller-owned
    // slice).  If a future change removes the early returns, `footer_buf`
    // would dangle — keep the else branch self-contained.
    let (footer, footer_buf) = if let Some(f) = start_footer {
        // Footer found at start — dynamic or differencing VHD
        (f, header)
    } else {
        // Try the file's last 512 bytes (fixed VHDs). Detection found the
        // footer there; this re-reads it because detection does not pass
        // the buffer on. It is not the start of the device's last sector
        // unless the file ends 512 bytes into it, so it is located from
        // the file's own length and shifted to the front of the buffer
        // (issue #1162).
        let Some((footer_sector, offset_in_sector)) =
            vhd_footer_location(file_length, input_capacity, sector_size)
        else {
            (call_table.debug_print)(b"check: no VHD footer in last 512 bytes\n\0".as_ptr());
            result.corruptions += 1;
            result.total_errors += 1;
            result.flags |= CheckResult::FLAG_HAS_CORRUPTIONS;
            return bytes_read;
        };
        // Use a static buffer on the stack
        let mut last_buf = [0u8; MAX_SECTOR_SIZE];
        if !(call_table.read_input_sector)(0, footer_sector, last_buf.as_mut_ptr(), sector_size) {
            result.corruptions += 1;
            result.total_errors += 1;
            result.flags |= CheckResult::FLAG_HAS_CORRUPTIONS;
            return bytes_read;
        }
        bytes_read += sector_size as u64;
        if offset_in_sector > 0 {
            last_buf.copy_within(offset_in_sector..offset_in_sector + VHD_FOOTER_SIZE, 0);
        }

        match vhd::VhdFooter::parse(&last_buf) {
            Some(f) => {
                // Validate checksum of footer at end
                let expected = vhd::compute_checksum(
                    &last_buf[..vhd::FOOTER_SIZE],
                    vhd::FOOTER_CHECKSUM_OFFSET,
                );
                if f.checksum != expected {
                    result.corruptions += 1;
                    result.total_errors += 1;
                }
                // Validate disk type
                if f.disk_type < 2 || f.disk_type > 4 {
                    result.corruptions += 1;
                    result.total_errors += 1;
                }
                // Validate version
                if f.format_version != vhd::VHD_VERSION_1_0 {
                    result.corruptions += 1;
                    result.total_errors += 1;
                    (call_table.debug_print)(b"check: VHD invalid format version\n\0".as_ptr());
                }
                // Validate features (reserved bit must be set)
                if f.features & vhd::FEATURES_RESERVED == 0 {
                    result.corruptions += 1;
                    result.total_errors += 1;
                    (call_table.debug_print)(
                        b"check: VHD features missing reserved bit\n\0".as_ptr(),
                    );
                }
                // Fixed VHD: data_offset should be 0xFFFFFFFFFFFFFFFF
                if f.disk_type == vhd::DISK_TYPE_FIXED && f.data_offset != 0xFFFF_FFFF_FFFF_FFFF {
                    result.corruptions += 1;
                    result.total_errors += 1;
                    (call_table.debug_print)(
                        b"check: fixed VHD has non-empty data_offset\n\0".as_ptr(),
                    );
                }
                // Fixed VHD: the payload and its footer must both be in
                // the file. Against the file's own length, not the device's
                // capacity, which is rounded up to a whole input sector and
                // so hides a truncation of up to a sector less one byte.
                if f.disk_type == vhd::DISK_TYPE_FIXED {
                    let min_expected = f.current_size.saturating_add(vhd::FOOTER_SIZE as u64);
                    if file_length < min_expected {
                        result.corruptions += 1;
                        result.total_errors += 1;
                        (call_table.debug_print)(b"check: fixed VHD truncated\n\0".as_ptr());
                    }
                    // Fixed VHDs: all sectors are "allocated"
                    let total_sectors = f.current_size / 512;
                    result.clusters_checked = total_sectors;
                    result.clusters_allocated = total_sectors;
                    // Where the image ends, which is the end of its file and
                    // not of the padding after it.
                    result.image_end_offset = file_length;
                }
                if result.corruptions > 0 {
                    result.flags |= CheckResult::FLAG_HAS_CORRUPTIONS;
                }
                return bytes_read;
            }
            None => {
                result.corruptions += 1;
                result.total_errors += 1;
                result.flags |= CheckResult::FLAG_HAS_CORRUPTIONS;
                return bytes_read;
            }
        }
    };

    // Differencing disk: not corrupt, but refused rather than checked.
    // Its BAT describes only the blocks the child owns, so walking it
    // and reporting "no errors" -- which is what happened before --
    // presents that partial view as though it were the whole image:
    // check validates one image's structure, and a child's own
    // structure is almost always intact while the image as a whole is
    // unusable without a parent this operation does not open. Refuse
    // before the walk, matching the VHDX arm.
    //
    // This sits ahead of every validation below, not after them, because
    // the host suppresses `print_check_result` once a refusal is
    // captured: findings computed past this point would be counted and
    // then thrown away, and the user would be told neither that the
    // image was refused *nor* that it is malformed. Refusal takes
    // precedence, so nothing is computed that cannot be reported.
    // `disk_type == 4` is inside the valid range the check below tests,
    // so no validity check is skipped by ordering it first.
    if footer.disk_type == vhd::DISK_TYPE_DIFFERENCING {
        refuse_differencing(result, call_table, DifferencingRefusal::STATUS_VHD);
        return bytes_read;
    }

    // Validate footer checksum
    let expected_cksum =
        vhd::compute_checksum(&footer_buf[..vhd::FOOTER_SIZE], vhd::FOOTER_CHECKSUM_OFFSET);
    if footer.checksum != expected_cksum {
        result.corruptions += 1;
        result.total_errors += 1;
        (call_table.debug_print)(b"check: VHD footer checksum mismatch\n\0".as_ptr());
    }

    // Validate disk type
    if footer.disk_type < 2 || footer.disk_type > 4 {
        result.corruptions += 1;
        result.total_errors += 1;
        (call_table.debug_print)(b"check: invalid VHD disk type\n\0".as_ptr());
    }

    // Validate format version
    if footer.format_version != vhd::VHD_VERSION_1_0 {
        result.corruptions += 1;
        result.total_errors += 1;
        (call_table.debug_print)(b"check: VHD invalid format version\n\0".as_ptr());
    }

    // Validate features (reserved bit must be set)
    if footer.features & vhd::FEATURES_RESERVED == 0 {
        result.corruptions += 1;
        result.total_errors += 1;
        (call_table.debug_print)(b"check: VHD features missing reserved bit\n\0".as_ptr());
    }

    // For fixed VHDs with footer at start, nothing more to check
    if footer.disk_type == vhd::DISK_TYPE_FIXED {
        if result.corruptions > 0 {
            result.flags |= CheckResult::FLAG_HAS_CORRUPTIONS;
        }
        return bytes_read;
    }

    // Dynamic or differencing VHD: read and validate dynamic header
    let dyn_byte_offset = footer.data_offset;
    if dyn_byte_offset >= actual_size {
        result.corruptions += 1;
        result.total_errors += 1;
        result.flags |= CheckResult::FLAG_HAS_CORRUPTIONS;
        (call_table.debug_print)(b"check: VHD dynamic header offset out of bounds\n\0".as_ptr());
        return bytes_read;
    }

    let dyn_sector = dyn_byte_offset / sector_size as u64;
    let dyn_off_in_sector = (dyn_byte_offset % sector_size as u64) as usize;

    let mut dyn_buf = [0u8; MAX_SECTOR_SIZE];
    if !(call_table.read_input_sector)(0, dyn_sector, dyn_buf.as_mut_ptr(), sector_size) {
        result.corruptions += 1;
        result.total_errors += 1;
        result.flags |= CheckResult::FLAG_HAS_CORRUPTIONS;
        return bytes_read;
    }
    bytes_read += sector_size as u64;

    // Read second sector if dynamic header spans across sector boundary
    let dyn_available = sector_size - dyn_off_in_sector;
    let mut dyn_header_bytes = [0u8; vhd::DYNAMIC_HEADER_SIZE];
    if dyn_available >= vhd::DYNAMIC_HEADER_SIZE {
        dyn_header_bytes.copy_from_slice(
            &dyn_buf[dyn_off_in_sector..dyn_off_in_sector + vhd::DYNAMIC_HEADER_SIZE],
        );
    } else {
        dyn_header_bytes[..dyn_available].copy_from_slice(&dyn_buf[dyn_off_in_sector..sector_size]);
        let next_sector = dyn_sector + 1;
        if next_sector >= input_capacity {
            result.corruptions += 1;
            result.total_errors += 1;
            result.flags |= CheckResult::FLAG_HAS_CORRUPTIONS;
            return bytes_read;
        }
        if !(call_table.read_input_sector)(0, next_sector, dyn_buf.as_mut_ptr(), sector_size) {
            result.corruptions += 1;
            result.total_errors += 1;
            result.flags |= CheckResult::FLAG_HAS_CORRUPTIONS;
            return bytes_read;
        }
        bytes_read += sector_size as u64;
        let remaining = vhd::DYNAMIC_HEADER_SIZE - dyn_available;
        dyn_header_bytes[dyn_available..vhd::DYNAMIC_HEADER_SIZE]
            .copy_from_slice(&dyn_buf[..remaining]);
    }

    let dyn_header = match vhd::VhdDynamicHeader::parse(&dyn_header_bytes) {
        Some(h) => h,
        None => {
            result.corruptions += 1;
            result.total_errors += 1;
            result.flags |= CheckResult::FLAG_HAS_CORRUPTIONS;
            (call_table.debug_print)(b"check: invalid VHD dynamic header\n\0".as_ptr());
            return bytes_read;
        }
    };

    // Validate dynamic header checksum
    let dyn_expected = vhd::compute_checksum(&dyn_header_bytes, vhd::DYN_CHECKSUM_OFFSET);
    if dyn_header.checksum != dyn_expected {
        result.corruptions += 1;
        result.total_errors += 1;
        (call_table.debug_print)(b"check: VHD dynamic header checksum mismatch\n\0".as_ptr());
    }

    // Validate dynamic header version
    if dyn_header.header_version != vhd::VHD_VERSION_1_0 {
        result.corruptions += 1;
        result.total_errors += 1;
        (call_table.debug_print)(b"check: VHD dynamic header version invalid\n\0".as_ptr());
    }

    // Validate BAT offset
    let bat_offset = dyn_header.table_offset;
    let bat_size_bytes = dyn_header.max_table_entries as u64 * 4;
    if bat_offset >= actual_size || bat_offset + bat_size_bytes > actual_size {
        result.corruptions += 1;
        result.total_errors += 1;
        result.flags |= CheckResult::FLAG_HAS_CORRUPTIONS;
        (call_table.debug_print)(b"check: VHD BAT offset out of bounds\n\0".as_ptr());
        return bytes_read;
    }

    // Validate block size
    if dyn_header.block_size == 0 || (dyn_header.block_size & (dyn_header.block_size - 1)) != 0 {
        result.corruptions += 1;
        result.total_errors += 1;
        result.flags |= CheckResult::FLAG_HAS_CORRUPTIONS;
        (call_table.debug_print)(b"check: VHD block size invalid\n\0".as_ptr());
        return bytes_read;
    }

    // Sector bitmap size per block
    let sectors_per_block = dyn_header.block_size / 512;
    let bitmap_bytes = ((sectors_per_block + 7) / 8 + 511) & !511;
    let block_total_bytes = bitmap_bytes as u64 + dyn_header.block_size as u64;

    // Set up overlap detection bitmap
    // Each slot represents one "block unit" (bitmap + data) worth of 512-byte sectors
    let total_file_sectors = (actual_size + 511) / 512;
    let block_total_sectors = (block_total_bytes + 511) / 512;
    // Track in units of block_total_sectors to detect overlapping blocks
    let total_block_slots = if block_total_sectors > 0 {
        (total_file_sectors + block_total_sectors - 1) / block_total_sectors
    } else {
        0
    };
    let bmp = BitmapContext::init_in_scratch(total_block_slots);

    // Use cached read for BAT entries
    shared::cached_read!(read_u32_be_cached, u32, be, 4);

    let mut bat_cached_sector: u64 = u64::MAX;
    let bat_cache_buf = (shared::SCRATCH_MEM_BASE + bmp.size) as *mut u8;
    // Ensure cache buffer doesn't exceed scratch
    if shared::SCRATCH_MEM_BASE + bmp.size + MAX_SECTOR_SIZE > shared::SCRATCH_MEM_END {
        // Not enough memory for BAT cache; skip BAT validation
        if result.corruptions > 0 {
            result.flags |= CheckResult::FLAG_HAS_CORRUPTIONS;
        }
        return bytes_read;
    }

    let mut allocated_blocks: u64 = 0;
    let mut max_block_offset: u64 = 0;
    let mut last_block_offset: u64 = 0;
    let mut fragmented_blocks: u64 = 0;

    for entry_idx in 0..dyn_header.max_table_entries {
        let bat_byte_offset = bat_offset + entry_idx as u64 * 4;

        let bat_entry = match read_u32_be_cached(
            call_table,
            0,
            bat_byte_offset,
            sector_size,
            input_capacity,
            &mut bat_cached_sector,
            bat_cache_buf,
            &mut bytes_read,
        ) {
            Some(v) => v,
            None => {
                result.corruptions += 1;
                result.total_errors += 1;
                (call_table.debug_print)(b"check: VHD BAT read failed\n\0".as_ptr());
                continue;
            }
        };

        if bat_entry == vhd::BAT_UNALLOCATED {
            continue;
        }

        allocated_blocks += 1;

        // Validate block offset is within file
        let block_host_offset = bat_entry as u64 * 512;
        let block_end = block_host_offset + block_total_bytes;
        if block_end > actual_size {
            result.corruptions += 1;
            result.total_errors += 1;
            (call_table.debug_print)(b"check: VHD block offset out of bounds\n\0".as_ptr());
            continue;
        }

        // Track max offset for image_end_offset
        if block_end > max_block_offset {
            max_block_offset = block_end;
        }

        // Fragmentation tracking
        if last_block_offset != 0 {
            let expected = last_block_offset + block_total_bytes;
            if block_host_offset != expected {
                fragmented_blocks += 1;
            }
        }
        last_block_offset = block_host_offset;

        // Overlap detection
        if bmp.can_track && block_total_sectors > 0 {
            let slot = block_host_offset / (block_total_sectors * 512);
            match bmp.set(slot) {
                BitmapSetResult::AlreadySet => {
                    result.corruptions += 1;
                    result.total_errors += 1;
                    (call_table.debug_print)(b"check: VHD overlapping blocks\n\0".as_ptr());
                }
                BitmapSetResult::NewBit => {}
                BitmapSetResult::BeyondCapacity => {}
            }
        }
    }

    result.clusters_allocated = allocated_blocks;
    result.clusters_checked = dyn_header.max_table_entries as u64;

    result.clusters_fragmented = fragmented_blocks;

    // Set image end offset
    if max_block_offset > 0 {
        // Include the footer at end of file
        result.image_end_offset = actual_size;
    }

    // Verify footer copy at end of file matches footer at start
    if input_capacity > 0 {
        let last_sector = input_capacity - 1;
        let mut end_footer_buf = [0u8; MAX_SECTOR_SIZE];
        if (call_table.read_input_sector)(0, last_sector, end_footer_buf.as_mut_ptr(), sector_size)
        {
            bytes_read += sector_size as u64;
            if let Some(end_footer) = vhd::VhdFooter::parse(&end_footer_buf) {
                // Compare key fields
                if end_footer.current_size != footer.current_size
                    || end_footer.disk_type != footer.disk_type
                    || end_footer.data_offset != footer.data_offset
                {
                    result.corruptions += 1;
                    result.total_errors += 1;
                    (call_table.debug_print)(
                        b"check: VHD footer mismatch (start vs end)\n\0".as_ptr(),
                    );
                }
            }
            // If end footer doesn't parse, that's OK for fixed VHDs
            // but we've already handled fixed above
        }
    }

    if result.corruptions > 0 {
        result.flags |= CheckResult::FLAG_HAS_CORRUPTIONS;
    }

    bytes_read
}

/// Check QCOW2 image integrity
///
/// Validates:
/// - Header magic, version, and cluster_bits range
/// - L1 table entries (offset bounds and cluster alignment)
/// - L2 table entries (full validation, all sectors)
/// - Overlap detection (duplicate host cluster references)
/// - Refcount validation (referenced clusters have refcount > 0)
/// - Leak detection (refcount > 0 but no reference)
/// - Dirty/corrupt incompatible feature flags (v3 only)
#[allow(clippy::too_many_arguments)]
unsafe fn check_qcow2(
    header: &[u8],
    result: &mut CheckResult,
    call_table: &CallTable,
    sector_size: usize,
    actual_size: u64,
    data_file_size: u64,
    repair: bool,
    repair_all: bool,
) -> u64 {
    let mut bytes_read: u64 = 0;

    // Parse header using shared crate
    let hdr = match qcow2::QcowHeader::parse(header) {
        Some(h) => h,
        None => {
            result.corruptions += 1;
            result.total_errors += 1;
            result.flags |= CheckResult::FLAG_HAS_CORRUPTIONS;
            (call_table.debug_print)(b"check: invalid qcow2 header\n\0".as_ptr());
            return bytes_read;
        }
    };

    let version = hdr.version;
    let cluster_size = hdr.cluster_size;
    let cluster_bits = hdr.cluster_bits;
    let l1_size = hdr.l1_size;
    let l1_table_offset = hdr.l1_table_offset;
    let refcount_table_offset = hdr.refcount_table_offset;
    let refcount_table_clusters = hdr.refcount_table_clusters;

    // Additional v3 refcount_order validation
    // (QcowHeader::parse() falls back to 16 for invalid order,
    // but check should flag it as corruption)
    let refcount_bits = if version >= 3 {
        let refcount_order = u32::from_be_bytes([
            header[qcow2::REFCOUNT_ORDER_OFFSET],
            header[qcow2::REFCOUNT_ORDER_OFFSET + 1],
            header[qcow2::REFCOUNT_ORDER_OFFSET + 2],
            header[qcow2::REFCOUNT_ORDER_OFFSET + 3],
        ]);
        if refcount_order > 6 {
            result.corruptions += 1;
            result.total_errors += 1;
            result.flags |= CheckResult::FLAG_HAS_CORRUPTIONS;
            (call_table.debug_print)(b"check: invalid refcount_order\n\0".as_ptr());
            return bytes_read;
        }
        1u32 << refcount_order
    } else {
        16
    };

    // Validate l1_size
    const MAX_L1_ENTRIES: u32 = 16 * 1024 * 1024;
    let l1_table_size_bytes = (l1_size as u64).saturating_mul(8);
    if l1_size > MAX_L1_ENTRIES || l1_table_size_bytes > actual_size {
        result.corruptions += 1;
        result.total_errors += 1;
        result.flags |= CheckResult::FLAG_HAS_CORRUPTIONS;
        (call_table.debug_print)(b"check: l1_size exceeds bounds\n\0".as_ptr());
        return bytes_read;
    }

    // Report encryption status (applies to both v2 and v3)
    if hdr.crypt_method == 1 {
        (call_table.verbose_print)(b"check: image uses AES encryption\n\0".as_ptr());
    } else if hdr.crypt_method == 2 {
        (call_table.verbose_print)(b"check: image uses LUKS encryption\n\0".as_ptr());
    }

    if hdr.backing_file_offset != 0 && hdr.backing_file_size > 0 {
        result.flags |= CheckResult::FLAG_HAS_BACKING;
    }

    // Report snapshot count
    if hdr.nb_snapshots > 0 {
        (call_table.verbose_print)(b"check: image has snapshots\n\0".as_ptr());
    }

    // Tracks whether the L2 walk below sees any compressed cluster.
    // Standard (zlib) compression sets NO incompatible-feature bit
    // (INCOMPAT_COMPRESSION marks only zstd), so the only reliable
    // signal is an OFLAG_COMPRESSED L2 entry. The all-tier repair must
    // refuse compressed images: packed compressed clusters legitimately
    // share a host cluster (refcount > 1, breaking the bmp-as-count
    // identity), and COPIED must never be set on a compressed entry.
    let mut uses_compression = false;

    // Check incompatible features (v3 only)
    if version >= 3 {
        if hdr.dirty {
            result.flags |= CheckResult::FLAG_DIRTY;
            (call_table.debug_print)(b"check: image is dirty\n\0".as_ptr());
        }
        // The bit records that an earlier writer saw corruption, not that
        // this walk found any: qemu-img check opens such an image and
        // reports only what its walk finds, so the bit is reported as a
        // flag and is not counted as an error.
        if hdr.corrupt {
            result.flags |= CheckResult::FLAG_CORRUPT_BIT;
            (call_table.debug_print)(b"check: corrupt bit set\n\0".as_ptr());
        }

        // Reject images with unsupported incompatible features.
        // Per the QCOW2 spec, unknown incompatible bits MUST cause
        // the reader to refuse to open the image.
        //
        // Check uses a wider mask than data-processing operations
        // because structural validation (L1/L2 tables, refcounts)
        // works regardless of compression type. INCOMPAT_COMPRESSION
        // only affects how cluster data is compressed, not the table
        // structure that check validates.
        let check_supported = qcow2::SUPPORTED_INCOMPAT_FEATURES
            | qcow2::INCOMPAT_COMPRESSION
            | qcow2::INCOMPAT_EXTENDED_L2
            | qcow2::INCOMPAT_EXTERNAL_DATA;
        let unsupported = hdr.incompatible_features & !check_supported;
        if unsupported != 0 {
            result.corruptions += 1;
            result.total_errors += 1;
            result.flags |= CheckResult::FLAG_HAS_CORRUPTIONS;
            (call_table.debug_print)(b"check: unsupported incompatible features\n\0".as_ptr());
            return bytes_read;
        }
    }

    // Determine if this image uses an external data file.
    // When true, standard (uncompressed) L2 cluster offsets point into
    // the external data file, not this metadata file. We must skip
    // bounds/overlap/refcount checks for those clusters against the
    // metadata file size. L2 tables remain in the metadata file and
    // are validated normally; a data-file image has no compressed
    // clusters, so a compressed entry is reported as a corruption.
    let has_external_data = hdr.has_external_data;

    if has_external_data {
        (call_table.verbose_print)(b"check: external data file detected\n\0".as_ptr());
    }

    // Validate L1 table offset
    if l1_table_offset == 0 || l1_table_offset >= actual_size {
        result.corruptions += 1;
        result.total_errors += 1;
        result.flags |= CheckResult::FLAG_HAS_CORRUPTIONS;
        (call_table.debug_print)(b"check: invalid L1 offset\n\0".as_ptr());
        return bytes_read;
    }

    // Validate refcount table offset
    if refcount_table_offset == 0 || refcount_table_offset >= actual_size {
        result.corruptions += 1;
        result.total_errors += 1;
        result.flags |= CheckResult::FLAG_HAS_CORRUPTIONS;
        (call_table.debug_print)(b"check: invalid refcount table offset\n\0".as_ptr());
        return bytes_read;
    }

    // Calculate L2 entries per cluster
    // Extended L2 entries are 16 bytes (8-byte standard entry + 8-byte
    // subcluster bitmap), so there are half as many entries per cluster.
    let l2_entry_size: u64 = if hdr.extended_l2 { 16 } else { 8 };
    let l2_entries_per_cluster = cluster_size / l2_entry_size;

    // qemu's total is the virtual size in clusters, whatever the walk
    // reaches: an unallocated L2 table's clusters count, and the padding
    // entries past the end of the last table do not.
    result.clusters_checked = hdr.virtual_size.div_ceil(cluster_size);
    result.clusters_allocated = 0;
    result.clusters_fragmented = 0;
    result.clusters_compressed = 0;
    // The host offset of the previous data cluster in the current L2
    // table, for counting fragmented clusters.
    let mut last_data_offset: Option<u64> = None;

    // Track image end offset (highest offset used)
    let mut max_offset: u64 = match l1_table_offset.checked_add((l1_size as u64).saturating_mul(8))
    {
        Some(v) => v,
        None => {
            result.corruptions += 1;
            result.total_errors += 1;
            result.flags |= CheckResult::FLAG_HAS_CORRUPTIONS;
            (call_table.debug_print)(b"check: L1 table end overflow\n\0".as_ptr());
            return bytes_read;
        }
    };

    // Update max_offset with refcount table
    let refcount_table_size = (refcount_table_clusters as u64).saturating_mul(cluster_size);
    if let Some(rte) = refcount_table_offset.checked_add(refcount_table_size) {
        if rte > max_offset {
            max_offset = rte;
        }
    } else {
        result.corruptions += 1;
        result.total_errors += 1;
        result.flags |= CheckResult::FLAG_HAS_CORRUPTIONS;
        (call_table.debug_print)(b"check: refcount table end overflow\n\0".as_ptr());
        return bytes_read;
    }

    // ---- Initialize overlap-detection bitmap ----
    let total_host_clusters = (actual_size + cluster_size - 1) / cluster_size;
    let bmp = BitmapContext::init_in_scratch(total_host_clusters);

    (call_table.verbose_print)(b"check: bitmap initialized\n\0".as_ptr());

    // ---- Mark metadata clusters in bitmap ----
    // Header cluster (cluster 0)
    if bmp.can_track {
        bmp.set(0);
    }
    // L1 table clusters
    if bmp.can_track {
        let l1_start_cluster = l1_table_offset / cluster_size;
        let l1_clusters = (l1_table_size_bytes + cluster_size - 1) / cluster_size;
        for c in 0..l1_clusters {
            bmp.set(l1_start_cluster + c);
        }
    }
    // Refcount table clusters
    if bmp.can_track {
        let rt_start_cluster = refcount_table_offset / cluster_size;
        for c in 0..(refcount_table_clusters as u64) {
            bmp.set(rt_start_cluster + c);
        }
    }

    // ---- Refcount cache buffers ----
    let mut reftable_cached_sector: u64 = u64::MAX;
    let mut reftable_cached_buffer = [0u8; MAX_SECTOR_SIZE];
    let mut refblock_cached_sector: u64 = u64::MAX;
    let mut refblock_cached_buffer = [0u8; MAX_SECTOR_SIZE];

    // Buffer for L1 table entries
    let mut table_buffer = [0u8; MAX_SECTOR_SIZE];

    // Iterate through L1 table
    let mut l1_offset = l1_table_offset;
    let mut remaining_l1_entries = l1_size;
    let input_capacity = actual_size / sector_size as u64;

    while remaining_l1_entries > 0 {
        let l1_sector = l1_offset / sector_size as u64;
        let offset_in_sector = (l1_offset % sector_size as u64) as usize;

        if l1_sector >= input_capacity {
            result.corruptions += 1;
            result.total_errors += 1;
            result.flags |= CheckResult::FLAG_HAS_CORRUPTIONS;
            (call_table.debug_print)(b"check: L1 sector out of bounds\n\0".as_ptr());
            break;
        }

        if !(call_table.read_input_sector)(0, l1_sector, table_buffer.as_mut_ptr(), sector_size) {
            result.corruptions += 1;
            result.total_errors += 1;
            (call_table.debug_print)(b"check: L1 read error\n\0".as_ptr());
            break;
        }
        bytes_read += sector_size as u64;

        let entries_in_sector = core::cmp::min(
            remaining_l1_entries,
            ((sector_size - offset_in_sector) / 8) as u32,
        );

        for i in 0..entries_in_sector {
            let eo = offset_in_sector + (i as usize * 8);
            let l1_entry = u64::from_be_bytes([
                table_buffer[eo],
                table_buffer[eo + 1],
                table_buffer[eo + 2],
                table_buffer[eo + 3],
                table_buffer[eo + 4],
                table_buffer[eo + 5],
                table_buffer[eo + 6],
                table_buffer[eo + 7],
            ]);

            if l1_entry == 0 {
                continue;
            }

            let l2_offset = l1_entry & qcow2::L1_OFFSET_MASK;

            if l2_offset == 0 {
                result.corruptions += 1;
                result.total_errors += 1;
                continue;
            }

            if l2_offset >= actual_size {
                result.corruptions += 1;
                result.total_errors += 1;
                (call_table.debug_print)(b"check: L2 offset out of bounds\n\0".as_ptr());
                continue;
            }

            if l2_offset % cluster_size != 0 {
                result.corruptions += 1;
                result.total_errors += 1;
                continue;
            }

            // An L2 table is metadata, so it is not an allocated cluster:
            // qemu's figure counts only guest clusters with a host cluster
            // behind them.

            // Overlap check for L2 table cluster
            if bmp.can_track {
                let l2_cidx = l2_offset / cluster_size;
                if matches!(bmp.set(l2_cidx), BitmapSetResult::AlreadySet) {
                    result.corruptions += 1;
                    result.total_errors += 1;
                    (call_table.debug_print)(b"check: L2 table cluster overlap\n\0".as_ptr());
                }
            }

            // Refcount check for L2 table cluster
            if let Some(rc) = qcow2::lookup_refcount(
                call_table,
                0,
                refcount_table_offset,
                refcount_bits,
                cluster_size,
                sector_size,
                input_capacity,
                l2_offset,
                &mut reftable_cached_sector,
                reftable_cached_buffer.as_mut_ptr(),
                &mut refblock_cached_sector,
                refblock_cached_buffer.as_mut_ptr(),
                &mut bytes_read,
            ) {
                if rc == 0 {
                    result.refcount_errors += 1;
                    result.total_errors += 1;
                }
                // Mark refcount block cluster in bitmap too
                let entries_per_block = (cluster_size * 8) / refcount_bits as u64;
                let rb_idx = (l2_offset / cluster_size) / entries_per_block;
                let rb_byte_off = refcount_table_offset + rb_idx * 8;
                if let Some(rb_off) = qcow2::read_u64_be_cached(
                    call_table,
                    0,
                    rb_byte_off,
                    sector_size,
                    input_capacity,
                    &mut reftable_cached_sector,
                    reftable_cached_buffer.as_mut_ptr(),
                    &mut bytes_read,
                ) {
                    if rb_off != 0 && bmp.can_track {
                        bmp.set(rb_off / cluster_size);
                    }
                }
            }

            // Update max offset
            if let Some(l2e) = l2_offset.checked_add(cluster_size) {
                if l2e > max_offset {
                    max_offset = l2e;
                }
            } else {
                result.corruptions += 1;
                result.total_errors += 1;
                continue;
            }

            // qemu's contiguity run starts afresh in each L2 table.
            last_data_offset = None;

            // ---- Full L2 table validation ----
            // When sector_size > cluster_size, the L2 table may
            // start mid-sector.  Track the byte offset within the
            // sector buffer.
            let l2_base_sector = l2_offset / sector_size as u64;
            let l2_offset_in_sector = (l2_offset % sector_size as u64) as usize;
            let l2_end = l2_offset + cluster_size;
            let l2_last_sector = (l2_end.saturating_sub(1)) / sector_size as u64;
            let l2_sectors_to_read = (l2_last_sector - l2_base_sector + 1) as usize;
            let mut l2_buffer = [0u8; MAX_SECTOR_SIZE];
            let mut l2_entries_remaining = l2_entries_per_cluster;
            let mut l2_buf_start = l2_offset_in_sector;

            for s in 0..l2_sectors_to_read {
                let l2_sector = l2_base_sector + s as u64;
                if l2_sector >= input_capacity {
                    result.corruptions += 1;
                    result.total_errors += 1;
                    (call_table.debug_print)(b"check: L2 sector OOB\n\0".as_ptr());
                    break;
                }

                if !(call_table.read_input_sector)(
                    0,
                    l2_sector,
                    l2_buffer.as_mut_ptr(),
                    sector_size,
                ) {
                    result.corruptions += 1;
                    result.total_errors += 1;
                    break;
                }
                bytes_read += sector_size as u64;

                let usable_bytes = (sector_size - l2_buf_start) as u64;
                let entries_this_sector =
                    core::cmp::min(l2_entries_remaining, usable_bytes / l2_entry_size);

                for j in 0..entries_this_sector as usize {
                    let off = l2_buf_start + j * l2_entry_size as usize;
                    let l2e = u64::from_be_bytes([
                        l2_buffer[off],
                        l2_buffer[off + 1],
                        l2_buffer[off + 2],
                        l2_buffer[off + 3],
                        l2_buffer[off + 4],
                        l2_buffer[off + 5],
                        l2_buffer[off + 6],
                        l2_buffer[off + 7],
                    ]);

                    // Read subcluster bitmap if extended L2
                    let sc_bitmap = if hdr.extended_l2 {
                        u64::from_be_bytes([
                            l2_buffer[off + 8],
                            l2_buffer[off + 9],
                            l2_buffer[off + 10],
                            l2_buffer[off + 11],
                            l2_buffer[off + 12],
                            l2_buffer[off + 13],
                            l2_buffer[off + 14],
                            l2_buffer[off + 15],
                        ])
                    } else {
                        0
                    };

                    let compressed = (l2e & qcow2::OFLAG_COMPRESSED) != 0;

                    // A data-file image has no compressed clusters.
                    // qemu-img check reports "ERROR compressed cluster N
                    // with data file" as a corruption and goes no further
                    // with the entry: no bitmap check, no refcount, not
                    // counted as allocated (block/qcow2-refcount.c:1714-1718
                    // at qemu v10.0.0). Its read path refuses the entry
                    // too, and so does instar's (#803). qemu's check does
                    // not apply the read path's other data-file rule, a
                    // host offset that differs from the guest offset, and
                    // nor does this.
                    if compressed && has_external_data {
                        uses_compression = true;
                        result.corruptions += 1;
                        result.total_errors += 1;
                        (call_table.debug_print)(
                            b"check: compressed cluster with data file\n\0".as_ptr(),
                        );
                        continue;
                    }

                    // Validate the extended-L2 subcluster bitmap,
                    // including an entry of 0, whose bitmap can still
                    // hold zero bits (zero-plain) or, corruptly, alloc
                    // bits. The rules are the classifier's and the
                    // messages qemu-img check's.
                    if hdr.extended_l2 {
                        let status =
                            qcow2::validate_subcluster_bitmap(l2e, sc_bitmap, has_external_data);
                        if status != qcow2::SubclusterBitmapStatus::Ok {
                            result.corruptions += 1;
                            result.total_errors += 1;
                            result.subcluster_errors += 1;
                            (call_table.debug_print)(match status {
                                qcow2::SubclusterBitmapStatus::CompressedNonZero => {
                                    b"check: compressed cluster with non-zero subcluster \
                                      allocation bitmap\n\0"
                                        .as_ptr()
                                }
                                qcow2::SubclusterBitmapStatus::AllocAndZeroOverlap => {
                                    b"check: Allocated cluster has corrupted subcluster \
                                      allocation bitmap\n\0"
                                        .as_ptr()
                                }
                                _ => b"check: Unallocated cluster has non-zero subcluster \
                                       allocation map\n\0"
                                    .as_ptr(),
                            });
                        }
                    }

                    if l2e == 0 {
                        continue;
                    }

                    if compressed {
                        // Signal the all-tier gate to refuse this image
                        // (the bmp-as-count identity and the COPIED rule
                        // do not hold for compressed clusters).
                        uses_compression = true;
                    }

                    if !compressed {
                        // With an external data file, host offset 0 is
                        // a real cluster (qemu puts virtual cluster 0
                        // there), so the classifier decides, not the
                        // offset.
                        if !qcow2::l2_entry_names_host_cluster(
                            l2e,
                            hdr.extended_l2,
                            has_external_data,
                        ) {
                            continue;
                        }
                        let data_off = l2e & qcow2::L2_OFFSET_MASK;

                        if data_off % cluster_size != 0 {
                            result.corruptions += 1;
                            result.total_errors += 1;
                            continue;
                        }

                        if has_external_data {
                            // Standard cluster data is in the external
                            // data file. Skip overlap/refcount checks
                            // (those track metadata file only).
                            // Validate offset against data file size
                            // only if the data file was provided.
                            if data_file_size > 0 && data_off >= data_file_size {
                                result.corruptions += 1;
                                result.total_errors += 1;
                                continue;
                            }

                            result.clusters_allocated += 1;
                        } else {
                            // Standard cluster data is in this file.
                            if data_off >= actual_size {
                                result.corruptions += 1;
                                result.total_errors += 1;
                                continue;
                            }

                            result.clusters_allocated += 1;

                            // Overlap detection
                            if bmp.can_track {
                                let cidx = data_off / cluster_size;
                                if matches!(bmp.set(cidx), BitmapSetResult::AlreadySet) {
                                    result.corruptions += 1;
                                    result.total_errors += 1;
                                    (call_table.debug_print)(b"check: overlap\n\0".as_ptr());
                                }
                            }

                            // Refcount validation
                            if let Some(rc) = qcow2::lookup_refcount(
                                call_table,
                                0,
                                refcount_table_offset,
                                refcount_bits,
                                cluster_size,
                                sector_size,
                                input_capacity,
                                data_off,
                                &mut reftable_cached_sector,
                                reftable_cached_buffer.as_mut_ptr(),
                                &mut refblock_cached_sector,
                                refblock_cached_buffer.as_mut_ptr(),
                                &mut bytes_read,
                            ) {
                                if rc == 0 {
                                    result.refcount_errors += 1;
                                    result.total_errors += 1;
                                }
                            }
                        }

                        // A cluster is fragmented when it does not follow
                        // on from the previous allocated cluster of the
                        // same L2 table, as qemu counts it.
                        if let Some(last) = last_data_offset {
                            if last.checked_add(cluster_size) != Some(data_off) {
                                result.clusters_fragmented += 1;
                            }
                        }
                        last_data_offset = Some(data_off);

                        // Update max offset (only for metadata file)
                        if !has_external_data {
                            if let Some(de) = data_off.checked_add(cluster_size) {
                                if de > max_offset {
                                    max_offset = de;
                                }
                            } else {
                                result.corruptions += 1;
                                result.total_errors += 1;
                            }
                        }
                    } else {
                        // Compressed cluster. qemu counts every one as
                        // fragmented, because adjacent compressed clusters
                        // still share and re-read host sectors.
                        result.clusters_allocated += 1;
                        result.clusters_compressed += 1;
                        result.clusters_fragmented += 1;

                        // Parse compressed entry to find host clusters
                        // for bitmap tracking and bounds validation.
                        if let Some((comp_off, comp_size)) =
                            qcow2::parse_compressed_l2_entry(l2e, cluster_bits)
                        {
                            if let Some(comp_end) = comp_off.checked_add(comp_size) {
                                if comp_end > actual_size {
                                    result.corruptions += 1;
                                    result.total_errors += 1;
                                } else {
                                    // Track max offset for compressed data
                                    if comp_end > max_offset {
                                        max_offset = comp_end;
                                    }

                                    // Mark host clusters in bitmap for leak
                                    // prevention. Ignore AlreadySet: compressed
                                    // clusters can share host clusters via
                                    // sub-cluster packing.
                                    if bmp.can_track {
                                        let first = comp_off / cluster_size;
                                        let last = (comp_end - 1) / cluster_size;
                                        for cidx in first..=last {
                                            bmp.set(cidx);
                                        }
                                    }
                                }
                            } else {
                                result.corruptions += 1;
                                result.total_errors += 1;
                            }
                        }
                    }
                }

                l2_entries_remaining -= entries_this_sector;
                // Subsequent sectors start at byte 0
                l2_buf_start = 0;
            }
        }

        remaining_l1_entries -= entries_in_sector;
        l1_offset += entries_in_sector as u64 * 8;
    }

    (call_table.verbose_print)(b"check: L1/L2 walk complete\n\0".as_ptr());

    // The highest cluster the on-disk refcounts mark as in use, which
    // qemu's image end offset is measured from. Found by the leak scan.
    let mut highest_refcounted: Option<u64> = None;

    // ---- Leak detection: scan refcount blocks ----
    if bmp.can_track {
        let inactive = inactive_refs::mark_inactive_references(
            call_table,
            header,
            &hdr,
            &inactive_refs::Geometry {
                cluster_size,
                cluster_bits,
                extended_l2: hdr.extended_l2,
                has_external_data,
                sector_size,
                input_capacity,
                actual_size,
            },
            &bmp,
            &mut bytes_read,
        );
        if !inactive.snapshots_complete || !inactive.bitmaps_complete {
            (call_table.verbose_print)(
                b"check: snapshot or bitmap references not fully walked\n\0".as_ptr(),
            );
        }

        (call_table.verbose_print)(b"check: scanning refcounts for leaks\n\0".as_ptr());

        let entries_per_block = (cluster_size * 8) / refcount_bits as u64;
        const MAX_REFTABLE_ENTRIES: u64 = 16 * 1024 * 1024;
        let reftable_entries = {
            let raw = (refcount_table_clusters as u64).saturating_mul(cluster_size / 8);
            let max_entries = actual_size / 8;
            core::cmp::min(raw, max_entries)
        };
        if reftable_entries > MAX_REFTABLE_ENTRIES {
            result.corruptions += 1;
            result.total_errors += 1;
            result.flags |= CheckResult::FLAG_HAS_CORRUPTIONS;
            (call_table.debug_print)(
                b"check: reftable_entries exceeds bounds, skipping leak scan\n\0".as_ptr(),
            );
        } else {
            let mut leak_scan_buffer = [0u8; MAX_SECTOR_SIZE];

            // First pass: mark all refcount block clusters in the bitmap
            // before scanning entries, so that refcount blocks covering
            // other refcount blocks are not falsely reported as leaks.
            for rt_idx in 0..reftable_entries {
                let rt_byte_off = match rt_idx
                    .checked_mul(8)
                    .and_then(|v| refcount_table_offset.checked_add(v))
                {
                    Some(off) => off,
                    None => break,
                };
                if rt_byte_off + 8 > actual_size {
                    break;
                }
                let refblock_off = match qcow2::read_u64_be_cached(
                    call_table,
                    0,
                    rt_byte_off,
                    sector_size,
                    input_capacity,
                    &mut reftable_cached_sector,
                    reftable_cached_buffer.as_mut_ptr(),
                    &mut bytes_read,
                ) {
                    Some(v) => v,
                    None => break,
                };

                if refblock_off != 0 {
                    bmp.set(refblock_off / cluster_size);
                }
            }

            // Second pass: scan individual refcount entries for leaks.
            for rt_idx in 0..reftable_entries {
                // Read refcount table entry
                let rt_byte_off = match rt_idx
                    .checked_mul(8)
                    .and_then(|v| refcount_table_offset.checked_add(v))
                {
                    Some(off) => off,
                    None => break,
                };
                if rt_byte_off + 8 > actual_size {
                    break;
                }
                let refblock_off = match qcow2::read_u64_be_cached(
                    call_table,
                    0,
                    rt_byte_off,
                    sector_size,
                    input_capacity,
                    &mut reftable_cached_sector,
                    reftable_cached_buffer.as_mut_ptr(),
                    &mut bytes_read,
                ) {
                    Some(v) => v,
                    None => break,
                };

                if refblock_off == 0 {
                    continue;
                }

                // Read each sector of this refcount block.
                // When sector_size > cluster_size, the refcount block
                // may start mid-sector. We must offset reads within
                // the buffer to the block's actual position.
                let refblock_base_sector = refblock_off / sector_size as u64;
                let refblock_offset_in_sector = (refblock_off % sector_size as u64) as usize;
                let refblock_end_in_file = refblock_off + cluster_size;
                let last_sector = (refblock_end_in_file.saturating_sub(1)) / sector_size as u64;
                let sectors_to_read = (last_sector - refblock_base_sector + 1) as usize;
                let mut entries_remaining = entries_per_block;

                // Byte offset of the refcount block data within the
                // first sector's buffer.  For the first sector this is
                // the sub-sector offset; for subsequent sectors it is 0.
                let mut buf_start = refblock_offset_in_sector;

                for s in 0..sectors_to_read {
                    let sec = refblock_base_sector + s as u64;
                    if sec >= input_capacity {
                        break;
                    }
                    if !(call_table.read_input_sector)(
                        0,
                        sec,
                        leak_scan_buffer.as_mut_ptr(),
                        sector_size,
                    ) {
                        break;
                    }
                    bytes_read += sector_size as u64;

                    // How many usable refcount bytes are in this
                    // sector, starting from buf_start?
                    let usable_bytes = sector_size - buf_start;
                    let entries_this_sector = (usable_bytes as u64 * 8) / refcount_bits as u64;
                    let entries_this = core::cmp::min(entries_remaining, entries_this_sector);

                    for e in 0..entries_this as usize {
                        let rc = read_refcount_from_buffer_at(
                            &leak_scan_buffer,
                            buf_start,
                            e,
                            refcount_bits,
                        );

                        if rc > 0 {
                            let global_entry = entries_per_block - entries_remaining + e as u64;
                            let cidx = match rt_idx
                                .checked_mul(entries_per_block)
                                .and_then(|v| v.checked_add(global_entry))
                            {
                                Some(v) => v,
                                None => continue,
                            };
                            // Past the end of the file is a leak, not an image end.
                            if cidx < total_host_clusters {
                                highest_refcounted = highest_refcounted.max(Some(cidx));
                            }
                            if !bmp.test(cidx) {
                                result.leaks += 1;
                                result.total_errors += 1;
                            }
                        }
                    }

                    entries_remaining -= entries_this;
                    // Subsequent sectors start at byte 0
                    buf_start = 0;
                }
            }

            (call_table.verbose_print)(b"check: leak scan complete\n\0".as_ptr());

            // ---- Leak reclamation (repair, safe leaks tier) ----
            //
            // A separate pass, after the reference bitmap is complete and
            // the read-only sweep above has run unchanged. It frees only
            // clusters the whole-image walk proved unreferenced, with no
            // corrupt-bit action, and the result then reflects what it
            // reclaimed, as qemu's re-check after a repair does.
            //
            // The `all` tier uses `bmp` as the count (every correct refcount
            // is 0 or 1), which holds only with no snapshots, compression,
            // external data, persistent bitmaps (whose clusters it was not
            // written to count), corrupt bit (a writer saw damage this walk
            // may not recognise) or corruption found. Otherwise repair is
            // refused (the snapshot guard below) or falls back to the leaks
            // tier, reported INCOMPLETE. `INCOMPAT_COMPRESSION` flags only
            // zstd, so `uses_compression`, any OFLAG_COMPRESSED entry the walk
            // saw, keeps zlib images out: their shared host clusters would
            // get wrong refcounts, and COPIED would be set on them.
            let all_supported = repair_all
                && hdr.nb_snapshots == 0
                && !uses_compression
                && (hdr.incompatible_features
                    & (qcow2::INCOMPAT_COMPRESSION | qcow2::INCOMPAT_EXTERNAL_DATA))
                    == 0
                && !hdr.corrupt
                && !inactive.has_bitmaps
                && result.corruptions == 0;

            if repair && hdr.nb_snapshots > 0 {
                // SAFETY: a cluster only a snapshot references is marked
                // by inactive_refs, but its tables are walked for their
                // references and not validated, so a snapshot whose tables
                // could not be walked leaves its clusters reading as leaks
                // that reclamation would free. Refuse repair on snapshotted
                // images and report it incomplete; a snapshot-aware
                // recount is not yet implemented (instar issue #993; see
                // "Refuse rather than guess" in
                // docs/qcow2/qcow2-refcount.md). Takes precedence over
                // the all tier, which requires nb_snapshots == 0.
                (call_table.debug_print)(
                    b"check: refusing leak repair on snapshotted image\n\0".as_ptr(),
                );
                result.flags |= CheckResult::FLAG_REPAIR_INCOMPLETE;
            } else if repair && inactive.has_bitmaps && !inactive.bitmaps_complete {
                // A bitmap cluster left unmarked reads as a leak, and the
                // leaks tier would free it while the bitmap still names
                // it, leaving an image qemu-img calls corrupt.
                (call_table.debug_print)(
                    b"check: refusing leak repair; bitmap references unwalked\n\0".as_ptr(),
                );
                result.flags |= CheckResult::FLAG_REPAIR_INCOMPLETE;
            } else if repair_all && all_supported {
                // Lossy all tier: corrects refcounts in both directions and
                // reconciles COPIED under the crash-safe corrupt-bit
                // ordering, reusing `bmp` as the ground-truth count (every
                // correct refcount is 0 or 1 for this supported scope). It
                // SUBSUMES leak freeing (zero-count entries are lowered to
                // 0), so the separate leaks pass is NOT also run.
                (call_table.verbose_print)(b"check: running all-tier repair\n\0".as_ptr());
                let tally = repair_all_qcow2(
                    call_table,
                    sector_size,
                    &bmp,
                    l1_table_offset,
                    l1_size,
                    refcount_table_offset,
                    refcount_table_clusters,
                    cluster_size,
                    cluster_bits,
                    refcount_bits,
                    entries_per_block,
                    hdr.extended_l2,
                    input_capacity,
                    actual_size,
                );
                // Fold the corrections into the result. raised + lowered
                // are refcount fixes; freed are leaks the recount found
                // (lowered to 0), so they decrement the detected leak and
                // total-error counts, matching qemu's re-check semantics.
                let raised_lowered = tally.raised.saturating_add(tally.lowered);
                result.repaired_refcounts =
                    result.repaired_refcounts.saturating_add(raised_lowered);
                result.repaired_leaks = result.repaired_leaks.saturating_add(tally.freed);
                result.leaks = result.leaks.saturating_sub(tally.freed);
                result.total_errors = result.total_errors.saturating_sub(tally.freed);
                if result.leaks == 0 {
                    result.flags &= !CheckResult::FLAG_HAS_LEAKS;
                }
                if tally.aborted {
                    // A read/write failure, an over-capacity bound, or a
                    // planner error stopped the pass mid-flight. The
                    // corrupt bit was deliberately LEFT SET (the image
                    // refuses read-write open until re-repaired); report
                    // the repair incomplete.
                    (call_table.debug_print)(
                        b"check: all-tier repair aborted; corrupt bit left set\n\0".as_ptr(),
                    );
                    result.flags |= CheckResult::FLAG_REPAIR_INCOMPLETE;
                }
                (call_table.verbose_print)(b"check: all-tier repair complete\n\0".as_ptr());
            } else if repair {
                // Leaks tier: either plain `--repair`, or `--repair=all`
                // on an image the all tier does not support (snapshot-free
                // but compressed / external-data / structurally damaged).
                // The leaks tier only frees bmp-false clusters, which is
                // safe on all of those, so run it and — when the all tier
                // was requested but unsupported — report INCOMPLETE.
                (call_table.verbose_print)(b"check: reclaiming leaked clusters\n\0".as_ptr());
                let reclaimed = repair_leaks_qcow2(
                    call_table,
                    sector_size,
                    &bmp,
                    refcount_table_offset,
                    refcount_table_clusters,
                    cluster_size,
                    refcount_bits,
                    entries_per_block,
                    input_capacity,
                    actual_size,
                );
                // Reclaimed count is bounded by the detected leak count
                // (the leaks tier only frees proven-unreferenced
                // clusters), so it fits the u32 result fields.
                let reclaimed_u32 = reclaimed as u32;
                result.repaired_leaks = reclaimed_u32;
                result.leaks = result.leaks.saturating_sub(reclaimed_u32);
                result.total_errors = result.total_errors.saturating_sub(reclaimed_u32);
                if result.leaks == 0 {
                    result.flags &= !CheckResult::FLAG_HAS_LEAKS;
                } else {
                    // Some detected leaks could not be reclaimed: the repair
                    // pass aborted on a capacity boundary (cluster larger
                    // than the staging buffer, refcount-map bitmap overlap,
                    // or an oversized refcount table) or a mid-pass I/O
                    // error. Report the repair as incomplete rather than
                    // silently leaving leaks behind.
                    result.flags |= CheckResult::FLAG_REPAIR_INCOMPLETE;
                }
                // `--repair=all` reached the leaks tier only because the
                // all tier was refused (compression / external data /
                // structural corruption). The all-tier correction did NOT
                // run, so the repair is incomplete regardless of leaks.
                if repair_all {
                    result.flags |= CheckResult::FLAG_REPAIR_INCOMPLETE;
                }
                (call_table.verbose_print)(b"check: leak reclamation complete\n\0".as_ptr());
            }
        } // end else (reftable_entries within bounds)
    }

    // qemu reports the end of the highest cluster whose refcount, on disk
    // or as the walk found it, is non-zero. The walk's half is max_offset
    // rounded up to a cluster; the stored refcounts cover what the walk
    // never visits. Without a leak scan only the walk's half is known.
    let walked_end = max_offset
        .checked_next_multiple_of(cluster_size)
        .unwrap_or(max_offset);
    let refcounted_end = highest_refcounted
        .and_then(|h| h.checked_add(1))
        .and_then(|n| n.checked_mul(cluster_size))
        .unwrap_or(0);
    result.image_end_offset = core::cmp::max(walked_end, refcounted_end);

    // Set flags based on results
    if result.leaks > 0 {
        result.flags |= CheckResult::FLAG_HAS_LEAKS;
    }
    if result.corruptions > 0 {
        result.flags |= CheckResult::FLAG_HAS_CORRUPTIONS;
    }
    if result.refcount_errors > 0 {
        result.flags |= CheckResult::FLAG_HAS_CORRUPTIONS;
    }

    (call_table.verbose_print)(b"check: qcow2 check complete\n\0".as_ptr());

    bytes_read
}

/// Validate backing chain consistency.
///
/// For each backing device (1..device_count, skipping the external data
/// devices the host marks with `ChainDeviceInfo::FLAG_DATA_DEVICE`):
/// 1. Read first sector and detect format
/// 2. Cross-check format matches chain metadata from host
/// 3. Cross-check virtual size consistency (overlay virtual size
///    should not exceed its backing image's virtual size)
/// 4. Run basic QCOW2 header validation for QCOW2 backing images
///    (magic, version, cluster_bits, L1/refcount table bounds)
///
/// Returns the number of bytes read during validation.
unsafe fn validate_chain(
    call_table: &CallTable,
    chain_config: &ChainConfig,
    result: &mut CheckResult,
) -> u64 {
    let mut bytes_read: u64 = 0;
    let device_count = chain_config.device_count as usize;

    for dev_idx in 1..device_count {
        let chain_dev = match chain_config.get(dev_idx) {
            Some(d) => d,
            None => break,
        };

        // An external data device (a qcow2's data file, a VMDK flat
        // descriptor's extent) shares the chain's device array but is
        // not a backing image: it has no header of its own to
        // cross-check, its bytes are guest data, and it is behind
        // nothing. Validating it as a backing image reported a chain
        // error whenever the guest's data happened to start with
        // another format's magic, or the data file was empty, where
        // qemu-img check reports none (#792).
        if chain_dev.is_data_device() {
            continue;
        }

        // Get device capacity from call table
        let capacity = (call_table.get_input_capacity)(dev_idx as u32);
        let sector_size = (call_table.get_input_sector_size)(dev_idx as u32);

        if capacity == 0 || sector_size == 0 {
            (call_table.debug_print)(b"check: chain device not available\n\0".as_ptr());
            result.chain_errors += 1;
            result.total_errors += 1;
            continue;
        }

        // Read first sector of backing device
        let mut header_buf = [0u8; MAX_SECTOR_SIZE];
        if !(call_table.read_input_sector)(dev_idx as u32, 0, header_buf.as_mut_ptr(), sector_size)
        {
            (call_table.debug_print)(b"check: chain device read error\n\0".as_ptr());
            result.chain_errors += 1;
            result.total_errors += 1;
            continue;
        }
        bytes_read += sector_size as u64;

        // Detect format from header
        let detected = detect_format_from_header(&header_buf, sector_size, false);

        // Cross-check: format matches chain metadata
        let expected_format = chain_dev.detected_format();
        if detected != expected_format {
            (call_table.debug_print)(b"check: chain format mismatch\n\0".as_ptr());
            result.chain_errors += 1;
            result.total_errors += 1;
        }

        // Cross-check: virtual size consistency
        // A backing image's virtual size should not be zero
        if chain_dev.virtual_size == 0 {
            (call_table.debug_print)(b"check: chain backing has zero virtual size\n\0".as_ptr());
            result.chain_errors += 1;
            result.total_errors += 1;
        }

        // Basic QCOW2 header validation for QCOW2 backing images
        if detected == ImageFormat::Qcow2 {
            bytes_read += validate_chain_qcow2_header(
                call_table,
                &header_buf,
                capacity * sector_size as u64,
                result,
            );
        }
    }

    if result.chain_errors > 0 {
        result.flags |= CheckResult::FLAG_CHAIN_ERRORS;
    }

    bytes_read
}

/// Basic QCOW2 header validation for a backing image.
///
/// Uses `qcow2::QcowHeader::parse()` for field extraction, then validates
/// structural bounds. No L2/refcount walk (avoids scratch memory conflicts).
///
/// Returns bytes read (always 0 since we reuse the header buffer).
unsafe fn validate_chain_qcow2_header(
    call_table: &CallTable,
    header: &[u8],
    actual_size: u64,
    result: &mut CheckResult,
) -> u64 {
    // Validate magic
    let magic = u32::from_be_bytes([header[0], header[1], header[2], header[3]]);
    if magic != QCOW2_MAGIC {
        (call_table.debug_print)(b"check: chain qcow2 bad magic\n\0".as_ptr());
        result.chain_errors += 1;
        result.total_errors += 1;
        return 0;
    }

    // Parse header (validates version 2|3 and cluster_bits 9-21)
    let hdr = match qcow2::QcowHeader::parse(header) {
        Some(h) => h,
        None => {
            (call_table.debug_print)(b"check: chain qcow2 bad header\n\0".as_ptr());
            result.chain_errors += 1;
            result.total_errors += 1;
            return 0;
        }
    };

    // Validate L1 table offset is within bounds
    if hdr.l1_table_offset == 0 || hdr.l1_table_offset >= actual_size {
        (call_table.debug_print)(b"check: chain qcow2 bad L1 offset\n\0".as_ptr());
        result.chain_errors += 1;
        result.total_errors += 1;
        return 0;
    }

    // Validate L1 size
    let l1_table_size_bytes = (hdr.l1_size as u64).saturating_mul(8);
    if l1_table_size_bytes > actual_size {
        (call_table.debug_print)(b"check: chain qcow2 L1 too large\n\0".as_ptr());
        result.chain_errors += 1;
        result.total_errors += 1;
        return 0;
    }

    // Validate refcount table offset is within bounds
    if hdr.refcount_table_offset == 0 || hdr.refcount_table_offset >= actual_size {
        (call_table.debug_print)(b"check: chain qcow2 bad reftable offset\n\0".as_ptr());
        result.chain_errors += 1;
        result.total_errors += 1;
        return 0;
    }

    // Validate refcount table clusters are within bounds
    let reftable_size = (hdr.refcount_table_clusters as u64).saturating_mul(hdr.cluster_size);
    if let Some(rte) = hdr.refcount_table_offset.checked_add(reftable_size) {
        if rte > actual_size {
            (call_table.debug_print)(b"check: chain qcow2 reftable exceeds file\n\0".as_ptr());
            result.chain_errors += 1;
            result.total_errors += 1;
            return 0;
        }
    } else {
        result.chain_errors += 1;
        result.total_errors += 1;
        return 0;
    }

    // Check v3 incompatible features for corrupt bit
    if hdr.corrupt {
        (call_table.debug_print)(b"check: chain qcow2 corrupt bit set\n\0".as_ptr());
        result.chain_errors += 1;
        result.total_errors += 1;
    }

    0
}

/// Read `len` bytes from input device `dev` at `byte_offset` into the
/// buffer at `dst_ptr`. Sub-sector or unaligned reads go through the
/// RMW bounce buffer. Mirrors snapshot's `read_input_byte_range`.
///
/// # Safety
///
/// `call_table` must be the validated CallTable; `dst_ptr` must be
/// valid for `len` writable bytes; the repair scratch RMW bounce must
/// be free for the duration of the call.
unsafe fn read_input_byte_range(
    call_table: &CallTable,
    dev: u32,
    sector_size: usize,
    byte_offset: u64,
    dst_ptr: *mut u8,
    len: usize,
) -> bool {
    if len == 0 {
        return true;
    }
    let bounce_ptr = REPAIR_RMW_BOUNCE as *mut u8;
    let mut done: usize = 0;
    let mut cur = byte_offset;
    while done < len {
        let sector = cur / sector_size as u64;
        let in_off = (cur % sector_size as u64) as usize;
        let take = (sector_size - in_off).min(len - done);
        if in_off == 0 && take == sector_size {
            if !(call_table.read_input_sector)(dev, sector, dst_ptr.add(done), sector_size) {
                return false;
            }
        } else {
            if !(call_table.read_input_sector)(dev, sector, bounce_ptr, sector_size) {
                return false;
            }
            core::ptr::copy_nonoverlapping(bounce_ptr.add(in_off), dst_ptr.add(done), take);
        }
        done += take;
        cur += take as u64;
    }
    true
}

/// Write `bytes` to input device `dev` at `byte_offset`. Sub-sector or
/// unaligned writes go through read-modify-write via the RMW bounce
/// buffer. Mirrors snapshot's `write_input_byte_range`.
///
/// # Safety
///
/// `call_table` must be the validated CallTable; the input device must
/// be open read-write; the repair scratch RMW bounce must be free for
/// the duration of the call.
unsafe fn write_input_byte_range(
    call_table: &CallTable,
    dev: u32,
    sector_size: usize,
    byte_offset: u64,
    bytes: &[u8],
) -> bool {
    if bytes.is_empty() {
        return true;
    }
    let bounce_ptr = REPAIR_RMW_BOUNCE as *mut u8;
    let mut done: usize = 0;
    let mut cur = byte_offset;
    while done < bytes.len() {
        let sector = cur / sector_size as u64;
        let in_off = (cur % sector_size as u64) as usize;
        let take = (sector_size - in_off).min(bytes.len() - done);
        if in_off == 0 && take == sector_size {
            if !(call_table.write_input_sector)(dev, sector, bytes.as_ptr().add(done), sector_size)
            {
                return false;
            }
        } else {
            if !(call_table.read_input_sector)(dev, sector, bounce_ptr, sector_size) {
                return false;
            }
            core::ptr::copy_nonoverlapping(bytes.as_ptr().add(done), bounce_ptr.add(in_off), take);
            if !(call_table.write_input_sector)(dev, sector, bounce_ptr, sector_size) {
                return false;
            }
        }
        done += take;
        cur += take as u64;
    }
    true
}

/// Reclaim leaked clusters in a qcow2 image (the safe "leaks" tier).
///
/// Runs as a SEPARATE pass AFTER the detection leak sweep has built the
/// complete reference bitmap `bmp`, so detection stays byte-identical.
/// Iterates the refcount table exactly as the detector's leak sweep
/// does (reading each refblock offset from the table), stages each
/// non-zero refblock cluster into the scratch buffer, and drives the
/// pure planner `check::qcow2::reclaim_leaks_in_refblock`, which
/// zeroes every entry with `rc > 0` that the `is_referenced` predicate
/// reports unreferenced. If any entry in a refblock was reclaimed, the
/// staged cluster is written back at `refblock_off` (length
/// `cluster_size`). A single `fsync_input(0)` durability barrier runs
/// after the loop iff anything was written (every reclaimed entry is an
/// independent safe free, so there is no inter-block ordering
/// constraint).
///
/// The `is_referenced` predicate maps a refblock-local entry index to a
/// global cluster index `cidx = rt_idx * entries_per_block + local_idx`
/// and tests `bmp`. This matches the detector's `cidx` math exactly:
/// the detector computes `cidx = rt_idx * entries_per_block +
/// global_entry`, where `global_entry` is the entry's 0-based position
/// within the whole refblock — which, when the planner iterates a
/// whole staged refblock from `local_idx = 0`, equals `local_idx`.
/// Refblock clusters were self-marked referenced in `bmp` during the
/// detector's first pass, so they are never freed.
///
/// On any `RepairError` (or a failed read/write, or a bitmap that
/// extends into the repair scratch), the repair ABORTS: it returns the
/// count reclaimed so far and leaves the rest of the image untouched.
/// It never panics. Because each write-back is an independent safe free,
/// an early abort still leaves a consistent (if still-leaky) image.
///
/// Returns the number of leaked clusters reclaimed.
///
/// # Safety
///
/// `call_table` must be the validated CallTable; the input device must
/// be open read-write; `bmp` must be the live, completed reference
/// bitmap from the detection walk; the repair scratch region must be
/// free.
#[allow(clippy::too_many_arguments)]
unsafe fn repair_leaks_qcow2(
    call_table: &CallTable,
    sector_size: usize,
    bmp: &BitmapContext,
    refcount_table_offset: u64,
    refcount_table_clusters: u32,
    cluster_size: u64,
    refcount_bits: u32,
    entries_per_block: u64,
    input_capacity: u64,
    actual_size: u64,
) -> u64 {
    // The staged refblock must fit the buffer (one cluster <= 2 MiB).
    if cluster_size as usize > REPAIR_REFBLOCK_LIMIT {
        (call_table.debug_print)(
            b"check: repair cluster_size exceeds staging buffer; aborting repair\n\0".as_ptr(),
        );
        return 0;
    }

    // The reference bitmap grows forward from SCRATCH_MEM_BASE and must
    // stay clear of the repair staging region at the top of scratch.
    // If a large image pushed the bitmap up into the staging buffers,
    // staging would corrupt the bitmap we test — refuse to repair.
    if shared::SCRATCH_MEM_BASE + bmp.size > REPAIR_REFBLOCK_BUF {
        (call_table.debug_print)(
            b"check: repair bitmap overlaps staging buffer; aborting repair\n\0".as_ptr(),
        );
        return 0;
    }

    // Mirror the detector's refblock-count derivation (lines computing
    // reftable_entries in the leak sweep) so we iterate identically.
    const MAX_REFTABLE_ENTRIES: u64 = 16 * 1024 * 1024;
    let reftable_entries = {
        let raw = (refcount_table_clusters as u64).saturating_mul(cluster_size / 8);
        let max_entries = actual_size / 8;
        core::cmp::min(raw, max_entries)
    };
    if reftable_entries > MAX_REFTABLE_ENTRIES {
        (call_table.debug_print)(
            b"check: repair reftable_entries exceeds bounds; aborting repair\n\0".as_ptr(),
        );
        return 0;
    }

    let refblock_ptr = REPAIR_REFBLOCK_BUF as *mut u8;
    let cluster_usize = cluster_size as usize;

    // Cached read of refcount-table entries (one u64 BE per entry),
    // mirroring the detector's read_u64_be_cached over the table.
    let mut reftable_cached_sector: u64 = u64::MAX;
    let mut reftable_cached_buffer = [0u8; MAX_SECTOR_SIZE];
    let mut scratch_bytes: u64 = 0;

    let mut reclaimed_total: u64 = 0;
    let mut wrote_anything = false;

    for rt_idx in 0..reftable_entries {
        let rt_byte_off = match rt_idx
            .checked_mul(8)
            .and_then(|v| refcount_table_offset.checked_add(v))
        {
            Some(off) => off,
            None => break,
        };
        if rt_byte_off + 8 > actual_size {
            break;
        }
        let refblock_off = match qcow2::read_u64_be_cached(
            call_table,
            0,
            rt_byte_off,
            sector_size,
            input_capacity,
            &mut reftable_cached_sector,
            reftable_cached_buffer.as_mut_ptr(),
            &mut scratch_bytes,
        ) {
            Some(v) => v,
            None => break,
        };

        if refblock_off == 0 {
            continue;
        }

        // Stage the whole refblock cluster into the scratch buffer.
        if !read_input_byte_range(
            call_table,
            0,
            sector_size,
            refblock_off,
            refblock_ptr,
            cluster_usize,
        ) {
            (call_table.debug_print)(
                b"check: repair refblock read failed; aborting repair\n\0".as_ptr(),
            );
            break;
        }

        // SAFETY: per this function's `# Safety` doc — `refblock_ptr` is the
        // base-anchored `REPAIR_REFBLOCK_BUF` scratch (>= `cluster_usize`
        // bytes; `cluster_size <= REPAIR_REFBLOCK_LIMIT` is pre-checked and the
        // bmp-extent guard keeps it clear of the bitmap), just filled by the
        // read above, with no other live view of the region.
        let refblock = core::slice::from_raw_parts_mut(refblock_ptr, cluster_usize);

        // Drive the pure planner. is_referenced maps the refblock-local
        // entry index to the global cluster index using the EXACT same
        // arithmetic the detector used: cidx = rt_idx * entries_per_block
        // + local_idx (the detector's global_entry == local_idx when the
        // whole block is iterated from 0). Refblock clusters are
        // self-marked in bmp, so they test referenced and are not freed.
        let reclaimed = match check::qcow2::reclaim_leaks_in_refblock(
            refblock,
            entries_per_block,
            refcount_bits,
            |local_idx| match rt_idx
                .checked_mul(entries_per_block)
                .and_then(|v| v.checked_add(local_idx))
            {
                Some(cidx) => bmp.test(cidx),
                // An out-of-range cidx cannot be proven unreferenced;
                // treat it as referenced so the entry is never freed.
                None => true,
            },
        ) {
            Ok(n) => n,
            Err(_) => {
                (call_table.debug_print)(
                    b"check: repair planner error; aborting repair\n\0".as_ptr(),
                );
                break;
            }
        };

        if reclaimed > 0 {
            // Write the modified refblock cluster back in place.
            if !write_input_byte_range(call_table, 0, sector_size, refblock_off, refblock) {
                (call_table.debug_print)(
                    b"check: repair refblock write failed; aborting repair\n\0".as_ptr(),
                );
                break;
            }
            wrote_anything = true;
            reclaimed_total += reclaimed as u64;
        }
    }

    // One durability barrier after all write-backs (no inter-block
    // ordering constraint: each free is independent and crash-safe).
    if wrote_anything {
        let _ = (call_table.fsync_input)(0);
    }

    reclaimed_total
}

/// Outcome of an all-tier repair pass ([`repair_all_qcow2`]).
///
/// `raised` + `lowered` are refcount corrections (folded into
/// `repaired_refcounts`); `freed` are leaks the recount lowered to 0
/// (folded into `repaired_leaks` and used to decrement the detected
/// leak / total-error counts). `copied_rewritten` is the number of
/// L1+L2 COPIED flags rewritten (diagnostic only — the COPIED
/// invariant is not separately surfaced in `CheckResult`). `aborted`
/// is true if the pass stopped on a read/write failure, an
/// over-capacity bound, or a planner error; when set, the on-disk
/// `corrupt` bit was deliberately LEFT SET and the caller reports
/// `FLAG_REPAIR_INCOMPLETE`.
#[derive(Default, Clone, Copy)]
struct AllTierTally {
    raised: u32,
    lowered: u32,
    freed: u32,
    #[allow(dead_code)]
    copied_rewritten: u32,
    aborted: bool,
}

/// One staged active-L2 table: its owning L1 index and on-disk host
/// offset, for write-back. Mirrors snapshot's `StagedL2` bookkeeping.
#[derive(Clone, Copy)]
struct AllTierStagedL2 {
    l1_idx: u32,
    host_offset: u64,
}

/// Lossy all-tier qcow2 repair: correct wrong refcounts (both
/// directions) and reconcile the refcount↔COPIED invariant, under the
/// crash-safe `corrupt`-bit ordering.
///
/// Runs ONLY when the caller has proved the `bmp`-as-count identity
/// holds (snapshot-free, uncompressed, single-file, `corruptions ==
/// 0`): in that scope every cluster's correct refcount is exactly 0 or
/// 1, so the detection bitmap `bmp` IS the computed refcount —
/// `bmp.test(cidx) ? 1 : 0`. No separate counting walk, no
/// `account_reference_in_map`.
///
/// Ordering (crash-safe: the `corrupt` bit brackets every lossy write,
/// so a run interrupted before step 4 completes leaves it set):
///   1. Set `INCOMPAT_CORRUPT` (header offset 72); fsync.
///   2. Refcount correction per refblock (reusing the leaks-tier
///      refblock staging) via `correct_refcounts_in_refblock`; fsync.
///   3. COPIED reconciliation over the active L1 + its staged L2s via
///      `reconcile_copied_flags_for_l1`; fsync.
///   4. Clear `INCOMPAT_CORRUPT`; fsync.
///
/// On ANY read/write failure, over-capacity bound (cluster too large,
/// active-L2 count over `REPAIR_ALL_MAX_STAGED_L2`, L1 too large, the
/// `bmp`-extent guard violated, or an oversized refcount table) or a
/// `RepairError` from a planner: ABORT — stop, leave the `corrupt` bit
/// SET (do NOT run step 4), set `tally.aborted`, and return the
/// partial tally. Never panics/unwraps. An interrupted run leaves the
/// image refusing read-write open until re-repaired.
///
/// The two `bmp`-backed closures use the SAME cluster-index math as
/// the read-only detector and the leaks-tier pass:
///   - refcount correction: `computed_for(local_idx)` -> `cidx =
///     rt_idx * entries_per_block + local_idx` (the detector's
///     `global_entry == local_idx` when a whole refblock is iterated
///     from 0; identical to `repair_leaks_qcow2`).
///   - COPIED reconciliation: `refcount_for_cluster(host_off)` ->
///     `cidx = host_off / cluster_size` (the detector marks data/L2
///     clusters by `cidx = off / cluster_size`).
///
/// # Safety
///
/// `call_table` must be the validated CallTable; the input device must
/// be open read-write; `bmp` must be the live, completed reference
/// bitmap from the detection walk; the repair scratch region (leaks-tier
/// refblock staging + the all-tier L1/L2 staging) must be free.
#[allow(clippy::too_many_arguments)]
unsafe fn repair_all_qcow2(
    call_table: &CallTable,
    sector_size: usize,
    bmp: &BitmapContext,
    l1_table_offset: u64,
    l1_size: u32,
    refcount_table_offset: u64,
    refcount_table_clusters: u32,
    cluster_size: u64,
    cluster_bits: u32,
    refcount_bits: u32,
    entries_per_block: u64,
    extended_l2: bool,
    input_capacity: u64,
    actual_size: u64,
) -> AllTierTally {
    let mut tally = AllTierTally::default();
    let cluster_usize = cluster_size as usize;
    let l1_size_bytes = (l1_size as usize).saturating_mul(8);

    // ---- Pre-flight capacity / bmp-extent guards ----------------------
    // All checked BEFORE the corrupt bit is set, so a refusal here
    // leaves the image byte-identical (nothing written, no corrupt bit).
    if cluster_usize > REPAIR_REFBLOCK_LIMIT {
        (call_table.debug_print)(
            b"check: all-tier cluster_size exceeds refblock staging; aborting\n\0".as_ptr(),
        );
        tally.aborted = true;
        return tally;
    }
    if l1_size_bytes > REPAIR_ALL_L1_LIMIT {
        (call_table.debug_print)(
            b"check: all-tier L1 exceeds staging buffer; aborting\n\0".as_ptr(),
        );
        tally.aborted = true;
        return tally;
    }
    // The reference bitmap grows forward from SCRATCH_MEM_BASE; the
    // all-tier L2 staging is the lowest top-anchored scratch region.
    // If the bitmap grew up into it, staging would corrupt the bitmap
    // we test — refuse before any write.
    if shared::SCRATCH_MEM_BASE + bmp.size > REPAIR_ALL_L2_STAGING {
        (call_table.debug_print)(b"check: all-tier bitmap overlaps staging; aborting\n\0".as_ptr());
        tally.aborted = true;
        return tally;
    }

    // Mirror the detector's refblock-count derivation so step 2
    // iterates the refcount table identically.
    const MAX_REFTABLE_ENTRIES: u64 = 16 * 1024 * 1024;
    let reftable_entries = {
        let raw = (refcount_table_clusters as u64).saturating_mul(cluster_size / 8);
        let max_entries = actual_size / 8;
        core::cmp::min(raw, max_entries)
    };
    if reftable_entries > MAX_REFTABLE_ENTRIES {
        (call_table.debug_print)(
            b"check: all-tier reftable_entries exceeds bounds; aborting\n\0".as_ptr(),
        );
        tally.aborted = true;
        return tally;
    }

    // ---- Step 1: set INCOMPAT_CORRUPT (header offset 72) --------------
    // Read the 8 incompatible_features bytes, OR in the corrupt bit,
    // write them back, fsync. A failure here leaves the image
    // unmodified (the bit was never written).
    let mut feat_bytes = [0u8; 8];
    if !read_input_byte_range(
        call_table,
        0,
        sector_size,
        qcow2::INCOMPATIBLE_FEATURES_OFFSET as u64,
        feat_bytes.as_mut_ptr(),
        8,
    ) {
        (call_table.debug_print)(
            b"check: all-tier corrupt-bit read failed; aborting (image unmodified)\n\0".as_ptr(),
        );
        tally.aborted = true;
        return tally;
    }
    let features = u64::from_be_bytes(feat_bytes);
    let set_patch = (features | qcow2::INCOMPAT_CORRUPT).to_be_bytes();
    if !write_input_byte_range(
        call_table,
        0,
        sector_size,
        qcow2::INCOMPATIBLE_FEATURES_OFFSET as u64,
        &set_patch,
    ) {
        (call_table.debug_print)(
            b"check: all-tier corrupt-bit set failed; aborting (image unmodified)\n\0".as_ptr(),
        );
        tally.aborted = true;
        return tally;
    }
    let _ = (call_table.fsync_input)(0);
    // From this point on, the corrupt bit is SET on disk. Any abort
    // below LEAVES it set (we do NOT run step 4) so the image refuses
    // read-write open until re-repaired.

    // ---- Step 2: refcount correction pass ----------------------------
    let refblock_ptr = REPAIR_REFBLOCK_BUF as *mut u8;
    let mut reftable_cached_sector: u64 = u64::MAX;
    let mut reftable_cached_buffer = [0u8; MAX_SECTOR_SIZE];
    let mut scratch_bytes: u64 = 0;
    let mut wrote_refblock = false;

    for rt_idx in 0..reftable_entries {
        let rt_byte_off = match rt_idx
            .checked_mul(8)
            .and_then(|v| refcount_table_offset.checked_add(v))
        {
            Some(off) => off,
            None => break,
        };
        if rt_byte_off + 8 > actual_size {
            break;
        }
        let refblock_off = match qcow2::read_u64_be_cached(
            call_table,
            0,
            rt_byte_off,
            sector_size,
            input_capacity,
            &mut reftable_cached_sector,
            reftable_cached_buffer.as_mut_ptr(),
            &mut scratch_bytes,
        ) {
            Some(v) => v,
            None => {
                (call_table.debug_print)(
                    b"check: all-tier reftable read failed; aborting (corrupt bit set)\n\0"
                        .as_ptr(),
                );
                tally.aborted = true;
                return tally;
            }
        };

        if refblock_off == 0 {
            continue;
        }

        // Stage the whole refblock cluster.
        if !read_input_byte_range(
            call_table,
            0,
            sector_size,
            refblock_off,
            refblock_ptr,
            cluster_usize,
        ) {
            (call_table.debug_print)(
                b"check: all-tier refblock read failed; aborting (corrupt bit set)\n\0".as_ptr(),
            );
            tally.aborted = true;
            return tally;
        }
        // SAFETY: per this function's `# Safety` doc — `refblock_ptr` is the
        // base-anchored `REPAIR_REFBLOCK_BUF` scratch (>= `cluster_usize`
        // bytes, guarded clear of the bmp), just filled by the read above,
        // with no other live view of the region.
        let refblock = core::slice::from_raw_parts_mut(refblock_ptr, cluster_usize);

        // Correct against the bmp-derived ground truth: every correct
        // refcount is 0 or 1 in the supported scope. Same cidx math as
        // the detector / leaks-tier pass.
        let fix = match check::qcow2::correct_refcounts_in_refblock(
            refblock,
            entries_per_block,
            refcount_bits,
            |local_idx| {
                Some(
                    match rt_idx
                        .checked_mul(entries_per_block)
                        .and_then(|v| v.checked_add(local_idx))
                    {
                        Some(cidx) => {
                            if bmp.test(cidx) {
                                1
                            } else {
                                0
                            }
                        }
                        // An out-of-range cidx cannot be proven
                        // referenced; treat it as referenced (1) so a
                        // genuinely-referenced entry is never wrongly
                        // freed. (Bounded by the reftable guard above;
                        // defensive only.)
                        None => 1,
                    },
                )
            },
        ) {
            Ok(t) => t,
            Err(_) => {
                (call_table.debug_print)(
                    b"check: all-tier refcount planner error; aborting (corrupt bit set)\n\0"
                        .as_ptr(),
                );
                tally.aborted = true;
                return tally;
            }
        };

        if fix.raised != 0 || fix.lowered != 0 || fix.freed != 0 {
            if !write_input_byte_range(call_table, 0, sector_size, refblock_off, refblock) {
                (call_table.debug_print)(
                    b"check: all-tier refblock write failed; aborting (corrupt bit set)\n\0"
                        .as_ptr(),
                );
                tally.aborted = true;
                return tally;
            }
            wrote_refblock = true;
            tally.raised = tally.raised.saturating_add(fix.raised);
            tally.lowered = tally.lowered.saturating_add(fix.lowered);
            tally.freed = tally.freed.saturating_add(fix.freed);
        }
    }
    if wrote_refblock {
        let _ = (call_table.fsync_input)(0);
    }

    // ---- Step 3: COPIED reconciliation pass --------------------------
    // Stage the active L1, then stage each referenced L2 table into the
    // bounded L2 arena (indexed by L1 index), mirroring snapshot's
    // stage_l2_set. reconcile_copied_flags_for_l1 then rewrites COPIED
    // on every L1 + L2 entry against the bmp-derived refcount.
    let l1_ptr = REPAIR_ALL_L1_BUF as *mut u8;
    if l1_size_bytes > 0
        && !read_input_byte_range(
            call_table,
            0,
            sector_size,
            l1_table_offset,
            l1_ptr,
            l1_size_bytes,
        )
    {
        (call_table.debug_print)(
            b"check: all-tier L1 read failed; aborting (corrupt bit set)\n\0".as_ptr(),
        );
        tally.aborted = true;
        return tally;
    }

    // Stage the L2 tables referenced by the active L1.
    let mut staged: [AllTierStagedL2; REPAIR_ALL_MAX_STAGED_L2] = [AllTierStagedL2 {
        l1_idx: 0,
        host_offset: 0,
    }; REPAIR_ALL_MAX_STAGED_L2];
    let mut staged_count: usize = 0;
    {
        let l1_buf = core::slice::from_raw_parts(l1_ptr, l1_size_bytes);
        let l1_entries = l1_size_bytes / 8;
        for i in 0..l1_entries {
            let entry = u64::from_be_bytes([
                l1_buf[i * 8],
                l1_buf[i * 8 + 1],
                l1_buf[i * 8 + 2],
                l1_buf[i * 8 + 3],
                l1_buf[i * 8 + 4],
                l1_buf[i * 8 + 5],
                l1_buf[i * 8 + 6],
                l1_buf[i * 8 + 7],
            ]);
            let l2_host = entry & qcow2::L1_OFFSET_MASK;
            if l2_host == 0 {
                continue;
            }
            // Over-capacity: more active L2 tables than the bounded
            // staging arena holds, by entry count or by byte extent.
            // `shared::l2_staging` owns both bounds and the snapshot
            // operation shares them; its module comment has the
            // history, including the byte-extent half this port once
            // dropped. Refuse (corrupt bit left set) rather than
            // staging part of the set.
            let Some(stage_addr) =
                REPAIR_ALL_L2_STAGING_ARENA.next_slot(staged_count, cluster_usize)
            else {
                (call_table.debug_print)(
                    b"check: all-tier L2 staging exceeds bound; aborting (corrupt bit set)\n\0"
                        .as_ptr(),
                );
                tally.aborted = true;
                return tally;
            };
            if !read_input_byte_range(
                call_table,
                0,
                sector_size,
                l2_host,
                stage_addr as *mut u8,
                cluster_usize,
            ) {
                (call_table.debug_print)(
                    b"check: all-tier L2 read failed; aborting (corrupt bit set)\n\0".as_ptr(),
                );
                tally.aborted = true;
                return tally;
            }
            staged[staged_count] = AllTierStagedL2 {
                l1_idx: i as u32,
                host_offset: l2_host,
            };
            staged_count += 1;
        }
    }

    // Reconcile COPIED. l2_for_index returns a mutable view of the
    // staged L2 for the given L1 index (raw-pointer reborrow, the same
    // pattern snapshot's StagedL2Set::l2_for_index_mut uses — the walk
    // visits each L1 index once, so no aliasing live views exist).
    // refcount_for_cluster maps a HOST BYTE OFFSET to the bmp-derived
    // refcount via cidx = host_off / cluster_size (the detector's math).
    {
        // SAFETY: `l1_ptr` is the base-anchored `REPAIR_ALL_L1_BUF` scratch
        // (>= `l1_size_bytes`, pre-checked against its limit), just staged,
        // with no other live view.
        let l1_mut = core::slice::from_raw_parts_mut(l1_ptr, l1_size_bytes);
        let staged_ref = &staged;
        match check::qcow2::reconcile_copied_flags_for_l1(
            l1_mut,
            cluster_bits,
            |l1_idx| -> Option<&'static mut [u8]> {
                let mut k = 0usize;
                while k < staged_count {
                    if staged_ref[k].l1_idx == l1_idx {
                        let ptr = (REPAIR_ALL_L2_STAGING + k * cluster_usize) as *mut u8;
                        // SAFETY: staged slot k spans [REPAIR_ALL_L2_STAGING +
                        // k*cluster_usize, + cluster_usize), which the staging
                        // guard proved stays within the arena; the walk visits
                        // each L1 index once, so this reborrow is the only live
                        // view of slot k.
                        return Some(core::slice::from_raw_parts_mut(ptr, cluster_usize));
                    }
                    k += 1;
                }
                None
            },
            |host_off| {
                Some(if bmp.test(host_off / cluster_size) {
                    1
                } else {
                    0
                })
            },
            extended_l2,
        ) {
            Ok(n) => {
                tally.copied_rewritten = tally.copied_rewritten.saturating_add(n);
            }
            Err(_) => {
                (call_table.debug_print)(
                    b"check: all-tier COPIED planner error; aborting (corrupt bit set)\n\0"
                        .as_ptr(),
                );
                tally.aborted = true;
                return tally;
            }
        }
    }

    // Write back the active L1 and every staged L2 (each was visited
    // by the reconciler). Any failure aborts with the corrupt bit set.
    if l1_size_bytes > 0 {
        let l1_back = core::slice::from_raw_parts(l1_ptr, l1_size_bytes);
        if !write_input_byte_range(call_table, 0, sector_size, l1_table_offset, l1_back) {
            (call_table.debug_print)(
                b"check: all-tier L1 write failed; aborting (corrupt bit set)\n\0".as_ptr(),
            );
            tally.aborted = true;
            return tally;
        }
    }
    for k in 0..staged_count {
        let l2_ptr = (REPAIR_ALL_L2_STAGING + k * cluster_usize) as *const u8;
        let l2_back = core::slice::from_raw_parts(l2_ptr, cluster_usize);
        if !write_input_byte_range(call_table, 0, sector_size, staged[k].host_offset, l2_back) {
            (call_table.debug_print)(
                b"check: all-tier L2 write failed; aborting (corrupt bit set)\n\0".as_ptr(),
            );
            tally.aborted = true;
            return tally;
        }
    }
    let _ = (call_table.fsync_input)(0);

    // ---- Step 4: clear INCOMPAT_CORRUPT ------------------------------
    // Only reached when steps 1-3 fully succeeded, so the image is
    // clean by construction (corruptions == 0 was the gate; all
    // remaining issues were refcount/leak/COPIED, now corrected to the
    // bmp ground truth). Re-read the features (they may have other bits
    // set), clear the corrupt bit, write back, fsync. A failure here
    // leaves the corrupt bit set -> INCOMPLETE (still safe: the image
    // refuses RW open rather than silently mis-reading).
    let mut feat_bytes2 = [0u8; 8];
    if !read_input_byte_range(
        call_table,
        0,
        sector_size,
        qcow2::INCOMPATIBLE_FEATURES_OFFSET as u64,
        feat_bytes2.as_mut_ptr(),
        8,
    ) {
        (call_table.debug_print)(
            b"check: all-tier corrupt-bit re-read failed; aborting (corrupt bit set)\n\0".as_ptr(),
        );
        tally.aborted = true;
        return tally;
    }
    let features2 = u64::from_be_bytes(feat_bytes2);
    let clear_patch = (features2 & !qcow2::INCOMPAT_CORRUPT).to_be_bytes();
    if !write_input_byte_range(
        call_table,
        0,
        sector_size,
        qcow2::INCOMPATIBLE_FEATURES_OFFSET as u64,
        &clear_patch,
    ) {
        (call_table.debug_print)(
            b"check: all-tier corrupt-bit clear failed; aborting (corrupt bit set)\n\0".as_ptr(),
        );
        tally.aborted = true;
        return tally;
    }
    let _ = (call_table.fsync_input)(0);

    tally
}

/// Read a refcount entry from a sector buffer at a given byte
/// offset.
///
/// `base_offset` is the byte offset within `buf` where the
/// refcount block data begins (non-zero when sector_size >
/// cluster_size and the block starts mid-sector).
/// `entry_index` is the index of the entry relative to
/// `base_offset`.
/// `refcount_bits` must be 1, 2, 4, 8, 16, 32, or 64.
///
/// Sub-byte widths use little-endian bit ordering within each
/// byte (entry 0 at the LSB), matching QEMU's implementation.
fn read_refcount_from_buffer_at(
    buf: &[u8; MAX_SECTOR_SIZE],
    base_offset: usize,
    entry_index: usize,
    refcount_bits: u32,
) -> u64 {
    // Defensive bounds check: base_offset must be within the
    // sector buffer.  Callers maintain this invariant via
    // entries_this_sector, but we check explicitly for defence
    // in depth in this security-critical code.
    if base_offset >= MAX_SECTOR_SIZE {
        return 0;
    }
    match refcount_bits {
        1 | 2 | 4 => {
            let entries_per_byte = 8 / refcount_bits as usize;
            let byte_idx = base_offset + entry_index / entries_per_byte;
            let bit_pos = (entry_index % entries_per_byte) * refcount_bits as usize;
            let mask = (1u64 << refcount_bits) - 1;
            (buf[byte_idx] as u64 >> bit_pos) & mask
        }
        8 => buf[base_offset + entry_index] as u64,
        16 => {
            let off = base_offset + entry_index * 2;
            u16::from_be_bytes([buf[off], buf[off + 1]]) as u64
        }
        32 => {
            let off = base_offset + entry_index * 4;
            u32::from_be_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]]) as u64
        }
        64 => {
            let off = base_offset + entry_index * 8;
            u64::from_be_bytes([
                buf[off],
                buf[off + 1],
                buf[off + 2],
                buf[off + 3],
                buf[off + 4],
                buf[off + 5],
                buf[off + 6],
                buf[off + 7],
            ])
        }
        _ => 0,
    }
}

/// Get the call table from the fixed address
unsafe fn get_call_table() -> &'static CallTable {
    &*(CALL_TABLE_ADDR as *const CallTable)
}

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    unsafe {
        let call_table = get_call_table();
        if call_table.magic == CallTable::MAGIC {
            (call_table.send_error)(b"panic\0".as_ptr(), b"check\0".as_ptr(), 0, 0xDEAD);
        }
    }
    loop {
        core::hint::spin_loop();
    }
}
