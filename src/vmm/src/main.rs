//! KVM VMM with separate core and operation binaries.
//!
//! This VMM loads two separate binaries:
//! - Core binary (0x10000): Device initialization, call table setup
//! - Operation binary (0x30000): Specific operation (copy, info, etc.)
//!
//! The core initializes virtio-block devices and sets up a call table at
//! CALL_TABLE_ADDR (0xF0000) with function pointers for I/O operations.
//! The operation binary reads this call table to perform its work.
//!
//! This architecture reduces attack surface by only loading the operation
//! needed for the current task.
//!
//! Features:
//! - Input virtio-block device (read-only)
//! - Optional output virtio-block device (writable, for copy operations)
//! - Configurable sector sizes
//! - Sparse output files (grow on demand)
//! - ioeventfd optimization for queue notifications
//! - InfoResult reading for info operations

mod backing;
mod chain;
mod chain_devices;
mod chain_discovery;
mod chain_print;
mod check_report;
mod config;
mod created_files;
mod error;
mod escape;
mod fetch;
mod guest_vm;
mod image_format;
mod image_lock;
mod info_error;
mod info_probe;
mod io_thread;
mod ioevent;
mod kvm_stats;
mod output_extents;
mod output_file;
mod output_finish;
mod runtime_files;
mod sector_rounding;
mod serial;
mod size;
mod stats;
mod version;
mod vhdx_output;
mod virtio;
mod vmdk_convert;
mod vmdk_create;

use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bench::{BenchParamError, BenchParams};
use clap::{Args, Parser, Subcommand, ValueEnum};
use dd::compute_dd_window;
use guest_protocol::{
    guest_, vmm_config, vmm_config_chain, vmm_config_chain_with_output, vmm_config_input_only,
};
use kvm_bindings::kvm_userspace_memory_region;
use kvm_ioctls::{Kvm, VcpuExit};
use log::{debug, info, warn};
use vm_memory::{Bytes, GuestAddress, GuestMemoryBackend, GuestMemoryMmap};

use backing::{input_byte_length, BackingStore, PathOrigin};
use chain::{
    is_windows_reference, peek_is_qcow2_v3, peek_is_vmdk_descriptor, reference_spells_path,
    validate_backing_path, validate_backing_write_target, BackingChain, ChainError, ChainImage,
    DifferencingComposition, ImageFormat,
};
use chain_devices::{
    chain_devices_base, open_chain_devices, open_chain_devices_rw, write_chain_config,
    write_chain_config_header, write_chain_device_entries, write_single_image_chain_config,
    write_standalone_device_entry, MAX_CHAIN_DEVICES,
};
use chain_discovery::{discover_backing_chain, refuse_windows_backing_argument, ChainUse};
use chain_print::{
    file_disk_size, measure_extent_files, print_backing_chain, print_backing_chain_json,
    sum_with_descriptor,
};
use created_files::CreatedOutputCleanup;
use escape::{json_escape, terminal_safe, terminal_safe_path};
use guest_vm::{
    create_guest_memory, device_vq_base, load_guest_binary, read_mmio_data, run_guest, setup_cpuid,
    setup_gdt, setup_page_tables, setup_regs, setup_sregs, write_mmio_data, DeviceSet,
    CHAIN_CONFIG_ADDR, GDT_BASE, GUEST_CODE_BASE, GUEST_MEM_SIZE, MAX_SECTOR_SIZE,
    OPERATION_CONFIG_ADDR, OPERATION_LOAD_ADDR, PAGE_TABLE_BASE, STACK_BASE, STACK_SIZE, STACK_TOP,
};
use image_format::{
    image_format_name, IMAGE_FORMAT_LUKS, IMAGE_FORMAT_QCOW1, IMAGE_FORMAT_QCOW2, IMAGE_FORMAT_RAW,
    IMAGE_FORMAT_UNKNOWN, IMAGE_FORMAT_VHD, IMAGE_FORMAT_VHDX, IMAGE_FORMAT_VMDK3,
    IMAGE_FORMAT_VMDK4,
};
use info_probe::{
    execute_info_operation, execute_info_operation_on, DescribedInput, INFO_CONFIG_FLAG_DETAILED,
    INFO_CONFIG_FLAG_SECURITY_CHECK, INFO_CONFIG_FLAG_UNSAFE_QUIRKS, INFO_CONFIG_MAGIC,
};
use ioevent::IoEvent;
use output_extents::{write_output_config, OutputExtentTable};
use output_file::{
    apply_preallocation, fill_zeros, preallocation_is_noop_format, preallocation_metadata_refusal,
    remove_output_file, EmptyOutputCleanup,
};
use output_finish::{
    check_structured_no_create_target, flush_error, flush_one_output, open_finished_output,
    output_paths_to_flush, structured_convert_target, FinishedOutput, NoCreateFinish,
};
use runtime_files::get_binary_path;
use sector_rounding::{image_unroundable, sector_rounded, sector_rounded_length, unroundable};
use serial::failure::{
    info_without_a_result, input_read_failure_error, luks_structured_target_error,
    vhd_footer_checksum_error, IoFailureContext, IoFailureSide,
};
use serial::{
    format_message, DebugBuffer, SerialDecoder, SerialTransmitter, DEBUG_PORT, SERIAL_PORT,
};
use size::{
    format_size_human, parse_memory_size, parse_qemu_img_size, parse_qemu_size_classified,
    QemuImgSizeError,
};
use stats::VmmStats;
use version::resolve_output_profile;
use vhdx_output::{check_vhdx_virtual_size, open_fixed_vhdx_output};
use virtio::VirtioBlockDevice;
use vmdk_create::{
    is_vmdk_flat_create, is_vmdk_split_flat_create, is_vmdk_split_sparse_create,
    run_create_vmdk_flat, run_create_vmdk_split_flat, run_create_vmdk_split_sparse,
    validate_vmdk_flat_create_args, validate_vmdk_split_sparse_create_args, vmdk_flat_descriptor,
    vmdk_flat_extent_path,
};

// CopyConfig constants (must match shared crate)
const COPY_CONFIG_MAGIC: u32 = 0x434F5059; // "COPY"
const COPY_CONFIG_FLAG_VERIFY: u32 = 1 << 0;
const COPY_CONFIG_FLAG_SKIP_ZEROS: u32 = 1 << 1;
#[allow(dead_code)]
const COPY_CONFIG_FLAG_VERBOSE: u32 = 1 << 31;

const INFO_CONFIG_FLAG_EXTRA_DETAIL: u32 = 1 << 3;
const INFO_CONFIG_FLAG_VERBOSE: u32 = 1 << 31;

// CheckConfig constants (must match shared crate)
const CHECK_CONFIG_MAGIC: u32 = 0x43484543; // "CHEC"
#[allow(dead_code)]
const CHECK_CONFIG_FLAG_REPAIR: u32 = 1 << 0;
// Mirrors shared::CheckConfig::FLAG_REPAIR_ALL (1 << 4): selects the
// lossy `all` tier (refcount recount + COPIED reconciliation). Only
// meaningful in addition to CHECK_CONFIG_FLAG_REPAIR; set when the
// CLI receives `--repair=all`.
#[allow(dead_code)]
const CHECK_CONFIG_FLAG_REPAIR_ALL: u32 = 1 << 4;
#[allow(dead_code)]
const CHECK_CONFIG_FLAG_QUIET: u32 = 1 << 1;
#[allow(dead_code)]
const CHECK_CONFIG_FLAG_UNSAFE_QUIRKS: u32 = 1 << 2;
const CHECK_CONFIG_FLAG_CHAIN: u32 = 1 << 3;
#[allow(dead_code)]
const CHECK_CONFIG_FLAG_VERBOSE: u32 = 1 << 31;

// CompareConfig constants (must match shared crate)
const COMPARE_CONFIG_MAGIC: u32 = 0x434D5052; // "CMPR"
const COMPARE_CONFIG_FLAG_STRICT: u32 = 1 << 0;
#[allow(dead_code)]
const COMPARE_CONFIG_FLAG_QUIET: u32 = 1 << 1;
#[allow(dead_code)]
const COMPARE_CONFIG_FLAG_DECRYPT_AES: u32 = 1 << 2;
#[allow(dead_code)]
const COMPARE_CONFIG_FLAG_VERBOSE: u32 = 1 << 31;

// ConvertConfig constants (must match shared crate)
const CONVERT_CONFIG_MAGIC: u32 = 0x434F4E56; // "CONV"
const CONVERT_CONFIG_FLAG_SKIP_ZEROS: u32 = 1 << 0;
const CONVERT_CONFIG_FLAG_COMPRESS: u32 = 1 << 1;
#[allow(dead_code)]
const CONVERT_CONFIG_FLAG_DECRYPT_AES: u32 = 1 << 2;
const CONVERT_CONFIG_FLAG_EXTENDED_L2: u32 = 1 << 3;
const CONVERT_CONFIG_FLAG_ENCRYPT_LUKS: u32 = 1 << 4;
// Mirrors ConvertConfig::FLAG_DD_WINDOW in the shared crate.
const CONVERT_CONFIG_FLAG_DD_WINDOW: u32 = 1 << 5;
// Mirrors ConvertConfig::FLAG_VHDX_FIXED in the shared crate.
const CONVERT_CONFIG_FLAG_VHDX_FIXED: u32 = 1 << 6;
// The bit the guest routes a split sparse VMDK output on, taken from the
// shared crate rather than restated: a host setting a bit the guest does
// not read would have it write a single-file image into the first extent
// and report success.
const CONVERT_CONFIG_FLAG_VMDK_SPLIT_SPARSE: u32 = shared::ConvertConfig::FLAG_VMDK_SPLIT_SPARSE;
#[allow(dead_code)]
const CONVERT_CONFIG_FLAG_VERBOSE: u32 = 1 << 31;

// MeasureConfig constants (must match shared crate)
const MEASURE_CONFIG_MAGIC: u32 = 0x4D454153; // "MEAS"
#[allow(dead_code)]
const MEASURE_CONFIG_FLAG_EXTENDED_L2: u32 = 1 << 0;
#[allow(dead_code)]
const MEASURE_CONFIG_FLAG_LAZY_REFCOUNTS: u32 = 1 << 1;
#[allow(dead_code)]
const MEASURE_CONFIG_FLAG_COMPAT_V3: u32 = 1 << 2;
#[allow(dead_code)]
const MEASURE_CONFIG_FLAG_COMPRESS: u32 = 1 << 3;
#[allow(dead_code)]
const MEASURE_CONFIG_PREALLOC_OFF: u32 = 0 << 4;
#[allow(dead_code)]
const MEASURE_CONFIG_PREALLOC_METADATA: u32 = 1 << 4;
#[allow(dead_code)]
const MEASURE_CONFIG_PREALLOC_FALLOC: u32 = 2 << 4;
#[allow(dead_code)]
const MEASURE_CONFIG_PREALLOC_FULL: u32 = 3 << 4;
// Bit 6: measure a fixed-subformat VHDX (`-O vhdx -o subformat=fixed`).
const MEASURE_CONFIG_FLAG_VHDX_FIXED: u32 = 1 << 6;

// MeasureResult constants (must match shared crate)
const MEASURE_RESULT_MAGIC: u32 = 0x4D524553; // "MRES"
const MEASURE_RESULT_ERROR_OK: u32 = 0;
const MEASURE_RESULT_ERROR_OVERFLOW: u32 = 1;
const MEASURE_RESULT_ERROR_INVALID_OPTION: u32 = 2;
const MEASURE_RESULT_ERROR_INVALID_SIZE: u32 = 3;
const MEASURE_RESULT_ERROR_MALFORMED_BLOCK_TABLE: u32 = 4;
const MEASURE_RESULT_ERROR_TOO_LARGE: u32 = shared::MeasureResult::ERROR_TOO_LARGE;

// MapConfig constants (must match shared::MapConfig)
const MAP_CONFIG_MAGIC: u32 = 0x4D41505F; // "MAP_"
const MAP_CONFIG_FLAG_VERBOSE: u32 = 1 << 31;

// MapResult constants (must match shared::MapResult)
// Kept for symmetry with the other operations' magic constants
// and for future host-side use (e.g. directly inspecting a
// MapResult FFI struct in shared memory). The current host path
// consumes MapResultMessage from the serial channel, which
// doesn't carry the FFI magic.
#[allow(dead_code)]
const MAP_RESULT_MAGIC: u32 = 0x4D505253; // "MPRS"
const MAP_RESULT_ERROR_OK: u32 = 0;
const MAP_RESULT_ERROR_INVALID_SOURCE: u32 = 1;
const MAP_RESULT_ERROR_INVALID_OPTION: u32 = 2;
const MAP_RESULT_ERROR_HAS_BACKING: u32 = 3;
const MAP_RESULT_ERROR_IO: u32 = 4;
const MAP_RESULT_ERROR_MALFORMED_BLOCK_TABLE: u32 = 5;

// SnapshotConfig constants (must match shared::SnapshotConfig)
const SNAPSHOT_CONFIG_MAGIC: u32 = 0x534E4150; // "SNAP"
const SNAPSHOT_CONFIG_MODE_LIST: u32 = 0;
#[allow(dead_code)]
const SNAPSHOT_CONFIG_MODE_APPLY: u32 = 1;
const SNAPSHOT_CONFIG_MODE_CREATE: u32 = 2;
#[allow(dead_code)]
const SNAPSHOT_CONFIG_MODE_DELETE: u32 = 3;
const SNAPSHOT_CONFIG_FLAG_QUIET: u32 = 1 << 0;
const SNAPSHOT_CONFIG_FLAG_FORCE_SHARE: u32 = 1 << 1;
const SNAPSHOT_CONFIG_FLAG_VERBOSE: u32 = 1 << 31;

// SnapshotResult constants (must match shared::SnapshotResult)
// The host consumes SnapshotResultMessage from the serial channel
// for the error code; the magic constant is retained for symmetry
// with the other operations.
#[allow(dead_code)]
const SNAPSHOT_RESULT_MAGIC: u32 = 0x534E5253; // "SNRS"
const SNAPSHOT_RESULT_ERROR_OK: u32 = 0;
const SNAPSHOT_RESULT_ERROR_UNSUPPORTED_FORMAT: u32 = 1;
const SNAPSHOT_RESULT_ERROR_UNSUPPORTED_FEATURE: u32 = 2;
const SNAPSHOT_RESULT_ERROR_NOT_FOUND: u32 = 3;
const SNAPSHOT_RESULT_ERROR_DUPLICATE_NAME: u32 = 4;
const SNAPSHOT_RESULT_ERROR_REFCOUNT_OVERFLOW: u32 = 5;
const SNAPSHOT_RESULT_ERROR_ALLOCATION_FAILED: u32 = 6;
const SNAPSHOT_RESULT_ERROR_SNAPSHOT_TABLE_FULL: u32 = 7;
const SNAPSHOT_RESULT_ERROR_IO: u32 = 8;
const SNAPSHOT_RESULT_ERROR_L1_SIZE_MISMATCH: u32 = 9;
const SNAPSHOT_RESULT_ERROR_INVALID_UTF8: u32 = 10;
const SNAPSHOT_RESULT_ERROR_INVALID_CONFIG: u32 = 11;
const SNAPSHOT_RESULT_ERROR_PARSE_FAILED: u32 = 12;

// CreateConfig constants (must match shared crate)
const CREATE_CONFIG_MAGIC: u32 = 0x43524541; // "CREA"
#[allow(dead_code)]
const CREATE_CONFIG_FLAG_EXTENDED_L2: u32 = 1 << 0;
#[allow(dead_code)]
const CREATE_CONFIG_FLAG_LAZY_REFCOUNTS: u32 = 1 << 1;
#[allow(dead_code)]
const CREATE_CONFIG_FLAG_COMPAT_V3: u32 = 1 << 2;
#[allow(dead_code)]
const CREATE_CONFIG_FLAG_BACKING_UNSAFE: u32 = 1 << 3;
// Preallocation mode lives at bits 4-5 of CreateConfig.flags, mirroring
// MeasureConfig. Decoded back into the Preallocation enum by the guest.
#[allow(dead_code)]
const CREATE_CONFIG_PREALLOC_OFF: u32 = 0 << 4;
#[allow(dead_code)]
const CREATE_CONFIG_PREALLOC_METADATA: u32 = 1 << 4;
#[allow(dead_code)]
const CREATE_CONFIG_PREALLOC_FALLOC: u32 = 2 << 4;
#[allow(dead_code)]
const CREATE_CONFIG_PREALLOC_FULL: u32 = 3 << 4;
// A fixed VHDX with `-o block_state_zero=off`: every payload BAT entry is
// FULLY_PRESENT rather than ZERO. Clear means qemu-img's default.
const CREATE_CONFIG_FLAG_VHDX_FULLY_PRESENT: u32 = 1 << 6;
const CREATE_CONFIG_MAX_BACKING_FILE: usize = 1024;

#[allow(dead_code)]
// The create result ABI is defined once, in `shared::CreateResult`, and
// named here so `create_error_detail` can match on it. Deriving each
// constant from `shared` rather than repeating its literal means a code
// that is added on one side and not the other is a build failure, not a
// wrong error message at runtime (issue #580 tracks giving these codes a
// payload channel; this only closes the numbering hazard).
const CREATE_RESULT_MAGIC: u32 = shared::CreateResult::MAGIC;
const CREATE_RESULT_ERROR_OK: u32 = shared::CreateResult::ERROR_OK;
const CREATE_RESULT_ERROR_INVALID_OPTION: u32 = shared::CreateResult::ERROR_INVALID_OPTION;
const CREATE_RESULT_ERROR_INVALID_SIZE: u32 = shared::CreateResult::ERROR_INVALID_SIZE;
const CREATE_RESULT_ERROR_SCRATCH_TOO_SMALL: u32 = shared::CreateResult::ERROR_SCRATCH_TOO_SMALL;
const CREATE_RESULT_ERROR_BACKING_READ_FAILED: u32 =
    shared::CreateResult::ERROR_BACKING_READ_FAILED;
const CREATE_RESULT_ERROR_BACKING_PARSE_FAILED: u32 =
    shared::CreateResult::ERROR_BACKING_PARSE_FAILED;
const CREATE_RESULT_ERROR_BACKING_TOO_LONG: u32 = shared::CreateResult::ERROR_BACKING_TOO_LONG;
const CREATE_RESULT_ERROR_WRITE_FAILED: u32 = shared::CreateResult::ERROR_WRITE_FAILED;
const CREATE_RESULT_ERROR_UNSUPPORTED_FORMAT: u32 = shared::CreateResult::ERROR_UNSUPPORTED_FORMAT;
const CREATE_RESULT_ERROR_BACKING_FORMAT_UNSUPPORTED: u32 =
    shared::CreateResult::ERROR_BACKING_FORMAT_UNSUPPORTED;
const CREATE_RESULT_ERROR_BACKING_SIZE_TOO_LARGE: u32 =
    shared::CreateResult::ERROR_BACKING_SIZE_TOO_LARGE;
const CREATE_RESULT_ERROR_BACKING_DIFFERENCING: u32 =
    shared::CreateResult::ERROR_BACKING_DIFFERENCING;
const CREATE_RESULT_ERROR_PARENT_NAME_TOO_LONG: u32 =
    shared::CreateResult::ERROR_PARENT_NAME_TOO_LONG;
const CREATE_RESULT_ERROR_PARENT_FORMAT_MISMATCH: u32 =
    shared::CreateResult::ERROR_PARENT_FORMAT_MISMATCH;
const CREATE_RESULT_ERROR_PARENT_PATH_NOT_REPRESENTABLE: u32 =
    shared::CreateResult::ERROR_PARENT_PATH_NOT_REPRESENTABLE;
const CREATE_RESULT_ERROR_PARENT_SIZE_MISMATCH: u32 =
    shared::CreateResult::ERROR_PARENT_SIZE_MISMATCH;
const CREATE_RESULT_ERROR_OUTPUT_CONFIG_UNSOUND: u32 =
    shared::CreateResult::ERROR_OUTPUT_CONFIG_UNSOUND;

// ResizeConfig constants (must match shared crate)
const RESIZE_CONFIG_MAGIC: u32 = 0x52455349; // "RESI"
const REBASE_CONFIG_MAGIC: u32 = 0x52454241; // "REBA"
const REBASE_CONFIG_FLAG_UNSAFE: u32 = 1 << 0;
#[allow(dead_code)]
const REBASE_CONFIG_FLAG_QUIET: u32 = 1 << 1;
const REBASE_CONFIG_FLAG_DETACH: u32 = 1 << 2;
const COMMIT_CONFIG_MAGIC: u32 = 0x434F4D4D; // "COMM"
const COMMIT_CONFIG_FLAG_QUIET: u32 = 1 << 0;
const RESIZE_CONFIG_FLAG_SHRINK: u32 = 1 << 0;
#[allow(dead_code)]
const RESIZE_CONFIG_FLAG_EXTENDED_L2: u32 = 1 << 1;
#[allow(dead_code)]
const RESIZE_CONFIG_FLAG_QUIET: u32 = 1 << 2;
#[allow(dead_code)]
const RESIZE_CONFIG_PREALLOC_OFF: u32 = 0 << 4;
const RESIZE_CONFIG_PREALLOC_METADATA: u32 = 1 << 4;
const RESIZE_CONFIG_PREALLOC_FALLOC: u32 = 2 << 4;
const RESIZE_CONFIG_PREALLOC_FULL: u32 = 3 << 4;

// ResizeResult constants (must match shared crate)
#[allow(dead_code)]
const RESIZE_RESULT_MAGIC: u32 = 0x52524553; // "RRES"
const RESIZE_RESULT_ACTION_NOOP: u32 = 0;
const RESIZE_RESULT_ACTION_GROW: u32 = 1;
const RESIZE_RESULT_ACTION_SHRINK: u32 = 2;
const RESIZE_RESULT_ERROR_OK: u32 = 0;
const RESIZE_RESULT_ERROR_INVALID_OPTION: u32 = 1;
const RESIZE_RESULT_ERROR_INVALID_NEW_SIZE: u32 = 2;
const RESIZE_RESULT_ERROR_SHRINK_WITHOUT_FLAG: u32 = 3;
const RESIZE_RESULT_ERROR_SHRINK_BELOW_ALLOCATED: u32 = 4;
const RESIZE_RESULT_ERROR_UNSUPPORTED_FORMAT: u32 = 5;
const RESIZE_RESULT_ERROR_UNSUPPORTED_SUBFORMAT: u32 = 6;
const RESIZE_RESULT_ERROR_UNSUPPORTED_SHRINK: u32 = 7;
const RESIZE_RESULT_ERROR_PREALLOCATION_UNSUPPORTED: u32 = 8;
const RESIZE_RESULT_ERROR_SCRATCH_TOO_SMALL: u32 = 9;
const RESIZE_RESULT_ERROR_READ_FAILED: u32 = 10;
const RESIZE_RESULT_ERROR_WRITE_FAILED: u32 = 11;
const RESIZE_RESULT_ERROR_PARSE_FAILED: u32 = 12;
const RESIZE_RESULT_ERROR_HEADER_MISMATCH: u32 = 13;
const RESIZE_RESULT_ERROR_BITMAPS_UNSUPPORTED: u32 = 14;
const RESIZE_RESULT_ERROR_FIXED_VHDX: u32 = 15;
const RESIZE_RESULT_ERROR_SHRINK_DISCARDS_SNAPSHOT_DATA: u32 = 16;
const RESIZE_RESULT_ERROR_SHRINK_DISCARDS_COMPRESSED: u32 = 17;
const RESIZE_RESULT_ERROR_ENCRYPTED_UNSUPPORTED: u32 = 18;
const RESIZE_RESULT_ERROR_BACKING_METADATA_TOO_LARGE: u32 =
    shared::ResizeResult::ERROR_BACKING_METADATA_TOO_LARGE;

// CheckResult flag constants (must match shared crate)
const CHECK_RESULT_FLAG_VALID: u32 = 1 << 0;
#[allow(dead_code)]
const CHECK_RESULT_FLAG_HAS_LEAKS: u32 = 1 << 1;
#[allow(dead_code)]
const CHECK_RESULT_FLAG_HAS_CORRUPTIONS: u32 = 1 << 2;
#[allow(dead_code)]
const CHECK_RESULT_FLAG_DIRTY: u32 = 1 << 3;
#[allow(dead_code)]
const CHECK_RESULT_FLAG_CORRUPT_BIT: u32 = 1 << 4;
#[allow(dead_code)]
const CHECK_RESULT_FLAG_INCOMPLETE: u32 = 1 << 5;
const CHECK_RESULT_FLAG_NOT_SUPPORTED: u32 = 1 << 6;
// Set when an in-place --repair could not fully reconcile the image and
// some issues remain. Mirrors shared::CheckResult::FLAG_REPAIR_INCOMPLETE
// (1 << 8). This bit travels to the host inside CheckResult.flags,
// alongside the per-class repaired_leaks / repaired_refcounts /
// repaired_corruptions counters carried by the CheckResultMessage protobuf.
const CHECK_RESULT_FLAG_REPAIR_INCOMPLETE: u32 = 1 << 8;
// Mirrors shared::CheckResult::FLAG_HAS_BACKING (1 << 9): the image names
// a backing file, which the host then confirms resolves.
const CHECK_RESULT_FLAG_HAS_BACKING: u32 = 1 << 9;

// InfoResult constants (must match shared crate)
// These are defined for future use when parsing results from guest
#[allow(dead_code)]
const INFO_RESULT_MAGIC: u32 = 0x52455355; // "RESU"
#[allow(dead_code)]
const INFO_RESULT_FLAG_HAS_BACKING_FILE: u32 = 1 << 0;
#[allow(dead_code)]
const INFO_RESULT_FLAG_HAS_EXTERNAL_DATA: u32 = 1 << 1;
// Consumed by should_emit_encrypted_line (both info emitters).
const INFO_RESULT_FLAG_ENCRYPTED: u32 = 1 << 2;
#[allow(dead_code)]
const INFO_RESULT_FLAG_COMPRESSED: u32 = 1 << 3;
#[allow(dead_code)]
const INFO_RESULT_FLAG_HAS_SNAPSHOTS: u32 = 1 << 4;
#[allow(dead_code)]
const INFO_RESULT_FLAG_DIRTY: u32 = 1 << 5;
#[allow(dead_code)]
const INFO_RESULT_FLAG_CORRUPT: u32 = 1 << 6;

// Maximum QCOW2 cluster size supported (must match guest's MAX_CLUSTER_SIZE)
const MAX_CLUSTER_SIZE: usize = 2 * 1024 * 1024; // 2MB

/// The virtual size `create` records for a requested `SIZE`: the
/// parsed byte count rounded **up** to a 512-byte sector, which is
/// what qemu-img records for every format.
///
/// qemu rounds in each driver's create path -- qcow2 with
/// `ROUND_UP(size, BDRV_SECTOR_SIZE)`, and the raw file ends up
/// sector-sized the same way -- so it applies to a bare byte count as
/// well as to a fraction that lands between sectors. Measured against
/// qemu-img 10.0.13: a 1025-byte ask gives a 1536-byte raw file and a
/// qcow2, VHDX and VMDK header that all say 1536.
///
/// instar used to round the other way. The raw path recorded the exact
/// byte count (1025), and the formats that state a size in sectors
/// truncated it: `create -f qcow2 x 1025` wrote a header saying 1024,
/// and `create -f qcow2 x 511` wrote a **zero-byte** image, because
/// the guest divides the size it is given into sectors. Rounding here,
/// once, before any path sees the value, is what makes all of them
/// agree with qemu-img: the guest's division is then exact.
///
/// `vpc` and `vmdk` round further still -- a VHD footer to its CHS
/// geometry, a sparse VMDK's recorded capacity to a grain (#904) --
/// and that is each format's own rounding on top of this one.
fn create_recorded_size(size: &str) -> Result<u64, Box<dyn std::error::Error>> {
    let parsed = parse_memory_size(size)?;
    parsed
        .checked_next_multiple_of(512)
        .ok_or_else(|| format!("create: SIZE {parsed} rounded up to a sector overflows").into())
}

/// Parse `[+-]SIZE[bkKMGTPE]`.  Returns the parsed `ParsedResizeSize`
/// which the caller resolves against `current_virtual_size`.
fn parse_resize_size(s: &str) -> Result<ParsedResizeSize, Box<dyn std::error::Error>> {
    let s = s.trim();
    if s.is_empty() {
        return Err("empty size string".into());
    }
    if let Some(rest) = s.strip_prefix('+') {
        Ok(ParsedResizeSize::Add(parse_qemu_img_size(rest)?))
    } else if let Some(rest) = s.strip_prefix('-') {
        Ok(ParsedResizeSize::Subtract(parse_qemu_img_size(rest)?))
    } else {
        Ok(ParsedResizeSize::Absolute(parse_qemu_img_size(s)?))
    }
}

/// The `disk size` column's text: a size, or what is printed when there is
/// no allocation to report.
///
/// The word is `qemu-img`'s, measured against version 10.0.13 on an image
/// served over HTTP, which prints `disk size: unavailable` for the image and
/// for its protocol child. It is not a dash and not a zero, and a zero would
/// be worse than either: an image whose allocation is unknown would read as
/// an image occupying no space, which is a statement about sparseness that
/// nobody made.
fn format_disk_size(size: Option<u64>, qemu_compat: bool) -> String {
    match size {
        Some(size) => format_size_human(size, qemu_compat),
        None => "unavailable".to_string(),
    }
}

/// True when qemu-img would print the encrypted marker for this image
/// (`encrypted: yes` in human output, `"encrypted": true` in JSON).
///
/// Driven by `INFO_RESULT_FLAG_ENCRYPTED`, which the guest sets for a
/// qcow1 AES header (`crypt_method != 0`), a qcow2 encrypted header, or
/// a LUKS container. LUKS is gated OUT: qemu-img prints no encrypted
/// line for a bare LUKS container, and instar's hand-maintained LUKS
/// goldens pin that (no-line) output — emitting the marker for LUKS
/// would break them byte-for-byte.
fn should_emit_encrypted_line(info: &guest_::InfoResultMessage) -> bool {
    info.flags & INFO_RESULT_FLAG_ENCRYPTED != 0 && info.format != "luks"
}

/// The protocol driver qemu-img names for an input's `/file` child.
///
/// qemu-img's `host_device` driver claims every block and character
/// device, and `file` everything else (measured against qemu-img
/// 10.0.13 on `/dev/null` and a loop device). A path that cannot be
/// stat'd is called a file, the answer for every input this was printed
/// for before device nodes could be opened at all (issue #1030).
fn protocol_driver(path: &str) -> &'static str {
    use std::os::unix::fs::FileTypeExt;

    match std::fs::metadata(path) {
        Ok(meta) if meta.file_type().is_block_device() || meta.file_type().is_char_device() => {
            "host_device"
        }
        _ => "file",
    }
}

/// The per-file figures one `info` rendering needs.
///
/// A VMDK descriptor that resolves to separate extent files is several
/// files on disk — monolithicFlat as much as the twoGbMaxExtent* split
/// subformats — and qemu-img reports the image's allocation as the sum
/// over the descriptor and every extent, while each protocol child still
/// reports the allocation and the length of its own file. Those figures
/// cannot be derived from one number, so they are measured together here
/// rather than at each print site, which is how the sum came to be
/// missing (issue #922).
struct InfoDiskSizes {
    /// The input file's own allocation: the `/file` child's figure, and
    /// the whole image's for every single-file format. `None` for an input
    /// whose allocation nobody on this machine can measure, which is a
    /// remote one: a server reports the length of the object it serves and
    /// says nothing about how much space its own copy occupies.
    descriptor: Option<u64>,
    /// Each resolved flat extent's own allocation, in descriptor order.
    /// Empty for an image that is a single file.
    extents: Vec<u64>,
    /// Each resolved extent file's own length, in descriptor order, as
    /// its protocol child reports it. Empty for an image that is a
    /// single file.
    extent_lengths: Vec<u64>,
    /// The image's allocation: the descriptor plus every extent, or `None`
    /// when the descriptor's own allocation is unknown.
    total: Option<u64>,
}

/// The cluster size `info` prints for the image as a whole, and 0 for
/// an image that prints none.
///
/// Every format but a VMDK descriptor whose extents are separate files
/// reports it from inside the sandbox, where the header was parsed. A
/// descriptor is text, and the guest reading it sees no extent file, so
/// its figure comes from the extents' own headers, which the host read
/// as it resolved them. A descriptor whose extents do not agree on one
/// grain size, or has none to agree on because they are flat, falls
/// back to the guest's figure of 0 and prints no cluster size, which is
/// what qemu-img does for the same images.
fn info_cluster_size(
    info: &guest_::InfoResultMessage,
    vmdk_flat: Option<&crate::chain::ResolvedVmdkDescriptor>,
) -> u64 {
    vmdk_flat
        .and_then(crate::chain::ResolvedVmdkDescriptor::cluster_size)
        .unwrap_or_else(|| u64::from(info.cluster_size))
}

/// The token `info` prints for an extent's kind, in both the human and
/// the JSON renderings.
///
/// qemu-img prints the kind from the descriptor's extent line, so a
/// sparse extent reads `SPARSE` rather than the `FLAT` every extent was
/// labelled with while only flat extents resolved.
fn vmdk_extent_format(kind: crate::chain::VmdkExtentKind) -> &'static str {
    match kind {
        crate::chain::VmdkExtentKind::Flat => "FLAT",
        crate::chain::VmdkExtentKind::Sparse => "SPARSE",
    }
}

impl InfoDiskSizes {
    /// Measure `vmdk_flat`'s extents, if any, beside the already computed
    /// `descriptor` allocation. An extent that cannot be stat'd falls back
    /// to its declared size.
    fn new(
        descriptor: Option<u64>,
        vmdk_flat: Option<&crate::chain::ResolvedVmdkDescriptor>,
        apparent: bool,
    ) -> Self {
        let extents: Vec<u64> = vmdk_flat
            .map(|resolved| {
                measure_extent_files(
                    resolved
                        .extents
                        .iter()
                        .map(|extent| (extent.path.as_path(), extent.extent_size)),
                    apparent,
                )
            })
            .unwrap_or_default();
        let extent_lengths: Vec<u64> = vmdk_flat
            .map(|resolved| {
                measure_extent_lengths(
                    resolved
                        .extents
                        .iter()
                        .map(|extent| (extent.path.as_path(), extent.extent_size)),
                )
            })
            .unwrap_or_default();
        let total = descriptor.map(|descriptor| sum_with_descriptor(descriptor, &extents));
        Self {
            descriptor,
            extents,
            extent_lengths,
            total,
        }
    }
}

/// Each extent file's own length rounded up to a 512-byte sector, in
/// the order given: what an `/extents.N` protocol child reports as its
/// `file length` in the human rendering and its `virtual-size` in JSON.
///
/// The length, not the allocation and not the span the descriptor line
/// declares. qemu-img opens an extent as a raw protocol node, which
/// reports the file's own length rounded up to a sector: measured
/// against qemu-img 10.2.0, a sparse extent of 196609 bytes reports
/// 197120 and a flat extent of 524289 bytes reports 524800. A flat
/// extent's file is exactly as long as its span, which is why the span
/// stood in for the length until sparse extents resolved; a sparse
/// extent's file is nothing like its span. An extent that cannot be
/// stat'd, or whose length has no rounded value, falls back to its
/// declared span (no local file is near `u64::MAX` long to be refused).
fn measure_extent_lengths<'a>(extents: impl Iterator<Item = (&'a Path, u64)>) -> Vec<u64> {
    extents
        .map(|(path, declared)| {
            // The apparent size is the file's length, which is what a
            // protocol node reports whether the file is sparse or not.
            file_disk_size(path, true)
                .and_then(sector_rounded_length)
                .unwrap_or(declared)
        })
        .collect()
}

/// Print InfoResult in qemu-img compatible format
#[allow(clippy::too_many_arguments)]
fn print_info_result(
    msg: &guest_::GuestMessage,
    filename: &str,
    file_size: u64,
    allocation: Option<u64>,
    ignore_quirks: bool,
    extra_detail: bool,
    profile: &version::OutputProfile,
    output_format: &str,
    vmdk_flat: Option<&crate::chain::ResolvedVmdkDescriptor>,
    remote_input: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    if let Some(guest_::GuestMessage_::Payload::InfoResult(info)) = &msg.payload {
        // Get absolute path for filename
        let abs_path = std::fs::canonicalize(filename)
            .map(|p| p.to_string_lossy().to_string())
            .unwrap_or_else(|_| filename.to_string());

        // qemu-img reports the disk size as the file's allocation, which
        // accounts for sparse files, and --ignore-quirks asks for its
        // apparent length instead. An input with no allocation to read has
        // neither figure -- the apparent length of a remote object is not a
        // filesystem size and must not be printed as one -- so the column
        // stays unavailable whichever was asked for.
        let disk_size = allocation.map(
            |allocation| {
                if ignore_quirks {
                    file_size
                } else {
                    allocation
                }
            },
        );
        // The input file's allocation is the whole image's only when the
        // image is one file. A resolved VMDK descriptor names extents that
        // carry the data, and they count towards the image's allocation.
        let disk_sizes = InfoDiskSizes::new(disk_size, vmdk_flat, ignore_quirks);

        // For child file length, qemu-img reports the larger of:
        // 1. The actual filesystem size
        // 2. The calculated size based on internal metadata (e.g., L1 table for QCOW2)
        // This handles both files with data beyond metadata (use actual size) and
        // minimal files where metadata calculation exceeds actual size.
        // With --ignore-quirks, use the actual filesystem size instead.
        let child_file_length = if ignore_quirks {
            file_size
        } else {
            std::cmp::max(file_size, info.actual_size)
        };
        // Rounded here, before any line is printed, so a length with no
        // rounded value is refused rather than reported half way through.
        // `actual_size` is the guest's report, so this is not a length a
        // filesystem bounded. A format whose length is reported exactly
        // never consumes the rounded figure, so it is not refused for it.
        let refuse = |len| image_unroundable(filename, len);
        let rounds_length = vmdk_flat.is_some()
            || matches!(
                info.format.as_str(),
                "raw" | "unknown" | "parallels" | "bochs" | "cloop" | "dmg" | "qcow"
            );
        let (rounded_file_size, rounded_child_file_length) = if rounds_length {
            (
                sector_rounded_length(file_size).ok_or_else(|| refuse(file_size))?,
                sector_rounded_length(child_file_length)
                    .ok_or_else(|| refuse(child_file_length))?,
            )
        } else {
            (file_size, child_file_length)
        };

        if output_format == "json" {
            print_info_result_json(
                info,
                &abs_path,
                child_file_length,
                rounded_child_file_length,
                &disk_sizes,
                extra_detail,
                profile,
                vmdk_flat,
                remote_input,
            );
            return Ok(());
        }

        // Every string below that came from the guest is image data, or
        // was produced by parsing image data, so it goes through
        // terminal_safe() before it reaches the terminal.

        // Line 1: image path
        println!("image: {}", terminal_safe(&abs_path));

        // Line 2: file format
        println!("file format: {}", terminal_safe(&info.format));

        // qemu_compat is the opposite of ignore_quirks
        let qemu_compat = !ignore_quirks;

        // For raw/unknown formats, qemu-img reports virtual-size as the file length
        // rounded up to 512-byte sectors. For structured formats (qcow2, vmdk, etc.),
        // use the virtual size from headers.
        let effective_virtual_size = if info.format == "raw" || info.format == "unknown" {
            rounded_file_size
        } else if let Some(resolved) = vmdk_flat {
            // The guest sums the spans the descriptor declares; qemu-img
            // sums each sparse extent's own header capacity, which the host
            // resolved.
            resolved.virtual_size
        } else {
            info.virtual_size
        };

        // Line 3: virtual size (human-readable with bytes in parentheses)
        println!(
            "virtual size: {} ({} bytes)",
            format_size_human(effective_virtual_size, qemu_compat),
            effective_virtual_size
        );

        // Line 4: disk size
        // qemu-img reports disk size based on st_blocks (actual disk blocks used),
        // which accounts for sparse files, and for an image made of several
        // files it reports the sum over all of them.
        println!(
            "disk size: {}",
            format_disk_size(disk_sizes.total, qemu_compat)
        );

        // Encrypted line: qemu-img prints "encrypted: yes" between the
        // disk-size and cluster_size lines when the image declares
        // encryption (e.g. an AES qcow1, crypt_method != 0). LUKS is
        // gated out below (see should_emit_encrypted_line).
        if should_emit_encrypted_line(info) {
            println!("encrypted: yes");
        }

        // Line 5: cluster_size (with underscore, matching qemu-img).
        // parallels carries a real cluster_size internally (tracks × 512,
        // set by the info op so the chain reader chunks on cluster
        // boundaries), but qemu-img prints no cluster_size for parallels,
        // so suppress it by format to keep info output byte-identical.
        let cluster_size = info_cluster_size(info, vmdk_flat);
        if cluster_size > 0 && info.format != "parallels" {
            println!("cluster_size: {cluster_size}");
        }

        // QCOW2: "cleanly shut down: no" if dirty bit is set
        // This output was added in qemu-img 6.1 (not present in 6.0)
        if profile.include_dirty_flag && info.format == "qcow2" && info.qcow2_info.dirty {
            println!("cleanly shut down: no");
        }

        // Backing file (if present) - comes before Format specific information
        if info.flags & INFO_RESULT_FLAG_HAS_BACKING_FILE != 0 && !info.backing_file.is_empty() {
            let backing_file_str = info.backing_file.as_str();
            // If backing file is relative, show both the stored name and actual path
            // (qemu-img shows "backing file: <name> (actual path: <resolved>)").
            // A reference in Windows convention is not relative, whatever POSIX says.
            // A remote input has no directory to resolve against, so only
            // the recorded name is printed for it.
            match resolved_backing_filename(backing_file_str, &abs_path, remote_input)
                .filter(|_| !backing_reference_is_absolute(backing_file_str))
            {
                Some(actual_path) => println!(
                    "backing file: {} (actual path: {})",
                    terminal_safe(backing_file_str),
                    terminal_safe(&actual_path)
                ),
                None => println!("backing file: {}", terminal_safe(backing_file_str)),
            }
            // Show backing file format if available
            if !info.qcow2_info.backing_format.is_empty() {
                println!(
                    "backing file format: {}",
                    terminal_safe(&info.qcow2_info.backing_format)
                );
            }
        }

        // External data file (if present, QCOW2 v3)
        if info.flags & INFO_RESULT_FLAG_HAS_EXTERNAL_DATA != 0
            && !info.external_data_file.is_empty()
        {
            println!("data file: {}", terminal_safe(&info.external_data_file));
        }

        // Format specific information (QCOW2)
        if info.format == "qcow2" {
            println!("Format specific information:");

            // compat: "0.10" or "1.1" (default to "0.10" for v2 if not set)
            let compat = if info.qcow2_info.compat.is_empty() {
                "0.10"
            } else {
                info.qcow2_info.compat.as_str()
            };
            let is_v3 = compat == "1.1";
            println!("    compat: {}", terminal_safe(compat));

            // compression type (always shown)
            let compression = if info.qcow2_info.compression_type.is_empty() {
                "zlib"
            } else {
                info.qcow2_info.compression_type.as_str()
            };
            println!("    compression type: {}", terminal_safe(compression));

            // lazy refcounts (only for v3/1.1 compat)
            if is_v3 {
                println!("    lazy refcounts: {}", info.qcow2_info.lazy_refcounts);
            }

            // refcount bits (default to 16 if not set)
            let refcount_bits = if info.qcow2_info.refcount_bits == 0 {
                16
            } else {
                info.qcow2_info.refcount_bits
            };
            println!("    refcount bits: {refcount_bits}");

            // corrupt flag (only for v3/1.1 compat)
            if is_v3 {
                println!("    corrupt: {}", info.qcow2_info.corrupt);
            }

            // extended l2 (only for v3/1.1 compat)
            if is_v3 {
                println!("    extended l2: {}", info.qcow2_info.extended_l2);
            }

            // snapshot count (only shown if > 0)
            if info.qcow2_info.nb_snapshots > 0 {
                println!("Snapshot count: {}", info.qcow2_info.nb_snapshots);
            }
        }

        // Format specific information (VMDK)
        if info.format == "vmdk" {
            println!("Format specific information:");
            println!("    cid: {}", info.vmdk_info.cid);
            println!("    parent cid: {}", info.vmdk_info.parent_cid);
            println!(
                "    create type: {}",
                terminal_safe(&info.vmdk_info.create_type)
            );

            // Extents section.
            //
            // A descriptor naming its extents in separate files has one
            // entry per resolved extent, rendered with the kind the
            // descriptor's extent line declared, the resolved extent
            // filename and the grain size that extent's own header
            // declares -- exactly like the JSON extents rendering and
            // qemu-img's human output. A flat extent has no grain size
            // and qemu-img prints no cluster-size line for one, which
            // is why an all-flat descriptor's entries carry none. All
            // other create types (monolithicSparse, streamOptimized, …)
            // have a single self-referential extent described by the
            // descriptor's own virtual size and cluster size, with an
            // empty format.
            println!("    extents:");
            if let Some(resolved) = vmdk_flat {
                for (idx, extent) in resolved.extents.iter().enumerate() {
                    println!("        [{idx}]:");
                    println!("            virtual size: {}", extent.virtual_size);
                    println!("            filename: {}", terminal_safe_path(&extent.path));
                    if let Some(extent_cluster_size) = extent.cluster_size {
                        println!("            cluster size: {extent_cluster_size}");
                    }
                    println!("            format: {}", vmdk_extent_format(extent.kind));
                }
            } else {
                println!("        [0]:");
                // Output compressed: true if the extent is compressed (e.g., streamOptimized)
                if info.flags & INFO_RESULT_FLAG_COMPRESSED != 0 {
                    println!("            compressed: true");
                }
                println!("            virtual size: {}", info.virtual_size);
                println!("            filename: {}", terminal_safe(&abs_path));
                println!("            cluster size: {}", info.cluster_size);
                // qemu-img outputs "format: " with trailing space for empty format
                print!("            format: ");
                println!();
            }
        }

        // Format specific information (VDI)
        // Only output with --extra-detail flag since qemu-img doesn't show this
        if info.format == "vdi" && extra_detail {
            println!("Format specific information:");
            // Image type: 1=dynamic, 2=fixed
            let image_type_str = match info.vdi_info.image_type {
                1 => "dynamic",
                2 => "fixed",
                _ => "unknown",
            };
            println!("    image type: {image_type_str}");
            println!("    block size: {}", info.vdi_info.block_size);
            println!("    blocks in image: {}", info.vdi_info.blocks_in_image);
            println!("    blocks allocated: {}", info.vdi_info.blocks_allocated);
            if !info.vdi_info.uuid.is_empty() {
                println!("    uuid: {}", terminal_safe(&info.vdi_info.uuid));
            }
        }

        // Child node sections (qemu-img 8.0+)
        // These sections expose information about the underlying protocol layer.
        if profile.include_child_node {
            // A VMDK descriptor naming its extents in separate files
            // exposes one '/extents.N' protocol child per resolved
            // extent, ahead of the descriptor's own '/file' child. This
            // mirrors the JSON children rendering, including the order:
            // qemu-img walks the extents from last to first, keeping
            // each one's own index, and prints the descriptor
            // afterwards. The extent's "file length" is that file's own
            // length rounded to a sector, matching qemu-img, which
            // opens the extent as a raw protocol node, and its "disk
            // size" is that extent file's own allocation, not the
            // descriptor's.
            if let Some(resolved) = vmdk_flat {
                for (i, extent) in resolved.extents.iter().enumerate().rev() {
                    let extent_length = disk_sizes.extent_lengths[i];
                    println!("Child node '/extents.{i}':");
                    println!("    filename: {}", terminal_safe_path(&extent.path));
                    println!("    protocol type: file");
                    println!(
                        "    file length: {} ({} bytes)",
                        format_size_human(extent_length, qemu_compat),
                        extent_length
                    );
                    println!(
                        "    disk size: {}",
                        format_size_human(disk_sizes.extents[i], qemu_compat)
                    );
                }
            }

            // qemu-img reports the protocol-node length rounded up to a
            // 512-byte sector for the container formats whose driver opens the
            // underlying file at 512-sector granularity: raw, the VMDK flat
            // descriptor's protocol node, the read-only sector-based drivers
            // parallels/bochs/cloop/dmg, and qcow (v1). cloop (1690 -> 2048)
            // and dmg (11747 -> 11776) first exercised this; qcow1-compressed
            // (10774 -> 11264) is the qcow example. Every other qcow fixture's
            // file is already sector-aligned, so rounding them is a no-op.
            // Other structured formats keep instar's exact protocol length
            // (e.g. the malformed luks-v1 golden reports 592, which qemu-img
            // cannot even open).
            let rounds_protocol_length = matches!(
                info.format.as_str(),
                "raw" | "parallels" | "bochs" | "cloop" | "dmg" | "qcow"
            ) || vmdk_flat.is_some();
            let effective_child_file_length = if rounds_protocol_length {
                rounded_child_file_length
            } else {
                child_file_length
            };
            println!("Child node '/file':");
            println!("    filename: {}", terminal_safe(&abs_path));
            println!("    protocol type: {}", protocol_driver(&abs_path));
            println!(
                "    file length: {} ({} bytes)",
                format_size_human(effective_child_file_length, qemu_compat),
                effective_child_file_length
            );
            println!(
                "    disk size: {}",
                format_disk_size(disk_sizes.descriptor, qemu_compat)
            );
        }
    }
    Ok(())
}

/// Print info result in JSON format (matching qemu-img info --output=json)
#[expect(
    clippy::too_many_lines,
    reason = "one statement per field of qemu-img's info JSON, in output order"
)]
#[allow(clippy::too_many_arguments)]
fn print_info_result_json(
    info: &guest_::InfoResultMessage,
    abs_path: &str,
    child_file_length: u64,
    rounded_child_file_length: u64,
    disk_sizes: &InfoDiskSizes,
    extra_detail: bool,
    profile: &version::OutputProfile,
    vmdk_flat: Option<&crate::chain::ResolvedVmdkDescriptor>,
    remote_input: bool,
) {
    // Build JSON output to match qemu-img's format exactly
    // qemu-img uses 4-space indentation

    // For raw/unknown formats, qemu-img reports virtual-size as the file length
    // rounded up to 512-byte sectors. For structured formats (qcow2, vmdk, etc.),
    // use the virtual size from headers. The "unknown" case is important: files
    // smaller than one guest sector (e.g., 512-byte LUKS headers with 64KB sectors)
    // report 0 capacity to the guest, so the guest's virtual_size will be 0. The
    // VMM must use the real file length instead.
    let is_unstructured = info.format == "raw" || info.format == "unknown";
    let effective_virtual_size = if is_unstructured {
        rounded_child_file_length
    } else if let Some(resolved) = vmdk_flat {
        // As in the human output: the host's header-capacity sum, not the
        // guest's sum of the descriptor's spans.
        resolved.virtual_size
    } else {
        info.virtual_size
    };

    // qemu-img reports the child node's virtual-size rounded up to a 512-byte
    // sector for the container formats whose driver opens the underlying file
    // at 512-sector granularity: raw/unknown, the VMDK flat descriptor, the
    // read-only sector-based drivers parallels/bochs/cloop/dmg, and qcow (v1).
    // cloop (1690 -> 2048) and dmg (11747 -> 11776) first exercised this;
    // qcow1-compressed (10774 -> 11264) is the qcow example. Every other qcow
    // fixture's file is already sector-aligned. Other structured formats keep
    // instar's exact protocol length (e.g. the malformed luks-v1 golden
    // reports 592). NOTE: qcow is added ONLY here, not to is_unstructured —
    // its top-level virtual-size comes from the header, not the file length.
    let rounds_protocol_length = is_unstructured
        || matches!(
            info.format.as_str(),
            "parallels" | "bochs" | "cloop" | "dmg" | "qcow"
        );
    let effective_child_file_length = if rounds_protocol_length {
        rounded_child_file_length
    } else {
        child_file_length
    };

    println!("{{");

    // Check if we have a backing file
    let has_backing_file =
        info.flags & INFO_RESULT_FLAG_HAS_BACKING_FILE != 0 && !info.backing_file.is_empty();

    // Children section (qemu-img 8.0+ only).
    //
    // A VMDK whose descriptor resolves to separate extent files gets one
    // '/extents.N' child per extent ahead of the descriptor's own 'file'
    // child, because it genuinely is a multi-file image. qemu-img walks
    // those extents from last to first, keeping each one's own index, so
    // the array reads extents.N-1 … extents.0, file; this was measured on
    // every static qemu build from 6.0.0 to 10.2.0, which puts the array's
    // first appearance at 8.0.0 — exactly where include_child_node turns
    // on — and the reversal identically on all 50 builds above it. The
    // separate format-specific extents array stays in descriptor order,
    // because qemu-img keeps it that way. A protocol node's virtual-size
    // is its file's own length rounded up to the 512-byte sector
    // boundary -- qemu treats each of these files as unstructured -- so
    // an extent child reports the extent file's length and not the span
    // the descriptor line declares for it, while the format-specific
    // extents array below reports the span. See issue #922.
    if profile.include_child_node {
        println!("    \"children\": [");
        let mut emitted_any_child = false;
        if let Some(resolved) = vmdk_flat {
            for (i, extent) in resolved.extents.iter().enumerate().rev() {
                let extent_disk = disk_sizes.extents[i];
                let extent_length = disk_sizes.extent_lengths[i];
                let extent_path = extent.path.to_string_lossy();
                if emitted_any_child {
                    println!("        }},");
                }
                println!("        {{");
                println!("            \"name\": \"extents.{i}\",");
                println!("            \"info\": {{");
                println!("                \"children\": [],");
                println!("                \"virtual-size\": {extent_length},");
                println!(
                    "                \"filename\": \"{}\",",
                    json_escape(&extent_path)
                );
                println!("                \"format\": \"file\",");
                println!("                \"actual-size\": {extent_disk},");
                println!("                \"format-specific\": {{");
                println!("                    \"type\": \"file\",");
                println!("                    \"data\": {{}}");
                println!("                }},");
                println!("                \"dirty-flag\": false");
                println!("            }}");
                emitted_any_child = true;
            }
        }
        // Descriptor / file child. For VMDK flat we treat the
        // descriptor file as unstructured (qemu-img does) and round
        // its virtual-size up to a sector.
        let descriptor_vsize = if vmdk_flat.is_some() {
            rounded_child_file_length
        } else {
            effective_child_file_length
        };
        if emitted_any_child {
            println!("        }},");
        }
        println!("        {{");
        println!("            \"name\": \"file\",");
        println!("            \"info\": {{");
        println!("                \"children\": [],");
        println!("                \"virtual-size\": {descriptor_vsize},");
        println!(
            "                \"filename\": \"{}\",",
            json_escape(abs_path)
        );
        println!(
            "                \"format\": \"{}\",",
            protocol_driver(abs_path)
        );
        // Absent rather than zero when there is no allocation to report,
        // which is what qemu-img does for a remote protocol node: it emits
        // no "actual-size" key at all.
        if let Some(descriptor) = disk_sizes.descriptor {
            println!("                \"actual-size\": {descriptor},");
        }
        println!("                \"format-specific\": {{");
        println!("                    \"type\": \"file\",");
        println!("                    \"data\": {{}}");
        println!("                }},");
        println!("                \"dirty-flag\": false");
        println!("            }}");
        println!("        }}");
        println!("    ],");
    }

    // Backing file format - output when there's a backing file.
    // For QCOW2, this comes from header extensions (v3). QCOW1 stores no
    // backing-format field (qemu resolves it by probing at open) and
    // qemu-img emits NO "backing-filename-format" key for qcow — the
    // qcow1-backing JSON baseline confirms — so suppress it by format.
    if has_backing_file && info.format != "qcow" {
        // Use the format from header extension if available, otherwise
        // default to qcow2.
        //
        // A differencing VHD, VHDX or VMDK is the exception: its
        // "backing file" is a parent recorded in the image's own
        // descriptor or header, and SPEC(VHD)/SPEC(VHDX)/SPEC(VMDK) all
        // require that parent to be of the same format as the child. A
        // vmdk descriptor records `parentFileNameHint` and no format at
        // all, which is why qemu's own vmdk driver fills the field in
        // from the only value it can be. There is no header extension
        // to read, so the qcow2 default would assert -- in a
        // machine-read field -- that a .vhd's or .vmdk's parent is a
        // qcow2. Name the format the spec guarantees instead.
        let backing_format = match info.format.as_str() {
            "vpc" => "vpc",
            "vhdx" => "vhdx",
            "vmdk" => "vmdk",
            _ if !info.qcow2_info.backing_format.is_empty() => {
                info.qcow2_info.backing_format.as_str()
            }
            _ => "qcow2",
        };
        println!(
            "    \"backing-filename-format\": \"{}\",",
            json_escape(backing_format)
        );
    }

    println!("    \"virtual-size\": {effective_virtual_size},");
    println!("    \"filename\": \"{}\",", json_escape(abs_path));

    // parallels carries a real cluster_size internally (tracks × 512, set
    // by the info op so the chain reader chunks on cluster boundaries),
    // but qemu-img emits no cluster-size for parallels, so suppress it by
    // format to keep the JSON byte-identical.
    let cluster_size = info_cluster_size(info, vmdk_flat);
    if cluster_size > 0 && info.format != "parallels" {
        println!("    \"cluster-size\": {cluster_size},");
    }

    // qemu-img omits the top-level "dirty-flag" entirely for the
    // detection-and-info-only drivers (parallels, bochs, cloop, dmg): those
    // block drivers do not implement bdrv_get_info, so QEMU never populates
    // ImageInfo.dirty-flag for them. Every other format QEMU reports (qcow2,
    // vmdk, vpc, vhdx, qed, vdi, raw, ...) emits it. When it is suppressed,
    // "actual-size" becomes the object's last member, so drop its trailing
    // comma to keep the JSON well-formed.
    let emit_dirty_flag = !matches!(
        info.format.as_str(),
        "parallels" | "bochs" | "cloop" | "dmg"
    );
    // "actual-size" is absent altogether for an input whose allocation
    // cannot be measured, matching qemu-img on a remote source, so the
    // format line has to know whether anything at all follows it: one of
    // those four formats served over a URL would otherwise end the object on
    // a comma.
    //
    // Every key that can follow the format line is a term here, rather than
    // the three that happen to be non-empty for the formats in the tree
    // today. A format moving into or out of the dirty-flag set, or gaining a
    // format-specific section, then cannot make the object malformed by
    // disagreeing with an assumption recorded in a comment a hundred lines
    // from the print site it is about.
    let has_format_specific = matches!(info.format.as_str(), "qcow2" | "vmdk")
        || (extra_detail && matches!(info.format.as_str(), "vdi" | "luks"));
    let after_format = disk_sizes.total.is_some()
        || should_emit_encrypted_line(info)
        || has_format_specific
        || has_backing_file
        || emit_dirty_flag;
    println!(
        "    \"format\": \"{}\"{}",
        json_escape(&info.format),
        if after_format { "," } else { "" }
    );

    if let Some(total) = disk_sizes.total {
        if emit_dirty_flag {
            println!("    \"actual-size\": {total},");
        } else {
            println!("    \"actual-size\": {total}");
        }
    }

    // Encrypted key: qemu-img emits "encrypted": true immediately after
    // "actual-size" (and before the format-specific section / backing
    // filenames / dirty-flag) when the image declares encryption. Pinned
    // from the qcow1-encrypted JSON baselines. LUKS is gated out (see
    // should_emit_encrypted_line). A trailing comma is always correct
    // here because for every encryption-declaring format at least
    // "dirty-flag" still follows.
    if should_emit_encrypted_line(info) {
        println!("    \"encrypted\": true,");
    }

    // Format-specific section. The conditions below are the ones
    // `has_format_specific` above is written from; a branch added here needs
    // a term there.
    if info.format == "qcow2" {
        println!("    \"format-specific\": {{");
        println!("        \"type\": \"qcow2\",");
        println!("        \"data\": {{");

        let compat = if info.qcow2_info.compat.is_empty() {
            "0.10"
        } else {
            info.qcow2_info.compat.as_str()
        };
        let is_v3 = compat == "1.1";

        println!("            \"compat\": \"{}\",", json_escape(compat));

        let compression = if info.qcow2_info.compression_type.is_empty() {
            "zlib"
        } else {
            info.qcow2_info.compression_type.as_str()
        };
        println!(
            "            \"compression-type\": \"{}\",",
            json_escape(compression)
        );

        if is_v3 {
            println!(
                "            \"lazy-refcounts\": {},",
                info.qcow2_info.lazy_refcounts
            );
        }

        let refcount_bits = if info.qcow2_info.refcount_bits == 0 {
            16
        } else {
            info.qcow2_info.refcount_bits
        };

        let has_data_file = info.flags & INFO_RESULT_FLAG_HAS_EXTERNAL_DATA != 0
            && !info.external_data_file.is_empty();

        if is_v3 {
            println!("            \"refcount-bits\": {refcount_bits},");
            println!("            \"corrupt\": {},", info.qcow2_info.corrupt);
            if has_data_file {
                println!(
                    "            \"extended-l2\": {},",
                    info.qcow2_info.extended_l2
                );
                println!(
                    "            \"data-file\": \"{}\"",
                    json_escape(info.external_data_file.as_str())
                );
            } else {
                println!(
                    "            \"extended-l2\": {}",
                    info.qcow2_info.extended_l2
                );
            }
        } else {
            // For v2, refcount-bits is the last field (no trailing comma)
            println!("            \"refcount-bits\": {refcount_bits}");
        }

        println!("        }}");
        println!("    }},");
    } else if info.format == "vmdk" {
        println!("    \"format-specific\": {{");
        println!("        \"type\": \"vmdk\",");
        println!("        \"data\": {{");
        println!("            \"cid\": {},", info.vmdk_info.cid);
        println!("            \"parent-cid\": {},", info.vmdk_info.parent_cid);
        println!(
            "            \"create-type\": \"{}\",",
            json_escape(&info.vmdk_info.create_type)
        );
        println!("            \"extents\": [");
        if let Some(resolved) = vmdk_flat {
            // One entry per resolved extent, with the size qemu-img
            // reads it as, the kind that line named, and the grain
            // size the extent's own header declares -- which a flat
            // extent does not have, and qemu-img emits no cluster-size
            // for one. Matches qemu-img info --output=json.
            for (idx, extent) in resolved.extents.iter().enumerate() {
                if idx > 0 {
                    println!("                }},");
                }
                println!("                {{");
                println!(
                    "                    \"virtual-size\": {},",
                    extent.virtual_size
                );
                println!(
                    "                    \"filename\": \"{}\",",
                    json_escape(&extent.path.to_string_lossy())
                );
                if let Some(extent_cluster_size) = extent.cluster_size {
                    println!("                    \"cluster-size\": {extent_cluster_size},");
                }
                println!(
                    "                    \"format\": \"{}\"",
                    vmdk_extent_format(extent.kind)
                );
            }
            println!("                }}");
        } else {
            // monolithicSparse / streamOptimized — single self-extent
            // record, format left blank to match qemu-img.
            println!("                {{");
            if info.flags & INFO_RESULT_FLAG_COMPRESSED != 0 {
                println!("                    \"compressed\": true,");
            }
            println!(
                "                    \"virtual-size\": {},",
                info.virtual_size
            );
            println!(
                "                    \"filename\": \"{}\",",
                json_escape(abs_path)
            );
            println!(
                "                    \"cluster-size\": {},",
                info.cluster_size
            );
            println!("                    \"format\": \"\"");
            println!("                }}");
        }
        println!("            ]");
        println!("        }}");
        println!("    }},");
    } else if info.format == "vdi" && extra_detail {
        // VDI format-specific info is only output with --extra-detail flag.
        // qemu-img doesn't output format-specific for VDI, but we can provide
        // additional details when explicitly requested.
        println!("    \"format-specific\": {{");
        println!("        \"type\": \"vdi\",");
        println!("        \"data\": {{");
        // Image type: 1=dynamic, 2=fixed
        let image_type_str = match info.vdi_info.image_type {
            1 => "dynamic",
            2 => "fixed",
            _ => "unknown",
        };
        println!("            \"image-type\": \"{image_type_str}\",");
        println!("            \"block-size\": {},", info.vdi_info.block_size);
        println!(
            "            \"blocks-in-image\": {},",
            info.vdi_info.blocks_in_image
        );
        println!(
            "            \"blocks-allocated\": {},",
            info.vdi_info.blocks_allocated
        );
        println!(
            "            \"uuid\": \"{}\"",
            json_escape(info.vdi_info.uuid.as_str())
        );
        println!("        }}");
        println!("    }},");
    } else if info.format == "luks" && extra_detail {
        // LUKS format-specific info is only output with --extra-detail flag.
        // qemu-img doesn't output format-specific for LUKS.
        println!("    \"format-specific\": {{");
        println!("        \"type\": \"luks\",");
        println!("        \"data\": {{");
        if !info.luks_info.cipher.is_empty() {
            println!(
                "            \"cipher\": \"{}\",",
                json_escape(info.luks_info.cipher.as_str())
            );
            println!(
                "            \"cipher-mode\": \"{}\",",
                json_escape(info.luks_info.cipher_mode.as_str())
            );
            println!(
                "            \"hash\": \"{}\",",
                json_escape(info.luks_info.hash.as_str())
            );
        }
        if !info.luks_info.uuid.is_empty() {
            println!(
                "            \"uuid\": \"{}\",",
                json_escape(info.luks_info.uuid.as_str())
            );
        }
        if info.luks_info.payload_offset > 0 {
            println!(
                "            \"payload-offset\": {},",
                info.luks_info.payload_offset
            );
        }
        if info.luks_info.master_key_length > 0 {
            println!(
                "            \"master-key-length\": {},",
                info.luks_info.master_key_length
            );
        }
        let has_inner = !info.luks_info.inner_format.is_empty();
        if has_inner {
            println!(
                "            \"active-key-slots\": {},",
                info.luks_info.active_key_slots
            );
            println!(
                "            \"inner-format\": \"{}\",",
                json_escape(info.luks_info.inner_format.as_str())
            );
            println!(
                "            \"inner-virtual-size\": {}",
                info.luks_info.inner_virtual_size
            );
        } else {
            println!(
                "            \"active-key-slots\": {}",
                info.luks_info.active_key_slots
            );
        }
        println!("        }}");
        println!("    }},");
    }

    // Backing file paths (if present)
    if has_backing_file {
        // full-backing-filename is the resolved absolute path
        // If backing_file is relative, resolve it relative to the image's directory
        let backing_file_str = info.backing_file.as_str();
        // A remote input resolves nothing, so the key is left out
        // rather than given an invented value.
        if let Some(full_backing_filename) =
            resolved_backing_filename(backing_file_str, abs_path, remote_input)
        {
            println!(
                "    \"full-backing-filename\": \"{}\",",
                json_escape(&full_backing_filename)
            );
        }
        println!(
            "    \"backing-filename\": \"{}\",",
            json_escape(backing_file_str)
        );
    }

    // For QCOW2, use the dirty flag from the image header
    // For other formats, always report false
    // Note: dirty-flag output was added in qemu-img 6.1; for 6.0 compatibility,
    // always report false when profile.include_dirty_flag is false.
    // parallels/bochs/cloop/dmg omit the field entirely (see emit_dirty_flag).
    if emit_dirty_flag {
        let dirty_flag = if profile.include_dirty_flag && info.format == "qcow2" {
            info.qcow2_info.dirty
        } else {
            false
        };
        println!("    \"dirty-flag\": {dirty_flag}");
    }
    println!("}}");
}

/// Where a backing reference resolves, for `info` to print beside the
/// name the image records, or `None` when there is nothing true to say.
///
/// An absolute reference is reported as recorded. A relative one is
/// joined onto the image's directory, as qemu-img does. A remote input
/// has no directory: its "path" is the URL, and joining onto that
/// printed a plausible-looking URL that instar neither fetches nor
/// resolves, implying a remote backing chain it refuses to follow. So a
/// remote input resolves nothing, and `info` prints the recorded name
/// alone (compare issue #658, the same fault for a Windows reference).
fn resolved_backing_filename(
    reference: &str,
    image_path: &str,
    remote_input: bool,
) -> Option<String> {
    if backing_reference_is_absolute(reference) {
        return Some(reference.to_string());
    }
    if remote_input {
        return None;
    }
    let image_dir = Path::new(image_path).parent().unwrap_or(Path::new("/"));
    Some(image_dir.join(reference).to_string_lossy().to_string())
}

/// Is this backing reference absolute, in either convention?
///
/// `info` joins a relative reference onto the image's directory to show
/// where it resolves, as qemu-img does. A Windows drive-letter or UNC
/// reference is not POSIX-absolute either, so a POSIX test alone sent it
/// down the relative branch and printed a joined path such as
/// `/images/C:\parent.vhdx`, a file that cannot exist (issue #658).
/// Such a reference is absolute in its own convention, and like a POSIX
/// absolute one it is reported only as the image records it. A
/// drive-relative `C:base.qcow2` is counted with them: it is no more a
/// path on this host, and qemu-img prints it with no resolved path.
fn backing_reference_is_absolute(reference: &str) -> bool {
    Path::new(reference).is_absolute() || is_windows_reference(reference)
}

#[cfg(test)]
mod info_backing_reference_tests {
    //! Tests for what `info` prints as the resolved name of a backing
    //! reference, and for which references it takes as absolute.
    use super::*;

    #[test]
    fn backing_reference_is_absolute_in_either_convention() {
        // #658: a reference in Windows convention must not be joined onto
        // the image directory as though it were relative.
        assert!(backing_reference_is_absolute("/abs/parent.vhdx"));
        assert!(backing_reference_is_absolute(r"C:\images\parent.vhdx"));
        assert!(backing_reference_is_absolute(r"\\attacker\share\probe"));
        // Either separator after the drive letter: the forward-slash
        // spelling was classified relative here too, so `info` printed
        // a joined "actual path" for it while the reading operations
        // opened the file at that path.
        assert!(backing_reference_is_absolute("C:/unix/style"));
        assert!(!backing_reference_is_absolute("parent.vhdx"));
        assert!(!backing_reference_is_absolute("../sub/parent.vhdx"));
        // Drive-relative is not absolute in Windows terms, but it names
        // no file here and qemu-img prints it with no resolved path, so
        // `info` must not join it onto the image's directory either.
        assert!(backing_reference_is_absolute("C:relative"));
    }

    #[test]
    fn a_remote_input_resolves_no_backing_filename() {
        let url = "http://127.0.0.1:8080/top.qcow2";
        // The fault: joining onto the URL printed a plausible URL that
        // instar neither fetches nor resolves.
        assert_eq!(resolved_backing_filename("base.qcow2", url, true), None);
        assert_eq!(
            resolved_backing_filename("../b/base.qcow2", url, true),
            None
        );
        // An absolute reference is a fact about the image, remote or not.
        assert_eq!(
            resolved_backing_filename("/abs/base.qcow2", url, true),
            Some("/abs/base.qcow2".to_string())
        );
        // A local input still resolves beside itself.
        assert_eq!(
            resolved_backing_filename("base.qcow2", "/images/top.qcow2", false),
            Some("/images/base.qcow2".to_string())
        );
        assert_eq!(
            resolved_backing_filename(r"C:\images\base.qcow2", "/images/top.qcow2", false),
            Some(r"C:\images\base.qcow2".to_string())
        );
    }
}

#[cfg(test)]
mod info_extent_figures_tests {
    //! The two per-extent figures `info` cannot get from the guest: an
    //! extent file's own length, and the cluster size a descriptor's
    //! sparse extents declare.
    use super::*;
    use crate::chain_print::chain_member_cluster_size_tests::sparse_extent;
    use std::path::PathBuf;
    use tempfile::TempDir;

    fn resolved(
        extents: Vec<crate::chain::ResolvedVmdkExtent>,
    ) -> crate::chain::ResolvedVmdkDescriptor {
        let virtual_size = extents.iter().map(|extent| extent.extent_size).sum();
        crate::chain::ResolvedVmdkDescriptor {
            extents,
            virtual_size,
            parent_hint: None,
            descriptor_size: 0,
        }
    }

    fn extent(
        path: PathBuf,
        extent_size: u64,
        kind: crate::chain::VmdkExtentKind,
        cluster_size: Option<u64>,
    ) -> crate::chain::ResolvedVmdkExtent {
        crate::chain::ResolvedVmdkExtent {
            path,
            extent_size,
            virtual_size: extent_size,
            kind,
            cluster_size,
            sparse_header: None,
        }
    }

    #[test]
    fn an_extents_length_is_its_file_rounded_to_a_sector() {
        // Not the span its descriptor line declares, and not the
        // blocks the file holds: a sparse extent is shorter than its
        // span and holds fewer blocks than it is long, and qemu-img
        // reports the length between the two, rounded up.
        let dir = TempDir::new().unwrap();
        let odd = dir.path().join("odd.vmdk");
        std::fs::write(&odd, vec![0u8; 1000]).unwrap();
        let hollow = dir.path().join("hollow.vmdk");
        std::fs::File::create(&hollow)
            .unwrap()
            .set_len(1 << 20)
            .unwrap();
        let gone = dir.path().join("gone.vmdk");
        let lengths = measure_extent_lengths(
            [
                (odd.as_path(), 1 << 30),
                (hollow.as_path(), 1 << 30),
                (gone.as_path(), 4096),
            ]
            .into_iter(),
        );
        assert_eq!(lengths, vec![1024, 1 << 20, 4096]);
    }

    #[test]
    fn the_image_cluster_size_comes_from_a_descriptors_sparse_extents() {
        // Every other format reports its cluster size from inside the
        // sandbox, and a descriptor that has none to offer leaves that
        // figure alone rather than overriding it with a zero.
        let dir = TempDir::new().unwrap();
        let mut info = guest_::InfoResultMessage::default();
        assert_eq!(info_cluster_size(&info, None), 0);
        info.cluster_size = 65536;
        assert_eq!(info_cluster_size(&info, None), 65536);

        let sparse = resolved(vec![extent(
            sparse_extent(&dir, "s001.vmdk", 256, 512),
            1 << 31,
            crate::chain::VmdkExtentKind::Sparse,
            Some(131072),
        )]);
        assert_eq!(info_cluster_size(&info, Some(&sparse)), 131072);

        let flat = resolved(vec![extent(
            dir.path().join("f001.vmdk"),
            1 << 31,
            crate::chain::VmdkExtentKind::Flat,
            None,
        )]);
        assert_eq!(info_cluster_size(&info, Some(&flat)), 65536);
    }
}

#[derive(Parser, Debug)]
#[command(name = "instar")]
#[command(about = "Safe, sandboxed disk image operations")]
struct Cli {
    /// Enable verbose output (debug information about KVM setup, memory, etc.)
    #[arg(short, long, global = true)]
    verbose: bool,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Detect image format and display information
    Info(InfoArgs),
    /// Copy/convert disk images
    Copy(CopyArgs),
    /// Check image structural integrity (partial L2 validation; see docs/quirks/output.md)
    Check(CheckArgs),
    /// Compare two disk images sector by sector
    Compare(CompareArgs),
    /// Convert a disk image to a different format
    Convert(ConvertArgs),
    /// dd-style block copy (qemu-img dd compatible)
    Dd(DdArgs),
    /// Measure the size required to convert an image to a target format
    Measure(MeasureArgs),
    /// Create a new empty disk image of the given format and size
    Create(CreateArgs),
    /// Resize an existing disk image in place
    Resize(ResizeArgs),
    /// Change an overlay's backing-file reference
    Rebase(RebaseArgs),
    /// Commit an overlay's data down into its backing file
    Commit(CommitArgs),
    /// Amend an existing qcow2 image's compat version / lazy refcounts
    Amend(AmendArgs),
    /// Manage qcow2 persistent dirty bitmaps
    Bitmap(BitmapArgs),
    /// Benchmark image I/O (qemu-img bench compatible, read path)
    Bench(BenchArgs),
    /// Emit the allocation map of a disk image
    Map(MapArgs),
    /// List, apply, create, or delete qcow2 internal snapshots
    Snapshot(SnapshotArgs),
    /// Display or validate configuration
    Config(ConfigArgs),
}

/// Arguments for `instar resize`.  Mirrors qemu-img resize's
/// surface (see `docs/resize.md`).
#[derive(Args, Debug)]
struct ResizeArgs {
    /// Image file to resize.
    filename: String,
    /// `[+-]SIZE[bkKMGTPE]`. Absent prefix is absolute; `+`
    /// adds to the current virtual size; `-` subtracts.
    ///
    /// `allow_hyphen_values` lets `-32M` reach this positional
    /// instead of being mis-parsed as a short flag by clap.
    #[arg(allow_hyphen_values = true)]
    size: String,
    /// Force the image format detection (raw / qcow2 / vmdk /
    /// vpc / vhdx).
    #[arg(short = 'f', long)]
    format: Option<String>,
    /// Allow shrink. Required when the new size is smaller
    /// than the current size.
    #[arg(long)]
    shrink: bool,
    /// Preallocation mode for newly-added regions.  The flag is
    /// routed through to the guest; falloc/full are then applied
    /// by a host post-pass over the newly-added region.
    #[arg(long, default_value = "off", value_parser = ["off", "metadata", "falloc", "full"])]
    preallocation: String,
    /// QEMU user-creatable object (e.g. encryption key).  Not
    /// yet supported; rejected at runtime.
    #[arg(long)]
    object: Option<String>,
    /// Indicates FILENAME is a complete image specification.
    /// Not yet supported; rejected at runtime.
    #[arg(long)]
    image_opts: bool,
    /// Suppress the success line on stdout.  Errors still go
    /// to stderr.
    #[arg(short = 'q', long)]
    quiet: bool,
    /// Output format.
    #[arg(long, default_value = "human", value_parser = ["human", "json"])]
    output: String,
}

/// Arguments for `instar rebase`. Mirrors `qemu-img rebase`'s
/// surface (see `docs/rebase.md`).
#[derive(Args, Debug)]
struct RebaseArgs {
    /// Overlay image file to rebase.
    filename: String,
    /// Force the overlay format detection (qcow2 / vmdk).
    #[arg(short = 'f', long)]
    format: Option<String>,
    /// New backing file path. Empty string detaches the
    /// overlay from its backing chain.
    #[arg(short = 'b', long = "backing", value_name = "BACKING")]
    backing: String,
    /// New backing file format hint (qcow2 / vmdk / raw).
    /// Optional; the guest probes either way.
    #[arg(short = 'F', long = "backing-format", value_name = "FMT")]
    backing_format: Option<String>,
    /// Unsafe / metadata-only rebase. Trusts the user that
    /// the new backing has the same content as the old; no
    /// chain comparison, no data copy.
    #[arg(short = 'u', long = "backing-unsafe")]
    unsafe_mode: bool,
    /// Suppress the success line on stdout. Errors still go
    /// to stderr.
    #[arg(short = 'q', long)]
    quiet: bool,
    /// Output format.
    #[arg(long, default_value = "human", value_parser = ["human", "json"])]
    output: String,
}

/// Host-side holder for the harvested `RebaseResultMessage`.
/// Mirrors `ResizeRunResult`.
struct RebaseRunResult {
    overlay_format: u32,
    mode: u32,
    clusters_copied: u64,
    bytes_copied: u64,
    error: u32,
}

/// Host-side holder for the harvested `AmendResultMessage`.
/// Mirrors `RebaseRunResult`. Constructed by `run_amend_guest`.
struct AmendRunResult {
    target_format: u32,
    action: u32,
    resulting_version: u32,
    resulting_lazy_refcounts: u32,
    error: u32,
}

/// Host-side holder for the harvested `BitmapResultMessage`.
/// Mirrors `AmendRunResult`. Constructed by `run_bitmap_guest`;
/// `error`, `actions_applied` and `resulting_nb_bitmaps` drive the
/// error mapping / json envelope. `target_format` and `action` are
/// harvested for completeness (and the debug `format_message` arm)
/// but not read on the success path, hence the `dead_code` allow.
#[allow(dead_code)]
struct BitmapRunResult {
    target_format: u32,
    error: u32,
    action: u32,
    actions_applied: u32,
    resulting_nb_bitmaps: u32,
}

/// Arguments for `instar amend`. Mirrors `qemu-img amend`'s
/// surface for the v1 supported keys (compat / lazy_refcounts);
/// see `docs/amend.md`.
#[derive(Args, Debug)]
struct AmendArgs {
    /// Image file to amend (qcow2 only).
    filename: String,
    /// Force the image format detection (qcow2 only).
    #[arg(short = 'f', long)]
    format: Option<String>,
    /// Suppress the success line on stdout. Errors still go to stderr.
    #[arg(short = 'q', long)]
    quiet: bool,
    /// Output format.
    #[arg(long, default_value = "human", value_parser = ["human", "json"])]
    output: String,
    /// qemu-img-style options, comma-separated key=value
    /// (e.g. -o compat=1.1,lazy_refcounts=on). Only compat and
    /// lazy_refcounts are supported.
    #[arg(short = 'o', long = "options", action = clap::ArgAction::Append,
          value_name = "KEY=VALUE,...")]
    option: Vec<String>,
}

/// Arguments for `instar bitmap`. Mirrors `qemu-img bitmap`'s
/// surface: repeatable action flags applied in CLI order, an
/// optional `-g/--granularity` (only valid with `--add`), the
/// target FILENAME + BITMAP positionals, and format/output
/// selectors. See docs/bitmap.md for the user-facing reference.
///
/// The action flags use `ArgAction::Count` (bare toggles) and
/// `ArgAction::Append` (`--merge`) so that `ArgMatches::indices_of`
/// can reconstruct the exact command-line order (qemu applies the
/// actions in CLI order, and per-flag fields alone lose the order
/// across flags); the typed fields here exist only so clap validates
/// the surface and `--help` reads correctly.
#[derive(Args, Debug)]
struct BitmapArgs {
    /// Image file.
    filename: String,
    /// Bitmap name.
    bitmap: String,

    /// Create a new bitmap. Repeatable; applied in CLI order.
    #[arg(long, action = clap::ArgAction::Count)]
    add: u8,
    /// Delete a bitmap. Repeatable; applied in CLI order.
    #[arg(long, action = clap::ArgAction::Count)]
    remove: u8,
    /// Clear a bitmap's contents. Repeatable; applied in CLI order.
    #[arg(long, action = clap::ArgAction::Count)]
    clear: u8,
    /// Enable recording into a bitmap. Repeatable; applied in CLI order.
    #[arg(long, action = clap::ArgAction::Count)]
    enable: u8,
    /// Disable recording into a bitmap. Repeatable; applied in CLI order.
    #[arg(long, action = clap::ArgAction::Count)]
    disable: u8,
    /// Merge a source bitmap into the target. Repeatable; applied
    /// in CLI order.
    #[arg(long, action = clap::ArgAction::Append, value_name = "SOURCE")]
    merge: Vec<String>,

    /// Granularity in bytes for `--add` (accepts suffixes, e.g.
    /// 64k). Only valid together with `--add`.
    #[arg(short = 'g', long = "granularity", value_name = "BYTES")]
    granularity: Option<String>,
    /// Force the image format detection (qcow2 only).
    #[arg(short = 'f', long)]
    format: Option<String>,
    /// Output format: human (silent on success) or json.
    #[arg(long, default_value = "human", value_parser = ["human", "json"])]
    output: String,

    /// Not yet supported; rejected at runtime.
    #[arg(long)]
    object: Option<String>,
    /// Not yet supported; rejected at runtime.
    #[arg(long = "image-opts")]
    image_opts: bool,
    /// Not yet supported; rejected at runtime.
    #[arg(short = 'b', long = "source-file", value_name = "FILE")]
    source_file: Option<String>,
    /// Not yet supported; rejected at runtime.
    #[arg(short = 'F', long = "source-format", value_name = "FMT")]
    source_format: Option<String>,
}

/// Parsed, validated `-o` options for `instar amend`. Each
/// field is `None` when the corresponding key was not given,
/// leaving that aspect of the header unchanged.
#[derive(Debug)]
struct AmendOOptions {
    /// `Some(true)` for `compat=1.1`, `Some(false)` for
    /// `compat=0.10`, `None` if `compat=` was not given.
    compat_v3: Option<bool>,
    /// `Some(true)` for `lazy_refcounts=on`, `Some(false)` for
    /// off, `None` if `lazy_refcounts=` was not given.
    lazy_on: Option<bool>,
}

/// Parse the `-o key=value,...` strings for `instar amend`.
///
/// Only the qcow2 keys `compat` (`0.10`→v2 / `1.1`→v3) and
/// `lazy_refcounts` (on/off) are accepted; every other key is
/// rejected with a clear CLI error before any VM launch. At least
/// one supported option must be given.
fn parse_amend_o_options(raw: &[String]) -> Result<AmendOOptions, Box<dyn std::error::Error>> {
    let mut compat_v3: Option<bool> = None;
    let mut lazy_on: Option<bool> = None;

    for input in raw {
        for piece in input.split(',') {
            let piece = piece.trim();
            if piece.is_empty() {
                continue;
            }
            let (key, value) = match piece.split_once('=') {
                Some((k, v)) => (k.trim(), v.trim()),
                None => {
                    return Err(format!(
                        "amend: -o option '{piece}' is missing a value (expected KEY=VALUE)"
                    )
                    .into())
                }
            };
            match key {
                "compat" => match value {
                    "0.10" => compat_v3 = Some(false),
                    "1.1" => compat_v3 = Some(true),
                    _ => {
                        return Err(format!(
                            "amend: bad value '{value}' for -o key 'compat' \
                             (expected 0.10 or 1.1)"
                        )
                        .into())
                    }
                },
                "lazy_refcounts" => match value.to_ascii_lowercase().as_str() {
                    "on" | "true" | "yes" => lazy_on = Some(true),
                    "off" | "false" | "no" => lazy_on = Some(false),
                    _ => {
                        return Err(format!(
                            "amend: bad value '{value}' for -o key 'lazy_refcounts' \
                             (expected on/off)"
                        )
                        .into())
                    }
                },
                other => {
                    return Err(format!(
                        "amend: -o key '{other}' is not supported (amend changes \
                         compat and lazy_refcounts only)"
                    )
                    .into())
                }
            }
        }
    }

    if compat_v3.is_none() && lazy_on.is_none() {
        return Err("amend: no supported -o options given \
                    (expected compat= and/or lazy_refcounts=)"
            .into());
    }
    Ok(AmendOOptions { compat_v3, lazy_on })
}

/// Arguments for `instar commit`. Mirrors `qemu-img commit`'s
/// surface (see `docs/commit.md`).
#[derive(Args, Debug)]
struct CommitArgs {
    /// Overlay image file to commit.
    filename: String,
    /// Force the overlay format detection (qcow2 / vmdk).
    #[arg(short = 'f', long)]
    format: Option<String>,
    /// Backing file to commit into. Optional; when omitted the
    /// host resolves the overlay's recorded immediate parent.
    /// v1 only supports the overlay's immediate parent;
    /// intermediate-image commits are deferred.
    #[arg(short = 'b', long = "base", value_name = "BASE")]
    base: Option<String>,
    /// Suppress the success line on stdout. Errors still go
    /// to stderr.
    #[arg(short = 'q', long)]
    quiet: bool,
    /// Output format.
    #[arg(long, default_value = "human", value_parser = ["human", "json"])]
    output: String,
}

/// Arguments for `instar map`. Mirrors `qemu-img map`'s
/// surface (FILENAME, -f, --output, --start-offset,
/// --max-length, --image-opts) plus an instar-specific
/// `--sector-size`.
#[derive(Args, Debug)]
struct MapArgs {
    /// Source image file. Required.
    input: String,

    /// Source format override (rare; usually auto-detected).
    /// Accepted for parity with qemu-img -f.
    #[arg(short = 'f', long = "format")]
    source_format: Option<String>,

    /// Output format: human (default) or json.
    #[arg(long, default_value = "human", value_parser = ["human", "json"])]
    output: String,

    /// Start emission at this virtual byte offset. Accepts
    /// B/K/M/G/T/P/E suffixes and a fraction before one of them,
    /// as qemu-img does (parsed by parse_memory_size).
    /// Default: 0 (start of image).
    #[arg(long = "start-offset")]
    start_offset: Option<String>,

    /// Stop emission after this many virtual bytes from
    /// --start-offset. Accepts the same suffixes and fractions.
    /// Default:
    /// emit to end of image.
    #[arg(long = "max-length")]
    max_length: Option<String>,

    /// Sector size for source I/O. Default: 65536. Not part
    /// of qemu-img's surface; instar-specific.
    #[arg(long, default_value = "65536")]
    sector_size: u32,

    /// Target qemu-img version for output compatibility (e.g., "7.2", "8.0", "10.0").
    /// By default, instar detects the installed qemu-img version and matches its output format.
    /// `map --output=json` gained the "compressed" field in qemu-img 8.2.
    #[arg(long, value_name = "VERSION")]
    qemu_version: Option<String>,

    /// Refused for parity-rejection: qemu-img's
    /// --image-opts descriptor-based source specification
    /// is deferred. Documented in docs/map.md.
    #[arg(long = "image-opts")]
    image_opts: bool,

    /// Where to copy a URL input that cannot be read a window at a time.
    /// Defined once, in the fetch module, because every subcommand that may
    /// be given a URL carries the same flag with the same meaning.
    #[command(flatten)]
    spool: fetch::SpoolArgs,
}

/// Arguments for `instar snapshot`. Mirrors `qemu-img snapshot`'s
/// surface (FILENAME, -l/-a/-c/-d mode flags, -f, -q, -U,
/// --image-opts) plus instar-specific `--output` and
/// `--sector-size`.
///
/// The mode flags are mutually exclusive (clap ArgGroup,
/// `required = false`). When no mode flag is supplied, `run_snapshot`
/// defaults to list mode — matching `qemu-img snapshot`'s behaviour
/// (its help text calls `-l` "the default", and a bare
/// `qemu-img snapshot FILE` lists).
#[derive(Args, Debug)]
#[command(group(clap::ArgGroup::new("mode").required(false).multiple(false)))]
struct SnapshotArgs {
    /// Source image file. Required.
    filename: String,

    /// List all snapshots in the image.
    #[arg(short = 'l', long, group = "mode")]
    list: bool,

    /// Apply (goto) the named snapshot.
    #[arg(short = 'a', long, group = "mode", value_name = "SNAPSHOT")]
    apply: Option<String>,

    /// Create a new snapshot with the given name.
    #[arg(short = 'c', long, group = "mode", value_name = "NAME")]
    create: Option<String>,

    /// Delete the named snapshot.
    #[arg(short = 'd', long, group = "mode", value_name = "SNAPSHOT")]
    delete: Option<String>,

    /// Source format override (rare; usually auto-detected).
    /// Accepted for parity with qemu-img -f. Must be "qcow2"
    /// when supplied; non-qcow2 images do not support
    /// snapshots.
    #[arg(short = 'f', long)]
    format: Option<String>,

    /// Suppress the success line on stdout. Matches qemu-img
    /// snapshot -q.
    #[arg(short = 'q', long)]
    quiet: bool,

    /// Skip the image-lock check. instar does not implement
    /// file locking, so the flag is a host-side no-op accepted
    /// for CLI parity; the bit is still forwarded to the guest
    /// via FLAG_FORCE_SHARE.
    #[arg(short = 'U', long = "force-share")]
    force_share: bool,

    /// Refused for parity-rejection: qemu-img's --image-opts
    /// descriptor-based source specification is deferred.
    /// Documented in docs/snapshot.md.
    #[arg(long = "image-opts")]
    image_opts: bool,

    /// Output format: human (default) or json. The JSON form
    /// is an instar extension; qemu-img snapshot has no JSON
    /// output mode.
    #[arg(long, default_value = "human", value_parser = ["human", "json"])]
    output: String,

    /// Sector size for source I/O. Default: 65536. Not part
    /// of qemu-img's surface; instar-specific.
    #[arg(long, default_value = "65536")]
    sector_size: u32,

    /// Target qemu-img version for output compatibility (e.g., "7.2", "8.0", "10.0").
    /// By default, instar detects the installed qemu-img version and matches its output format.
    /// `snapshot -l`'s column layout changed in qemu-img 9.0.
    #[arg(long, value_name = "VERSION")]
    qemu_version: Option<String>,

    /// Where to copy a URL input that cannot be read a window at a time.
    /// Defined once, in the fetch module, because every subcommand that may
    /// be given a URL carries the same flag with the same meaning.
    #[command(flatten)]
    spool: fetch::SpoolArgs,
}

/// Host-side holder for the harvested `CommitResultMessage`.
/// Mirrors `RebaseRunResult`.
struct CommitRunResult {
    overlay_format: u32,
    backing_format: u32,
    clusters_committed: u64,
    bytes_committed: u64,
    overlay_clusters_cleared: u64,
    error: u32,
}

/// A parsed `[+-]SIZE` string, before resolution against the
/// existing image's current virtual size.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ParsedResizeSize {
    /// Absolute: `new_virtual_size = value`.
    Absolute(u64),
    /// Additive: `new_virtual_size = current + delta`.
    Add(u64),
    /// Subtractive: `new_virtual_size = current - delta`.
    Subtract(u64),
}

#[derive(Args, Debug)]
struct InfoArgs {
    /// Input image file
    input: String,

    /// Sector size for reading input (default: 65536)
    #[arg(long, default_value = "65536")]
    sector_size: u32,

    /// Report true filesystem size instead of qemu-img-compatible calculated size
    #[arg(long)]
    ignore_quirks: bool,

    /// Enable unsafe qemu-img compatibility mode.
    /// WARNING: This accepts any file as a valid RAW image, which enables
    /// security vulnerabilities like backing file disclosure attacks.
    /// Use only for compatibility testing, never in production.
    #[arg(long)]
    unsafe_quirks: bool,

    /// Target qemu-img version for output compatibility (e.g., "7.2", "8.0", "10.0").
    /// By default, instar detects the installed qemu-img version and matches its output format.
    #[arg(long, value_name = "VERSION")]
    qemu_version: Option<String>,

    /// Output format: human (default) or json
    #[arg(long, default_value = "human", value_parser = ["human", "json"])]
    output: String,

    /// Discover and display the complete backing file chain
    #[arg(long)]
    chain: bool,

    /// Include extra format-specific details not provided by qemu-img.
    /// This outputs additional information like VDI format-specific fields
    /// that qemu-img doesn't include.
    #[arg(long)]
    extra_detail: bool,

    /// LUKS passphrase for decrypting the first payload sector to detect
    /// the inner format. When provided, instar decrypts and reports the
    /// format inside the LUKS container (e.g., qcow2, raw).
    #[arg(long, value_name = "PASSPHRASE")]
    luks_passphrase: Option<String>,

    /// Read LUKS passphrase from a file (first line, trailing newline stripped).
    #[arg(long, value_name = "PATH", conflicts_with = "luks_passphrase")]
    luks_passphrase_file: Option<String>,

    /// Maximum guest memory for LUKS2 Argon2 key derivation (e.g., "1G", "2G").
    /// LUKS2 uses Argon2id which is memory-hard — typical images require 1 GB.
    /// Without this flag, LUKS2 metadata is reported but decryption is skipped.
    #[arg(long, value_name = "SIZE")]
    max_guest_memory: Option<String>,

    /// Where to copy a URL input that cannot be read a window at a time.
    /// Defined once, in the fetch module, because every subcommand that may
    /// be given a URL carries the same flag with the same meaning.
    #[command(flatten)]
    spool: fetch::SpoolArgs,
}

#[derive(Args, Debug)]
struct CopyArgs {
    /// Input image file
    input: String,

    /// Output image file
    output: String,

    /// Sector size for input device in bytes (default: 65536)
    #[arg(long, default_value = "65536")]
    input_sector_size: u32,

    /// Sector size for output device in bytes (default: 65536)
    #[arg(long, default_value = "65536")]
    output_sector_size: u32,

    /// Maximum output file size in bytes (default: same as input file size)
    /// This sets the capacity exposed to the guest, but the file grows on demand.
    #[arg(long)]
    max_output_size: Option<u64>,

    /// Pre-allocate output file instead of sparse/on-demand growth
    #[arg(long)]
    preallocate_output: bool,

    /// Progress update interval as percentage (1-99=every N%, 0=every 10 sectors, 100=none)
    #[arg(long, default_value = "10")]
    progress_percent: u32,

    /// Verify data after copy (read back and compare)
    #[arg(long)]
    verify: bool,

    /// Skip writing zero sectors to output (sparse copy)
    #[arg(long)]
    skip_zeros: bool,

    /// Starting sector for copy (default: 0)
    #[arg(long, default_value = "0")]
    start_sector: u64,

    /// Number of sectors to copy (default: 0 = all)
    #[arg(long, default_value = "0")]
    sector_count: u64,

    /// Where to copy a URL input that cannot be read a window at a time.
    /// Defined once, in the fetch module, because every subcommand that may
    /// be given a URL carries the same flag with the same meaning.
    #[command(flatten)]
    spool: fetch::SpoolArgs,
}

/// Repair tier selected by `--repair[=MODE]`.
///
/// `leaks` (the bare `--repair` default) frees only clusters the
/// integrity walk proved unreferenced — crash-safe, lossless.
/// `all` additionally corrects wrong refcounts (both directions)
/// and reconciles the refcount↔COPIED invariant under the crash-safe
/// `corrupt`-bit ordering; it is destructive (it rewrites image
/// metadata in place — back up valuable images first).
#[derive(ValueEnum, Clone, Copy, Debug, PartialEq, Eq)]
enum RepairMode {
    /// Safe leak-reclamation tier (qemu-img check -r leaks).
    Leaks,
    /// Lossy refcount + COPIED correction tier (qemu-img check -r all).
    All,
}

#[derive(Args, Debug)]
struct CheckArgs {
    /// Input image file
    input: String,

    /// Sector size for reading input (default: 65536)
    #[arg(long, default_value = "65536")]
    sector_size: u32,

    /// Output format: human (default) or json
    #[arg(long, default_value = "human", value_parser = ["human", "json"])]
    output: String,

    /// Quiet mode: only show errors
    #[arg(short, long)]
    quiet: bool,

    /// Enable unsafe qemu-img compatible mode.
    /// WARNING: This treats all non-QCOW2 formats as "raw" and skips
    /// format-specific validation, matching qemu-img check behavior.
    /// Use only for compatibility testing, never in production.
    #[arg(long)]
    unsafe_quirks: bool,

    /// Validate the complete backing file chain
    #[arg(long)]
    chain: bool,

    /// Repair the image in place (qcow2 only): `--repair[=leaks|all]`.
    ///
    /// Bare `--repair` (or `--repair=leaks`) opens the image read-write
    /// and frees clusters the integrity walk proved unreferenced (the
    /// safe "leaks" tier), mirroring `qemu-img check -r leaks`; this is
    /// crash-safe and lossless.
    ///
    /// `--repair=all` is LOSSY: it rewrites image metadata in place,
    /// correcting wrong refcounts (both directions) and reconciling the
    /// refcount<->COPIED invariant under the crash-safe `corrupt`-bit
    /// ordering, mirroring `qemu-img check -r all`. Back up valuable
    /// images before using it.
    #[arg(long, value_name = "MODE", num_args = 0..=1, default_missing_value = "leaks")]
    repair: Option<RepairMode>,

    /// Where to copy a URL input that cannot be read a window at a time.
    /// Defined once, in the fetch module, because every subcommand that may
    /// be given a URL carries the same flag with the same meaning.
    #[command(flatten)]
    spool: fetch::SpoolArgs,
}

#[derive(Args, Debug)]
struct CompareArgs {
    /// First image file
    image1: String,

    /// Second image file
    image2: String,

    /// Sector size for reading images (default: 65536)
    #[arg(long, default_value = "65536")]
    sector_size: u32,

    /// Output format: human (default) or json
    #[arg(long, default_value = "human", value_parser = ["human", "json"])]
    output: String,

    /// Strict mode: fail on size differences
    #[arg(short, long)]
    strict: bool,

    /// Quiet mode: only show errors
    #[arg(short, long)]
    quiet: bool,

    /// QCOW2 AES decryption password (for crypt_method=1 images)
    #[arg(long, value_name = "PASSWORD")]
    qcow2_password: Option<String>,

    /// Read QCOW2 AES decryption password from file
    #[arg(long, value_name = "PATH", conflicts_with = "qcow2_password")]
    qcow2_password_file: Option<String>,

    /// LUKS passphrase for QCOW2 crypt_method=2 decryption
    #[arg(long, value_name = "PASSPHRASE")]
    luks_passphrase: Option<String>,

    /// Read LUKS passphrase from file (for QCOW2 crypt_method=2)
    #[arg(long, value_name = "PATH", conflicts_with = "luks_passphrase")]
    luks_passphrase_file: Option<String>,

    /// Where to copy a URL input that cannot be read a window at a time.
    /// Defined once, in the fetch module, because every subcommand that may
    /// be given a URL carries the same flag with the same meaning.
    #[command(flatten)]
    spool: fetch::SpoolArgs,
}

#[derive(Args, Debug)]
struct ConvertArgs {
    /// Input image file
    input: String,

    /// Output image file
    output: String,

    /// Output format ("raw", "qcow2", "vmdk", or "vpc")
    #[arg(short = 'O', long = "output-format", default_value = "raw")]
    output_format: String,

    /// Sector size for I/O (default: 65536)
    #[arg(long, default_value = "65536")]
    sector_size: u32,

    /// Output cluster size for QCOW2 (default: 65536)
    #[arg(long, default_value = "65536")]
    cluster_size: u32,

    /// Compress output data (QCOW2: zlib clusters, VMDK: streamOptimized)
    #[arg(short = 'c', long)]
    compress: bool,

    /// Skip writing zero-filled clusters to output (sparse output, default).
    /// This is enabled by default; use --no-skip-zeros to write dense output.
    #[arg(short = 'S', long, overrides_with = "no_skip_zeros")]
    skip_zeros: bool,

    /// Write full dense output (don't skip zero-filled clusters)
    #[arg(long, overrides_with = "skip_zeros")]
    no_skip_zeros: bool,

    /// Progress update interval in percent (default: 10)
    #[arg(short = 'p', long, default_value = "10")]
    progress_percent: u32,

    /// Don't create output file (must already exist)
    #[arg(short = 'n', long)]
    no_create: bool,

    /// QCOW2 AES decryption password (for crypt_method=1 images)
    #[arg(long, value_name = "PASSWORD")]
    qcow2_password: Option<String>,

    /// Read QCOW2 AES decryption password from file
    #[arg(long, value_name = "PATH", conflicts_with = "qcow2_password")]
    qcow2_password_file: Option<String>,

    /// LUKS passphrase for native LUKS or QCOW2 crypt_method=2 decryption
    #[arg(long, value_name = "PASSPHRASE")]
    luks_passphrase: Option<String>,

    /// Read LUKS passphrase from file (for native LUKS or QCOW2 crypt_method=2)
    #[arg(long, value_name = "PATH", conflicts_with = "luks_passphrase")]
    luks_passphrase_file: Option<String>,

    /// Write extended L2 entries (16-byte with subcluster bitmaps) in QCOW2 output
    #[arg(long)]
    extended_l2: bool,

    /// Passphrase for LUKS-encrypted QCOW2 output (crypt_method=2, AES-256-XTS).
    /// Cannot be used with --luks-passphrase or --qcow2-password (they share
    /// the same config field; use separate invocations to decrypt then re-encrypt).
    #[arg(
        long,
        value_name = "PASSPHRASE",
        conflicts_with_all = ["luks_passphrase", "luks_passphrase_file",
                              "qcow2_password", "qcow2_password_file"]
    )]
    luks_encrypt_passphrase: Option<String>,

    /// Read LUKS encryption passphrase from file
    #[arg(
        long,
        value_name = "PATH",
        conflicts_with_all = ["luks_encrypt_passphrase", "luks_passphrase",
                              "luks_passphrase_file", "qcow2_password",
                              "qcow2_password_file"]
    )]
    luks_encrypt_passphrase_file: Option<String>,

    /// PBKDF2 iteration count for LUKS output encryption (default: 20000)
    #[arg(long, default_value = "20000")]
    luks_encrypt_iterations: u32,

    /// Extract a specific snapshot (by ID or name) instead of the active image
    #[arg(long, value_name = "ID")]
    snapshot: Option<String>,

    /// Maximum guest memory for LUKS v2 Argon2id key derivation (e.g., "1G", "2G").
    /// LUKS v2 uses Argon2id which is memory-hard — typical images require 1 GB.
    /// Without this flag, native LUKS v2 conversion will fail.
    #[arg(long, value_name = "SIZE")]
    max_guest_memory: Option<String>,

    /// Output subformat. For -O vmdk: "monolithicSparse" (default),
    /// "streamOptimized" (when -c), "monolithicFlat" (descriptor + raw
    /// extent file), "twoGbMaxExtentFlat" (descriptor + raw extent
    /// files of 2GB each, at most 64 of them) or "twoGbMaxExtentSparse"
    /// (the same, with each extent a sparse VMDK). For -O vhdx:
    /// "dynamic" (default) or "fixed".
    #[arg(long, default_value = "")]
    subformat: String,

    /// Output grain size for VMDK in bytes (default: 65536).
    /// Must be a power of 2, 4096 to 65536. Only valid with -O vmdk.
    #[arg(long, default_value = "65536")]
    grain_size: u32,

    /// Output block size for VHD/VHDX in bytes.
    /// Defaults: 2097152 (2MB) for VHD; for VHDX, qemu's size-scaled
    /// default (8MB up to 1GB, 16MB up to 100GB, 32MB up to 32TB, then 64MB).
    /// Must be a power of 2. Only valid with -O vpc or -O vhdx.
    #[arg(long, default_value = "0")]
    block_size: u32,

    /// Where to copy a URL input that cannot be read a window at a time.
    /// Defined once, in the fetch module, because every subcommand that may
    /// be given a URL carries the same flag with the same meaning.
    #[command(flatten)]
    spool: fetch::SpoolArgs,
}

#[derive(Args, Debug)]
struct DdArgs {
    /// Raw dd operands: if=<input>, of=<output>, bs=<blocksize>,
    /// count=<n>, skip=<n>. Captured verbatim for the dd operand parser.
    #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
    operands: Vec<String>,

    /// Input format override (e.g. "raw", "qcow2")
    #[arg(short = 'f', long = "input-format")]
    input_format: Option<String>,

    /// Output format override (e.g. "raw", "qcow2").
    /// When absent, the dd operand parser defaults to "raw".
    #[arg(short = 'O', long = "output-format")]
    output_format: Option<String>,

    /// Where to copy a URL input that cannot be read a window at a time.
    /// Defined once, in the fetch module, because every subcommand that may
    /// be given a URL carries the same flag with the same meaning.
    #[command(flatten)]
    spool: fetch::SpoolArgs,
}

/// Arguments for `instar bench`. Mirrors `qemu-img bench`'s surface.
///
/// The numeric options (`-c`/`-d`/`-s`/`-S`/`-o`/`--pattern`/
/// `--flush-interval`) are `Option<String>` rather than typed
/// numeric fields: qemu's out-of-range message must be produced by
/// `validate_bench_args`, not by clap's own parser, and a negative
/// value must reach that check so it collapses into the same
/// message qemu itself produces (qemu-img 10.0.8's captured message
/// contract; see `validate_bench_args`).
/// `FILENAME` is a trailing `Vec<String>` positional so the CLI
/// owns the "wrong number of filenames" check instead of clap's own
/// arity error (qemu collapses "zero" and "too many" into one
/// message; clap would report them differently).
#[derive(Args, Debug)]
struct BenchArgs {
    /// Image file to benchmark. Exactly one is required; zero or
    /// more than one is a validation error handled by
    /// `validate_bench_args`, not clap's own arity check (qemu
    /// parity — qemu-img prints one message for both cases).
    #[arg(num_args = 0.., value_name = "FILENAME")]
    filename: Vec<String>,

    /// Number of requests to issue. Default 75000 (qemu's default).
    /// Range `[1, 2147483647]`; parsed and range-checked by
    /// `validate_bench_args`. `allow_hyphen_values` lets a negative
    /// value (`-c -1`) reach that check so it collapses into qemu's
    /// range message instead of clap's "unexpected argument" error
    /// (same idiom as ResizeArgs/DdArgs).
    #[arg(short = 'c', value_name = "COUNT", allow_hyphen_values = true)]
    count: Option<String>,

    /// Queue depth. Default 64. Range `[1, 2147483647]`.
    #[arg(short = 'd', value_name = "DEPTH", allow_hyphen_values = true)]
    depth: Option<String>,

    /// Issue a flush every N completed requests. Default 0
    /// (never). Range `[0, 2147483647]`. A NONZERO value requires
    /// `-w` (an explicit 0 without `-w` is silently accepted, like
    /// qemu); a nonzero value without `-w` gets qemu's cross-option
    /// error text.
    #[arg(
        long = "flush-interval",
        value_name = "FLUSH_INTERVAL",
        allow_hyphen_values = true
    )]
    flush_interval: Option<String>,

    /// Byte pattern used to fill write buffers. Default 0. Range
    /// `[0, 255]`; silently ignored (not an error) on read tests.
    #[arg(long, value_name = "PATTERN", allow_hyphen_values = true)]
    pattern: Option<String>,

    /// Bytes per request. Accepts qemu size suffixes
    /// (b/k/K/m/M/g/G/t/T/p/P/e/E). Default 4096. Range
    /// `[1, 2147483647]` (qemu's own bound), further capped at
    /// 2 MiB by instar.
    #[arg(short = 's', value_name = "BUFFER_SIZE", allow_hyphen_values = true)]
    buffer_size: Option<String>,

    /// Byte offset advance per request (same suffixes as `-s`).
    /// Default 0, meaning "use the buffer size" (see
    /// `BenchParams::effective_step`). Range `[0, 2147483647]`.
    #[arg(short = 'S', value_name = "STEP_SIZE", allow_hyphen_values = true)]
    step_size: Option<String>,

    /// The first request's byte offset (same suffixes as `-s`).
    /// Default 0. Range `[0, 9223372036854775807]` (`i64::MAX`) --
    /// wider than the other four numeric options.
    #[arg(short = 'o', value_name = "OFFSET", allow_hyphen_values = true)]
    offset: Option<String>,

    /// Run a write test instead of a read test. Write tests are
    /// supported for raw and qcow2 (including overlays); every other
    /// discovered top format is refused at runtime with `bench:
    /// write tests are not yet supported for <fmt>`.
    #[arg(short = 'w')]
    write: bool,

    /// Suppress qemu-img's progress indicator. instar has no
    /// progress output for bench; accepted as a no-op.
    #[arg(short = 'q')]
    quiet: bool,

    /// Force sharing (skip exclusive locking). instar performs no
    /// image locking; accepted as a no-op.
    #[arg(short = 'U', long = "force-share")]
    force_share: bool,

    /// Use native AIO. Refused at runtime: `bench: native AIO (-n)
    /// is not yet supported`.
    #[arg(short = 'n')]
    native_aio: bool,

    /// Skip draining in-flight requests before a scheduled flush.
    /// Valid (and irrelevant) even when `--flush-interval` is 0.
    #[arg(long = "no-drain")]
    no_drain: bool,

    /// Indicates FILENAME is a complete image specification.
    /// Refused at runtime: qemu's own mutual-exclusion message when
    /// combined with `-f`/`--format`, or `bench: --image-opts is not
    /// yet supported` alone.
    #[arg(long = "image-opts")]
    image_opts: bool,

    /// AIO backend selector. Refused at runtime for every value:
    /// `bench: aio backend '<value>' is not yet supported`.
    #[arg(short = 'i', value_name = "AIO")]
    aio: Option<String>,

    /// Cache mode selector. `writeback` (qemu's default) is
    /// accepted silently; other valid qemu cache modes are refused
    /// with an instar "not yet supported" message; anything else
    /// gets qemu's own terse `Invalid cache mode` text.
    #[arg(short = 't', value_name = "CACHE")]
    cache: Option<String>,

    /// Force the image format detection. Accepted as a hint only:
    /// the input format is always auto-detected, and dd's
    /// warn-then-ignore posture applies when the hint disagrees.
    #[arg(short = 'f', long)]
    format: Option<String>,

    /// Output format.
    #[arg(long, default_value = "human", value_parser = ["human", "json"])]
    output: String,

    /// Where to copy a URL input that cannot be read a window at a time.
    /// Defined once, in the fetch module, because every subcommand that may
    /// be given a URL carries the same flag with the same meaning.
    #[command(flatten)]
    spool: fetch::SpoolArgs,
}

/// The validated result of parsing `BenchArgs`, ready for
/// `run_bench` to open the image and launch the guest. Bundles the
/// bench crate's pure, qemu-parity `bench::BenchParams` with the
/// host-only pieces that crate has no business knowing about: the
/// filename, the `-f` format hint (compared against the
/// auto-detected format by `run_bench`, after chain discovery), and
/// the `--output` selector.
#[derive(Debug, Clone, PartialEq)]
struct BenchInvocation {
    /// The validated, qemu-parity request parameters.
    params: BenchParams,
    /// The single positional filename (count already checked == 1).
    filename: String,
    /// `-f`/`--format`'s value, if given. Not validated here --
    /// `run_bench` compares it against the auto-detected
    /// format and applies dd's warn-then-ignore posture when they
    /// disagree.
    format_hint: Option<String>,
    /// `--output`: "human" or "json" (clap's `value_parser` already
    /// restricts it to these two).
    output: String,
    /// `-q`: accepted no-op, carried through for completeness.
    quiet: bool,
    /// `-U`/`--force-share`: accepted no-op, carried through for
    /// completeness.
    force_share: bool,
}

/// The three-way outcome of parsing one bench numeric option.
/// qemu distinguishes an unparseable value (echoed back:
/// `Invalid <name> specified: '<v>'.`) from an out-of-range
/// *number* (`Invalid <name> specified. Must be between ...`)
/// (verified live against qemu-img 10.0.8 for all seven numeric
/// options: `-c abc` gets `Invalid request count specified: 'abc'.`).
enum BenchNumParse {
    /// A parseable number; the caller applies the option's own
    /// range check.
    Num(i64),
    /// A plain integer too large (or too negative) for `i64` -- a
    /// *number*, just outside any option's range, so it takes the
    /// "Must be between" form, never the value-echoing form.
    OutOfRange,
    /// Not a number at all: the value-echoing form.
    Unparseable,
}

/// Classify a plain (non-suffixed) integer option value
/// (`-c`/`-d`/`--pattern`/`--flush-interval`). A leading `-` is a
/// number (qemu range-rejects negatives, it does not echo them:
/// `-c -1` and `--pattern -1` get the range form); an
/// optionally-signed all-digit string that overflows `i64` is
/// likewise a number out of range.
fn parse_bench_plain_int(s: &str) -> BenchNumParse {
    let t = s.trim();
    if let Ok(v) = t.parse::<i64>() {
        return BenchNumParse::Num(v);
    }
    let digits = t.strip_prefix('-').unwrap_or(t);
    if !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()) {
        BenchNumParse::OutOfRange
    } else {
        BenchNumParse::Unparseable
    }
}

/// The three-way outcome of parsing a suffixed size option
/// (`-s`/`-S`/`-o`).
enum BenchSizeParse {
    /// A parsed byte value; the caller applies the option's own
    /// range check.
    Value(u64),
    /// A number outside any representable/valid size -- takes the
    /// "Must be between" form.
    OutOfRange,
    /// Not a number at all: the value-echoing form.
    Unparseable,
}

/// Classify a size option value. A value `parse_qemu_img_size`
/// accepts (including suffixed forms like `1k`) is a number; a
/// suffix multiply that overflows `u64` (e.g. `200000000000000G`)
/// is a *number* out of range (qemu's cvtnum returns ERANGE and
/// prints the range form -- verified live against qemu-img 10.0.8);
/// a plain optionally-negative integer (e.g. `-1`) is likewise a
/// number out of range (qemu-img prints the range form for
/// `-S -1`); everything else (e.g. `abc`, `-1k`) is unparseable and
/// gets the value-echoing form.
fn parse_bench_size(s: &str) -> BenchSizeParse {
    match parse_qemu_size_classified(s) {
        Ok(v) => BenchSizeParse::Value(v),
        Err(QemuImgSizeError::Overflow) => BenchSizeParse::OutOfRange,
        Err(QemuImgSizeError::Invalid) => match parse_bench_plain_int(s) {
            BenchNumParse::Num(_) | BenchNumParse::OutOfRange => BenchSizeParse::OutOfRange,
            BenchNumParse::Unparseable => BenchSizeParse::Unparseable,
        },
    }
}

/// Validate `BenchArgs` against qemu-img bench's message contract.
/// Every qemu-worded string below was captured verbatim from
/// qemu-img 10.0.8 (Debian 1:10.0.8+ds-0+deb13u1+b2) by running the
/// failing invocation against a scratch raw image. Pure and
/// unit-tested: every message string is pinned byte-for-byte in the
/// `bench_validate_tests` module below.
///
/// Check order: the seven numeric options (`-c`, `-d`, `-s`
/// qemu-bound then instar-cap, `-S`, `-o`, `--pattern`,
/// `--flush-interval`), then the two `BenchParams::validate`
/// cross-option rules (flush-requires-write,
/// flush-smaller-than-depth), then the `-t`/`-i`/`-n`/`--image-opts`
/// postures, and finally the filename-count check. Each numeric
/// option has TWO failure forms, as qemu does: an unparseable value
/// gets the value-echoing `Invalid <name> specified: '<v>'.`, an
/// out-of-range *number* gets the `Must be between` form. The order
/// is deliberate: a nonzero `--flush-interval` without `-w` must
/// surface the qemu cross-option text, and `-w --flush-interval 32
/// -d 64` must surface `Flush interval can't be smaller than depth`,
/// ahead of any of instar's own refusals. Both are exercised
/// directly by `invocation_8_*`/`invocation_9_*` below.
fn validate_bench_args(args: &BenchArgs) -> Result<BenchInvocation, String> {
    // -c: request count.
    let count: u32 = match &args.count {
        None => bench::DEFAULT_COUNT,
        Some(s) => match parse_bench_plain_int(s) {
            BenchNumParse::Num(v) if (1..=bench::QEMU_BENCH_ARG_MAX as i64).contains(&v) => {
                v as u32
            }
            BenchNumParse::Num(_) | BenchNumParse::OutOfRange => {
                return Err(
                    "Invalid request count specified. Must be between 1 and 2147483647."
                        .to_string(),
                )
            }
            BenchNumParse::Unparseable => {
                return Err(format!("Invalid request count specified: '{}'.", s))
            }
        },
    };

    // -d: queue depth.
    let depth: u32 = match &args.depth {
        None => bench::DEFAULT_DEPTH,
        Some(s) => match parse_bench_plain_int(s) {
            BenchNumParse::Num(v) if (1..=bench::QEMU_BENCH_ARG_MAX as i64).contains(&v) => {
                v as u32
            }
            BenchNumParse::Num(_) | BenchNumParse::OutOfRange => {
                return Err(
                    "Invalid queue depth specified. Must be between 1 and 2147483647.".to_string(),
                )
            }
            BenchNumParse::Unparseable => {
                return Err(format!("Invalid queue depth specified: '{}'.", s))
            }
        },
    };

    // -s: buffer size. qemu's [1, 2147483647] bound is checked
    // FIRST, then the instar-only 2 MiB cap, so `-s 3G` gets qemu's
    // range text (as qemu-img itself prints), never instar's cap
    // text, because 3 GiB is already outside qemu's own bound.
    let bufsize: u64 = match &args.buffer_size {
        None => bench::DEFAULT_BUFSIZE,
        Some(s) => match parse_bench_size(s) {
            BenchSizeParse::Value(v) if (1..=bench::QEMU_BENCH_ARG_MAX).contains(&v) => {
                if v > bench::BENCH_MAX_BUFSIZE {
                    return Err("bench: buffer sizes above 2 MiB are not yet supported".to_string());
                }
                v
            }
            BenchSizeParse::Value(_) | BenchSizeParse::OutOfRange => {
                return Err(
                    "Invalid buffer size specified. Must be between 1 and 2147483647.".to_string(),
                )
            }
            BenchSizeParse::Unparseable => {
                return Err(format!("Invalid buffer size specified: '{}'.", s))
            }
        },
    };

    // -S: step size. 0 is valid ("use bufsize" --
    // BenchParams::effective_step).
    let step: u64 = match &args.step_size {
        None => 0,
        Some(s) => match parse_bench_size(s) {
            BenchSizeParse::Value(v) if v <= bench::QEMU_BENCH_ARG_MAX => v,
            BenchSizeParse::Value(_) | BenchSizeParse::OutOfRange => {
                return Err(
                    "Invalid step size specified. Must be between 0 and 2147483647.".to_string(),
                )
            }
            BenchSizeParse::Unparseable => {
                return Err(format!("Invalid step size specified: '{}'.", s))
            }
        },
    };

    // -o: the first request's byte offset. Wider bound than the
    // other four options -- i64::MAX, not QEMU_BENCH_ARG_MAX (qemu-img
    // prints `Must be between 0 and 9223372036854775807` for `-o -1`).
    let offset: u64 = match &args.offset {
        None => 0,
        Some(s) => match parse_bench_size(s) {
            BenchSizeParse::Value(v) if v <= i64::MAX as u64 => v,
            BenchSizeParse::Value(_) | BenchSizeParse::OutOfRange => {
                return Err(format!(
                    "Invalid offset specified. Must be between 0 and {}.",
                    i64::MAX
                ))
            }
            BenchSizeParse::Unparseable => {
                return Err(format!("Invalid offset specified: '{}'.", s))
            }
        },
    };

    // --pattern: byte fill value for write tests. `u8` makes values
    // above 255 unrepresentable in BenchParams, so this range check
    // lives here rather than in BenchParamError (the bench crate can
    // never see an out-of-range pattern).
    let pattern: u8 = match &args.pattern {
        None => 0,
        Some(s) => match parse_bench_plain_int(s) {
            BenchNumParse::Num(v) if (0..=255).contains(&v) => v as u8,
            BenchNumParse::Num(_) | BenchNumParse::OutOfRange => {
                return Err("Invalid pattern byte specified. Must be between 0 and 255.".to_string())
            }
            BenchNumParse::Unparseable => {
                return Err(format!("Invalid pattern byte specified: '{}'.", s))
            }
        },
    };

    // --flush-interval: has its own [0, 2147483647] range check
    // (verified live against qemu-img 10.0.8, which fires it before
    // the cross-option rules), so it runs here BEFORE the two
    // cross-option rules below. 0 is valid ("never flush") and --
    // also verified live -- `--flush-interval 0` without `-w` is
    // silently accepted: the cross-option check gates on the value,
    // not on flag presence.
    let flush_interval: u32 = match &args.flush_interval {
        None => 0,
        Some(s) => match parse_bench_plain_int(s) {
            BenchNumParse::Num(v) if (0..=bench::QEMU_BENCH_ARG_MAX as i64).contains(&v) => {
                v as u32
            }
            BenchNumParse::Num(_) | BenchNumParse::OutOfRange => {
                return Err(
                    "Invalid flush interval specified. Must be between 0 and 2147483647."
                        .to_string(),
                )
            }
            BenchNumParse::Unparseable => {
                return Err(format!("Invalid flush interval specified: '{}'.", s))
            }
        },
    };

    // Cross-option rules owned by the bench crate: flush-requires-
    // write and flush-smaller-than-depth. Built with the REAL `-w`/
    // `--no-drain` values so a flush interval without `-w`, or one
    // smaller than the depth, routes through these qemu-worded
    // messages before any of instar's own refusals below.
    let candidate = BenchParams {
        count,
        depth,
        bufsize,
        step,
        offset,
        is_write: args.write,
        pattern,
        flush_interval,
        no_drain: args.no_drain,
    };
    if let Err(e) = candidate.validate() {
        let msg = match e {
            // Unreachable in practice: the six numeric ranges above
            // already enforce these bounds before `candidate` is
            // built. Mapped anyway rather than panicking, since we
            // don't fully control how `BenchParamError` might grow.
            BenchParamError::CountOutOfRange => {
                "Invalid request count specified. Must be between 1 and 2147483647.".to_string()
            }
            BenchParamError::DepthOutOfRange => {
                "Invalid queue depth specified. Must be between 1 and 2147483647.".to_string()
            }
            BenchParamError::BufsizeOutOfRange => {
                "Invalid buffer size specified. Must be between 1 and 2147483647.".to_string()
            }
            BenchParamError::StepOutOfRange => {
                "Invalid step size specified. Must be between 0 and 2147483647.".to_string()
            }
            BenchParamError::BufsizeAboveInstarCap => {
                "bench: buffer sizes above 2 MiB are not yet supported".to_string()
            }
            // Reachable: `--flush-interval 50` without `-w`, and
            // `-w -d 64 --flush-interval 32`.
            BenchParamError::FlushRequiresWrite => {
                "--flush-interval is only available in write tests".to_string()
            }
            BenchParamError::FlushIntervalSmallerThanDepth => {
                "Flush interval can't be smaller than depth".to_string()
            }
        };
        return Err(msg);
    }

    // -w: accepted and validated. The format-specific refusal for -w
    // on vmdk/vhd/vhdx lives in `run_bench`, after discovery knows the
    // top-of-chain format. The cross-option rules above
    // (flush-requires-write, interval >= depth) are reachable
    // end-to-end.

    // -t: cache mode. qemu's own default (writeback) is silently
    // accepted; other valid-but-unsupported qemu modes get an
    // instar-worded refusal; anything else gets qemu's own terse
    // "Invalid cache mode" text (qemu-img lists no valid modes).
    if let Some(cache) = &args.cache {
        match cache.as_str() {
            "writeback" => {}
            "none" | "writethrough" | "directsync" | "unsafe" => {
                return Err(format!(
                    "bench: cache mode '{}' is not yet supported",
                    cache
                ))
            }
            _ => return Err("Invalid cache mode".to_string()),
        }
    }

    // -i: aio backend. Every value is refused (no aio backend
    // selection is implemented yet).
    if let Some(aio) = &args.aio {
        return Err(format!("bench: aio backend '{}' is not yet supported", aio));
    }

    // -n: native AIO.
    if args.native_aio {
        return Err("bench: native AIO (-n) is not yet supported".to_string());
    }

    // --image-opts: qemu-parity mutual exclusion with -f/--format
    // first, then the house "not yet supported" refusal.
    if args.image_opts && args.format.is_some() {
        return Err("--image-opts and --format are mutually exclusive".to_string());
    }
    if args.image_opts {
        return Err("bench: --image-opts is not yet supported".to_string());
    }

    // -q / -U (--force-share): accepted no-ops; nothing to check.

    // Filename count: qemu collapses "zero" and "too many" into the
    // identical two-line message.
    if args.filename.len() != 1 {
        return Err(
            "Expecting one image file name\nTry 'instar bench --help' for more info".to_string(),
        );
    }

    Ok(BenchInvocation {
        params: candidate,
        filename: args.filename[0].clone(),
        format_hint: args.format.clone(),
        output: args.output.clone(),
        quiet: args.quiet,
        force_share: args.force_share,
    })
}

/// Render the qemu-parity header line, printed once discovery and
/// validation succeed and before the guest launches. Byte-identical
/// to qemu-img for equal arguments: offset is the parsed decimal
/// byte value, step is the *effective* step (`-S 0` renders as
/// `bufsize`, exactly as qemu-img prints it), and the read/write
/// word comes from `is_write`.
fn render_bench_header(params: &BenchParams) -> String {
    format!(
        "Sending {} {} requests, {} bytes each, {} in parallel (starting at offset {}, step size {})",
        params.count,
        if params.is_write { "write" } else { "read" },
        params.bufsize,
        params.depth,
        params.offset,
        params.effective_step(),
    )
}

/// Render the "Sending flush every N requests" line (write tests
/// only, since a nonzero flush interval requires `-w`).
fn render_bench_flush_line(interval: u32) -> String {
    format!("Sending flush every {} requests", interval)
}

/// Render the completion line. qemu's timing precision is exactly 3
/// decimal digits (`%0.3f`-shaped, in every qemu-img 10.0.8 run
/// observed, read and write).
fn render_bench_completion(secs: f64) -> String {
    format!("Run completed in {:.3} seconds.", secs)
}

/// Render the `--output json` object for a completed bench run
/// (hyphenated keys, hand-built JSON -- no serde, matching the house
/// idiom in `print_measure_result_json`). `effective-depth` is a
/// fixed `1`: requests execute serially regardless of `-d`, because
/// the guest's virtio driver submits one request and spins until it
/// completes, and the host services descriptors serially anyway
/// (true queue depth is Future work; see docs/bench.md).
/// Rates divide by `elapsed_seconds`; a `0.0` elapsed value (an
/// extremely fast, tiny run) produces a non-finite rate exactly like
/// a bare floating point division would -- no special-casing, since
/// qemu-img has no json output to match.
fn render_bench_json(
    params: &BenchParams,
    filename: &str,
    format: &str,
    flushes_issued: u32,
    elapsed_seconds: f64,
) -> String {
    use std::fmt::Write as _;

    let requests_per_second = params.count as f64 / elapsed_seconds;
    let bytes_per_second = (params.count as u64 * params.bufsize) as f64 / elapsed_seconds;

    let mut out = String::new();
    let _ = writeln!(out, "{{");
    let _ = writeln!(out, "    \"filename\": \"{}\",", json_escape(filename));
    let _ = writeln!(out, "    \"format\": \"{}\",", json_escape(format));
    let _ = writeln!(out, "    \"count\": {},", params.count);
    let _ = writeln!(out, "    \"depth\": {},", params.depth);
    let _ = writeln!(out, "    \"effective-depth\": 1,");
    let _ = writeln!(out, "    \"buffer-size\": {},", params.bufsize);
    let _ = writeln!(out, "    \"step-size\": {},", params.effective_step());
    let _ = writeln!(out, "    \"offset\": {},", params.offset);
    let _ = writeln!(out, "    \"write\": {},", params.is_write);
    let _ = writeln!(out, "    \"pattern\": {},", params.pattern);
    let _ = writeln!(out, "    \"flush-interval\": {},", params.flush_interval);
    let _ = writeln!(out, "    \"no-drain\": {},", params.no_drain);
    let _ = writeln!(out, "    \"flushes-issued\": {},", flushes_issued);
    let _ = writeln!(out, "    \"elapsed-seconds\": {:.6},", elapsed_seconds);
    let _ = writeln!(
        out,
        "    \"requests-per-second\": {:.2},",
        requests_per_second
    );
    let _ = writeln!(out, "    \"bytes-per-second\": {:.2}", bytes_per_second);
    let _ = write!(out, "}}");
    out
}

/// Host-side holder for the harvested `BenchResultMessage`. Mirrors
/// `BitmapRunResult`: `error` and `flushes_issued` drive the error
/// mapping / json envelope, and `error_detail` feeds
/// `map_bench_error`'s write-gate rendering on the error path.
/// `requests_completed` is harvested for completeness (and the debug
/// `format_message` arm) but is not otherwise read, hence the
/// `dead_code` allow.
#[allow(dead_code)]
struct BenchRunResult {
    error: u32,
    requests_completed: u64,
    flushes_issued: u64,
    error_detail: u64,
}

/// One standalone image, open, with what the sandboxed parse said about it.
///
/// What a [`ChainImage`] holds for an image that is a file, for an image
/// that is not one: the fields a chain config entry needs, and the store
/// its bytes come from. There is no path, because the input this describes
/// has none, and a path invented for it would name nothing.
struct StandaloneImage {
    /// The bytes, and for a remote input the fetcher serving them.
    opened: fetch::OpenedInput,
    /// The name the image is reported under, which for an input with no path
    /// is the only thing a message about it can name.
    name: String,
    /// The format the sandboxed info parse detected.
    format: ImageFormat,
    /// The image's virtual size, as the chain config states it.
    virtual_size: u64,
    /// What the image occupies, as the chain config states it: the figure a
    /// format reader locates end-relative structures against, such as a
    /// streamOptimized VMDK's footer.
    actual_size: u64,
    /// The cluster size the parse reported, 0 for a format with none.
    cluster_size: u32,
}

/// Describe an image that has no path, and no chain behind it.
///
/// Chain discovery cannot be asked: it canonicalises the top image and runs
/// the sandboxed info parse once per level, resolving each backing
/// reference against the directory of the image that named it. An input
/// with no path has no directory, so the walk has no second step -- which
/// is why an input that *names* a backing file is refused here rather than
/// read as though it had none. Read standalone, a differencing image's
/// unwritten clusters would be reported as its own bytes, and the run would
/// exit 0 on numbers measured against the wrong image.
///
/// The format comes from the same sandboxed parse chain discovery uses, and
/// for the same reason: the host does not read image headers. The parse runs
/// in a guest of its own, over the same open input the operation's guest
/// then reads: the parse's VM gives the store back and a fresh device is
/// built around it. Opening the input a second time instead would describe
/// one version of a remote object and read another, because each open pins
/// its own, and nothing compares the two.
fn describe_standalone_image(
    source: &fetch::InputSource,
    name: &str,
    sector_size: u32,
    verbose: bool,
    spool: Option<&Path>,
) -> Result<StandaloneImage, Box<dyn std::error::Error>> {
    let fetch::OpenedInput {
        backing: mut probe_backing,
        device_size: probe_length,
        apparent_size,
        disk_size,
    } = fetch::open_info_input(source, verbose, spool)?;
    // A VMDK descriptor names its extents as siblings of itself, so it is the
    // same case as an external data file and is refused for the same reason:
    // the extent is a second object, named relative to a descriptor that has
    // no directory. Asked of the bytes rather than of the request target,
    // because what the URL ends in is a guess about somebody else's naming.
    if fetch::reads_as_vmdk_descriptor(&mut probe_backing) {
        return Err(format!(
            "instar cannot read {name} because it is a VMDK descriptor, whose extents are \
             sibling files named relative to the descriptor, and so further objects a URL \
             cannot name; pass a local path"
        )
        .into());
    }
    let DescribedInput {
        result: described,
        input_backing,
    } = execute_info_operation_on(probe_backing, probe_length, name, sector_size, false)
        .map_err(|e| format!("error describing {name}: {e}"))?;

    if let Some(backing) = described.backing_file.as_deref() {
        return Err(format!(
            "instar cannot read {name} because its header names the backing file '{}', and a \
             backing reference is resolved against the directory of the image that named it, \
             which a URL has not got; pass a local path",
            terminal_safe(backing)
        )
        .into());
    }
    if let Some(data_file) = described.external_data_file.as_deref() {
        return Err(format!(
            "instar cannot read {name} because its header names the external data file '{}', \
             which is a sibling of the image and so a second object a URL cannot name; pass a \
             local path",
            terminal_safe(data_file)
        )
        .into());
    }

    // A detected-but-unsupported format is refused rather than read as raw,
    // the rule chain discovery applies at every level, tested against the
    // format string before `from_str` collapses it so that a future
    // detect-only format is refused without an edit here. `iso` is exempt
    // for qemu parity and `raw`/`unknown` pass through to keep the
    // secure-mode partition gate's behaviour.
    if matches!(
        ImageFormat::from_str(&described.format),
        ImageFormat::Unknown
    ) && !matches!(described.format.as_str(), "raw" | "unknown" | "iso")
    {
        return Err(format!(
            "instar cannot read {name} because it is {}, a format detected but not supported \
             for reading",
            terminal_safe(&described.format)
        )
        .into());
    }

    let format = ImageFormat::from_str(&described.format);
    // The input the parse read, handed on to the operation's own VM behind a
    // device of its own. The measurements come from the open the store is
    // still serving, so the format and cluster size above and every byte the
    // operation reads describe the same object: a remote source pins one
    // version per open, and two opens pin two.
    let opened = fetch::OpenedInput {
        backing: input_backing,
        device_size: probe_length,
        apparent_size,
        disk_size,
    };
    // A raw or unknown image has no header stating a virtual size, so the
    // guest reports the capacity of the device it was handed; the length
    // rounded up to a 512-byte sector is what qemu-img reports, the same
    // rule chain discovery applies to a raw member.
    let virtual_size = if matches!(format, ImageFormat::Raw | ImageFormat::Unknown) {
        sector_rounded_length(opened.apparent_size).ok_or_else(|| {
            format!(
                "{}: {}",
                terminal_safe(name),
                unroundable("file length", opened.apparent_size, 512)
            )
        })?
    } else {
        described.virtual_size
    };
    // The parse reports 0 for most non-qcow2 formats by design, and the
    // chain config needs a real figure. For an image that is a file that
    // is its length on disk; for one that is not, the only length anybody
    // has is the capacity the fetcher's probe measured.
    let actual_size = if described.actual_size > 0 {
        described.actual_size
    } else {
        opened.apparent_size
    };

    Ok(StandaloneImage {
        opened,
        name: name.to_string(),
        format,
        virtual_size,
        actual_size,
        cluster_size: described.cluster_size,
    })
}

/// Where the bytes an operation reads come from.
///
/// One shape for every operation that reads an image and may be given one
/// with no path: the two cases are a chain of files on this machine and one
/// image that is not a file, and which one an argument is decides nothing
/// else about how the operation runs.
enum ImageInput {
    /// A local image and the backing chain discovered behind it.
    Chain(BackingChain),
    /// One image with no chain behind it, already open. What an input with
    /// no path reduces to: see [`describe_standalone_image`].
    ///
    /// Boxed, where the chain beside it is already a pointer: the described
    /// image carries an open input, and a remote one carries a fetcher, a
    /// client and a byte counter with it, so held inline the variant made
    /// every `ImageInput` -- including the chain case, which is three words
    /// -- the size of the largest thing a standalone input can be. One
    /// allocation per input is not a cost anything here can measure.
    Standalone(Box<StandaloneImage>),
}

impl ImageInput {
    /// How many virtio devices the input occupies, counting a chain member's
    /// data devices. An input with no path is always exactly one.
    fn total_devices(&self) -> usize {
        match self {
            Self::Chain(chain) => chain.total_devices(),
            Self::Standalone(_) => 1,
        }
    }

    /// The format of the image the user named, which for a chain is its top.
    fn top_format(&self) -> ImageFormat {
        match self {
            Self::Chain(chain) => chain.images()[0].format,
            Self::Standalone(image) => image.format,
        }
    }

    /// The virtual size of the image the user named: the size a conversion
    /// of the whole input produces.
    fn top_virtual_size(&self) -> u64 {
        match self {
            Self::Chain(chain) => chain.images()[0].virtual_size,
            Self::Standalone(image) => image.virtual_size,
        }
    }

    /// Every image the input holds, as the name it is reported under, its
    /// format and the cluster size the parse reported.
    ///
    /// For a host-side check that has to hold for each member of a chain and
    /// equally for an input that is one image, so that the check is written
    /// once rather than once per shape.
    fn members(&self) -> Vec<(String, ImageFormat, u32)> {
        match self {
            Self::Chain(chain) => chain
                .images()
                .iter()
                .map(|image| {
                    (
                        image.path.display().to_string(),
                        image.format,
                        image.cluster_size,
                    )
                })
                .collect(),
            Self::Standalone(image) => {
                vec![(image.name.clone(), image.format, image.cluster_size)]
            }
        }
    }
}

/// Resolve an input argument to the images an operation will read.
///
/// A path takes chain discovery, which walks the backing references and is
/// the only way a chain is ever read. Anything else -- an `http` URL, and a
/// `file://` URL too, which is served through a fetcher exactly as a remote
/// one is -- has no directory to resolve a backing reference against, so it
/// is read as one image or refused: see [`describe_standalone_image`].
///
/// `chain_error` words a discovery failure, because each operation words it
/// as its own and two of them single out an unsupported input format with a
/// prefix the user has seen on every other message from that subcommand.
///
/// The fetcher a URL needs is started here, before this resolve's own VM
/// opens `/dev/kvm`: a child cannot inherit a descriptor its parent has not
/// opened yet, so none of that VM's descriptors may be created first.
///
/// A caller that resolves one input therefore starts its fetcher with no
/// `/dev/kvm` open anywhere in the process. `compare` resolves two, and
/// resolving the first runs an info VM, so the second input's fetcher is
/// spawned after a `/dev/kvm` has been opened and closed. Nothing is
/// inherited -- the handle is a local of `execute_info_operation_on`, and
/// the KVM crate opens close-on-exec -- but there the ordering is not what
/// carries it.
fn resolve_image_input(
    source: &fetch::InputSource,
    name: &str,
    sector_size: u32,
    verbose: bool,
    spool: Option<&Path>,
    chain_error: impl FnOnce(&ChainError) -> String,
) -> Result<ImageInput, Box<dyn std::error::Error>> {
    match source {
        fetch::InputSource::Path(path) => {
            let security_config = config::load_config().config.security;
            let chain = discover_backing_chain(
                path,
                PathOrigin::Argument,
                sector_size,
                &security_config,
                ChainUse::Compose,
                DifferencingComposition::Supported,
            )
            .map_err(|e| chain_error(&e))?;
            Ok(ImageInput::Chain(chain))
        }
        fetch::InputSource::FileUrl(_) | fetch::InputSource::Url(_) => {
            Ok(ImageInput::Standalone(Box::new(describe_standalone_image(
                source,
                name,
                sector_size,
                verbose,
                spool,
            )?)))
        }
    }
}

/// Attach a resolved input read-only, and write the chain config describing
/// it.
///
/// The read-only attach every reading operation makes, for both shapes of
/// input: the discovered chain, or the one image that is not a file. Slot 0
/// upwards, so an operation with an output device places it after this.
///
/// `label` names the slots in the debug log, where an operation with more
/// than one set of devices distinguishes them.
fn attach_image_input_read_only(
    input: ImageInput,
    guest_mem: &GuestMemoryMmap,
    device_set: &mut DeviceSet,
    io_events: &mut Vec<IoEvent>,
    sector_size: u32,
    label: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    match input {
        ImageInput::Chain(chain) => {
            open_chain_devices(&chain, sector_size as u64, device_set, io_events, 0, label)?;
            write_chain_config(guest_mem, &chain)?;
        }
        ImageInput::Standalone(image) => {
            // Read off before the store is moved into the device: the
            // config describes the image the device was built from, and
            // after the move there is nothing left to ask.
            let (format, virtual_size, actual_size, cluster_size) = (
                image.format,
                image.virtual_size,
                image.actual_size,
                image.cluster_size,
            );
            open_standalone_device(*image, sector_size as u64, device_set, io_events, 0, label)?;
            write_single_image_chain_config(
                guest_mem,
                format,
                virtual_size,
                actual_size,
                cluster_size,
            )?;
        }
    }
    Ok(())
}

/// Attach one image with no chain behind it read-only, in slot `idx`.
///
/// Split out of [`attach_image_input_read_only`] because an operation that
/// attaches two inputs puts the second one in a slot that is not slot 0, and
/// because that operation writes its own chain config: two inputs are two
/// segments, and this function describes no segmentation.
fn open_standalone_device(
    image: StandaloneImage,
    sector_size: u64,
    device_set: &mut DeviceSet,
    io_events: &mut Vec<IoEvent>,
    idx: usize,
    label: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let mmio = device_set.device_mmio_base(idx);
    let vq = device_vq_base(idx);
    let capacity = image.opened.device_size;
    // Moved by value into the device, as `run_info` does: the store owns
    // the fetcher, so the child is waited for when the device is dropped,
    // whichever way this function returns.
    let device = VirtioBlockDevice::new(
        image.opened.backing,
        capacity,
        sector_size,
        true, // read-only
        mmio,
        vq,
    );
    debug!(
        "Created {label} device [{idx}] at MMIO 0x{mmio:x} (0 extent(s), {capacity} bytes): \
         a source with no path"
    );
    let device = Arc::new(Mutex::new(device));
    device_set.add_device(Arc::clone(&device), true);
    io_events.push(IoEvent::new(mmio)?);
    Ok(())
}

/// Open the devices a resolved input is read through, from slot `start_idx`,
/// and return how many slots it took.
///
/// For an operation that attaches two unrelated inputs: the slot an input
/// starts at is the caller's to decide, and so is the chain config, because
/// the guest has to be told that the second input is beside the first and not
/// behind it. An operation with one input calls
/// [`attach_image_input_read_only`], which settles both.
fn open_image_input_devices(
    input: ImageInput,
    sector_size: u64,
    device_set: &mut DeviceSet,
    io_events: &mut Vec<IoEvent>,
    start_idx: usize,
    label: &str,
) -> Result<usize, Box<dyn std::error::Error>> {
    match input {
        ImageInput::Chain(chain) => {
            open_chain_devices(&chain, sector_size, device_set, io_events, start_idx, label)
        }
        ImageInput::Standalone(image) => {
            open_standalone_device(*image, sector_size, device_set, io_events, start_idx, label)?;
            Ok(1)
        }
    }
}

/// Write the device entries describing a resolved input, from slot
/// `start_idx`, and return how many slots were written.
///
/// The counterpart of [`open_image_input_devices`] on the config side, and
/// the figure a caller's segment is sized from: it is what the entry writer
/// reports it wrote rather than a count derived from the input, because a
/// chain's writer inserts a slot per external data file.
fn write_image_input_device_entries(
    guest_mem: &GuestMemoryMmap,
    input: &ImageInput,
    devices_base: u64,
    start_idx: usize,
    extent_cursor: &mut usize,
) -> Result<usize, Box<dyn std::error::Error>> {
    match input {
        ImageInput::Chain(chain) => {
            write_chain_device_entries(guest_mem, chain, devices_base, start_idx, extent_cursor)
        }
        ImageInput::Standalone(image) => {
            // The bound the chain writer enforces for itself, enforced here
            // for the same reason: a slot past the array is a write into
            // whatever follows the device entries in guest memory.
            if start_idx >= MAX_CHAIN_DEVICES {
                return Err(format!(
                    "an image needs a device slot at {start_idx}, which exceeds the \
                     maximum of {MAX_CHAIN_DEVICES} devices; refusing to pass a \
                     truncated input to the guest"
                )
                .into());
            }
            write_standalone_device_entry(
                guest_mem,
                devices_base,
                start_idx,
                image.format,
                image.virtual_size,
                image.actual_size,
                image.cluster_size,
            )?;
            Ok(1)
        }
    }
}

#[cfg(test)]
mod image_input_tests {
    //! What an operation reads, answered the same way for a chain of files
    //! and for one image that is not a file. Every assertion here is about
    //! the second case having no path: nothing an operation asks of its
    //! input may be answered by inventing one.
    use super::*;
    use std::path::PathBuf;
    use tempfile::TempDir;

    /// An image with no path, open, described as the parse would describe it.
    fn standalone(name: &str, format: ImageFormat, cluster_size: u32) -> (TempDir, ImageInput) {
        let dir = TempDir::new().expect("temp dir");
        let path = dir.path().join("image");
        std::fs::write(&path, vec![0u8; 4096]).expect("write image");
        let opened = fetch::open_info_input(&fetch::InputSource::Path(path), false, None)
            .expect("open the image");
        (
            dir,
            ImageInput::Standalone(Box::new(StandaloneImage {
                opened,
                name: name.to_string(),
                format,
                virtual_size: 1 << 20,
                actual_size: 4096,
                cluster_size,
            })),
        )
    }

    fn chain_member(path: &str, format: ImageFormat, cluster_size: u32) -> ChainImage {
        ChainImage {
            path: PathBuf::from(path),
            format,
            virtual_size: 1 << 20,
            actual_size: 4096,
            cluster_size,
            backing_file_raw: None,
            flags: 0,
            external_data_files: Vec::new(),
        }
    }

    /// One image is one device, whatever is behind the chain that is not
    /// there: the figure the serial config and an output slot's index are
    /// both taken from.
    #[test]
    fn an_input_with_no_path_is_one_device() {
        let (_dir, input) = standalone("https://host/image.qcow2", ImageFormat::Qcow2, 65536);
        assert_eq!(input.total_devices(), 1);
        assert_eq!(input.top_format(), ImageFormat::Qcow2);
        assert_eq!(input.top_virtual_size(), 1 << 20);
    }

    /// The one member is named by the name the input is reported under --
    /// the URL -- because a host-side refusal has to name the image the
    /// user asked for and there is no path to name instead.
    #[test]
    fn an_input_with_no_path_is_its_own_only_member() {
        let (_dir, input) = standalone("https://host/image.qcow2", ImageFormat::Qcow2, 4 << 20);
        assert_eq!(
            input.members(),
            vec![(
                "https://host/image.qcow2".to_string(),
                ImageFormat::Qcow2,
                4 << 20
            )],
            "a member of an input with no path was not named by its URL"
        );
    }

    /// A chain answers for every image in it, top first, so a check written
    /// against `members` covers a parent as it always did.
    #[test]
    fn a_chain_answers_for_every_image_in_it() {
        let mut built = BackingChain::new(PathOrigin::Argument);
        for member in [
            chain_member("/images/top.qcow2", ImageFormat::Qcow2, 65536),
            chain_member("/images/base.raw", ImageFormat::Raw, 0),
        ] {
            built.push(member);
        }
        let input = ImageInput::Chain(built);
        assert_eq!(input.total_devices(), 2);
        assert_eq!(input.top_format(), ImageFormat::Qcow2);
        assert_eq!(
            input.members(),
            vec![
                ("/images/top.qcow2".to_string(), ImageFormat::Qcow2, 65536),
                ("/images/base.raw".to_string(), ImageFormat::Raw, 0),
            ]
        );
    }

    /// A VMDK descriptor read standalone is refused by name. Its extents
    /// are siblings named relative to a descriptor that has no directory,
    /// so a conversion of one would read the descriptor's text as the
    /// image's bytes. The refusal is asked of the bytes, which is why a
    /// file holding them proves it without a URL.
    #[test]
    fn a_descriptor_with_no_chain_behind_it_is_refused_by_name() {
        let dir = TempDir::new().expect("temp dir");
        let path = dir.path().join("flat.vmdk");
        std::fs::write(&path, b"# Disk DescriptorFile\nversion=1\n").expect("write descriptor");
        let described = describe_standalone_image(
            &fetch::InputSource::Path(path),
            "https://host/flat.vmdk",
            MAX_SECTOR_SIZE,
            false,
            None,
        );
        let message = match described {
            Ok(_) => panic!("a descriptor was described as a standalone image"),
            Err(err) => err.to_string(),
        };
        assert!(
            message.contains("VMDK descriptor") && message.contains("https://host/flat.vmdk"),
            "the descriptor refusal does not name the image and why: {message}"
        );
    }
}

#[cfg(test)]
mod image_input_config_tests {
    //! The chain config written for an input that has no path, alone and
    //! beside another input, read back as the guest's own type.
    use super::*;
    use crate::chain_devices::chain_config_writer_tests::{chain, config_memory, image, read_back};

    /// An input with no path, open, described as the parse would describe
    /// it. Opened from a file because an `OpenedInput` is the real thing in
    /// either case; what is being tested is the config written for an input
    /// that has no chain, not where its bytes come from.
    fn standalone(format: ImageFormat, cluster_size: u32) -> (tempfile::TempDir, ImageInput) {
        let dir = tempfile::TempDir::new().expect("temp dir");
        let path = dir.path().join("image");
        std::fs::write(&path, vec![0u8; 4096]).expect("write image");
        let opened = fetch::open_info_input(&fetch::InputSource::Path(path), false, None)
            .expect("open the image");
        (
            dir,
            ImageInput::Standalone(Box::new(StandaloneImage {
                opened,
                name: "https://host/image".to_string(),
                format,
                virtual_size: 1 << 20,
                actual_size: 4096,
                cluster_size,
            })),
        )
    }

    /// Two inputs with no path sit in successive slots, each its own chain.
    ///
    /// The shape `compare` writes when both of its images are URLs, which
    /// nothing else produces. The guest's own soundness rules are what it
    /// is checked against: a segmentation that does not tile the device
    /// array, or a second input declared as the first's backing file, is
    /// either refused by the guest or answered against the wrong bytes.
    #[test]
    fn two_inputs_with_no_path_each_get_their_own_slot_and_segment() {
        let guest_mem = config_memory();
        let devices_base = chain_devices_base();
        let (_dir1, input1) = standalone(ImageFormat::Qcow2, 65536);
        let (_dir2, input2) = standalone(ImageFormat::Raw, 0);
        let mut extent_count = 0usize;

        let first = write_image_input_device_entries(
            &guest_mem,
            &input1,
            devices_base,
            0,
            &mut extent_count,
        )
        .expect("the first input");
        let second = write_image_input_device_entries(
            &guest_mem,
            &input2,
            devices_base,
            first,
            &mut extent_count,
        )
        .expect("the second input");
        assert_eq!((first, second), (1, 1));
        write_chain_config_header(
            &guest_mem,
            first + second,
            &[
                shared::ChainSegment {
                    first: 0,
                    count: first as u32,
                },
                shared::ChainSegment {
                    first: first as u32,
                    count: second as u32,
                },
            ],
            extent_count,
        )
        .expect("two chains of one");

        let config = read_back(&guest_mem);
        assert!(config.is_valid());
        assert_eq!(config.device_count, 2);
        assert_eq!(config.segment_count, 2);
        assert_eq!((config.segments[0].first, config.segments[0].count), (0, 1));
        assert_eq!((config.segments[1].first, config.segments[1].count), (1, 1));
        // Each slot describes its own image, so the second input is not
        // read with the first's format.
        assert_eq!(
            config.devices[0].format,
            ImageFormat::Qcow2.to_shared_format_u32()
        );
        assert_eq!(
            config.devices[1].format,
            ImageFormat::Raw.to_shared_format_u32()
        );
        assert!(config.segmentation_covers(2));
        assert!(config.data_devices_are_owned(2));
        assert!(config.extents_are_sound(2));
    }

    /// A chain and an input with no path pack into one device array: the
    /// slot an input starts at is the caller's, so the mixed case needs no
    /// arm of its own.
    #[test]
    fn a_chain_and_an_input_with_no_path_pack_into_successive_slots() {
        let guest_mem = config_memory();
        let devices_base = chain_devices_base();
        let chained = ImageInput::Chain(chain(vec![
            image(ImageFormat::Qcow2, 0, &[]),
            image(ImageFormat::Raw, 0, &[]),
        ]));
        let (_dir, standalone_input) = standalone(ImageFormat::Qcow2, 65536);
        let mut extent_count = 0usize;

        let first = write_image_input_device_entries(
            &guest_mem,
            &chained,
            devices_base,
            0,
            &mut extent_count,
        )
        .expect("the chain");
        let second = write_image_input_device_entries(
            &guest_mem,
            &standalone_input,
            devices_base,
            first,
            &mut extent_count,
        )
        .expect("the input with no path");
        assert_eq!((first, second), (2, 1));
        write_chain_config_header(
            &guest_mem,
            first + second,
            &[
                shared::ChainSegment {
                    first: 0,
                    count: first as u32,
                },
                shared::ChainSegment {
                    first: first as u32,
                    count: second as u32,
                },
            ],
            extent_count,
        )
        .expect("a chain beside one image");

        let config = read_back(&guest_mem);
        assert!(config.is_valid());
        assert_eq!(config.device_count, 3);
        assert_eq!((config.segments[1].first, config.segments[1].count), (2, 1));
        assert!(config.segmentation_covers(3));
        assert!(config.data_devices_are_owned(3));
    }

    /// An input with no path is refused a slot past the device array, the
    /// bound the chain writer enforces for itself: a slot the guest cannot
    /// hold is a write into whatever follows the entries.
    #[test]
    fn an_input_with_no_path_is_refused_a_slot_past_the_device_array() {
        let guest_mem = config_memory();
        let (_dir, input) = standalone(ImageFormat::Qcow2, 65536);
        let mut extent_count = 0usize;
        let err = write_image_input_device_entries(
            &guest_mem,
            &input,
            chain_devices_base(),
            MAX_CHAIN_DEVICES,
            &mut extent_count,
        )
        .expect_err("slot 16 is past the device array");
        assert!(
            err.to_string().contains(&MAX_CHAIN_DEVICES.to_string()),
            "message must name the bound: {err}"
        );
    }
}

/// Map a `BenchResult::ERROR_*` code to a user-facing message.
///
/// `ERROR_IO_READ` renders as the **bare** qemu text `Failed request:
/// Input/output error`, which is what qemu-img 10.0.8 prints when a
/// request fails at I/O time: by the time it fires the header has
/// already printed on stdout, reproducing qemu's header-then-failure
/// transcript shape. (A zero-byte image, qemu's example of this path,
/// never gets here: instar's chain discovery refuses it before the
/// header prints, a registered divergence in tests/test_bench.py.)
/// Every other code carries instar's `bench:` prefix.
/// `ERROR_IO_WRITE` / `ERROR_IO_FLUSH` / `ERROR_WRITE_UNSUPPORTED` /
/// `ERROR_ALLOC_EXHAUSTED` are reachable from the `-w` write path.
/// Render a short reason for the qcow2 write envelope gate id carried
/// in `BenchResult::error_detail` alongside `ERROR_WRITE_UNSUPPORTED`.
/// The ids are documented on `shared::BenchResult::ERROR_WRITE_UNSUPPORTED`
/// and mirrored in the bench guest op's `wgate` const block.
fn bench_write_gate_reason(detail: u64) -> &'static str {
    match detail {
        0 => "format not supported",
        1 => "refcount_bits != 16",
        2 => "compression",
        3 => "extended L2",
        4 => "external data file",
        5 => "encryption",
        6 => "dirty or corrupt",
        7 => "internal snapshots",
        _ => "unsupported feature",
    }
}

fn map_bench_error(code: u32, error_detail: u64) -> String {
    match code {
        c if c == shared::BenchResult::ERROR_IO_READ => {
            "Failed request: Input/output error".to_string()
        }
        c if c == shared::BenchResult::ERROR_BAD_CONFIG => {
            "bench: guest rejected the configuration".to_string()
        }
        c if c == shared::BenchResult::ERROR_UNSUPPORTED_FORMAT => {
            "bench: unsupported input format".to_string()
        }
        c if c == shared::BenchResult::ERROR_PARSE_FAILED => {
            "bench: failed to parse the image".to_string()
        }
        c if c == shared::BenchResult::ERROR_IO_WRITE => {
            "bench: writing back to the image failed".to_string()
        }
        c if c == shared::BenchResult::ERROR_IO_FLUSH => {
            "bench: flushing the image failed".to_string()
        }
        c if c == shared::BenchResult::ERROR_WRITE_UNSUPPORTED => {
            // The guest refuses a write test the image's envelope does
            // not permit. `error_detail` is a gate id naming the reason
            // (raw always passes; qcow2 carries the envelope checks).
            format!(
                "bench: write tests are not supported for this image ({})",
                bench_write_gate_reason(error_detail)
            )
        }
        c if c == shared::BenchResult::ERROR_ALLOC_EXHAUSTED => {
            "bench: image too large for in-place bench write".to_string()
        }
        c if c == shared::BenchResult::ERROR_IMAGE_INCONSISTENT => {
            "bench: image metadata is inconsistent".to_string()
        }
        other => format!("bench: guest returned an unknown error code ({other})"),
    }
}

/// Run `instar bench`: validate the qemu-parity argument surface,
/// discover the input's backing chain, print the header, launch the
/// bench guest (read-only, or with the top image writable for `-w`),
/// and render the completion line (or the `--output json` object).
fn run_bench(args: &BenchArgs, verbose: bool) -> Result<(), Box<dyn std::error::Error>> {
    // Validate the CLI surface (qemu-parity messages). Err strings
    // propagate as-is; `main` renders them as `Error: <msg>` and exits 1.
    let invocation = validate_bench_args(args)?;

    // Bench uses convert's input-path sector size (the ConvertArgs
    // `--sector-size` default): the virtio-block transport I/O
    // granularity, not a format-level property. Recorded here because it
    // is part of the measurement's definition: bench deliberately does not
    // invent a bench-specific value, so its numbers compare with convert's
    // read path.
    let sector_size = MAX_SECTOR_SIZE; // 65536

    // What the argument is -- a path or a URL -- decides how the image's
    // bytes are read, and it is settled before anything is opened, as
    // `run_info` does it. The scope policy has already refused a URL under
    // `-w`, so a URL reaching here benches a read.
    let input_source = fetch::classify_input(&invocation.filename)?;
    // Two names for the one input: the redacted one for everything that
    // reports a failure, and the whole URL for the `filename` member of the
    // JSON result, which names the image the measurement was taken against.
    let input_name = fetch::input_display(&input_source);
    let result_name = fetch::input_display_unredacted(&input_source);

    // Bench takes no format hint: discovery walks backing files by running
    // the sandboxed info op per image and auto-detects each format, and an
    // input with no path is read as the one image it is or refused. An
    // open/discovery failure propagates.
    let bench_input = resolve_image_input(
        &input_source,
        &input_name,
        sector_size,
        verbose,
        args.spool.directory(),
        |e| format!("error discovering backing chain for {input_name}: {e}"),
    )?;

    if let ImageInput::Chain(chain) = &bench_input {
        // Refuse an over-deep chain before run_bench_guest ever opens KVM.
        // bench attaches every discovered device read-only and no output
        // device, so unlike convert there is no extra slot to reserve — the
        // chain's own device count is the whole budget. Measured against a
        // pre-guard binary, a 17-device chain did not corrupt anything: the
        // 17th device hit DeviceSet::add_device's own defensive assert and
        // panicked with exit 101, after KVM and the VM had already been
        // created. What this guard closes is therefore an unhandled crash
        // mid-launch, not a memory-safety hole. The assert it keeps the
        // user from ever reaching exists because src/shared/src/lib.rs
        // sizes VQ_BASE_START..DMA_POOL_BASE for exactly 16 virtqueues, so
        // a 17th would land on the DMA pool.
        let chain_device_count = chain.total_devices();
        if chain_device_count > MAX_CHAIN_DEVICES {
            return Err(format!(
                "bench: chain depth {chain_device_count} exceeds maximum of \
                 {MAX_CHAIN_DEVICES} devices"
            )
            .into());
        }
    }

    // The input's own format is authoritative; `-f` is only a hint.
    //
    // Deliberately `format` and not `read_format`: this is the image the
    // user named, and a headerless raw file -- one the secure-mode info
    // gate names `unknown` for want of a partition table -- is refused
    // as an input rather than benched. That refusal is instar's
    // registered posture for a named input (the `secure-raw-detection`
    // entry in `tests/test_bench.py`'s divergence table), not an
    // accident of this value, so it stays. What `read_format` settles is
    // how a *backing* member's bytes are read once the posture has
    // already let the chain be opened.
    let top_format = bench_input.top_format();
    let top_format_name = top_format.to_string();

    // `-f` posture: dd's warn-then-ignore, but only when the hint
    // disagrees with the auto-detected format (case-insensitive on the
    // format name). A matching or absent hint stays silent so the common
    // `-f raw` / `-f qcow2` invocations produce no noise.
    if let Some(hint) = &invocation.format_hint {
        if !hint.eq_ignore_ascii_case(&top_format_name) {
            eprintln!(
                "bench: -f {} is accepted but ignored; the input format is auto-detected",
                hint
            );
        }
    }

    // -w host-side format gate: write tests are supported only for raw
    // and qcow2. Every other discovered top format is refused here,
    // before the header prints or the guest launches (a registered
    // divergence: qemu-img bench writes vmdk/vhd/vhdx too). raw and
    // qcow2 both pass; qcow2 then reaches the guest's allocating write
    // path, which applies its own write-envelope gates (refcount width,
    // compression, extended L2, ...) and refuses with
    // ERROR_WRITE_UNSUPPORTED plus a gate id when the image falls
    // outside them.
    if invocation.params.is_write && !matches!(top_format, ImageFormat::Raw | ImageFormat::Qcow2) {
        return Err(format!(
            "bench: write tests are not yet supported for {}",
            top_format_name
        )
        .into());
    }

    // Human mode prints the header (and, for a write run with a nonzero
    // flush interval, the flush line) to stdout BEFORE the guest
    // launches — mirroring qemu, which prints them before submitting
    // requests (unconditionally, even when the first request will fail).
    // JSON mode prints nothing until the run completes.
    let human = invocation.output != "json";
    if human {
        println!("{}", render_bench_header(&invocation.params));
        if invocation.params.flush_interval != 0 {
            // A nonzero flush interval requires -w, so this prints
            // only for write runs.
            println!(
                "{}",
                render_bench_flush_line(invocation.params.flush_interval)
            );
        }
    }

    // Launch the read-only bench guest and harvest the result plus the
    // host half of the timing bracket.
    let (result, elapsed) = run_bench_guest(
        bench_input,
        &invocation.params,
        top_format.to_shared_format_u32(),
        sector_size,
        verbose,
    )?;

    // A non-OK guest error fails the run (exit 1). ERROR_IO_READ renders
    // as the bare qemu "Failed request" text; the others carry instar's
    // `bench:` prefix. The header is already on stdout by now.
    if result.error != shared::BenchResult::ERROR_OK {
        return Err(map_bench_error(result.error, result.error_detail).into());
    }

    // ERROR_OK without a timing bracket is a guest contract violation (a
    // result must be preceded by a BenchStart) — an error, not a
    // zero-timing success.
    let elapsed = elapsed.ok_or("bench: guest sent a result without a start marker")?;
    let elapsed_secs = elapsed.as_secs_f64();

    if human {
        println!("{}", render_bench_completion(elapsed_secs));
    } else {
        println!(
            "{}",
            render_bench_json(
                &invocation.params,
                &result_name,
                &top_format_name,
                result.flushes_issued as u32,
                elapsed_secs,
            )
        );
    }

    Ok(())
}

/// Attach a bench run's input devices and write the chain config for them.
///
/// Split out of [`run_bench_guest`] to keep that function inside the line
/// budget the lint enforces, and reduced to what bench does that no other
/// reader does: a read test is the shared read-only attach.
///
/// Read tests open the whole discovered chain read-only (convert's
/// read-only attach). Write tests (-w) need the TOP image writable so the
/// guest's `write_input_sector(0, ..)` / `fsync_input(0)` reach the file;
/// every parent stays read-only (writes through a backing chain never touch
/// parents -- for raw this is just the single RW device). This mirrors
/// commit's mixed attach via `open_chain_devices_rw` with the top slot RW.
fn attach_bench_input(
    input: ImageInput,
    params: &BenchParams,
    guest_mem: &GuestMemoryMmap,
    device_set: &mut DeviceSet,
    io_events: &mut Vec<IoEvent>,
    sector_size: u32,
) -> Result<(), Box<dyn std::error::Error>> {
    // A write test over a chain is the one attach bench does not share with
    // every other reader, and only a chain can take one: the scope policy
    // refuses a URL under `-w`, so an input with no path is always read-only
    // and always goes through the shared attach below.
    if let (ImageInput::Chain(chain), true) = (&input, params.is_write) {
        // qcow2 `-w` allocates fresh data / L2 / refcount clusters
        // past the current EOF, so the RW top slot needs a capacity
        // window above the file's current size. Mirror resize's
        // generous hint (2x the larger of the file/virtual size,
        // floored at 1 GiB); the refcount-table-growth gate bounds
        // real growth well below it, and the file still grows
        // sparsely on demand. raw writes stay in place and never
        // grow the file, so raw gets no hint.
        let top = &chain.images()[0];
        let rw_capacity_hint = if matches!(top.format, ImageFormat::Qcow2) {
            let on_disk = std::fs::metadata(&top.path).map(|m| m.len()).unwrap_or(0);
            Some(on_disk.max(top.virtual_size).saturating_mul(2).max(1 << 30))
        } else {
            None
        };
        open_chain_devices_rw(
            chain,
            sector_size as u64,
            device_set,
            io_events,
            0,
            "chain",
            &[0], // top image (input slot 0) read-write; parents read-only
            rw_capacity_hint,
        )?;
        write_chain_config(guest_mem, chain)?;
        return Ok(());
    }
    attach_image_input_read_only(
        input,
        guest_mem,
        device_set,
        io_events,
        sector_size,
        "chain",
    )
}

/// Launch the read-only bench guest (core.bin + bench.bin) over the
/// discovered input backing chain and harvest its `BenchResult`.
///
/// Cloned from `run_bitmap_guest`'s single-result launch/harvest
/// template, with convert's read-only chain attach (input devices
/// only, no output device) grafted in place of bitmap's input-RW
/// single-device attach. The host half of the timing bracket (the
/// guest sends `BenchStart` just before its first request and
/// `BenchResult` after its last) is captured **inside** the vcpu
/// loop: `bench_start` on `BenchStart`
/// arrival, `bench_elapsed` on `BenchResult` arrival — never after
/// HLT, so post-result teardown vmexits stay outside the measured
/// window.
fn run_bench_guest(
    input: ImageInput,
    params: &BenchParams,
    target_format: u32,
    sector_size: u32,
    verbose: bool,
) -> Result<(BenchRunResult, Option<Duration>), Box<dyn std::error::Error>> {
    // --- Load guest binaries --------------------------------------------
    let core_path = get_binary_path("core.bin");
    let core_code = load_guest_binary(
        core_path
            .to_str()
            .ok_or("bench: core.bin path is not valid UTF-8")?,
    )?;
    let bench_path = get_binary_path("bench.bin");
    let bench_code = load_guest_binary(
        bench_path
            .to_str()
            .ok_or("bench: bench.bin path is not valid UTF-8")?,
    )?;

    // --- KVM / VM / guest memory setup ----------------------------------
    let kvm = Kvm::new()?;
    debug!("KVM API version: {}", kvm.get_api_version());

    let kvm_stats_checker = kvm_stats::KvmStatsChecker::new(&kvm);
    kvm_stats_checker.display_status();

    let vm = kvm.create_vm()?;
    let guest_mem = create_guest_memory(GUEST_MEM_SIZE)?;

    let region = guest_mem
        .find_region(GuestAddress(0))
        .expect("guest memory has a region at address 0");
    let host_addr = region.as_ptr() as u64;
    let mem_region = kvm_userspace_memory_region {
        slot: 0,
        guest_phys_addr: 0,
        memory_size: GUEST_MEM_SIZE,
        userspace_addr: host_addr,
        flags: 0,
    };
    // SAFETY: mem_region.userspace_addr points to a valid
    // GuestMemoryMmap allocation that outlives the VM.
    unsafe {
        vm.set_user_memory_region(mem_region)?;
    }
    setup_gdt(&guest_mem)?;
    setup_page_tables(&guest_mem, GUEST_MEM_SIZE)?;
    guest_mem.write_slice(&core_code, GuestAddress(GUEST_CODE_BASE))?;
    guest_mem.write_slice(&bench_code, GuestAddress(OPERATION_LOAD_ADDR))?;

    // --- Write BenchConfig at OPERATION_CONFIG_ADDR ---------------------
    // Layout (must match shared::BenchConfig exactly; repr(C), 128 B):
    //      0: magic           u32  ("BNCH")
    //      4: flags           u32
    //      8: count           u32
    //     12: depth           u32
    //     16: bufsize         u64
    //     24: step            u64  (raw; 0 = "use bufsize")
    //     32: offset          u64
    //     40: flush_interval  u32
    //     44: pattern         u32  (byte in the low 8 bits)
    //     48: target_format   u32  (discovered top format as u32)
    //     52: sector_size     u32
    //     56: _reserved       [u8; 72]
    let mut flags: u32 = 0;
    if params.no_drain {
        flags |= shared::BenchConfig::FLAG_NO_DRAIN;
    }
    if verbose {
        flags |= shared::BenchConfig::FLAG_VERBOSE;
    }
    // FLAG_WRITE drives the guest's write-mode fork. The pattern byte
    // is already carried in the config below; the guest fills its
    // write buffer with it. run_bench has already refused any top
    // format outside {raw, qcow2}, so a write run reaching here is raw
    // (written in place) or qcow2 (written through the guest's qcow2
    // write path, which refuses an image outside its supported
    // envelope with ERROR_WRITE_UNSUPPORTED).
    if params.is_write {
        flags |= shared::BenchConfig::FLAG_WRITE;
    }

    guest_mem.write_obj(
        shared::BenchConfig::MAGIC,
        GuestAddress(OPERATION_CONFIG_ADDR),
    )?;
    guest_mem.write_obj(flags, GuestAddress(OPERATION_CONFIG_ADDR + 4))?;
    guest_mem.write_obj(params.count, GuestAddress(OPERATION_CONFIG_ADDR + 8))?;
    guest_mem.write_obj(params.depth, GuestAddress(OPERATION_CONFIG_ADDR + 12))?;
    guest_mem.write_obj(params.bufsize, GuestAddress(OPERATION_CONFIG_ADDR + 16))?;
    // step written raw (0 preserved); the guest's effective_step()
    // resolves 0 to bufsize, keeping the wrap arithmetic in one place.
    guest_mem.write_obj(params.step, GuestAddress(OPERATION_CONFIG_ADDR + 24))?;
    guest_mem.write_obj(params.offset, GuestAddress(OPERATION_CONFIG_ADDR + 32))?;
    guest_mem.write_obj(
        params.flush_interval,
        GuestAddress(OPERATION_CONFIG_ADDR + 40),
    )?;
    guest_mem.write_obj(
        params.pattern as u32,
        GuestAddress(OPERATION_CONFIG_ADDR + 44),
    )?;
    guest_mem.write_obj(target_format, GuestAddress(OPERATION_CONFIG_ADDR + 48))?;
    guest_mem.write_obj(sector_size, GuestAddress(OPERATION_CONFIG_ADDR + 52))?;
    // Zero _reserved [u8; 72] @56 explicitly. Guest memory is already
    // page-zeroed, but be defensive so a future in-place reuse cannot
    // leak stale bytes into the reserved tail.
    guest_mem.write_slice(&[0u8; 72], GuestAddress(OPERATION_CONFIG_ADDR + 56))?;

    debug!(
        "Wrote bench config at 0x{:x} (flags=0x{:x}, count={}, depth={}, bufsize={}, \
         step={}, offset={}, flush_interval={}, pattern={}, target_format={}, sector_size={})",
        OPERATION_CONFIG_ADDR,
        flags,
        params.count,
        params.depth,
        params.bufsize,
        params.step,
        params.offset,
        params.flush_interval,
        params.pattern,
        target_format,
        sector_size,
    );

    // --- Attach the input backing chain (no output device) --------------
    let mut device_set = DeviceSet::new(&guest_mem);
    let mut io_events: Vec<IoEvent> = Vec::new();
    // Read before the attach moves the input: the serial config below needs
    // it, and a chain's count is the chain's own while an input with no
    // path is always exactly one device.
    let device_count = input.total_devices();
    attach_bench_input(
        input,
        params,
        &guest_mem,
        &mut device_set,
        &mut io_events,
        sector_size,
    )?;

    let guest_mem = Arc::new(guest_mem);
    let vmm_stats = Arc::new(Mutex::new(VmmStats::new()));

    // Try to register ioeventfds; fall back to VM exits on failure.
    let mut io_thread: Option<io_thread::IoThread> = None;
    let mut registered_count = 0usize;
    let mut registration_failed = false;
    for evt in io_events.iter_mut() {
        if let Err(e) = evt.register(&vm) {
            debug!("ioeventfd: failed to register ({e:?}), falling back to VM exits");
            registration_failed = true;
            break;
        }
        registered_count += 1;
    }
    if registration_failed {
        for evt in io_events.iter_mut().take(registered_count) {
            let _ = evt.unregister(&vm);
        }
    }
    let all_registered = !registration_failed;
    if all_registered && !io_events.is_empty() {
        let io_devices = device_set.create_io_devices(io_events);
        io_thread = Some(io_thread::IoThread::new(
            io_devices,
            Arc::clone(&guest_mem),
            Arc::clone(&vmm_stats),
        ));
    }

    // --- vCPU setup ------------------------------------------------------
    let mut vcpu = vm.create_vcpu(0)?;
    setup_cpuid(&kvm, &vcpu)?;
    let mut sregs = vcpu.get_sregs()?;
    setup_sregs(&mut sregs);
    vcpu.set_sregs(&sregs)?;
    let mut regs = vcpu.get_regs()?;
    setup_regs(&mut regs);
    vcpu.set_regs(&regs)?;

    // --- Serial decoders / transmitter / debug buffer -------------------
    let mut serial_decoder = SerialDecoder::new();
    let mut serial_transmitter = SerialTransmitter::new();
    let mut debug_buffer = DebugBuffer::new();

    // Input-only config. A standalone image is one device
    // (vmm_config_input_only); a qcow2 with a backing chain needs every
    // chain device described so the core initialises them all and the
    // guest's sector-size cross-check + chain reader see the full set
    // (mirrors check's read-only chain attach). No output device either
    // way.
    let config = if device_count > 1 {
        vmm_config_chain(sector_size, device_count)
    } else {
        vmm_config_input_only(sector_size)
    };
    serial_transmitter.queue_config(&config);

    // --- Run the vCPU loop ----------------------------------------------
    let mut result_seen = false;
    let mut harvested = BenchRunResult {
        error: shared::BenchResult::ERROR_OK,
        requests_completed: 0,
        flushes_issued: 0,
        error_detail: 0,
    };
    // Host half of the timing bracket: start on BenchStart arrival,
    // elapsed on BenchResult arrival — both inside the loop, never after
    // HLT.
    let mut bench_start: Option<Instant> = None;
    let mut bench_elapsed: Option<Duration> = None;
    let mut vm_error: Option<String> = None;

    loop {
        match run_guest(&mut vcpu, &io_thread)? {
            VcpuExit::Hlt => {
                vmm_stats.lock().expect("lock poisoned").record_hlt();
                break;
            }
            VcpuExit::IoOut(port, data) => {
                vmm_stats.lock().expect("lock poisoned").record_io_out();
                if port == SERIAL_PORT {
                    for &byte in data {
                        if let Some(msg) = serial_decoder.add_byte(byte) {
                            match &msg.payload {
                                Some(guest_::GuestMessage_::Payload::BenchStart(_)) => {
                                    bench_start = Some(Instant::now());
                                }
                                Some(guest_::GuestMessage_::Payload::BenchResult(r)) => {
                                    // Elapsed captured AT ARRIVAL, before HLT.
                                    bench_elapsed = bench_start.map(|s| s.elapsed());
                                    harvested.error = r.error;
                                    harvested.requests_completed = r.requests_completed;
                                    harvested.flushes_issued = r.flushes_issued;
                                    harvested.error_detail = r.error_detail;
                                    result_seen = true;
                                }
                                _ => {
                                    if verbose {
                                        debug!("{}", format_message(&msg));
                                    }
                                }
                            }
                        }
                    }
                } else if port == DEBUG_PORT {
                    for &byte in data {
                        if let Some(line) = debug_buffer.add_byte(byte) {
                            debug!("[GUEST] {line}");
                        }
                    }
                } else {
                    debug!("IO OUT: port=0x{port:x}, data={data:?}");
                }
            }
            VcpuExit::IoIn(port, data) => {
                vmm_stats.lock().expect("lock poisoned").record_io_in();
                if port == SERIAL_PORT {
                    for byte in data.iter_mut() {
                        *byte = serial_transmitter.next_byte().unwrap_or(0);
                    }
                } else if port == SERIAL_PORT + 5 {
                    let mut lsr = 0x60u8;
                    if serial_transmitter.has_data() {
                        lsr |= 0x01;
                    }
                    data[0] = lsr;
                } else {
                    for byte in data {
                        *byte = 0;
                    }
                }
            }
            VcpuExit::MmioRead(addr, data) => {
                vmm_stats.lock().expect("lock poisoned").record_mmio_read();
                let value = device_set.mmio_read(addr);
                write_mmio_data(data, value);
            }
            VcpuExit::MmioWrite(addr, data) => {
                vmm_stats.lock().expect("lock poisoned").record_mmio_write();
                let value = read_mmio_data(data);
                if let Some((device_index, should_process)) = device_set.mmio_write(addr, value) {
                    if io_thread.is_none() && should_process {
                        device_set.process_queue_for_device(
                            device_index,
                            &guest_mem,
                            &vmm_stats,
                        )?;
                    }
                }
            }
            VcpuExit::Shutdown => {
                vmm_stats.lock().expect("lock poisoned").record_shutdown();
                vm_error = Some("VM shutdown (triple fault)".to_string());
                break;
            }
            VcpuExit::FailEntry(reason, cpu) => {
                vmm_stats.lock().expect("lock poisoned").record_fail_entry();
                vm_error = Some(format!("VM entry failed: reason=0x{reason:x}, cpu={cpu}"));
                break;
            }
            exit => {
                vmm_stats.lock().expect("lock poisoned").record_unknown();
                vm_error = Some(format!("unexpected VM exit: {exit:?}"));
                break;
            }
        }
    }

    if let Some(mut thread) = io_thread {
        thread.stop();
    }

    if log::log_enabled!(log::Level::Debug) {
        vmm_stats.lock().expect("lock poisoned").display();
    }

    if let Some(error) = vm_error {
        return Err(error.into());
    }
    // A differencing source is refused inside `init_chain_states`, which
    // then fails the run with the generic ERROR_PARSE_FAILED. Prefer the
    // captured reason, which names the format and the operation.
    if serial_decoder.last_differencing_refusal.is_some() {
        return Err(serial_decoder
            .differencing_refusal_error("bench", DifferencingComposition::Supported)
            .into());
    }
    // A corrupt qcow2 L2 entry is refused inside the chain reader, which
    // bench then reports as a failed request. Prefer the captured reason.
    if serial_decoder.l2_entry_refused() {
        return Err(serial_decoder.l2_entry_refusal_error("bench").into());
    }
    // Likewise a VHD block whose BAT entry places it on the image's own
    // structure: refused inside the chain reader, which has no result
    // struct to carry the reason either, so it travels by name.
    if serial_decoder.vhd_block_placement_refused() {
        return Err(serial_decoder
            .vhd_block_placement_refusal_error("bench")
            .into());
    }
    if !result_seen {
        return Err(serial_decoder.no_result_error("bench").into());
    }
    Ok((harvested, bench_elapsed))
}

#[cfg(test)]
mod bench_validate_tests {
    //! Byte-for-byte pins of `validate_bench_args`'s message table
    //! against qemu-img 10.0.8's own output. Every qemu-worded
    //! message string here was copied verbatim from a live
    //! qemu-img 10.0.8 run of the same invocation; the
    //! `invocation_N_*` test names keep the numbering of that set
    //! of captured transcripts. Each numeric option pins BOTH
    //! failure forms -- the value-echoing `Invalid <name>
    //! specified: '<v>'.` for unparseable input and the `Must be
    //! between` form for out-of-range numbers.
    use super::*;

    /// A `BenchArgs` with every field at its clap default plus a
    /// single, valid filename -- callers override only the fields
    /// under test via struct-update syntax.
    fn default_bench_args() -> BenchArgs {
        BenchArgs {
            filename: vec!["probe.raw".to_string()],
            count: None,
            depth: None,
            flush_interval: None,
            pattern: None,
            buffer_size: None,
            step_size: None,
            offset: None,
            write: false,
            quiet: false,
            force_share: false,
            native_aio: false,
            no_drain: false,
            image_opts: false,
            aio: None,
            cache: None,
            format: None,
            output: "human".to_string(),
            spool: fetch::SpoolArgs::default(),
        }
    }

    // --- defaults ---------------------------------------------------

    #[test]
    fn defaults_match_qemu_and_bench_crate() {
        let args = default_bench_args();
        let inv = validate_bench_args(&args).expect("defaults must validate");
        assert_eq!(inv.params, BenchParams::default());
        assert_eq!(inv.filename, "probe.raw");
        assert_eq!(inv.output, "human");
        assert!(!inv.quiet);
        assert!(!inv.force_share);
        assert_eq!(inv.format_hint, None);
    }

    // --- -c: request count (invocations 1, 2) ------------------------

    #[test]
    fn invocation_1_count_zero() {
        let args = BenchArgs {
            count: Some("0".to_string()),
            ..default_bench_args()
        };
        assert_eq!(
            validate_bench_args(&args).unwrap_err(),
            "Invalid request count specified. Must be between 1 and 2147483647."
        );
    }

    #[test]
    fn invocation_2_count_negative_same_message_as_zero() {
        let args = BenchArgs {
            count: Some("-1".to_string()),
            ..default_bench_args()
        };
        assert_eq!(
            validate_bench_args(&args).unwrap_err(),
            "Invalid request count specified. Must be between 1 and 2147483647."
        );
    }

    #[test]
    fn count_above_max_rejected() {
        let args = BenchArgs {
            count: Some("2147483648".to_string()),
            ..default_bench_args()
        };
        assert_eq!(
            validate_bench_args(&args).unwrap_err(),
            "Invalid request count specified. Must be between 1 and 2147483647."
        );
    }

    #[test]
    fn count_unparseable_gets_value_echoing_message() {
        // Verified live against qemu-img 10.0.8: unparseable input
        // takes the value-echoing form, with the exact `: 'abc'.`
        // punctuation.
        let args = BenchArgs {
            count: Some("abc".to_string()),
            ..default_bench_args()
        };
        assert_eq!(
            validate_bench_args(&args).unwrap_err(),
            "Invalid request count specified: 'abc'."
        );
    }

    // --- -d: queue depth (invocation 3) ------------------------------

    #[test]
    fn invocation_3_depth_zero() {
        let args = BenchArgs {
            depth: Some("0".to_string()),
            ..default_bench_args()
        };
        assert_eq!(
            validate_bench_args(&args).unwrap_err(),
            "Invalid queue depth specified. Must be between 1 and 2147483647."
        );
    }

    #[test]
    fn depth_negative_same_message() {
        let args = BenchArgs {
            depth: Some("-1".to_string()),
            ..default_bench_args()
        };
        assert_eq!(
            validate_bench_args(&args).unwrap_err(),
            "Invalid queue depth specified. Must be between 1 and 2147483647."
        );
    }

    #[test]
    fn depth_unparseable_gets_value_echoing_message() {
        let args = BenchArgs {
            depth: Some("abc".to_string()),
            ..default_bench_args()
        };
        assert_eq!(
            validate_bench_args(&args).unwrap_err(),
            "Invalid queue depth specified: 'abc'."
        );
    }

    // --- -s: buffer size (invocations 4, 5) + instar cap -------------

    #[test]
    fn invocation_4_bufsize_zero() {
        let args = BenchArgs {
            buffer_size: Some("0".to_string()),
            ..default_bench_args()
        };
        assert_eq!(
            validate_bench_args(&args).unwrap_err(),
            "Invalid buffer size specified. Must be between 1 and 2147483647."
        );
    }

    #[test]
    fn invocation_5_bufsize_3g_gives_qemu_range_message_not_instar_cap() {
        // Precedence: 3 GiB is past qemu's own [1, 2147483647]
        // bound, so it never reaches instar's 2 MiB cap check.
        let args = BenchArgs {
            buffer_size: Some("3G".to_string()),
            ..default_bench_args()
        };
        assert_eq!(
            validate_bench_args(&args).unwrap_err(),
            "Invalid buffer size specified. Must be between 1 and 2147483647."
        );
    }

    #[test]
    fn bufsize_3m_is_inside_qemu_range_but_above_instar_cap() {
        // Precedence complement to invocation 5: 3 MiB is
        // comfortably inside qemu's range, so it reaches instar's
        // 2 MiB cap check instead.
        let args = BenchArgs {
            buffer_size: Some("3M".to_string()),
            ..default_bench_args()
        };
        assert_eq!(
            validate_bench_args(&args).unwrap_err(),
            "bench: buffer sizes above 2 MiB are not yet supported"
        );
    }

    #[test]
    fn bufsize_at_instar_cap_is_accepted() {
        let args = BenchArgs {
            buffer_size: Some("2M".to_string()),
            ..default_bench_args()
        };
        let inv = validate_bench_args(&args).expect("2 MiB must be accepted");
        assert_eq!(inv.params.bufsize, 2 * 1024 * 1024);
    }

    #[test]
    fn bufsize_unparseable_gets_value_echoing_message() {
        let args = BenchArgs {
            buffer_size: Some("abc".to_string()),
            ..default_bench_args()
        };
        assert_eq!(
            validate_bench_args(&args).unwrap_err(),
            "Invalid buffer size specified: 'abc'."
        );
    }

    #[test]
    fn bufsize_negative_with_suffix_is_unparseable_not_a_number() {
        // Verified live: `-s -1` is a NUMBER (range form), but
        // `-s -1k` is unparseable (echo form) -- the negative sign
        // is only tolerated on plain integers.
        let args = BenchArgs {
            buffer_size: Some("-1k".to_string()),
            ..default_bench_args()
        };
        assert_eq!(
            validate_bench_args(&args).unwrap_err(),
            "Invalid buffer size specified: '-1k'."
        );
    }

    #[test]
    fn bufsize_plain_negative_is_a_number_and_gets_range_form() {
        let args = BenchArgs {
            buffer_size: Some("-1".to_string()),
            ..default_bench_args()
        };
        assert_eq!(
            validate_bench_args(&args).unwrap_err(),
            "Invalid buffer size specified. Must be between 1 and 2147483647."
        );
    }

    #[test]
    fn bufsize_suffix_overflow_gets_range_form() {
        // Verified live against qemu-img 10.0.8: a suffix multiply
        // that overflows u64 is a NUMBER out of range (qemu's cvtnum
        // ERANGE), not an unparseable value -- range form, no echo.
        let args = BenchArgs {
            buffer_size: Some("200000000000000G".to_string()),
            ..default_bench_args()
        };
        assert_eq!(
            validate_bench_args(&args).unwrap_err(),
            "Invalid buffer size specified. Must be between 1 and 2147483647."
        );
    }

    // --- -S: step size (invocations 22, 23, 24) ----------------------

    #[test]
    fn invocation_22_step_negative() {
        let args = BenchArgs {
            step_size: Some("-1".to_string()),
            ..default_bench_args()
        };
        assert_eq!(
            validate_bench_args(&args).unwrap_err(),
            "Invalid step size specified. Must be between 0 and 2147483647."
        );
    }

    #[test]
    fn invocation_23_step_above_max() {
        let args = BenchArgs {
            step_size: Some("2147483648".to_string()),
            ..default_bench_args()
        };
        assert_eq!(
            validate_bench_args(&args).unwrap_err(),
            "Invalid step size specified. Must be between 0 and 2147483647."
        );
    }

    #[test]
    fn step_unparseable_gets_value_echoing_message() {
        let args = BenchArgs {
            step_size: Some("abc".to_string()),
            ..default_bench_args()
        };
        assert_eq!(
            validate_bench_args(&args).unwrap_err(),
            "Invalid step size specified: 'abc'."
        );
    }

    #[test]
    fn step_suffix_overflow_gets_range_form() {
        // Verified live against qemu-img 10.0.8: suffix-multiply
        // overflow is a number out of range, not an unparseable value.
        let args = BenchArgs {
            step_size: Some("200000000000000G".to_string()),
            ..default_bench_args()
        };
        assert_eq!(
            validate_bench_args(&args).unwrap_err(),
            "Invalid step size specified. Must be between 0 and 2147483647."
        );
    }

    #[test]
    fn bench_too_wide_sizes_take_the_range_form_in_both_bases() {
        // A number wider than u64 in either base is a value out of
        // range, and qemu-img prints the same message for both:
        // measured against qemu-img 10.0.13, `-S 99999999999999999999`
        // and `-S 0xffffffffffffffffff` each answer "Invalid step size
        // specified. Must be between 0 and 2147483647."
        //
        // This is why `parse_qemu_hex_size` classifies a too-wide hex
        // number as `Overflow` while the decimal integral parse
        // classifies the same condition as `Invalid`. The decimal case
        // reaches the range form through `parse_bench_plain_int`, which
        // reads it as a number; a hex string is not a plain integer, so
        // without the direct `Overflow` it would fall through to the
        // value-echoing form instead. Unifying the two classifications
        // would break one of these two assertions.
        for value in ["99999999999999999999", "0xffffffffffffffffff"] {
            let args = BenchArgs {
                step_size: Some(value.to_string()),
                ..default_bench_args()
            };
            assert_eq!(
                validate_bench_args(&args).unwrap_err(),
                "Invalid step size specified. Must be between 0 and 2147483647.",
                "step size {value} should take qemu's range form"
            );
        }
    }

    #[test]
    fn invocation_24_step_zero_is_valid_and_effective_step_is_bufsize() {
        let args = BenchArgs {
            step_size: Some("0".to_string()),
            ..default_bench_args()
        };
        let inv = validate_bench_args(&args).expect("step 0 must be valid");
        assert_eq!(inv.params.step, 0);
        assert_eq!(inv.params.effective_step(), inv.params.bufsize);
    }

    // --- -o: offset (invocations 17, 18) ------------------------------

    #[test]
    fn invocation_17_offset_negative() {
        let args = BenchArgs {
            offset: Some("-1".to_string()),
            ..default_bench_args()
        };
        assert_eq!(
            validate_bench_args(&args).unwrap_err(),
            "Invalid offset specified. Must be between 0 and 9223372036854775807."
        );
    }

    #[test]
    fn offset_above_i64_max_is_rejected() {
        let args = BenchArgs {
            offset: Some("9223372036854775808".to_string()),
            ..default_bench_args()
        };
        assert_eq!(
            validate_bench_args(&args).unwrap_err(),
            "Invalid offset specified. Must be between 0 and 9223372036854775807."
        );
    }

    #[test]
    fn offset_unparseable_gets_value_echoing_message() {
        let args = BenchArgs {
            offset: Some("abc".to_string()),
            ..default_bench_args()
        };
        assert_eq!(
            validate_bench_args(&args).unwrap_err(),
            "Invalid offset specified: 'abc'."
        );
    }

    #[test]
    fn offset_suffix_overflow_gets_range_form() {
        // Verified live against qemu-img 10.0.8: `-o 200000000000000G`
        // (2e14 * 2^30, overflows u64) gets the range form.
        let args = BenchArgs {
            offset: Some("200000000000000G".to_string()),
            ..default_bench_args()
        };
        assert_eq!(
            validate_bench_args(&args).unwrap_err(),
            "Invalid offset specified. Must be between 0 and 9223372036854775807."
        );
    }

    #[test]
    fn invocation_18_offset_suffix_renders_as_decimal() {
        let args = BenchArgs {
            offset: Some("1k".to_string()),
            ..default_bench_args()
        };
        let inv = validate_bench_args(&args).expect("1k offset must parse");
        assert_eq!(inv.params.offset, 1024);
    }

    // --- --pattern (invocations 6, 7, 10) -----------------------------

    #[test]
    fn invocation_6_pattern_256_out_of_range() {
        // The -w flag is present (matching the exact invocation) but
        // must not matter: the pattern range check runs before the
        // -w refusal in check order.
        let args = BenchArgs {
            pattern: Some("256".to_string()),
            write: true,
            count: Some("10".to_string()),
            ..default_bench_args()
        };
        assert_eq!(
            validate_bench_args(&args).unwrap_err(),
            "Invalid pattern byte specified. Must be between 0 and 255."
        );
    }

    #[test]
    fn invocation_7_pattern_negative_same_message() {
        let args = BenchArgs {
            pattern: Some("-1".to_string()),
            write: true,
            count: Some("10".to_string()),
            ..default_bench_args()
        };
        assert_eq!(
            validate_bench_args(&args).unwrap_err(),
            "Invalid pattern byte specified. Must be between 0 and 255."
        );
    }

    #[test]
    fn invocation_10_pattern_without_write_is_not_an_error() {
        let args = BenchArgs {
            pattern: Some("65".to_string()),
            count: Some("100".to_string()),
            ..default_bench_args()
        };
        let inv = validate_bench_args(&args).expect("pattern without -w must not error");
        assert_eq!(inv.params.pattern, 65);
        assert!(!inv.params.is_write);
    }

    #[test]
    fn pattern_unparseable_gets_value_echoing_message() {
        let args = BenchArgs {
            pattern: Some("abc".to_string()),
            write: true,
            count: Some("10".to_string()),
            ..default_bench_args()
        };
        assert_eq!(
            validate_bench_args(&args).unwrap_err(),
            "Invalid pattern byte specified: 'abc'."
        );
    }

    // --- --flush-interval range check --------------------------------

    #[test]
    fn flush_interval_unparseable_gets_value_echoing_message() {
        let args = BenchArgs {
            flush_interval: Some("abc".to_string()),
            write: true,
            depth: Some("1".to_string()),
            count: Some("10".to_string()),
            ..default_bench_args()
        };
        assert_eq!(
            validate_bench_args(&args).unwrap_err(),
            "Invalid flush interval specified: 'abc'."
        );
    }

    #[test]
    fn flush_interval_negative_gets_range_form() {
        let args = BenchArgs {
            flush_interval: Some("-1".to_string()),
            write: true,
            depth: Some("1".to_string()),
            count: Some("10".to_string()),
            ..default_bench_args()
        };
        assert_eq!(
            validate_bench_args(&args).unwrap_err(),
            "Invalid flush interval specified. Must be between 0 and 2147483647."
        );
    }

    #[test]
    fn flush_interval_above_max_gets_range_form() {
        let args = BenchArgs {
            flush_interval: Some("2147483648".to_string()),
            write: true,
            depth: Some("1".to_string()),
            count: Some("10".to_string()),
            ..default_bench_args()
        };
        assert_eq!(
            validate_bench_args(&args).unwrap_err(),
            "Invalid flush interval specified. Must be between 0 and 2147483647."
        );
    }

    #[test]
    fn flush_interval_range_check_fires_before_cross_option_rules() {
        // An out-of-range interval WITHOUT -w must produce the
        // range message, not "--flush-interval is only available in
        // write tests" -- the range check runs first (verified
        // live against qemu-img 10.0.8).
        let args = BenchArgs {
            flush_interval: Some("-1".to_string()),
            count: Some("10".to_string()),
            ..default_bench_args()
        };
        assert_eq!(
            validate_bench_args(&args).unwrap_err(),
            "Invalid flush interval specified. Must be between 0 and 2147483647."
        );
    }

    #[test]
    fn flush_interval_zero_without_write_is_silently_accepted() {
        // Verified live: the cross-option check gates on the VALUE,
        // not on flag presence -- an explicit 0 without -w runs.
        let args = BenchArgs {
            flush_interval: Some("0".to_string()),
            count: Some("10".to_string()),
            ..default_bench_args()
        };
        let inv = validate_bench_args(&args).expect("--flush-interval 0 without -w must validate");
        assert_eq!(inv.params.flush_interval, 0);
        assert!(!inv.params.is_write);
    }

    // --- --flush-interval cross-option rules (invocations 8, 9) ------

    #[test]
    fn invocation_8_flush_without_write_gives_qemu_cross_option_message() {
        let args = BenchArgs {
            flush_interval: Some("50".to_string()),
            count: Some("100".to_string()),
            ..default_bench_args()
        };
        assert_eq!(
            validate_bench_args(&args).unwrap_err(),
            "--flush-interval is only available in write tests"
        );
    }

    #[test]
    fn invocation_9_flush_smaller_than_depth_gives_qemu_cross_option_message() {
        // -w is present, so flush-requires-write is satisfied and this
        // must surface the interval-vs-depth cross-option message --
        // pinning the ordering note in validate_bench_args's doc
        // comment.
        let args = BenchArgs {
            write: true,
            depth: Some("64".to_string()),
            flush_interval: Some("32".to_string()),
            count: Some("100".to_string()),
            ..default_bench_args()
        };
        assert_eq!(
            validate_bench_args(&args).unwrap_err(),
            "Flush interval can't be smaller than depth"
        );
    }

    // --- -w validates -------------------------------------------------

    #[test]
    fn write_flag_alone_now_validates() {
        // validate_bench_args has no blanket `-w` refusal: the
        // format-specific refusal for vmdk/vhd/vhdx lives in run_bench,
        // after discovery. So a bare `-w` passes validation with
        // is_write set.
        let args = BenchArgs {
            write: true,
            count: Some("100".to_string()),
            ..default_bench_args()
        };
        let inv = validate_bench_args(&args).expect("-w must now validate");
        assert!(inv.params.is_write);
        assert_eq!(inv.params.count, 100);
    }

    // --- -t / -i / -n / --image-opts postures -------------------------

    #[test]
    fn cache_writeback_is_silently_accepted() {
        let args = BenchArgs {
            cache: Some("writeback".to_string()),
            ..default_bench_args()
        };
        assert!(validate_bench_args(&args).is_ok());
    }

    #[test]
    fn invocation_11_cache_mode_bogus_is_qemu_terse_text() {
        let args = BenchArgs {
            cache: Some("bogus".to_string()),
            ..default_bench_args()
        };
        assert_eq!(
            validate_bench_args(&args).unwrap_err(),
            "Invalid cache mode"
        );
    }

    #[test]
    fn invocation_13_cache_none_is_refused_diverging_from_qemu() {
        // A registered divergence: real qemu-img 10.0.8 accepts
        // `-t none` and runs the benchmark; instar v1 refuses it
        // outright.
        let args = BenchArgs {
            cache: Some("none".to_string()),
            ..default_bench_args()
        };
        assert_eq!(
            validate_bench_args(&args).unwrap_err(),
            "bench: cache mode 'none' is not yet supported"
        );
    }

    #[test]
    fn invocation_12_aio_bogus_gets_instar_worded_refusal() {
        // Diverges from qemu's own "Invalid aio option: bogus" by
        // design: instar has no aio backend to select (its backing
        // store is a plain file), so every -i value is refused as
        // not yet supported rather than accepted with a different
        // meaning.
        let args = BenchArgs {
            aio: Some("bogus".to_string()),
            ..default_bench_args()
        };
        assert_eq!(
            validate_bench_args(&args).unwrap_err(),
            "bench: aio backend 'bogus' is not yet supported"
        );
    }

    #[test]
    fn native_aio_flag_is_refused() {
        let args = BenchArgs {
            native_aio: true,
            ..default_bench_args()
        };
        assert_eq!(
            validate_bench_args(&args).unwrap_err(),
            "bench: native AIO (-n) is not yet supported"
        );
    }

    #[test]
    fn invocation_14_image_opts_with_format_is_mutually_exclusive() {
        let args = BenchArgs {
            image_opts: true,
            format: Some("raw".to_string()),
            ..default_bench_args()
        };
        assert_eq!(
            validate_bench_args(&args).unwrap_err(),
            "--image-opts and --format are mutually exclusive"
        );
    }

    #[test]
    fn image_opts_alone_is_refused() {
        let args = BenchArgs {
            image_opts: true,
            ..default_bench_args()
        };
        assert_eq!(
            validate_bench_args(&args).unwrap_err(),
            "bench: --image-opts is not yet supported"
        );
    }

    #[test]
    fn quiet_and_force_share_are_accepted_noops() {
        let args = BenchArgs {
            quiet: true,
            force_share: true,
            ..default_bench_args()
        };
        let inv = validate_bench_args(&args).expect("no-ops must not error");
        assert!(inv.quiet);
        assert!(inv.force_share);
    }

    // --- filename count (invocations 15, 16) ---------------------------

    #[test]
    fn invocation_15_zero_filenames() {
        let args = BenchArgs {
            filename: vec![],
            ..default_bench_args()
        };
        assert_eq!(
            validate_bench_args(&args).unwrap_err(),
            "Expecting one image file name\nTry 'instar bench --help' for more info"
        );
    }

    #[test]
    fn invocation_16_two_filenames_same_message_as_zero() {
        let args = BenchArgs {
            filename: vec!["a.raw".to_string(), "b.raw".to_string()],
            ..default_bench_args()
        };
        assert_eq!(
            validate_bench_args(&args).unwrap_err(),
            "Expecting one image file name\nTry 'instar bench --help' for more info"
        );
    }

    // --- forward-compat tripwires (mirrors resize_error_codes_have_messages) ---

    #[test]
    fn bench_error_codes_have_messages() {
        // Every numeric BenchResult::ERROR_* code we ship (0..=9) must
        // render to a non-empty message, and an unknown code must
        // name itself in the fallback text -- if a future ERROR_*
        // lands without a matching arm in map_bench_error, this test
        // catches the silent fallthrough.
        for code in 0..=9u32 {
            let msg = map_bench_error(code, 0);
            assert!(!msg.is_empty(), "code {code} has empty message");
        }
        let unknown = map_bench_error(999, 0);
        assert!(
            unknown.contains("999"),
            "unknown code fallback does not mention the code: {unknown}"
        );
    }

    #[test]
    fn bench_write_gate_ids_have_reasons() {
        // Every documented write-gate id (0..=7, see
        // BenchResult::ERROR_WRITE_UNSUPPORTED) must render to a
        // non-empty reason; an unknown id must still fall through to
        // a non-empty generic reason rather than an empty string.
        for id in 0..=7u64 {
            let msg = bench_write_gate_reason(id);
            assert!(!msg.is_empty(), "gate id {id} has empty reason");
        }
        let unknown = bench_write_gate_reason(999);
        assert!(
            !unknown.is_empty(),
            "unknown gate id fallback is empty: {unknown}"
        );
    }
}

#[cfg(test)]
mod bench_clap_hyphen_tests {
    //! Clap-LEVEL pins for negative numeric values. The
    //! `bench_validate_tests` module constructs `BenchArgs` directly
    //! and never exercises clap's own tokenizer -- which is exactly
    //! the gap that once let `-c -1` die inside clap ("unexpected
    //! argument '-1' found", exit 2) instead of reaching
    //! `validate_bench_args` and producing qemu's range message
    //! (exit 1). These tests parse full argv vectors through
    //! `Cli::try_parse_from` (the resize idiom) and assert both
    //! halves of the contract: clap ACCEPTS the hyphen value thanks
    //! to `allow_hyphen_values = true`, and `validate_bench_args`
    //! then produces qemu-img 10.0.8's exact range message.
    use super::*;
    use clap::Parser;

    /// Parse a full bench argv through clap and hand the resulting
    /// `BenchArgs` to `validate_bench_args`, returning its Err
    /// string. Panics if clap itself rejects the argv -- that is
    /// the regression this module exists to catch.
    fn clap_then_validate_err(argv: &[&str]) -> String {
        let cli = Cli::try_parse_from(argv)
            .unwrap_or_else(|e| panic!("clap rejected {argv:?} before validation: {e}"));
        match cli.command {
            Commands::Bench(args) => validate_bench_args(&args)
                .expect_err("negative value must fail validation, not succeed"),
            other => panic!("expected Bench, got {other:?}"),
        }
    }

    #[test]
    fn count_negative_reaches_validation() {
        assert_eq!(
            clap_then_validate_err(&["instar", "bench", "-c", "-1", "probe.raw"]),
            "Invalid request count specified. Must be between 1 and 2147483647."
        );
    }

    #[test]
    fn depth_negative_reaches_validation() {
        assert_eq!(
            clap_then_validate_err(&["instar", "bench", "-d", "-1", "probe.raw"]),
            "Invalid queue depth specified. Must be between 1 and 2147483647."
        );
    }

    #[test]
    fn buffer_size_negative_reaches_validation() {
        assert_eq!(
            clap_then_validate_err(&["instar", "bench", "-s", "-1", "probe.raw"]),
            "Invalid buffer size specified. Must be between 1 and 2147483647."
        );
    }

    #[test]
    fn step_size_negative_reaches_validation() {
        assert_eq!(
            clap_then_validate_err(&["instar", "bench", "-S", "-1", "probe.raw"]),
            "Invalid step size specified. Must be between 0 and 2147483647."
        );
    }

    #[test]
    fn offset_negative_reaches_validation() {
        assert_eq!(
            clap_then_validate_err(&["instar", "bench", "-o", "-1", "probe.raw"]),
            "Invalid offset specified. Must be between 0 and 9223372036854775807."
        );
    }

    #[test]
    fn pattern_negative_reaches_validation() {
        assert_eq!(
            clap_then_validate_err(&["instar", "bench", "--pattern", "-1", "probe.raw"]),
            "Invalid pattern byte specified. Must be between 0 and 255."
        );
    }

    #[test]
    fn flush_interval_negative_reaches_validation() {
        // -w -d 1 so the flush-interval RANGE check is what fires
        // (matching qemu-img 10.0.8's transcript for the same argv),
        // not the "-flush-interval is only available in write tests"
        // rule; the range check precedes the -w refusal (verified
        // live against qemu-img 10.0.8).
        assert_eq!(
            clap_then_validate_err(&[
                "instar",
                "bench",
                "--flush-interval",
                "-1",
                "-w",
                "-c",
                "10",
                "-d",
                "1",
                "probe.raw"
            ]),
            "Invalid flush interval specified. Must be between 0 and 2147483647."
        );
    }

    #[test]
    fn positive_values_still_parse_normally() {
        // allow_hyphen_values must not disturb the ordinary path:
        // a fully-populated positive argv still parses and
        // validates cleanly.
        let cli = Cli::try_parse_from([
            "instar",
            "bench",
            "-c",
            "100",
            "-d",
            "2",
            "-s",
            "8192",
            "-S",
            "0",
            "-o",
            "1k",
            "probe.raw",
        ])
        .expect("clap parse");
        match cli.command {
            Commands::Bench(args) => {
                let inv = validate_bench_args(&args).expect("must validate");
                assert_eq!(inv.params.count, 100);
                assert_eq!(inv.params.depth, 2);
                assert_eq!(inv.params.bufsize, 8192);
                assert_eq!(inv.params.step, 0);
                assert_eq!(inv.params.offset, 1024);
            }
            other => panic!("expected Bench, got {other:?}"),
        }
    }
}

#[cfg(test)]
mod bench_render_tests {
    //! Byte-for-byte pins of the renderers (`render_bench_header`,
    //! `render_bench_flush_line`, `render_bench_completion`,
    //! `render_bench_json`) against qemu-img 10.0.8's captured output
    //! and instar's bench JSON schema.
    use super::*;

    fn params(
        count: u32,
        depth: u32,
        bufsize: u64,
        step: u64,
        offset: u64,
        is_write: bool,
    ) -> BenchParams {
        BenchParams {
            count,
            depth,
            bufsize,
            step,
            offset,
            is_write,
            pattern: 0,
            flush_interval: 0,
            no_drain: false,
        }
    }

    #[test]
    fn header_matches_invocation_20_defaults_style() {
        let p = params(100, 64, 4096, 0, 0, false);
        assert_eq!(
            render_bench_header(&p),
            "Sending 100 read requests, 4096 bytes each, 64 in parallel \
             (starting at offset 0, step size 4096)"
        );
    }

    #[test]
    fn header_step_zero_renders_as_effective_bufsize_invocation_24() {
        let p = params(100, 64, 4096, 0, 0, false);
        assert_eq!(
            render_bench_header(&p),
            "Sending 100 read requests, 4096 bytes each, 64 in parallel \
             (starting at offset 0, step size 4096)"
        );
    }

    #[test]
    fn header_offset_decimal_invocation_18() {
        let p = params(100, 64, 4096, 0, 1024, false);
        assert_eq!(
            render_bench_header(&p),
            "Sending 100 read requests, 4096 bytes each, 64 in parallel \
             (starting at offset 1024, step size 4096)"
        );
    }

    #[test]
    fn header_write_word_invocation_21() {
        // Constructs BenchParams directly to pin the renderer's
        // read/write word independent of CLI validation.
        let p = params(100, 1, 4096, 0, 0, true);
        assert_eq!(
            render_bench_header(&p),
            "Sending 100 write requests, 4096 bytes each, 1 in parallel \
             (starting at offset 0, step size 4096)"
        );
    }

    #[test]
    fn header_bufsize_65537_is_echoed_verbatim() {
        let p = params(100, 64, 65537, 0, 0, false);
        assert_eq!(
            render_bench_header(&p),
            "Sending 100 read requests, 65537 bytes each, 64 in parallel \
             (starting at offset 0, step size 65537)"
        );
    }

    #[test]
    fn flush_line_renders_interval() {
        assert_eq!(
            render_bench_flush_line(50),
            "Sending flush every 50 requests"
        );
    }

    #[test]
    fn completion_line_matches_invocation_20_precision() {
        assert_eq!(
            render_bench_completion(0.001),
            "Run completed in 0.001 seconds."
        );
    }

    #[test]
    fn completion_line_rounds_to_three_decimals() {
        assert_eq!(
            render_bench_completion(12.3456),
            "Run completed in 12.346 seconds."
        );
    }

    #[test]
    fn json_full_object_escapes_filename_and_orders_keys() {
        let p = params(100, 1, 4096, 0, 0, false);
        let filename = "weird\"name.raw";
        let elapsed = 0.004321;
        let out = render_bench_json(&p, filename, "raw", 3, elapsed);
        let expected_rps = 100.0_f64 / elapsed;
        let expected_bps = (100u64 * 4096) as f64 / elapsed;
        let expected = format!(
            "{{\n\
             \x20   \"filename\": \"{}\",\n\
             \x20   \"format\": \"raw\",\n\
             \x20   \"count\": 100,\n\
             \x20   \"depth\": 1,\n\
             \x20   \"effective-depth\": 1,\n\
             \x20   \"buffer-size\": 4096,\n\
             \x20   \"step-size\": 4096,\n\
             \x20   \"offset\": 0,\n\
             \x20   \"write\": false,\n\
             \x20   \"pattern\": 0,\n\
             \x20   \"flush-interval\": 0,\n\
             \x20   \"no-drain\": false,\n\
             \x20   \"flushes-issued\": 3,\n\
             \x20   \"elapsed-seconds\": 0.004321,\n\
             \x20   \"requests-per-second\": {:.2},\n\
             \x20   \"bytes-per-second\": {:.2}\n\
             }}",
            json_escape(filename),
            expected_rps,
            expected_bps,
        );
        assert_eq!(out, expected);
    }
}

#[derive(Args, Debug)]
struct MeasureArgs {
    /// Source image file. Mutually exclusive with --size.
    #[arg(conflicts_with = "size")]
    input: Option<String>,

    /// Compute the measure for a hypothetical empty image of this size.
    /// Mutually exclusive with FILENAME.
    /// Accepts suffixes B, K, M, G, T, P, E and a fraction before
    /// one of them, as qemu-img does (parsed by parse_memory_size).
    #[arg(long, short = 's', value_name = "SIZE", conflicts_with = "input")]
    size: Option<String>,

    /// Target output format. Supported: raw, qcow2, vmdk, vpc (VHD), vhdx.
    /// Default: raw (matching qemu-img).
    #[arg(short = 'O', long = "target-format", default_value = "raw",
          value_parser = ["raw", "qcow2", "vmdk", "vpc", "vhdx"])]
    target_format: String,

    /// Source format override (rare; usually auto-detected).
    /// Accepted for parity with qemu-img -f.
    #[arg(short = 'f', long = "format")]
    source_format: Option<String>,

    /// Output format: human (default) or json.
    #[arg(long, default_value = "human", value_parser = ["human", "json"])]
    output: String,

    /// Sector size for source I/O. Default: 65536.
    #[arg(long, default_value = "65536")]
    sector_size: u32,

    // --- per-target qcow2 options ---
    /// qcow2 cluster size in bytes. Power of two in [512, 2 MiB].
    /// Default (when -O qcow2): 65536.
    #[arg(long, default_value = "0")]
    cluster_size: u32,

    /// qcow2 refcount entry width in bits. Must be in {1,2,4,8,16,32,64}.
    /// Default (when -O qcow2): 16.
    #[arg(long, default_value = "0")]
    refcount_bits: u8,

    /// qcow2 extended L2 entries (16-byte with subcluster bitmaps).
    #[arg(long)]
    extended_l2: bool,

    /// qcow2 lazy refcounts. Accepted but does not affect required size.
    #[arg(long)]
    lazy_refcounts: bool,

    /// qcow2 compat level: "0.10" (v2) or "1.1" (v3, default).
    #[arg(long, default_value = "1.1", value_parser = ["0.10", "1.1"])]
    compat: String,

    /// qcow2 compression flag (does not change required; accepted for parity).
    #[arg(long)]
    compress: bool,

    /// qcow2 preallocation mode.
    #[arg(long, default_value = "off",
          value_parser = ["off", "metadata", "falloc", "full"])]
    preallocation: String,

    // --- per-target vmdk options ---
    /// vmdk subformat. Default (when -O vmdk): monolithicSparse.
    #[arg(long, default_value = "",
          value_parser = ["", "monolithicSparse", "streamOptimized",
                          "monolithicFlat", "twoGbMaxExtentSparse",
                          "twoGbMaxExtentFlat"])]
    subformat: String,

    /// vmdk grain size in bytes. Power of two in [4 KiB, 64 KiB].
    /// Default (when -O vmdk): 65536.
    #[arg(long, default_value = "0")]
    grain_size: u32,

    // --- per-target vhd / vhdx options ---
    /// vhd / vhdx block size in bytes. Power of two; vhd: [512 KiB, 2 GiB],
    /// vhdx: [1 MiB, 256 MiB]. Default (when -O vpc): 2 MiB; default (when -O vhdx):
    /// qemu's, scaled with the size (8 MiB up to 1 GiB, 16 MiB up to 100 GiB,
    /// 32 MiB up to 32 TiB, then 64 MiB).
    #[arg(long, default_value = "0")]
    block_size: u32,

    /// qemu-img-style options as comma-separated key=value pairs
    /// (e.g. -o cluster_size=64k,extended_l2=on). Values override
    /// the matching individual flags. Repeatable: each invocation
    /// contributes more keys.
    #[arg(short = 'o', long = "options", action = clap::ArgAction::Append,
          value_name = "KEY=VALUE,...")]
    option: Vec<String>,

    /// Where to copy a URL input that cannot be read a window at a time.
    /// Defined once, in the fetch module, because every subcommand that may
    /// be given a URL carries the same flag with the same meaning.
    #[command(flatten)]
    spool: fetch::SpoolArgs,
}

#[derive(Args, Debug)]
struct CreateArgs {
    /// Path to the new image file to create. Overwrites if it
    /// already exists (matches qemu-img).
    filename: String,

    /// Virtual disk size (e.g. "1G", "512M", "1.5M"). Required unless
    /// -b BACKING is given, in which case it defaults to the backing
    /// file's virtual size.
    #[arg(value_name = "SIZE")]
    size: Option<String>,

    /// Target output format. Supported: raw, qcow2, vmdk, vpc (VHD), vhdx.
    #[arg(short = 'f', long = "format", default_value = "raw",
          value_parser = ["raw", "qcow2", "vmdk", "vpc", "vhdx"])]
    target_format: String,

    /// Backing file path. The path is embedded verbatim into the
    /// resulting image (so the metadata is portable) and resolved
    /// relative to the new image's directory for opening.
    #[arg(short = 'b', long = "backing", value_name = "BACKING")]
    backing: Option<String>,

    /// Backing file format hint (qcow2 / raw / vmdk / ...).
    #[arg(short = 'F', long = "backing-format", value_name = "FMT")]
    backing_format: Option<String>,

    /// Don't fail if the backing file isn't accessible / parseable.
    #[arg(short = 'u', long = "backing-unsafe")]
    backing_unsafe: bool,

    /// Suppress the "Created: ..." line on success (matches qemu-img -q).
    #[arg(short = 'q', long)]
    quiet: bool,

    /// Result rendering: human (default) or json.
    #[arg(long, default_value = "human", value_parser = ["human", "json"])]
    output: String,

    /// Host I/O sector size. Only 512 is supported because the
    /// metadata layouts in `crates/create` are 512-byte aligned but
    /// not always aligned to larger sector sizes — multi-write
    /// metadata would clobber itself in a single bigger sector.
    #[arg(long, default_value = "512")]
    sector_size: u32,

    /// qcow2 cluster size in bytes. Power of two in [512, 2 MiB].
    /// Default (when -f qcow2): 65536.
    #[arg(long, default_value = "0")]
    cluster_size: u32,

    /// qcow2 refcount entry width in bits. Must be in {1,2,4,8,16,32,64}.
    /// Default (when -f qcow2): 16.
    #[arg(long, default_value = "0")]
    refcount_bits: u8,

    /// qcow2: emit extended-L2 entries (16-byte with subcluster bitmaps).
    #[arg(long)]
    extended_l2: bool,

    /// qcow2: enable the lazy-refcounts compat bit.
    #[arg(long)]
    lazy_refcounts: bool,

    /// qcow2 compat level: "0.10" (v2) or "1.1" (v3, default).
    #[arg(long, default_value = "1.1", value_parser = ["0.10", "1.1"])]
    compat: String,

    /// vmdk subformat (default: monolithicSparse). vhd and vhdx
    /// subformat: dynamic (default) or fixed. Other subformats are
    /// accepted in this argument name and validated against the chosen
    /// --format.
    #[arg(long, default_value = "",
          value_parser = ["", "monolithicSparse", "streamOptimized",
                          "monolithicFlat", "twoGbMaxExtentSparse",
                          "twoGbMaxExtentFlat", "dynamic", "fixed"])]
    subformat: String,

    /// vmdk grain size in bytes. Power of two in [4 KiB, 64 KiB].
    /// Default (when -f vmdk): 65536. Not valid for monolithicFlat.
    #[arg(long, default_value = "0")]
    grain_size: u32,

    /// vmdk `-o zeroed_grain`, which has no flag of its own. Sparse
    /// vmdk accepts and ignores it; monolithicFlat refuses `on`.
    #[arg(skip)]
    zeroed_grain: bool,

    /// vhdx `-o block_state_zero`, which has no flag of its own, as
    /// qemu-img has none. `None` is qemu-img's default, on: a fixed
    /// image's payload blocks are ZERO, and `Some(false)` makes them
    /// FULLY_PRESENT. A dynamic image accepts and ignores it.
    #[arg(skip)]
    block_state_zero: Option<bool>,

    /// vhd / vhdx block size in bytes. Power of two.
    /// vhd default: 2 MiB; vhdx default: qemu's, scaled with the size
    /// (8 MiB up to 1 GiB, 16 MiB up to 100 GiB, 32 MiB up to 32 TiB,
    /// then 64 MiB).
    #[arg(long, default_value = "0")]
    block_size: u32,

    /// Preallocation mode: "off" (default), "metadata" (qcow2
    /// only), "falloc" or "full". For vmdk, vpc and vhdx, "falloc"
    /// and "full" write the image "off" writes, as qemu-img does.
    #[arg(long, default_value = "off",
          value_parser = ["off", "metadata", "falloc", "full"])]
    preallocation: String,

    /// qemu-img-style options as comma-separated key=value pairs.
    /// Each key overrides the matching individual flag (last
    /// wins, as in qemu-img).
    #[arg(short = 'o', long = "options", action = clap::ArgAction::Append,
          value_name = "KEY=VALUE,...")]
    option: Vec<String>,
}

#[derive(Args, Debug)]
struct ConfigArgs {
    /// Show which file each config value came from
    #[arg(long)]
    show_sources: bool,

    /// Validate config files for syntax errors
    #[arg(long)]
    validate: bool,
}

/// A process exit code an operation has already decided, travelling out
/// as an error so that it reaches `main` only once every frame has
/// unwound and every `Drop` has run. `std::process::exit` would reach
/// the same code without running a single destructor, which matters on
/// any path holding an RAII resource — a child process reaped by its
/// owner's `Drop`, say.
///
/// It is never shown to the user: [`main`] turns it into an exit status
/// and prints nothing. An operation that wants a message prints it
/// itself before returning this.
#[derive(Debug)]
struct ExitCodeError(u8);

impl std::fmt::Display for ExitCodeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "exit code {}", self.0)
    }
}

impl std::error::Error for ExitCodeError {}

/// Run the requested subcommand and turn its outcome into a process
/// exit status.
///
/// Printing the error here, rather than letting the runtime print a
/// returned `Err`, keeps a fatal error message escaped: it is printed
/// with `{:?}`, and a `String`'s Debug form escapes control characters,
/// so a backing name quoted in the error cannot drive the terminal.
/// Printing it with `{}` would lose that; docs/output-formats.md relies
/// on it. The wording matches what the runtime used to print, since
/// scripts and tests read it.
fn main() -> std::process::ExitCode {
    match run() {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(err) => match err.downcast::<ExitCodeError>() {
            // An operation that chose its own exit code has already
            // printed whatever the user needs to see, so the code
            // leaves silently.
            Ok(code) => std::process::ExitCode::from(code.0),
            Err(err) => {
                // A lock refusal is advice for the user, not a system
                // error, but it reaches here as the `io::Error` the
                // open raised, whose `{:?}` prints the wrapper struct
                // instead of the sentence. Rendering it as the string
                // it would have been keeps the escaping this function
                // relies on.
                match image_lock::refusal_message(err.as_ref()) {
                    Some(refusal) => eprintln!("Error: {refusal:?}"),
                    None => eprintln!("Error: {err:?}"),
                }
                std::process::ExitCode::FAILURE
            }
        },
    }
}

/// Parse the command line and run the subcommand it names. Every
/// failure, and every non-zero exit code an operation chooses for
/// itself, leaves as an `Err` so that the stack unwinds before the
/// process ends.
fn run() -> Result<(), Box<dyn std::error::Error>> {
    // This is exactly what `Cli::parse()` does internally, but keeping
    // the `ArgMatches` around lets `run_bitmap` recover the CLI order of
    // the repeatable `bitmap` action flags via `indices_of`. Every other
    // subcommand is unaffected.
    use clap::{CommandFactory, FromArgMatches};
    let matches = <Cli as CommandFactory>::command().get_matches();
    let cli = Cli::from_arg_matches(&matches).unwrap_or_else(|e| e.exit());
    let verbose = cli.verbose;

    // Install the logger. Every record is escaped on its way out, since
    // debug lines interpolate image-derived text. `--verbose` picks the
    // level rather than deciding whether there is a logger: without it
    // the logger still carries warnings and errors, which are written
    // for the user to read.
    escape::init_logger(verbose);

    // Whether each image-bearing argument may name a URL, decided for the
    // whole command line in one place. It runs here, after clap has resolved
    // the flags a verdict can depend on and before a subcommand has opened
    // anything, because an argument instar will never read or write over a
    // network has to be refused rather than opened as the path its text
    // happens to make: `https://host/out.img` is the relative path
    // `https:/host/out.img`, and an output is opened for truncation.
    fetch::check_url_scope(&cli.command)?;

    // And whether each argument this subcommand *reads* names a file type it
    // can read. Beside the URL gate because it is the same question asked of
    // the same table -- what is behind this argument, and may the operation
    // have it -- and because a FIFO had to be refused before the first open
    // rather than at it: the first open of a local input is three deep in
    // `open_info_input`, and it blocked there with no timeout.
    fetch::check_input_file_type(&cli.command)?;

    match cli.command {
        Commands::Info(args) => run_info(args, verbose),
        Commands::Copy(args) => run_copy(args, verbose),
        Commands::Check(args) => run_check(args, verbose),
        Commands::Compare(args) => run_compare(args, verbose),
        Commands::Convert(args) => run_convert(args, verbose),
        Commands::Dd(args) => run_dd(args, verbose),
        Commands::Measure(args) => run_measure(args, verbose),
        Commands::Create(args) => run_create(args, verbose),
        Commands::Resize(args) => run_resize(args, verbose),
        Commands::Rebase(args) => run_rebase(args, verbose),
        Commands::Commit(args) => run_commit(args, verbose),
        Commands::Amend(args) => run_amend(args, verbose),
        Commands::Bitmap(args) => run_bitmap(&args, matches.subcommand_matches("bitmap"), verbose),
        Commands::Bench(args) => run_bench(&args, verbose),
        Commands::Map(args) => run_map(args, verbose),
        Commands::Snapshot(args) => run_snapshot(args, verbose),
        Commands::Config(args) => run_config(args),
    }
}

/// Probed metadata for the overlay being rebased.
#[allow(dead_code)]
struct ProbedRebaseTarget {
    format: u32,
    current_virtual_size: u64,
    current_file_size: u64,
    overlay_cluster_size: u32,
}

/// Probe the overlay's format and key metadata. Reads the
/// first 4 KiB sector-0 region via the host (the same
/// pre-launch pattern resize uses).
fn probe_rebase_target(
    path: &Path,
    forced_format: Option<&str>,
) -> Result<ProbedRebaseTarget, Box<dyn std::error::Error>> {
    use std::io::Read;
    let mut file = backing::open_image_file(Path::new(path), PathOrigin::Argument)?;
    let current_file_size = file.metadata()?.len();

    let mut buf = vec![0u8; 4096];
    let read = file.read(&mut buf)?;
    buf.truncate(read);

    let detected = match forced_format {
        Some("qcow2") => shared::ImageFormat::Qcow2,
        Some("vmdk") => shared::ImageFormat::Vmdk4,
        Some(other) => {
            return Err(
                format!("rebase: format '{other}' is not supported (qcow2 and vmdk only)").into(),
            );
        }
        None => shared::format_detection::detect_format_from_header(&buf, buf.len(), false),
    };

    let (format_code, current_virtual_size, overlay_cluster_size) = match detected {
        shared::ImageFormat::Qcow2 => {
            let parsed = qcow2::QcowHeader::parse(&buf).ok_or_else(|| {
                Box::<dyn std::error::Error>::from("rebase: failed to parse qcow2 header")
            })?;
            (
                IMAGE_FORMAT_QCOW2,
                parsed.virtual_size,
                parsed.cluster_size as u32,
            )
        }
        shared::ImageFormat::Vmdk4 => {
            let parsed = vmdk::Vmdk4Header::parse(&buf).ok_or_else(|| {
                Box::<dyn std::error::Error>::from("rebase: failed to parse vmdk header")
            })?;
            (IMAGE_FORMAT_VMDK4, parsed.virtual_size, 0u32)
        }
        other => {
            return Err(format!(
                "rebase: format '{:?}' does not support rebase (qcow2 and vmdk only)",
                other
            )
            .into());
        }
    };

    Ok(ProbedRebaseTarget {
        format: format_code,
        current_virtual_size,
        current_file_size,
        overlay_cluster_size,
    })
}

/// Run the rebase operation.
///
/// Resolves paths, probes formats, discovers the old and new
/// chains and runs the pre-checks, then hands off to
/// `run_rebase_guest`, which writes RebaseConfig, attaches the
/// devices and runs the guest.
fn run_rebase(args: RebaseArgs, verbose: bool) -> Result<(), Box<dyn std::error::Error>> {
    let _ = verbose;
    let overlay_path = Path::new(&args.filename);
    if !overlay_path.exists() {
        return Err(format!("rebase: overlay '{}' does not exist", args.filename).into());
    }

    let probed = probe_rebase_target(overlay_path, args.format.as_deref())?;

    // Resolve the new backing path. Empty string = detach.
    // Relative paths resolve against the overlay's parent
    // directory to match qemu-img's semantics.
    let is_detach = args.backing.is_empty();
    if !is_detach {
        refuse_windows_backing_argument("rebase", &args.backing)?;
    }
    // `new_backing_is_absent` is the `-u` case the existence check
    // above it agreed to allow: a reference to a file that is not there
    // yet. Nothing below may open it, which is why the absence is
    // carried rather than tested again -- the chain discovery a few
    // lines down used to open it unconditionally, so `-u` failed on
    // exactly the input it exists for (issue #979).
    let (resolved_new_backing, new_backing_is_absent) = if is_detach {
        (None, false)
    } else {
        let p = Path::new(&args.backing);
        let resolved = if p.is_absolute() {
            p.to_path_buf()
        } else {
            overlay_path
                .parent()
                .unwrap_or_else(|| Path::new("."))
                .join(p)
        };
        let absent = !resolved.exists();
        if absent && !args.unsafe_mode {
            return Err(format!(
                "rebase: new backing file '{}' does not exist; pass -u to skip this check",
                resolved.display()
            )
            .into());
        }
        (Some(resolved), absent)
    };

    // Validate the path length against the embedded buffer
    // size in RebaseConfig.
    if args.backing.len() > 1024 {
        return Err(format!(
            "rebase: backing path is {} bytes; maximum is 1024",
            args.backing.len()
        )
        .into());
    }

    // Discover the old chain (the overlay's current parent +
    // ancestors). discover_backing_chain returns a chain
    // that starts with the top image (the overlay); strip
    // that front entry so the chain is "parents only".
    // The backing allowlist and chain depth are operator configuration,
    // loaded the same way every other chain operation loads them.
    let security_config = config::load_config().config.security;
    let sector_size = 512u32;

    // `-u` never reads those parents: it rewrites the overlay's own
    // backing reference and copies nothing, so discovering them only
    // adds a way for the run to fail -- and it did fail, on an overlay
    // whose current backing has been moved away, which is one of the
    // two reasons to reach for `-u` at all. `qemu-img rebase -u` does
    // not open the old chain either: measured on qemu-img 10.0.13, it
    // rewrites the reference and exits 0 where instar reported
    // "Backing file not found". This is the same defect as the absent
    // *new* backing below, at the other end of the chain; issue #979
    // filed only that half.
    let old_chain_full = if args.unsafe_mode {
        BackingChain::new(PathOrigin::Argument)
    } else {
        discover_backing_chain(
            overlay_path,
            PathOrigin::Argument,
            sector_size,
            &security_config,
            ChainUse::Compose,
            DifferencingComposition::Supported,
        )
        .map_err(|e| -> Box<dyn std::error::Error> { format!("rebase: {e}").into() })?
    };
    let old_chain_images = old_chain_full.images();
    let old_chain_parent_count = if old_chain_images.is_empty() {
        0
    } else {
        old_chain_images.len() - 1
    };

    // Discover the new chain (only if not detaching, and only if the
    // new backing is there to discover). `-u` naming a file that does
    // not exist yet has no chain to open, and opening it is what the
    // flag says not to do.
    let discoverable_new_backing = if new_backing_is_absent {
        None
    } else {
        resolved_new_backing.as_deref()
    };
    let new_chain_full = if let Some(p) = discoverable_new_backing {
        Some(
            discover_backing_chain(
                p,
                PathOrigin::Argument,
                sector_size,
                &security_config,
                ChainUse::Compose,
                DifferencingComposition::Supported,
            )
            .map_err(|e| -> Box<dyn std::error::Error> { format!("rebase: {e}").into() })?,
        )
    } else {
        None
    };
    let new_chain_count = new_chain_full
        .as_ref()
        .map(|c| c.total_devices())
        .unwrap_or(0);

    // Combined device count check. MAX_CHAIN_DEVICES is the
    // shared cap (16); the overlay itself uses the output
    // slot, so the inputs are old_chain_parent_count +
    // new_chain_count.
    let total_input_devices = old_chain_parent_count + new_chain_count;
    if total_input_devices > shared::MAX_CHAIN_DEVICES {
        return Err(format!(
            "rebase: combined chain length ({} parents + {} new chain) exceeds the {}-device limit",
            old_chain_parent_count,
            new_chain_count,
            shared::MAX_CHAIN_DEVICES
        )
        .into());
    }

    // Build a parents-only sub-chain (strip the overlay itself
    // from the front of the discovered chain). The guest's old
    // chain is the parents only — the overlay is the output
    // device, not an input.
    let old_chain_parents = if old_chain_images.is_empty() {
        BackingChain::new(PathOrigin::Walked)
    } else {
        let mut parents = BackingChain::new(PathOrigin::Walked);
        for img in &old_chain_images[1..] {
            parents.push(img.clone());
        }
        parents
    };
    let old_chain_input_devices = old_chain_parents.total_devices();
    let new_chain_input_devices = new_chain_full
        .as_ref()
        .map(|c| c.total_devices())
        .unwrap_or(0);
    let total_input_devices_final = old_chain_input_devices + new_chain_input_devices;
    debug_assert_eq!(total_input_devices_final, total_input_devices);

    // Resolve the new-backing-format hint. Honour `-F`; without it,
    // state the format chain discovery found for the new backing,
    // and fall back to 0 ("no format stated") when there is no new
    // chain to have discovered one: a detach, or a `-u` whose new
    // backing does not exist yet. A `-u` onto a file that is there
    // opens it to discover its chain, so it states the discovered
    // format like a safe rebase.
    //
    // The guest records this in the overlay's backing-format header
    // extension, so "no format stated" is not free: an overlay
    // rebased from a qcow2 backing onto a raw one would go on
    // recording `qcow2`, and a reader that trusts the field refuses
    // the overlay. Passing what discovery found makes the common
    // `instar rebase overlay.qcow2 -b new.raw`, with no `-F`,
    // record the truth.
    let new_backing_format_code = match args.backing_format.as_deref() {
        None => new_chain_full
            .as_ref()
            .and_then(|c| c.images().first())
            .map(|top| top.format.read_format().to_shared_format_u32())
            .unwrap_or(0u32),
        Some("qcow2") => IMAGE_FORMAT_QCOW2,
        Some("vmdk") => IMAGE_FORMAT_VMDK4,
        Some("raw") => IMAGE_FORMAT_RAW,
        Some(other) => {
            return Err(format!(
                "rebase: backing format '{other}' is not supported (qcow2, vmdk, raw only)"
            )
            .into());
        }
    };

    let mut flags: u32 = 0;
    if args.unsafe_mode {
        flags |= REBASE_CONFIG_FLAG_UNSAFE;
    }
    if args.quiet {
        flags |= REBASE_CONFIG_FLAG_QUIET;
    }
    if is_detach {
        flags |= REBASE_CONFIG_FLAG_DETACH;
    }

    // Load core + rebase guest binaries.
    let core_path = get_binary_path("core.bin");
    let core_code = load_guest_binary(
        core_path
            .to_str()
            .ok_or("rebase: core.bin path is not valid UTF-8")?,
    )?;
    let rebase_path = get_binary_path("rebase.bin");
    let rebase_code = load_guest_binary(
        rebase_path
            .to_str()
            .ok_or("rebase: rebase.bin path is not valid UTF-8")?,
    )?;

    // Open the overlay as the output device, RW. Expose a
    // generous capacity hint so safe mode can grow the file
    // (allocate clusters past EOF) without being rejected at
    // the virtio boundary. Unsafe mode never grows.
    let capacity_hint = probed.current_file_size.saturating_mul(2).max(1 << 30);
    let output_backing = BackingStore::open_rw_existing(overlay_path, Some(capacity_hint))?;

    let result = run_rebase_guest(
        &core_code,
        &rebase_code,
        probed.format,
        new_backing_format_code,
        flags,
        sector_size,
        probed.overlay_cluster_size,
        probed.current_virtual_size,
        args.backing.as_bytes(),
        output_backing,
        capacity_hint,
        &old_chain_parents,
        new_chain_full.as_ref(),
        old_chain_input_devices,
        new_chain_input_devices,
        verbose,
    )?;

    if result.error != shared::RebaseResult::ERROR_OK {
        return Err(format!(
            "rebase: guest reported error {}: {}",
            result.error,
            map_rebase_error(result.error)
        )
        .into());
    }

    render_rebase_success(
        &args,
        result.overlay_format,
        result.mode,
        result.clusters_copied,
        result.bytes_copied,
    );
    Ok(())
}

/// Probed metadata for an image involved in a commit (overlay
/// or backing). Mirrors `ProbedRebaseTarget` but adds the
/// recorded backing-file pointer so the host can resolve an
/// implicit `-b`.
#[allow(dead_code)]
struct ProbedCommitTarget {
    format: u32,
    virtual_size: u64,
    cluster_size: u32,
    backing_file_raw: Option<String>,
}

/// Probe an image's format + key metadata + recorded backing-
/// file pointer via the sandboxed info operation. Used for
/// both the overlay and the backing during commit pre-checks.
fn probe_commit_target(
    path: &Path,
    forced_format: Option<&str>,
    label: &str,
    origin: PathOrigin,
) -> Result<ProbedCommitTarget, Box<dyn std::error::Error>> {
    let info = execute_info_operation(path, 65536, false, origin)
        .map_err(|e| -> Box<dyn std::error::Error> { format!("commit: {label}: {e}").into() })?;

    // Honour an explicit format override. Refuse anything other
    // than qcow2 / vmdk up-front so the user gets a clear error
    // before the per-format checks below.
    let detected = match forced_format {
        Some("qcow2") => "qcow2",
        Some("vmdk") => "vmdk",
        Some(other) => {
            return Err(format!(
                "commit: {label}: format '{other}' is not supported (qcow2 and vmdk only)"
            )
            .into());
        }
        None => info.format.as_str(),
    };

    let format_code = match detected {
        "qcow2" => IMAGE_FORMAT_QCOW2,
        "vmdk" => IMAGE_FORMAT_VMDK4,
        other => {
            return Err(format!(
                "commit: {label}: format '{other}' does not support commit \
                 (qcow2 and vmdk only)"
            )
            .into());
        }
    };

    Ok(ProbedCommitTarget {
        format: format_code,
        virtual_size: info.virtual_size,
        cluster_size: info.cluster_size,
        backing_file_raw: info.backing_file,
    })
}

/// Run the commit operation.
///
/// Resolves paths, probes formats, discovers the chain (on the
/// backing only) and runs the pre-checks, then hands off to
/// `run_commit_guest`, which writes `CommitConfig`, attaches
/// the devices and runs the guest.
fn run_commit(args: CommitArgs, verbose: bool) -> Result<(), Box<dyn std::error::Error>> {
    let _ = verbose;
    let overlay_path = Path::new(&args.filename);
    if !overlay_path.exists() {
        return Err(format!("commit: overlay '{}' does not exist", args.filename).into());
    }

    let overlay_probe = probe_commit_target(
        overlay_path,
        args.format.as_deref(),
        "overlay",
        PathOrigin::Argument,
    )?;

    // The backing allowlist is operator configuration, loaded the same
    // way every other chain operation loads it.
    let security_config = config::load_config().config.security;

    // The overlay's recorded backing reference is image data. It is
    // resolved only by `validate_backing_path`, which answers from
    // inside the backing allowlist alone: commit opens the backing for
    // writing, so a reference that escaped the allowlist would let an
    // overlay choose which host file gets written, and a refusal that
    // depended on whether the named file exists would tell the overlay
    // what is on the host. Relative references resolve against the
    // overlay's directory, as qemu-img resolves them. Unlike a read,
    // a reference that cannot be used as written does not fall back to
    // its file name beside the overlay: that would be whatever file
    // shares the name, and commit would write into it. The operator
    // names such a file with -b instead.
    let recorded_backing = overlay_probe
        .backing_file_raw
        .as_deref()
        .filter(|s| !s.is_empty());

    // -b BASE wins when given. It is the operator's own input rather
    // than image data, so it is resolved as written: absolute as-is,
    // relative against the overlay's directory, matching qemu-img.
    let explicit_base = args.base.as_deref().map(|base| {
        let p = Path::new(base);
        if p.is_absolute() {
            p.to_path_buf()
        } else {
            overlay_path
                .parent()
                .unwrap_or_else(|| Path::new("."))
                .join(p)
        }
    });

    // The origin travels with the path, assigned where the path is
    // made: `-b` is the operator's own spelling, and anything else is
    // the overlay's recorded reference as the allowlist walk resolved
    // it. Both opens below read it instead of deciding it again, so
    // there is no second derivation of the same fact to drift.
    let (resolved_backing_path, backing_origin) = match (&explicit_base, recorded_backing) {
        (Some(supplied), _) => {
            if !supplied.exists() {
                return Err(format!(
                    "commit: backing file '{}' does not exist",
                    supplied.display()
                )
                .into());
            }
            (supplied.clone(), PathOrigin::Argument)
        }
        (None, Some(raw)) => {
            let walked = validate_backing_write_target(overlay_path, raw, &security_config)
                .map_err(|e| -> Box<dyn std::error::Error> {
                    let hint = match &e {
                        ChainError::BackingFileNotAllowed { .. }
                        | ChainError::BackingFileNotFound(_) => {
                            "; pass -b BASE to name the file to commit into"
                        }
                        _ => "",
                    };
                    format!("commit: cannot use the overlay's backing file '{raw}': {e}{hint}")
                        .into()
                })?;
            (walked, PathOrigin::Walked)
        }
        (None, None) => {
            return Err("commit: overlay has no recorded backing file; \
                        pass -b BASE to name one"
                .into());
        }
    };

    // Backing-writability pre-check. We need O_RDWR for the
    // commit's data and metadata writes; surface a clearer
    // message than KVM-side EACCES.
    let backing_rw_file =
        backing::open_writable(&resolved_backing_path, backing_origin).map_err(|e| {
            format!(
                "commit: backing file '{}' could not be opened for writing: {e}",
                terminal_safe_path(&resolved_backing_path)
            )
        })?;

    let backing_probe =
        probe_commit_target(&resolved_backing_path, None, "backing", backing_origin)?;

    // Cross-format refusal. v1 commits must be qcow2 → qcow2
    // or vmdk → vmdk. Cross-format commits need planner
    // extensions and are tracked as Future work.
    if overlay_probe.format != backing_probe.format {
        return Err(format!(
            "commit: cross-format commit is not yet supported (overlay is {}, backing is {})",
            image_format_name(overlay_probe.format),
            image_format_name(backing_probe.format),
        )
        .into());
    }

    // Cluster-size mismatch refusal. The commit guest also
    // refuses with ERROR_UNSUPPORTED_FORMAT; the host catches
    // it earlier with a clearer message and saves a guest
    // launch.
    if overlay_probe.cluster_size != 0
        && backing_probe.cluster_size != 0
        && overlay_probe.cluster_size != backing_probe.cluster_size
    {
        return Err(format!(
            "commit: cluster-size mismatch is not yet supported (overlay {} B, backing {} B)",
            overlay_probe.cluster_size, backing_probe.cluster_size,
        )
        .into());
    }

    // Backing must be at least as large as the overlay or the
    // last cluster has nowhere to land.
    if backing_probe.virtual_size < overlay_probe.virtual_size {
        return Err(format!(
            "commit: overlay virtual size ({} B) exceeds backing virtual size ({} B)",
            overlay_probe.virtual_size, backing_probe.virtual_size,
        )
        .into());
    }

    // If -b was supplied, verify it names the overlay's immediate
    // parent; committing through an intermediate image is not
    // supported. The supplied path is operator input and is canonicalised so
    // symlinks / `..` don't produce false negatives. The recorded parent
    // is image data. A recorded reference spelled exactly as the
    // supplied path, in either its given or its canonical form, is the
    // parent without anything being looked at; that keeps a parent in
    // a directory outside the allowlist committable when the operator
    // names it. Otherwise the reference is resolved through the
    // allowlist, as a read resolves it, file-name fallback included,
    // since the file written is the one the operator named. Only the
    // reference as recorded is ever printed -- never a host path
    // derived from it.
    if let Some(supplied) = &explicit_base {
        let canonical_supplied = supplied.canonicalize().unwrap_or_else(|_| supplied.clone());
        match recorded_backing {
            Some(raw)
                if reference_spells_path(overlay_path, raw, supplied)
                    || reference_spells_path(overlay_path, raw, &canonical_supplied) => {}
            Some(raw) => {
                let recorded = validate_backing_path(overlay_path, raw, &security_config).map_err(
                    |e| -> Box<dyn std::error::Error> {
                        format!(
                            "commit: the overlay's recorded parent '{raw}' could not be \
                             resolved: {e}"
                        )
                        .into()
                    },
                )?;
                if canonical_supplied != recorded {
                    return Err(format!(
                        "commit: commit through an intermediate layer is not yet \
                         supported (the overlay's immediate parent is '{raw}')",
                    )
                    .into());
                }
            }
            None => {
                // The overlay has no recorded parent, so any
                // explicit -b is necessarily a non-parent.
                return Err(format!(
                    "commit: overlay has no recorded backing file; '-b {}' would be \
                     a new backing reference, which commit does not support \
                     (use `instar rebase` to set a backing)",
                    resolved_backing_path.display(),
                )
                .into());
            }
        }
    }

    // Discover the backing's own ancestor chain. The backing
    // itself is the output device, not part of the input
    // chain — strip it from the front of the returned chain.
    // The v1 guest ignores these slots; populating them gives
    // the future "skip when chain already provides this data"
    // mode something to consume.
    let sector_size = 512u32;
    // `commit`'s guest reads the overlay and the backing and ignores
    // the ancestor slots the host populates here, so a differencing
    // parent is nothing it would ever open. Resolving one could only
    // turn a command that works today into a path error whenever the
    // parent is absent. For the same reason an ancestor's external data
    // file is not refused: `ComposeTopOnly` says nothing reads through
    // these slots.
    let backing_chain_full = discover_backing_chain(
        &resolved_backing_path,
        backing_origin,
        sector_size,
        &security_config,
        ChainUse::ComposeTopOnly,
        DifferencingComposition::Unsupported,
    )
    .map_err(|e| -> Box<dyn std::error::Error> { format!("commit: {e}").into() })?;
    let backing_chain_images = backing_chain_full.images();
    let backing_parents = if backing_chain_images.is_empty() {
        BackingChain::new(PathOrigin::Walked)
    } else {
        let mut parents = BackingChain::new(PathOrigin::Walked);
        for img in &backing_chain_images[1..] {
            parents.push(img.clone());
        }
        parents
    };

    // Combined device count check. The overlay occupies input
    // slot 0; backing's parents fill input slots 1..N. The
    // backing-as-output isn't counted in MAX_CHAIN_DEVICES
    // (it's the output, not an input).
    let total_input_devices = 1 + backing_parents.total_devices();
    if total_input_devices > shared::MAX_CHAIN_DEVICES {
        return Err(format!(
            "commit: combined chain length (overlay + {} backing parents) exceeds the \
             {}-device limit",
            backing_parents.total_devices(),
            shared::MAX_CHAIN_DEVICES,
        )
        .into());
    }

    // Load core + commit guest binaries.
    let core_path = get_binary_path("core.bin");
    let core_code = load_guest_binary(
        core_path
            .to_str()
            .ok_or("commit: core.bin path is not valid UTF-8")?,
    )?;
    let commit_path = get_binary_path("commit.bin");
    let commit_code = load_guest_binary(
        commit_path
            .to_str()
            .ok_or("commit: commit.bin path is not valid UTF-8")?,
    )?;

    // Open the backing as the output device, RW. The commit
    // grows the backing past its current file size when the
    // overlay's allocator path appends new clusters (qcow2) or
    // grains (vmdk) at EOF — expose a generous capacity hint
    // so the virtio boundary doesn't reject those writes.
    //
    // Both come from the descriptor the writability check opened, so the
    // file written is the file proved and no symlink planted since the walk
    // is followed.
    let backing_file_size = backing_rw_file.metadata().map(|m| m.len()).unwrap_or(0);
    let output_capacity_hint = backing_file_size.saturating_mul(2).max(1 << 30);
    let output_backing = BackingStore::open_rw_file(
        backing_rw_file,
        &resolved_backing_path,
        Some(output_capacity_hint),
    )?;

    let mut flags: u32 = 0;
    if args.quiet {
        flags |= COMMIT_CONFIG_FLAG_QUIET;
    }

    let backing_path_string = resolved_backing_path.to_string_lossy().into_owned();
    let overlay_format = overlay_probe.format;
    let backing_format = backing_probe.format;
    let overlay_cluster_size = overlay_probe.cluster_size;
    let backing_cluster_size = backing_probe.cluster_size;
    let overlay_virtual_size = overlay_probe.virtual_size;
    let backing_virtual_size = backing_probe.virtual_size;

    let result = run_commit_guest(
        &core_code,
        &commit_code,
        overlay_format,
        backing_format,
        flags,
        sector_size,
        overlay_cluster_size,
        backing_cluster_size,
        overlay_virtual_size,
        backing_virtual_size,
        overlay_path,
        output_backing,
        output_capacity_hint,
        &backing_parents,
        verbose,
    )?;

    if result.error != shared::CommitResult::ERROR_OK {
        return Err(format!(
            "commit: guest reported error {}: {}",
            result.error,
            map_commit_error(result.error)
        )
        .into());
    }

    render_commit_success(
        &args,
        &backing_path_string,
        result.overlay_format,
        result.backing_format,
        result.clusters_committed,
        result.bytes_committed,
        result.overlay_clusters_cleared,
    );
    Ok(())
}

/// Run the resize operation.
fn run_resize(args: ResizeArgs, verbose: bool) -> Result<(), Box<dyn std::error::Error>> {
    // Reject the unsupported surface up-front before any I/O.
    if args.object.is_some() {
        return Err("--object is not yet supported by instar resize".into());
    }
    if args.image_opts {
        return Err("--image-opts is not yet supported by instar resize".into());
    }

    let parsed_size = parse_resize_size(&args.size)?;
    let probed = probe_resize_target(Path::new(&args.filename), args.format.as_deref())?;
    let new_virtual_size = match parsed_size {
        ParsedResizeSize::Absolute(v) => v,
        ParsedResizeSize::Add(d) => probed
            .current_virtual_size
            .checked_add(d)
            .ok_or("resize: new virtual size overflows u64")?,
        ParsedResizeSize::Subtract(d) => probed
            .current_virtual_size
            .checked_sub(d)
            .ok_or("resize: new virtual size underflows below zero")?,
    };

    // Every target size above the limit is refused, a no-op or shrink of
    // a VHDX already above it as well as a grow. Such an image is still
    // read, as qemu opens one, but the guest could not resize it in any
    // direction: it stages at most a 2 MiB BAT region, and above 64 TiB
    // even 256 MiB blocks need 3 MiB. This names the reason it cannot.
    if probed.format == IMAGE_FORMAT_VHDX {
        check_vhdx_virtual_size("resize", new_virtual_size)?;
    }

    // A size that is not a whole sector is refused before anything is
    // written, as qemu-img's qcow2 truncate refuses it ("The new size
    // must be a multiple of 512"). Raw is the exception, with a
    // granularity of one byte: it has no metadata to keep aligned and
    // qemu-img writes whatever length is asked for. The three formats
    // qemu-img cannot resize at all count sectors as well -- a VHDX's
    // VirtualDiskSize is a multiple of its logical sector size, a VHD's
    // footer records a sector count, and a VMDK descriptor's capacity
    // is in 512-byte sectors -- so each is held to its own granularity
    // rather than silently truncated into it.
    if !new_virtual_size.is_multiple_of(probed.size_granularity) {
        return Err(format!(
            "resize: the new size must be a multiple of {}",
            probed.size_granularity
        )
        .into());
    }

    if probed.format == IMAGE_FORMAT_RAW {
        run_resize_raw(&args, &probed, new_virtual_size)
    } else {
        run_resize_nonraw(&args, &probed, new_virtual_size, verbose)
    }
}

/// Snapshot of what the host probed from the target file before
/// launching the guest.
struct ProbedResizeTarget {
    /// Numeric `IMAGE_FORMAT_*` constant.
    format: u32,
    /// Virtual disk size in bytes (= file length for raw; from
    /// the format header otherwise).
    current_virtual_size: u64,
    /// File size in bytes (pre-resize EOF).
    current_file_size: u64,
    /// QCOW2 only: extended_l2 bit from the header.  False for
    /// other formats.
    qcow2_extended_l2: bool,
    /// The multiple, in bytes, a new virtual size has to be: 512 for
    /// the formats whose metadata counts sectors, a VHDX's own logical
    /// sector size, and 1 for raw, which takes any byte count.
    size_granularity: u64,
}

/// Refusal for a VMDK descriptor, whichever subformat it names. The text
/// does not name the subformat: the probe holds only the detected format,
/// and reading the descriptor's createType would mean parsing descriptor
/// text before the guest launches.
const VMDK_DESCRIPTOR_RESIZE_REFUSAL: &str =
    "resize: instar cannot resize a VMDK descriptor in place, \
and qemu-img cannot resize any VMDK subformat either. \
Use 'instar convert' to write the image to a format that can be resized, \
or 'instar create' an image of the size you want";

/// Probe the resize target's format and current virtual size.
/// Honours `-f FMT` if given; otherwise auto-detects via
/// `shared::format_detection::detect_format_from_header`.
fn probe_resize_target(
    path: &Path,
    forced_format: Option<&str>,
) -> Result<ProbedResizeTarget, Box<dyn std::error::Error>> {
    use std::io::{Read, Seek, SeekFrom};
    let mut file = backing::open_image_file(Path::new(path), PathOrigin::Argument)?;
    let current_file_size = file.metadata()?.len();

    // Read the first 4 KiB; covers every format's sector-0
    // header.  VHDX uses a bigger first-region magic but the
    // 8-byte file identifier still lives at offset 0.
    let mut buf = vec![0u8; 4096];
    let read = file.read(&mut buf)?;
    buf.truncate(read);

    let detected = match forced_format {
        Some("raw") => shared::ImageFormat::Raw,
        Some("qcow2") => shared::ImageFormat::Qcow2,
        Some("vmdk") => shared::ImageFormat::Vmdk4,
        Some("vpc") | Some("vhd") => shared::ImageFormat::Vhd,
        Some("vhdx") => shared::ImageFormat::Vhdx,
        Some(other) => return Err(format!("resize: unknown -f format '{other}'").into()),
        None => {
            let by_header =
                shared::format_detection::detect_format_from_header(&buf, buf.len(), false);
            // A fixed VHD has raw data at the head and its footer only at
            // the tail (last 512 bytes), so header detection returns Raw.
            // Probe the tail for a VHD footer before falling through to
            // raw, matching info/check and the resize guest — otherwise a
            // fixed VHD is routed to the raw resize path and loses its
            // footer.
            if by_header == shared::ImageFormat::Raw && current_file_size >= 512 {
                let mut tail = [0u8; 512];
                if file.seek(SeekFrom::Start(current_file_size - 512)).is_ok()
                    && file.read_exact(&mut tail).is_ok()
                    && shared::format_detection::detect_vhd_footer(&tail)
                        == shared::ImageFormat::Vhd
                {
                    shared::ImageFormat::Vhd
                } else if chain::holds_dmg_trailer(&mut file, current_file_size)? {
                    // A DMG's identity is a trailer too, and resizing the
                    // container is destruction rather than a resize: the
                    // koly must be the file's final 512 bytes, so a grow
                    // appends zeros behind it and a shrink cuts it off.
                    // Dmg reaches the unsupported-format arm below; what
                    // the resize did before this probe existed is in
                    // docs/quirks/detection.md.
                    //
                    // Asked of the descriptor the header came from, and
                    // the error propagated rather than read as "not a
                    // DMG": a tail instar cannot read is not a tail it
                    // may assume holds nothing, because that assumption
                    // routes the image to the raw arm -- the container
                    // rewrite this probe exists to prevent.
                    shared::ImageFormat::Dmg
                } else {
                    by_header
                }
            } else {
                by_header
            }
        }
    };

    let (format_code, current_virtual_size, qcow2_extended_l2, size_granularity) = match detected {
        // Raw takes any length: there is no metadata to keep aligned,
        // and qemu-img truncates the file to exactly what was asked for.
        shared::ImageFormat::Raw => (IMAGE_FORMAT_RAW, current_file_size, false, 1),
        shared::ImageFormat::Qcow2 => {
            let header = qcow2::QcowHeader::parse(&buf).ok_or("resize: invalid qcow2 header")?;
            // A backed overlay is resized like any other qcow2. The
            // guard that used to stand here refused one outright,
            // because the guest passed `backing_file: None` to a
            // planner that rebuilds the whole header cluster, so a
            // resize would have rewritten the header with
            // `backing_file_offset = 0` and orphaned the parent --
            // every unallocated cluster then reading as zeros rather
            // than through the backing. The guest now carries the
            // reference it found in the image, so there is nothing
            // left to refuse (issue #1009).
            (
                IMAGE_FORMAT_QCOW2,
                header.virtual_size,
                header.extended_l2,
                512,
            )
        }
        shared::ImageFormat::Vmdk4 | shared::ImageFormat::Vmdk3 => {
            let header = vmdk::Vmdk4Header::parse(&buf).ok_or("resize: invalid vmdk header")?;
            (IMAGE_FORMAT_VMDK4, header.virtual_size, false, 512)
        }
        shared::ImageFormat::Vhd => {
            // VHD footer lives at file end (last 512 bytes).
            if current_file_size < 512 {
                return Err("resize: file too small to contain a vhd footer".into());
            }
            file.seek(SeekFrom::Start(current_file_size - 512))?;
            let mut footer = [0u8; 512];
            file.read_exact(&mut footer)?;
            let parsed = vhd::VhdFooter::parse(&footer).ok_or("resize: invalid vhd footer")?;
            (IMAGE_FORMAT_VHD, parsed.current_size, false, 512)
        }
        shared::ImageFormat::Vhdx => {
            // VHDX VirtualDiskSize lives in the metadata region;
            // walk header → region table → metadata to find it. The
            // same walk reads the logical sector size, which is the
            // multiple VirtualDiskSize has to be; the metadata parser
            // accepts only 512 or 4096 for it.
            let (vds, logical_sector_size) = probe_vhdx_virtual_size(&mut file, current_file_size)?;
            (
                IMAGE_FORMAT_VHDX,
                vds,
                false,
                u64::from(logical_sector_size),
            )
        }
        shared::ImageFormat::VmdkDescriptor => return Err(VMDK_DESCRIPTOR_RESIZE_REFUSAL.into()),
        other => {
            return Err(format!(
                "resize: format {:?} is not supported for in-place resize",
                other
            )
            .into())
        }
    };
    Ok(ProbedResizeTarget {
        format: format_code,
        current_virtual_size,
        current_file_size,
        qcow2_extended_l2,
        size_granularity,
    })
}

/// Read the VHDX `VirtualDiskSize` and `LogicalSectorSize` metadata
/// fields by walking the active header → region table → metadata
/// layout.  This is the host-side mirror of what the guest does during
/// the vhdx pre-pass — the host needs the size and the multiple it has
/// to be, so we read the minimum necessary regions.
fn probe_vhdx_virtual_size(
    file: &mut std::fs::File,
    current_file_size: u64,
) -> Result<(u64, u32), Box<dyn std::error::Error>> {
    use std::io::{Read, Seek, SeekFrom};
    if current_file_size < 0x40000 + 64 * 1024 {
        return Err("resize: file too small for vhdx layout".into());
    }
    // Read both headers (4 KiB each), pick the higher-seq one.
    let mut header1 = [0u8; 4096];
    file.seek(SeekFrom::Start(0x10000))?;
    file.read_exact(&mut header1)?;
    let mut header2 = [0u8; 4096];
    file.seek(SeekFrom::Start(0x20000))?;
    file.read_exact(&mut header2)?;
    let h1 = vhdx::VhdxHeader::parse(&header1);
    let h2 = vhdx::VhdxHeader::parse(&header2);
    let _active_seq = match (h1, h2) {
        (Some(a), Some(b)) => a.sequence_number.max(b.sequence_number),
        (Some(a), None) => a.sequence_number,
        (None, Some(b)) => b.sequence_number,
        (None, None) => return Err("resize: vhdx headers both invalid".into()),
    };
    // Read region table copy 1 (64 KiB at 0x30000).
    let mut rt = vec![0u8; 64 * 1024];
    file.seek(SeekFrom::Start(0x30000))?;
    file.read_exact(&mut rt)?;
    let (entries, _count) =
        vhdx::parse_region_table(&rt).ok_or("resize: vhdx region table invalid")?;
    // parse_region_table returns the BAT entry first and the
    // metadata entry second, whatever order the table lists them in.
    let metadata = &entries[1];
    // `metadata.length` is an attacker-controlled u32 from the region
    // table; a crafted VHDX could set it near u32::MAX and force a ~4 GiB
    // host allocation here (issue #446). The items we need sit near the
    // front of the region, and legitimate metadata regions are 1 MiB
    // (what instar, qemu and Hyper-V write), so bound the read to a
    // sane maximum and validate it lies within the file before
    // allocating. An item past the bytes read is refused by the parser.
    const MAX_VHDX_METADATA_PROBE: u64 = 1 << 20; // 1 MiB
    let read_len = (metadata.length as u64).min(MAX_VHDX_METADATA_PROBE);
    let region_end = metadata
        .file_offset
        .checked_add(read_len)
        .ok_or("resize: vhdx metadata region overflows u64")?;
    if region_end > current_file_size {
        return Err("resize: vhdx metadata region out of bounds".into());
    }
    let mut meta = vec![0u8; read_len as usize];
    file.seek(SeekFrom::Start(metadata.file_offset))?;
    file.read_exact(&mut meta)?;
    let items = vhdx::parse_metadata_region(&meta).ok_or("resize: vhdx metadata invalid")?;
    Ok((items.virtual_disk_size, items.logical_sector_size))
}

/// Host-side raw resize: `set_len` to the new size, optional
/// `falloc`/`full` post-pass over the newly-added region, and
/// `sync_all`.
///
/// `metadata` is rejected for raw — there is no metadata to
/// preallocate.  `falloc`/`full` combined with shrink is rejected
/// as nonsensical (you can't preallocate space you're discarding).
fn run_resize_raw(
    args: &ResizeArgs,
    probed: &ProbedResizeTarget,
    new_virtual_size: u64,
) -> Result<(), Box<dyn std::error::Error>> {
    let mode = args.preallocation.as_str();
    if mode == "metadata" {
        return Err("resize: --preallocation=metadata is not supported for raw".into());
    }
    if matches!(mode, "falloc" | "full") && new_virtual_size < probed.current_virtual_size {
        return Err(format!("resize: --preallocation={mode} is meaningless when shrinking").into());
    }
    if new_virtual_size < probed.current_virtual_size && !args.shrink {
        return Err(format!(
            "resize: shrinking from {} to {} bytes requires --shrink",
            probed.current_virtual_size, new_virtual_size
        )
        .into());
    }
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&args.filename)?;
    image_lock::lock_for_write(&file, Path::new(&args.filename))?;
    file.set_len(new_virtual_size)?;
    if new_virtual_size > probed.current_virtual_size {
        let added = new_virtual_size - probed.current_virtual_size;
        apply_preallocation(&file, "resize", mode, probed.current_virtual_size, added)?;
    }
    file.sync_all()?;

    let action = action_str(probed.current_virtual_size, new_virtual_size);
    render_resize_success(
        args,
        probed.format,
        probed.current_virtual_size,
        new_virtual_size,
        new_virtual_size,
        action,
    );
    Ok(())
}

fn action_str(old: u64, new: u64) -> &'static str {
    if new > old {
        "grow"
    } else if new < old {
        "shrink"
    } else {
        "noop"
    }
}

/// Render a success line.  Human form matches qemu's
/// `"Image resized."` byte-for-byte; JSON form emits a
/// structured envelope.
fn render_resize_success(
    args: &ResizeArgs,
    format: u32,
    old_size: u64,
    new_virtual_size: u64,
    new_file_size: u64,
    action: &'static str,
) {
    if args.quiet {
        return;
    }
    if args.output == "json" {
        println!(
            "{{\n  \"filename\": \"{}\",\n  \"format\": \"{}\",\n  \
             \"action\": \"{}\",\n  \"old_virtual_size\": {},\n  \
             \"new_virtual_size\": {},\n  \"new_file_size\": {}\n}}",
            json_escape(&args.filename),
            image_format_name(format),
            action,
            old_size,
            new_virtual_size,
            new_file_size,
        );
    } else {
        println!("Image resized.");
    }
}

/// Map a `ResizeResult::ERROR_*` code to a user-facing string.
fn map_resize_error(code: u32) -> String {
    match code {
        RESIZE_RESULT_ERROR_OK => "ok".into(),
        RESIZE_RESULT_ERROR_INVALID_OPTION => "invalid resize option".into(),
        RESIZE_RESULT_ERROR_INVALID_NEW_SIZE => "invalid new size".into(),
        RESIZE_RESULT_ERROR_SHRINK_WITHOUT_FLAG => {
            "shrinking requires --shrink (would discard data above the new size)".into()
        }
        RESIZE_RESULT_ERROR_SHRINK_BELOW_ALLOCATED => {
            "shrink rejected: allocated data lives above the new size".into()
        }
        RESIZE_RESULT_ERROR_UNSUPPORTED_FORMAT => "format does not support resize".into(),
        RESIZE_RESULT_ERROR_UNSUPPORTED_SUBFORMAT => "subformat does not support resize".into(),
        RESIZE_RESULT_ERROR_UNSUPPORTED_SHRINK => "shrink not yet supported for this format".into(),
        RESIZE_RESULT_ERROR_PREALLOCATION_UNSUPPORTED => {
            "preallocation mode not supported by this format".into()
        }
        RESIZE_RESULT_ERROR_SCRATCH_TOO_SMALL => {
            "image too large for the resize scratch buffer".into()
        }
        RESIZE_RESULT_ERROR_READ_FAILED => "I/O error reading the image".into(),
        RESIZE_RESULT_ERROR_WRITE_FAILED => "I/O error writing the image".into(),
        RESIZE_RESULT_ERROR_PARSE_FAILED => "the image header could not be parsed".into(),
        RESIZE_RESULT_ERROR_HEADER_MISMATCH => {
            "the image's metadata is internally inconsistent or \
             changed between the host's pre-probe and the guest's \
             read (concurrent modification, a pathological image, \
             or a planner accounting bug); retry the operation, or \
             run `instar check` if the image may be corrupt"
                .into()
        }
        RESIZE_RESULT_ERROR_BACKING_METADATA_TOO_LARGE => {
            "the image's backing reference does not fit the header cluster \
             a resize rebuilds (its path plus the header extensions exceed \
             one cluster); convert it to a larger cluster size, or shorten \
             the backing path with `instar rebase -u -b`"
                .into()
        }
        RESIZE_RESULT_ERROR_BITMAPS_UNSUPPORTED => {
            "refusing to resize an image with persistent dirty \
             bitmaps (would discard them); remove the bitmaps first \
             with `instar bitmap --remove` or qemu-img"
                .into()
        }
        RESIZE_RESULT_ERROR_FIXED_VHDX => "refusing to resize a fixed VHDX: a fixed image keeps \
             every block allocated, and growing one would add blocks \
             that are not; convert it to a dynamic VHDX to resize it"
            .into(),
        RESIZE_RESULT_ERROR_SHRINK_DISCARDS_SNAPSHOT_DATA => {
            "refusing to shrink past allocated data in an image with \
             internal snapshots: the snapshots share those clusters and \
             would lose them; delete the snapshots first, or shrink no \
             further than the allocated data"
                .into()
        }
        RESIZE_RESULT_ERROR_SHRINK_DISCARDS_COMPRESSED => {
            "refusing to shrink past compressed clusters, which resize \
             cannot free; convert the image without compression first"
                .into()
        }
        RESIZE_RESULT_ERROR_ENCRYPTED_UNSUPPORTED => {
            "refusing to resize a qcow2 encrypted other than with LUKS \
             (legacy AES, or an undefined crypt_method): resize can only \
             keep LUKS encryption, and the image would be left unreadable"
                .into()
        }
        _ => format!("unknown resize error code {code}"),
    }
}

/// Render a success line for `instar rebase`. Human form
/// matches qemu's `"Image rebased."` byte-for-byte (or
/// `"Image detached."` for a detach); JSON form emits a
/// structured envelope.
fn render_rebase_success(
    args: &RebaseArgs,
    overlay_format: u32,
    mode: u32,
    clusters_copied: u64,
    bytes_copied: u64,
) {
    if args.quiet {
        return;
    }
    let mode_str = if mode == shared::RebaseResult::MODE_SAFE {
        "safe"
    } else {
        "unsafe"
    };
    let is_detach = args.backing.is_empty();
    if args.output == "json" {
        if is_detach {
            println!(
                "{{\n  \"overlay\": \"{}\",\n  \"overlay_format\": \"{}\",\n  \
                 \"mode\": \"{}\",\n  \"clusters_copied\": {},\n  \
                 \"bytes_copied\": {},\n  \"detached\": true\n}}",
                json_escape(&args.filename),
                image_format_name(overlay_format),
                mode_str,
                clusters_copied,
                bytes_copied,
            );
        } else {
            println!(
                "{{\n  \"overlay\": \"{}\",\n  \"overlay_format\": \"{}\",\n  \
                 \"mode\": \"{}\",\n  \"clusters_copied\": {},\n  \
                 \"bytes_copied\": {},\n  \"new_backing\": \"{}\"\n}}",
                json_escape(&args.filename),
                image_format_name(overlay_format),
                mode_str,
                clusters_copied,
                bytes_copied,
                json_escape(&args.backing),
            );
        }
    } else if is_detach {
        println!("Image detached.");
    } else {
        println!("Image rebased.");
    }
}

/// Map a `RebaseResult::ERROR_*` code to a user-facing
/// string. Exhaustive on the constants from
/// `src/shared/src/lib.rs` (0..=18); the trailing catch-all
/// covers future code additions only.
fn map_rebase_error(code: u32) -> String {
    match code {
        c if c == shared::RebaseResult::ERROR_OK => "ok".into(),
        c if c == shared::RebaseResult::ERROR_UNSUPPORTED_FORMAT => {
            "format does not support rebase in this mode (qcow2 and vmdk only; \
             safe mode for qcow2 only; vmdk safe mode not yet supported -- try -u)"
                .into()
        }
        c if c == shared::RebaseResult::ERROR_NEW_BACKING_INCOMPATIBLE => {
            "new backing is incompatible with the overlay (virtual size too small \
             or format unsupported)"
                .into()
        }
        c if c == shared::RebaseResult::ERROR_EXTERNAL_DATA_FILE => {
            "qcow2 overlays with the external-data-file feature cannot be rebased".into()
        }
        c if c == shared::RebaseResult::ERROR_LUKS_UNSUPPORTED => {
            "LUKS-encrypted overlays and backings are not yet supported for rebase".into()
        }
        c if c == shared::RebaseResult::ERROR_CHAIN_DEPTH => {
            "the combined old and new backing chains exceed the maximum depth".into()
        }
        c if c == shared::RebaseResult::ERROR_HEADER_MISMATCH => {
            "the overlay's header changed during rebase, or a guest write failed; \
             retry, or run `instar check` if the image may be corrupt"
                .into()
        }
        c if c == shared::RebaseResult::ERROR_OVERLAY_CORRUPT => {
            "the overlay is marked dirty or corrupt; run `instar check` first".into()
        }
        c if c == shared::RebaseResult::ERROR_BACKING_PATH_TOO_LONG => {
            "the new backing path is longer than the overlay's existing slot, and \
             long-path relocation is not yet supported in this release"
                .into()
        }
        c if c == shared::RebaseResult::ERROR_SCRATCH_TOO_SMALL => {
            "the overlay is too large for the rebase scratch buffer".into()
        }
        c if c == shared::RebaseResult::ERROR_REFCOUNT_EXHAUSTED => {
            "the overlay's refcount blocks are full; v1 doesn't append new ones. \
             Fall back to -u or use `qemu-img rebase`"
                .into()
        }
        c if c == shared::RebaseResult::ERROR_DESCRIPTOR_TOO_LARGE => {
            "the vmdk descriptor slot is too small for the new backing reference".into()
        }
        c if c == shared::RebaseResult::ERROR_PARSE_FAILED => {
            "the overlay's header could not be parsed".into()
        }
        c if c == shared::RebaseResult::ERROR_INTERNAL_OVERFLOW => {
            "internal size or offset computation overflowed (host or guest bug)".into()
        }
        c if c == shared::RebaseResult::ERROR_OVERLAY_HAS_SNAPSHOTS => {
            "the overlay has internal snapshots; a safe-mode rebase would \
             corrupt them. Use -u for a metadata-only rebase or fall back \
             to `qemu-img rebase`"
                .into()
        }
        c if c == shared::RebaseResult::ERROR_OVERLAY_UNSUPPORTED => {
            "the overlay uses features instar rebase does not support \
             (extended L2 entries, or unknown/compression feature bits). \
             Use -u for a metadata-only rebase or fall back to \
             `qemu-img rebase`"
                .into()
        }
        c if c == shared::RebaseResult::ERROR_BACKING_FORMAT_SLOT => {
            "the overlay's recorded backing format cannot be updated in place: \
             the new format's name needs a header extension of a different \
             width (`parallels` is wider than every other name), and this \
             rebase does not move the extensions behind it. -u does not \
             avoid this, because it rewrites the record too; fall back to \
             `qemu-img rebase`"
                .into()
        }
        c if c == shared::RebaseResult::ERROR_CHAIN_UNREADABLE => {
            "a backing chain member is a format this build cannot read \
             (rebase reads qcow2, raw, VHD and VHDX chain members); the \
             overlay itself is fine. Use -u for a metadata-only rebase, or \
             fall back to `qemu-img rebase`"
                .into()
        }
        c if c == shared::RebaseResult::ERROR_OVERLAY_INCONSISTENT => {
            "the overlay's metadata is inconsistent (refcounts, table \
             flags or layout); refusing to write into it. Run `qemu-img \
             check` on the overlay, or fall back to `qemu-img rebase`"
                .into()
        }
        _ => format!("unknown rebase error code {code}"),
    }
}

/// Render a success line for `instar commit`. Human form
/// matches qemu's `"Image committed."` byte-for-byte; JSON
/// form emits a structured envelope. `--quiet` suppresses
/// the success line; errors still go to stderr.
fn render_commit_success(
    args: &CommitArgs,
    backing_path: &str,
    overlay_format: u32,
    backing_format: u32,
    clusters_committed: u64,
    bytes_committed: u64,
    overlay_clusters_cleared: u64,
) {
    if args.quiet {
        return;
    }
    if args.output == "json" {
        println!(
            "{{\n  \"overlay\": \"{}\",\n  \"overlay_format\": \"{}\",\n  \
             \"backing\": \"{}\",\n  \"backing_format\": \"{}\",\n  \
             \"clusters_committed\": {},\n  \"bytes_committed\": {},\n  \
             \"overlay_clusters_cleared\": {}\n}}",
            json_escape(&args.filename),
            image_format_name(overlay_format),
            json_escape(backing_path),
            image_format_name(backing_format),
            clusters_committed,
            bytes_committed,
            overlay_clusters_cleared,
        );
    } else {
        println!("Image committed.");
    }
}

/// Map a `CommitResult::ERROR_*` code to a user-facing string.
/// Exhaustive on the 19 constants from
/// `src/shared/src/lib.rs` (0..=18); the trailing catch-all
/// covers future code additions only.
fn map_commit_error(code: u32) -> String {
    match code {
        c if c == shared::CommitResult::ERROR_OK => "ok".into(),
        c if c == shared::CommitResult::ERROR_UNSUPPORTED_FORMAT => {
            "format does not support commit (qcow2 and vmdk only; commit between \
             mismatched formats or cluster sizes is not yet supported)"
                .into()
        }
        c if c == shared::CommitResult::ERROR_NO_BACKING => {
            "the overlay has no recorded backing file; pass -b to name one".into()
        }
        c if c == shared::CommitResult::ERROR_EXTERNAL_DATA_FILE => {
            "qcow2 overlays with the external-data-file feature cannot be committed".into()
        }
        c if c == shared::CommitResult::ERROR_BACKING_EXTERNAL_DATA_FILE => {
            "the backing file uses the qcow2 external-data-file feature; instar \
             cannot commit into it. Fall back to `qemu-img commit`"
                .into()
        }
        c if c == shared::CommitResult::ERROR_LUKS_UNSUPPORTED => {
            "LUKS-encrypted overlays and backings are not yet supported for commit".into()
        }
        c if c == shared::CommitResult::ERROR_BACKING_TOO_SMALL => {
            "the backing file is smaller than the overlay; cannot commit".into()
        }
        c if c == shared::CommitResult::ERROR_OVERLAY_LARGER_THAN_BACKING => {
            "the overlay's virtual size exceeds the backing's virtual size".into()
        }
        c if c == shared::CommitResult::ERROR_HEADER_MISMATCH => {
            "the overlay or backing header changed during commit, or a guest write \
             failed; retry, or run `instar check` if the image may be corrupt"
                .into()
        }
        c if c == shared::CommitResult::ERROR_OVERLAY_CORRUPT => {
            "the overlay is marked dirty or corrupt; run `instar check` first".into()
        }
        c if c == shared::CommitResult::ERROR_BACKING_CORRUPT => {
            "the backing is marked dirty or corrupt; run `instar check` first".into()
        }
        c if c == shared::CommitResult::ERROR_SCRATCH_TOO_SMALL => {
            "the overlay or backing is too large for the commit scratch buffer".into()
        }
        c if c == shared::CommitResult::ERROR_REFCOUNT_EXHAUSTED => {
            "the backing's refcount blocks are full; v1 doesn't append new ones. \
             Fall back to `qemu-img commit`"
                .into()
        }
        c if c == shared::CommitResult::ERROR_PARSE_FAILED => {
            "the overlay or backing header could not be parsed".into()
        }
        c if c == shared::CommitResult::ERROR_INTERNAL_OVERFLOW => {
            "internal size or offset computation overflowed (host or guest bug)".into()
        }
        c if c == shared::CommitResult::ERROR_BACKING_HAS_SNAPSHOTS => {
            "the backing file has internal snapshots; committing would corrupt \
             them. Fall back to `qemu-img commit`"
                .into()
        }
        c if c == shared::CommitResult::ERROR_OVERLAY_HAS_SNAPSHOTS => {
            "the overlay has internal snapshots; the post-commit clear pass \
             would corrupt them. Fall back to `qemu-img commit`"
                .into()
        }
        c if c == shared::CommitResult::ERROR_BACKING_UNSUPPORTED => {
            "the backing file uses features instar commit does not support \
             (unknown or compression feature bits). Fall back to \
             `qemu-img commit`"
                .into()
        }
        c if c == shared::CommitResult::ERROR_BACKING_INCONSISTENT => {
            "the backing file's metadata is inconsistent (refcounts, table \
             flags or layout); refusing to write into it. Run `qemu-img \
             check` on the backing, or fall back to `qemu-img commit`"
                .into()
        }
        _ => format!("unknown commit error code {code}"),
    }
}

/// Host-side mirror of `ResizeResult` populated by the guest
/// dispatch.
struct ResizeRunResult {
    resolved_new_virtual_size: u64,
    file_size_before: u64,
    file_size_after: u64,
    action: u32,
    error: u32,
}

/// Run the resize guest for any non-raw format.  Opens the
/// output file `O_RDWR` (no truncate), launches the guest,
/// receives the `ResizeResultMessage`, then post-passes
/// `set_len(file_size_after)` to commit the planner's reported
/// EOF.
fn run_resize_nonraw(
    args: &ResizeArgs,
    probed: &ProbedResizeTarget,
    new_virtual_size: u64,
    verbose: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let mode = args.preallocation.as_str();
    if matches!(mode, "falloc" | "full") && new_virtual_size < probed.current_virtual_size {
        return Err(format!("resize: --preallocation={mode} is meaningless when shrinking").into());
    }
    let core_path = get_binary_path("core.bin");
    let core_code = load_guest_binary(
        core_path
            .to_str()
            .ok_or("resize: core.bin path is not valid UTF-8")?,
    )?;
    let resize_path = get_binary_path("resize.bin");
    let resize_code = load_guest_binary(
        resize_path
            .to_str()
            .ok_or("resize: resize.bin path is not valid UTF-8")?,
    )?;

    // Expose a generous capacity hint to virtio so the guest
    // can append BAT / L1 / refcount regions past the
    // pre-resize EOF.  The planner upper-bound is governed by
    // the worst-case extension; double the larger of the two
    // sizes is comfortably above it.
    let capacity_hint = probed
        .current_file_size
        .max(new_virtual_size)
        .saturating_mul(2)
        .max(1 << 30);
    let output =
        backing::BackingStore::open_rw_existing(Path::new(&args.filename), Some(capacity_hint))?;

    let mut flags: u32 = 0;
    if args.shrink {
        flags |= RESIZE_CONFIG_FLAG_SHRINK;
    }
    if args.quiet {
        flags |= RESIZE_CONFIG_FLAG_QUIET;
    }
    if probed.qcow2_extended_l2 {
        flags |= RESIZE_CONFIG_FLAG_EXTENDED_L2;
    }
    flags |= match mode {
        "metadata" => RESIZE_CONFIG_PREALLOC_METADATA,
        "falloc" => RESIZE_CONFIG_PREALLOC_FALLOC,
        "full" => RESIZE_CONFIG_PREALLOC_FULL,
        _ => 0, // PREALLOC_OFF
    };

    let result = run_resize_guest(
        &core_code,
        &resize_code,
        probed.format,
        flags,
        probed.current_virtual_size,
        new_virtual_size,
        probed.current_file_size,
        output,
        capacity_hint,
        verbose,
    )?;
    if result.error != RESIZE_RESULT_ERROR_OK {
        return Err(format!(
            "resize: guest reported error {}: {}",
            result.error,
            map_resize_error(result.error)
        )
        .into());
    }

    // Defence in depth: clamp the guest-reported `file_size_after`
    // against the capacity hint we exposed via virtio. The guest is
    // on the user's side of the trust boundary, but a buggy planner
    // (or a fuzzer reaching an Ok path with corrupt outputs) could
    // return an out-of-range value; the SAFETY comment on
    // `apply_preallocation` claims its `data_len` is caller-clamped,
    // and that claim is enforced here.
    if result.file_size_after > capacity_hint {
        return Err(format!(
            "resize: guest reported file_size_after {} exceeds capacity hint \
             {} — refusing to truncate beyond the exposed device range",
            result.file_size_after, capacity_hint,
        )
        .into());
    }

    // Post-pass set_len: commit the planner's reported EOF.
    // Open read+write (not write-only) so apply_preallocation can
    // call posix_fallocate / fallocate(FALLOC_FL_ZERO_RANGE) on
    // the fd; those syscalls require the fd to be writable but
    // some kernels are picky about O_WRONLY for fallocate.
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&args.filename)?;
    // Post-pass the newly-appended file region only.
    // This is a deliberate divergence from qemu, which
    // preallocates the entire data-region span for the new
    // virtual size; see docs/resize.md.  Bytes in
    // [file_size_before, file_size_after) are the physical
    // appended region the planner wrote past the pre-resize EOF.
    if matches!(mode, "falloc" | "full") && result.file_size_after > result.file_size_before {
        let added = result.file_size_after - result.file_size_before;
        apply_preallocation(&file, "resize", mode, result.file_size_before, added)?;
    }
    file.set_len(result.file_size_after)?;
    file.sync_all()?;

    let action_str = match result.action {
        RESIZE_RESULT_ACTION_GROW => "grow",
        RESIZE_RESULT_ACTION_SHRINK => "shrink",
        _ => "noop",
    };
    render_resize_success(
        args,
        probed.format,
        result.file_size_before,
        result.resolved_new_virtual_size,
        result.file_size_after,
        action_str,
    );
    Ok(())
}

/// Launch the resize guest binary, wait for the
/// `ResizeResultMessage`.  Modelled on `run_create_guest` but
/// with one output device (no input device) and the resize
/// payload variant.
#[allow(clippy::too_many_arguments)]
fn run_resize_guest(
    core_code: &[u8],
    operation_code: &[u8],
    target_format: u32,
    flags: u32,
    current_virtual_size: u64,
    new_virtual_size: u64,
    current_file_size: u64,
    output_backing: backing::BackingStore,
    output_capacity_hint: u64,
    verbose: bool,
) -> Result<ResizeRunResult, Box<dyn std::error::Error>> {
    // --- KVM / VM / guest memory setup ----------------------------------
    let kvm = Kvm::new()?;
    debug!("KVM API version: {}", kvm.get_api_version());

    let kvm_stats_checker = kvm_stats::KvmStatsChecker::new(&kvm);
    kvm_stats_checker.display_status();

    let vm = kvm.create_vm()?;
    let guest_mem = create_guest_memory(GUEST_MEM_SIZE)?;

    let region = guest_mem
        .find_region(GuestAddress(0))
        .expect("guest memory has a region at address 0");
    let host_addr = region.as_ptr() as u64;
    let mem_region = kvm_userspace_memory_region {
        slot: 0,
        guest_phys_addr: 0,
        memory_size: GUEST_MEM_SIZE,
        userspace_addr: host_addr,
        flags: 0,
    };
    // SAFETY: mem_region.userspace_addr points to a valid
    // GuestMemoryMmap allocation that outlives the VM.
    unsafe {
        vm.set_user_memory_region(mem_region)?;
    }
    setup_gdt(&guest_mem)?;
    setup_page_tables(&guest_mem, GUEST_MEM_SIZE)?;
    guest_mem.write_slice(core_code, GuestAddress(GUEST_CODE_BASE))?;
    guest_mem.write_slice(operation_code, GuestAddress(OPERATION_LOAD_ADDR))?;

    // --- Write ResizeConfig at OPERATION_CONFIG_ADDR --------------------
    // Layout (must match shared::ResizeConfig exactly):
    //    0: magic                u32  ("RESI")
    //    4: target_format        u32
    //    8: flags                u32
    //   12: sector_size          u32
    //   16: current_virtual_size u64
    //   24: new_virtual_size     u64
    //   32: qcow2_cluster_size   u32  (0 = let guest re-read header)
    //   36: qcow2_refcount_bits  u8
    //   37: vmdk_subformat       u8
    //   38: vhd_subformat        u8
    //   39: _pad                 u8
    //   40: vmdk_grain_size      u32
    //   44: block_size           u32
    //   48: current_file_size    u64
    //   56: _reserved            [u8; 56]
    let sector_size: u32 = 512;
    guest_mem.write_obj(RESIZE_CONFIG_MAGIC, GuestAddress(OPERATION_CONFIG_ADDR))?;
    guest_mem.write_obj(target_format, GuestAddress(OPERATION_CONFIG_ADDR + 4))?;
    guest_mem.write_obj(flags, GuestAddress(OPERATION_CONFIG_ADDR + 8))?;
    guest_mem.write_obj(sector_size, GuestAddress(OPERATION_CONFIG_ADDR + 12))?;
    guest_mem.write_obj(
        current_virtual_size,
        GuestAddress(OPERATION_CONFIG_ADDR + 16),
    )?;
    guest_mem.write_obj(new_virtual_size, GuestAddress(OPERATION_CONFIG_ADDR + 24))?;
    // qcow2_cluster_size / refcount_bits / vmdk_subformat / vhd_subformat /
    // _pad / vmdk_grain_size / block_size are left zero — the guest
    // re-reads the canonical values from the existing image header.
    guest_mem.write_obj(current_file_size, GuestAddress(OPERATION_CONFIG_ADDR + 48))?;
    // _reserved at offset 56 stays zero from the page-zeroed memory.

    debug!(
        "Wrote resize config at 0x{:x} (target={}, flags=0x{:x}, current_virtual_size={}, \
         new_virtual_size={}, current_file_size={})",
        OPERATION_CONFIG_ADDR,
        target_format,
        flags,
        current_virtual_size,
        new_virtual_size,
        current_file_size,
    );

    // --- Set up devices --------------------------------------------------
    // The guest core unconditionally probes input device 0
    // (see core/src/main.rs::_start), so even though resize
    // has no logical input we attach a 1-sector stub at slot 0
    // and place the real (read-write) output at slot 1.  The
    // resize guest reads via `read_output_sector` and writes
    // via `write_output_sector`, both of which dispatch to
    // slot 1.  The stub is never read.  Mirrors the pattern
    // in `run_create_nonraw`.
    struct ResizeStubInput(std::path::PathBuf);
    impl Drop for ResizeStubInput {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }
    let pid = std::process::id();
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let stub_path = std::env::temp_dir().join(format!("instar-resize-stub-{pid}-{nanos}"));
    let stub_file = std::fs::OpenOptions::new()
        .create_new(true)
        .read(true)
        .write(true)
        .open(&stub_path)?;
    stub_file.set_len(sector_size as u64)?;
    drop(stub_file);
    let _stub_input = ResizeStubInput(stub_path.clone());
    let input_backing = backing::BackingStore::open(&stub_path, true, None, false)?;

    let mut device_set = DeviceSet::new(&guest_mem);
    let mut io_events: Vec<IoEvent> = Vec::new();

    let input_mmio = device_set.device_mmio_base(0);
    let input_vq = device_vq_base(0);
    let input_device = VirtioBlockDevice::new(
        input_backing,
        sector_size as u64,
        sector_size as u64,
        true, // read-only
        input_mmio,
        input_vq,
    );
    let input_device = Arc::new(Mutex::new(input_device));
    device_set.add_device(Arc::clone(&input_device), true);
    io_events.push(IoEvent::new(input_mmio)?);

    let output_mmio = device_set.device_mmio_base(1);
    let output_vq = device_vq_base(1);
    let output_device = VirtioBlockDevice::new(
        output_backing,
        output_capacity_hint,
        sector_size as u64,
        false, // writable
        output_mmio,
        output_vq,
    );
    let output_device = Arc::new(Mutex::new(output_device));
    device_set.add_device(Arc::clone(&output_device), false);
    io_events.push(IoEvent::new(output_mmio)?);

    let guest_mem = Arc::new(guest_mem);
    let vmm_stats = Arc::new(Mutex::new(VmmStats::new()));

    // Try to register ioeventfds; fall back to VM exits on failure.
    let mut io_thread: Option<io_thread::IoThread> = None;
    let mut registered_count = 0usize;
    let mut registration_failed = false;
    for evt in io_events.iter_mut() {
        if let Err(e) = evt.register(&vm) {
            debug!("ioeventfd: failed to register ({e:?}), falling back to VM exits");
            registration_failed = true;
            break;
        }
        registered_count += 1;
    }
    if registration_failed {
        for evt in io_events.iter_mut().take(registered_count) {
            let _ = evt.unregister(&vm);
        }
    }
    let all_registered = !registration_failed;
    if all_registered && !io_events.is_empty() {
        let io_devices = device_set.create_io_devices(io_events);
        io_thread = Some(io_thread::IoThread::new(
            io_devices,
            Arc::clone(&guest_mem),
            Arc::clone(&vmm_stats),
        ));
    }

    // --- vCPU setup ------------------------------------------------------
    let mut vcpu = vm.create_vcpu(0)?;
    setup_cpuid(&kvm, &vcpu)?;
    let mut sregs = vcpu.get_sregs()?;
    setup_sregs(&mut sregs);
    vcpu.set_sregs(&sregs)?;
    let mut regs = vcpu.get_regs()?;
    setup_regs(&mut regs);
    vcpu.set_regs(&regs)?;

    // --- Serial decoders / transmitter / debug buffer -------------------
    let mut serial_decoder = SerialDecoder::new();
    let mut serial_transmitter = SerialTransmitter::new();
    let mut debug_buffer = DebugBuffer::new();

    // 0 inputs + 1 output; progress reporting suppressed (resize
    // patches are few and complete near-instantly).
    let config = vmm_config(sector_size, sector_size, 100);
    serial_transmitter.queue_config(&config);

    // --- Run the vCPU loop ----------------------------------------------
    let mut result_seen = false;
    let mut harvested = ResizeRunResult {
        resolved_new_virtual_size: 0,
        file_size_before: 0,
        file_size_after: 0,
        action: RESIZE_RESULT_ACTION_NOOP,
        error: RESIZE_RESULT_ERROR_OK,
    };
    let mut vm_error: Option<String> = None;

    loop {
        match run_guest(&mut vcpu, &io_thread)? {
            VcpuExit::Hlt => {
                vmm_stats.lock().expect("lock poisoned").record_hlt();
                break;
            }
            VcpuExit::IoOut(port, data) => {
                vmm_stats.lock().expect("lock poisoned").record_io_out();
                if port == SERIAL_PORT {
                    for &byte in data {
                        if let Some(msg) = serial_decoder.add_byte(byte) {
                            if let Some(guest_::GuestMessage_::Payload::ResizeResult(r)) =
                                &msg.payload
                            {
                                harvested.resolved_new_virtual_size = r.resolved_new_virtual_size;
                                harvested.file_size_before = r.file_size_before;
                                harvested.file_size_after = r.file_size_after;
                                harvested.action = match r.action.as_str() {
                                    "grow" => RESIZE_RESULT_ACTION_GROW,
                                    "shrink" => RESIZE_RESULT_ACTION_SHRINK,
                                    _ => RESIZE_RESULT_ACTION_NOOP,
                                };
                                harvested.error = r.error;
                                result_seen = true;
                            } else if verbose {
                                debug!("{}", format_message(&msg));
                            }
                        }
                    }
                } else if port == DEBUG_PORT {
                    for &byte in data {
                        if let Some(line) = debug_buffer.add_byte(byte) {
                            debug!("[GUEST] {line}");
                        }
                    }
                } else {
                    debug!("IO OUT: port=0x{port:x}, data={data:?}");
                }
            }
            VcpuExit::IoIn(port, data) => {
                vmm_stats.lock().expect("lock poisoned").record_io_in();
                if port == SERIAL_PORT {
                    for byte in data.iter_mut() {
                        *byte = serial_transmitter.next_byte().unwrap_or(0);
                    }
                } else if port == SERIAL_PORT + 5 {
                    let mut lsr = 0x60u8;
                    if serial_transmitter.has_data() {
                        lsr |= 0x01;
                    }
                    data[0] = lsr;
                } else {
                    for byte in data {
                        *byte = 0;
                    }
                }
            }
            VcpuExit::MmioRead(addr, data) => {
                vmm_stats.lock().expect("lock poisoned").record_mmio_read();
                let value = device_set.mmio_read(addr);
                write_mmio_data(data, value);
            }
            VcpuExit::MmioWrite(addr, data) => {
                vmm_stats.lock().expect("lock poisoned").record_mmio_write();
                let value = read_mmio_data(data);
                if let Some((device_index, should_process)) = device_set.mmio_write(addr, value) {
                    if io_thread.is_none() && should_process {
                        device_set.process_queue_for_device(
                            device_index,
                            &guest_mem,
                            &vmm_stats,
                        )?;
                    }
                }
            }
            VcpuExit::Shutdown => {
                vmm_stats.lock().expect("lock poisoned").record_shutdown();
                vm_error = Some("VM shutdown (triple fault)".to_string());
                break;
            }
            VcpuExit::FailEntry(reason, cpu) => {
                vmm_stats.lock().expect("lock poisoned").record_fail_entry();
                vm_error = Some(format!("VM entry failed: reason=0x{reason:x}, cpu={cpu}"));
                break;
            }
            exit => {
                vmm_stats.lock().expect("lock poisoned").record_unknown();
                vm_error = Some(format!("unexpected VM exit: {exit:?}"));
                break;
            }
        }
    }

    if let Some(mut thread) = io_thread {
        thread.stop();
    }

    if log::log_enabled!(log::Level::Debug) {
        vmm_stats.lock().expect("lock poisoned").display();
    }

    if let Some(error) = vm_error {
        return Err(error.into());
    }
    if !result_seen {
        return Err(serial_decoder.no_result_error("resize").into());
    }
    Ok(harvested)
}

/// Snapshot of what the host probed from the qcow2 target file
/// before launching the amend guest. Mirrors
/// `ProbedResizeTarget`; the fields populate `AmendConfig`'s
/// cross-check summary so the guest can re-validate its own
/// re-read of the header.
struct ProbedAmendTarget {
    /// qcow2 cluster size in bytes (header-cluster span).
    cluster_size: u32,
    /// Current qcow2 version (2 or 3).
    current_version: u32,
    /// Current refcount width in bits.
    current_refcount_bits: u32,
    /// Current incompatible feature word.
    current_incompatible_features: u64,
    /// Current compatible feature word.
    current_compatible_features: u64,
    /// Virtual disk size in bytes.
    virtual_size: u64,
}

/// A single bitmap action recovered in command-line order.
/// `index` is the clap `ArgMatches` position used only for sorting;
/// `opcode` is a `BitmapConfig::ACTION_*` value.
///
/// Note on `--merge`: all `--merge` occurrences in one invocation
/// collapse into exactly ONE `ACTION_MERGE` entry (anchored at the
/// first `--merge`'s CLI index). The ordered list of source names is
/// carried separately (see `merge_sources` in `run_bitmap`) and fed to
/// the guest via `num_merge_sources` + the merge-source pool. The guest
/// treats a multi-source merge as a single logical action that applies
/// each source sequentially, so `num_actions` for a merge invocation is
/// always 1.
struct BitmapAction {
    index: usize,
    opcode: u8,
}

/// Run the `instar bitmap` operation.
///
/// Parses and validates the qemu-parity CLI surface, refuses the
/// unsupported flags, and reconstructs the ordered action list (via
/// `ArgMatches` positions, since clap derive loses cross-flag order).
/// All `--merge` occurrences collapse into ONE `ACTION_MERGE` action
/// with the source names carried out-of-band (see `merge_sources`).
/// Probes the qcow2 header, launches the bitmap guest over an input-RW
/// attach, maps any structured guest error to a message, fsyncs on
/// success, and renders (silent by default, json opt-in).
fn run_bitmap(
    args: &BitmapArgs,
    matches: Option<&clap::ArgMatches>,
    verbose: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    // a. Reject the unsupported surface up-front (resize-style).
    if args.object.is_some() {
        return Err("bitmap: --object is not yet supported".into());
    }
    if args.image_opts {
        return Err("bitmap: --image-opts is not yet supported".into());
    }
    if args.source_file.is_some() || args.source_format.is_some() {
        return Err("bitmap: cross-file merge (-b/-F) is not yet supported".into());
    }

    // b. Reconstruct the ordered action list from `indices_of`. clap
    // derive collapses each flag into a scalar/vec and loses the
    // interleaved command-line order, so we go back to the raw
    // `ArgMatches` and sort every occurrence by its CLI position.
    let m = matches.ok_or("bitmap: internal error: missing arg matches")?;
    let mut actions: Vec<BitmapAction> = Vec::new();
    for (name, opcode) in [
        ("add", shared::BitmapConfig::ACTION_ADD),
        ("remove", shared::BitmapConfig::ACTION_REMOVE),
        ("clear", shared::BitmapConfig::ACTION_CLEAR),
        ("enable", shared::BitmapConfig::ACTION_ENABLE),
        ("disable", shared::BitmapConfig::ACTION_DISABLE),
    ] {
        // A `Count` arg is always present in `ArgMatches` (default 0),
        // so `indices_of` yields a phantom index even when the flag was
        // never given. Gate on the real occurrence count.
        let count = m.get_count(name);
        if count == 0 {
            continue;
        }
        // Known divergence (BUG #3, documented in docs/bitmap.md):
        // `ArgAction::Count` collapses repeats — `indices_of` returns a
        // single index for the whole group regardless of how many times
        // the flag was passed (empirically verified against clap 4.6.1;
        // see the `clap_count_indices_probe` test). So we anchor every
        // occurrence at that one index. Repeats of the SAME flag carry
        // the same opcode, so their internal order is irrelevant; the
        // index still orders this flag relative to the other,
        // differently-spelled action flags. The one case this cannot
        // reconstruct is an *interleaved repeat* of one flag around a
        // different flag (e.g. `--add --remove --add`), which would
        // misorder. Since every action targets the SAME bitmap name,
        // such interleaving is degenerate; qemu-img parity for the
        // common (non-interleaved) orderings is preserved.
        let anchor = m.index_of(name).unwrap_or(0);
        for _ in 0..count {
            actions.push(BitmapAction {
                index: anchor,
                opcode,
            });
        }
    }
    // Collect ALL `--merge` sources in CLI order into a separate list.
    // A multi-source merge is ONE logical action for the guest (it
    // applies each source sequentially into the dest via
    // num_merge_sources), so we emit exactly ONE `ACTION_MERGE` entry
    // anchored at the FIRST `--merge`'s CLI index and carry the source
    // names out-of-band. Emitting one action per `--merge` (the prior
    // bug) made `num_actions == N`, which the guest refuses (it requires
    // `num_actions == 1` for any merge).
    let mut merge_sources: Vec<String> = Vec::new();
    let mut first_merge_index: Option<usize> = None;
    if let (Some(indices), Some(values)) = (m.indices_of("merge"), m.get_many::<String>("merge")) {
        for (idx, src) in indices.zip(values) {
            if first_merge_index.is_none() {
                first_merge_index = Some(idx);
            }
            merge_sources.push(src.clone());
        }
    }
    if let Some(idx) = first_merge_index {
        actions.push(BitmapAction {
            index: idx,
            opcode: shared::BitmapConfig::ACTION_MERGE,
        });
    }
    actions.sort_by_key(|a| a.index);

    // c. qemu-parity validation, before any work.
    if actions.is_empty() {
        return Err("bitmap: Need at least one of --add, --remove, --clear, \
                    --enable, --disable, or --merge"
            .into());
    }
    let has_add = actions
        .iter()
        .any(|a| a.opcode == shared::BitmapConfig::ACTION_ADD);
    if args.granularity.is_some() && !has_add {
        return Err("bitmap: granularity only supported with --add".into());
    }
    if actions.len() > shared::MAX_BITMAP_ACTIONS {
        return Err("bitmap: too many actions (max 8)".into());
    }
    let has_merge = actions
        .iter()
        .any(|a| a.opcode == shared::BitmapConfig::ACTION_MERGE);
    let has_non_merge = actions
        .iter()
        .any(|a| a.opcode != shared::BitmapConfig::ACTION_MERGE);
    if has_merge && has_non_merge {
        return Err("bitmap: mixing --merge with other actions in one \
                    invocation is not supported"
            .into());
    }
    // A merge invocation is now a single `ACTION_MERGE` action carrying
    // `merge_sources.len()` sources, so the generic MAX_BITMAP_ACTIONS
    // guard above no longer masks this per-source limit.
    if merge_sources.len() > shared::MAX_MERGE_SOURCES {
        return Err("bitmap: too many --merge sources (max 8)".into());
    }

    // d. Parse the granularity (reusing resize/create's qemu size
    // parser) and require a power of two in [512, 2G] (log2 in [9,31]).
    let granularity_bytes: u64 = match args.granularity.as_deref() {
        Some(g) => {
            let bytes = parse_qemu_img_size(g)?;
            if bytes == 0
                || !bytes.is_power_of_two()
                || bytes.trailing_zeros() < 9
                || bytes.trailing_zeros() > 31
            {
                return Err("bitmap: granularity must be a power of two between 512 and 2G".into());
            }
            bytes
        }
        None => 0,
    };

    // e. Validate the target bitmap name length (qcow2 names are
    // <= 1023 bytes; BME_MAX_NAME_SIZE).
    let name_len = args.bitmap.len();
    if name_len == 0 || name_len > 1023 {
        return Err("bitmap: invalid bitmap name length".into());
    }

    // f. Validate each merge source name and the total pool budget.
    let mut merge_pool_bytes = 0usize;
    for src in &merge_sources {
        let len = src.len();
        if len == 0 || len > 1023 {
            return Err("bitmap: invalid merge source name length".into());
        }
        merge_pool_bytes += len;
    }
    if merge_pool_bytes > shared::MERGE_SOURCE_POOL {
        return Err("bitmap: merge source names exceed the pool budget".into());
    }

    // g. Probe the qcow2 header + bitmaps extension for the guest's
    // cross-check, then launch the bitmap guest over an input-RW
    // attach. bitmap uses a 512-byte sector size: its metadata writes
    // are sub-cluster, and qemu-img bitmap has no --sector-size flag
    // for instar to mirror.
    let probed = probe_bitmap_target(&args.filename)?;
    let sector_size: u32 = 512;
    let result = run_bitmap_guest(
        &args.filename,
        &probed,
        &actions,
        &merge_sources,
        granularity_bytes,
        &args.bitmap,
        sector_size,
        verbose,
    )?;

    // On a non-OK guest error, map the structured code to a
    // user-facing message and fail (non-zero exit). The message
    // goes to stderr via the caller's error rendering.
    if result.error != shared::BitmapResult::ERROR_OK {
        return Err(format!("bitmap: {}", map_bitmap_error(result.error)).into());
    }

    // Durability fsync: a successful action rewrote qcow2 metadata
    // (bitmap directory, table clusters, header autoclear word). The
    // guest fsyncs during its dance; this host-side belt-and-suspenders
    // re-opens read+write and `sync_all()`s (amend's pattern) so the
    // mutation is on stable storage before we report success.
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&args.filename)?;
    file.sync_all()?;

    render_bitmap_success(args, &result);
    Ok(())
}

/// Map a `BitmapResult::ERROR_*` code to a user-facing string.
/// Exhaustive on the constants from `src/shared/src/lib.rs`
/// (0..=19); the trailing catch-all covers future additions only.
/// Messages are qemu-flavoured where a direct analogue exists.
fn map_bitmap_error(code: u32) -> &'static str {
    match code {
        c if c == shared::BitmapResult::ERROR_OK => "ok",
        c if c == shared::BitmapResult::ERROR_UNSUPPORTED_FORMAT => "not a qcow2 image",
        c if c == shared::BitmapResult::ERROR_UNSUPPORTED_VERSION => {
            "cannot store dirty bitmaps in a qcow2 v2 image"
        }
        c if c == shared::BitmapResult::ERROR_PARSE_FAILED => {
            "the image header could not be parsed"
        }
        c if c == shared::BitmapResult::ERROR_HEADER_MISMATCH => {
            "the image's header changed between the host's pre-probe and the \
             guest's read, or a guest write failed; retry, or run \
             `instar check` if the image may be corrupt"
        }
        c if c == shared::BitmapResult::ERROR_BITMAP_NOT_FOUND => "bitmap not found",
        c if c == shared::BitmapResult::ERROR_BITMAP_EXISTS => "bitmap already exists",
        c if c == shared::BitmapResult::ERROR_BITMAP_IN_USE => {
            "bitmap is in use / inconsistent (only --remove is allowed)"
        }
        c if c == shared::BitmapResult::ERROR_NAME_TOO_LONG => "bitmap name is too long",
        c if c == shared::BitmapResult::ERROR_GRANULARITY_RANGE => {
            "granularity is out of range (must be a power of two between 512 and 2G)"
        }
        c if c == shared::BitmapResult::ERROR_TOO_MANY_BITMAPS => "too many bitmaps in the image",
        c if c == shared::BitmapResult::ERROR_NO_SPACE => "no free clusters to allocate the bitmap",
        c if c == shared::BitmapResult::ERROR_WRITE_FAILED => "I/O error writing the image",
        c if c == shared::BitmapResult::ERROR_READ_FAILED => "I/O error reading the image",
        c if c == shared::BitmapResult::ERROR_SCRATCH_TOO_SMALL => {
            "the image is too large for the bitmap scratch buffer"
        }
        c if c == shared::BitmapResult::ERROR_INTERNAL_OVERFLOW => {
            "internal size or offset computation overflowed (host or guest bug)"
        }
        c if c == shared::BitmapResult::ERROR_MERGE_SOURCE_NOT_FOUND => {
            "merge source bitmap not found"
        }
        c if c == shared::BitmapResult::ERROR_UNSUPPORTED_ACTION => "unsupported bitmap action",
        c if c == shared::BitmapResult::ERROR_UNSUPPORTED_REFCOUNT_WIDTH => {
            "unsupported refcount width (only 16-bit refcounts are supported)"
        }
        c if c == shared::BitmapResult::ERROR_INCOMPATIBLE_MERGE => {
            "bitmaps have incompatible granularity for merge"
        }
        _ => "unknown bitmap error",
    }
}

/// Render success for `instar bitmap`. qemu-img bitmap prints
/// nothing on success, so the human path is silent; only
/// `--output json` emits a small numeric envelope. Errors always
/// go to stderr regardless (handled by the caller).
fn render_bitmap_success(args: &BitmapArgs, result: &BitmapRunResult) {
    if args.output == "json" {
        println!(
            "{{\n  \"actions-applied\": {},\n  \"resulting-bitmaps\": {}\n}}",
            result.actions_applied, result.resulting_nb_bitmaps,
        );
    }
}

/// Probe the amend target's format and header summary. Honours
/// `-f qcow2` if given; otherwise auto-detects via
/// `detect_format_from_header`. Amend is qcow2-only: any other
/// forced or detected format is rejected here, before a VM
/// launch. Mirrors `probe_resize_target`.
fn probe_amend_target(
    path: &Path,
    forced_format: Option<&str>,
) -> Result<ProbedAmendTarget, Box<dyn std::error::Error>> {
    use std::io::Read;
    let mut file = backing::open_image_file(Path::new(path), PathOrigin::Argument)?;

    // Read the first 4 KiB; covers the qcow2 sector-0 header.
    let mut buf = vec![0u8; 4096];
    let read = file.read(&mut buf)?;
    buf.truncate(read);

    let detected = match forced_format {
        Some("qcow2") => shared::ImageFormat::Qcow2,
        Some(_) => return Err("amend: only qcow2 images can be amended".into()),
        None => shared::format_detection::detect_format_from_header(&buf, buf.len(), false),
    };
    if detected != shared::ImageFormat::Qcow2 {
        return Err("amend: only qcow2 images can be amended".into());
    }

    let header = qcow2::QcowHeader::parse(&buf).ok_or("amend: invalid qcow2 header")?;
    Ok(ProbedAmendTarget {
        cluster_size: header.cluster_size as u32,
        current_version: header.version,
        current_refcount_bits: header.refcount_bits,
        current_incompatible_features: header.incompatible_features,
        current_compatible_features: header.compatible_features,
        virtual_size: header.virtual_size,
    })
}

/// Snapshot of what the host probed from the qcow2 target file
/// before launching the bitmap guest. Mirrors `ProbedAmendTarget`,
/// but the bitmap cross-check additionally needs the autoclear
/// feature word (read from offset 88) and the bitmaps-extension
/// summary (`nb_bitmaps` + the bitmap directory location/size),
/// which `QcowHeader` does not expose — those come from
/// `qcow2::parse_header_extensions`. The guest re-derives every one
/// of these itself and returns `ERROR_HEADER_MISMATCH` on any
/// disagreement, so they must be derived exactly as the guest does.
struct ProbedBitmapTarget {
    /// qcow2 cluster size in bytes (header-cluster span).
    cluster_size: u32,
    /// Current qcow2 version (2 or 3).
    current_version: u32,
    /// Current refcount width in bits.
    current_refcount_bits: u32,
    /// Virtual disk size in bytes.
    virtual_size: u64,
    /// Autoclear feature word (raw word at offset 88; 0 for v2).
    current_autoclear_features: u64,
    /// Current incompatible feature word.
    current_incompatible_features: u64,
    /// Existing bitmap count (0 if no usable extension).
    nb_bitmaps: u32,
    /// Byte offset of the bitmap directory (0 if absent).
    bitmap_directory_offset: u64,
    /// Byte size of the bitmap directory (0 if absent).
    bitmap_directory_size: u64,
}

/// Probe the bitmap target's header + bitmaps extension. Modelled on
/// `probe_amend_target`, but reads the **full first cluster** (not
/// just 4 KiB) so the header-extension chain is visible, calls
/// `qcow2::parse_header_extensions`, and reads the autoclear word at
/// offset 88. Refuses non-qcow2 host-side (the guest also refuses).
///
/// The `nb_bitmaps` / `bitmap_directory_offset` / `bitmap_directory_
/// size` fields are taken verbatim from `parse_header_extensions`
/// (which yields 0 when there is no bitmaps extension and the raw
/// body values when one is present or inconsistent). This mirrors
/// the guest's derivation (`ext_has_body ? body : 0`) exactly, since
/// the crate already zeroes those fields when the extension is
/// absent — keeping the host/guest cross-check in agreement.
fn probe_bitmap_target(path: &str) -> Result<ProbedBitmapTarget, Box<dyn std::error::Error>> {
    use std::io::Read;
    let mut file = backing::open_image_file(Path::new(path), PathOrigin::Argument)?;

    // First read enough for the sector-0 header so we can learn the
    // cluster size, then read the full first cluster so the header
    // extension chain (which lives after the fixed header) is visible.
    let mut head = vec![0u8; 4096];
    let read = file.read(&mut head)?;
    head.truncate(read);

    if shared::format_detection::detect_format_from_header(&head, head.len(), false)
        != shared::ImageFormat::Qcow2
    {
        return Err("bitmap: not a qcow2 image".into());
    }
    let header = qcow2::QcowHeader::parse(&head).ok_or("bitmap: invalid qcow2 header")?;

    // Read the full first cluster (bounded to a sane 2 MiB max in
    // case of a pathological cluster_size), re-seeking to the start.
    let cluster_size = header.cluster_size as usize;
    let full_len = cluster_size.clamp(4096, 2 * 1024 * 1024);
    let mut full = vec![0u8; full_len];
    use std::io::Seek;
    file.seek(std::io::SeekFrom::Start(0))?;
    let full_read = file.read(&mut full)?;
    full.truncate(full_read);

    // Re-parse from the full-cluster buffer (identical header, but keep
    // it consistent with the buffer we hand to parse_header_extensions).
    let header = qcow2::QcowHeader::parse(&full).ok_or("bitmap: invalid qcow2 header")?;
    let ext = qcow2::parse_header_extensions(&full, &header);

    // The same reader the guest uses, so the two stay byte-identical.
    let current_autoclear_features = qcow2::autoclear_features(&full, &header);

    Ok(ProbedBitmapTarget {
        cluster_size: header.cluster_size as u32,
        current_version: header.version,
        current_refcount_bits: header.refcount_bits,
        virtual_size: header.virtual_size,
        current_autoclear_features,
        current_incompatible_features: header.incompatible_features,
        // parse_header_extensions leaves these 0 when there is no
        // extension body and fills them from the body otherwise —
        // matching the guest's `ext_has_body ? body : 0` derivation.
        nb_bitmaps: ext.bitmap_nb_bitmaps,
        bitmap_directory_offset: ext.bitmap_directory_offset,
        bitmap_directory_size: ext.bitmap_directory_size,
    })
}

/// Handler for `instar amend`. The host is thin: it parses `-o`,
/// probes the qcow2 header for the cross-check summary, builds
/// the flag set, launches the guest (which owns all the refusal /
/// downgrade / no-op logic), maps any guest error to a message,
/// fsyncs on a successful rewrite, and renders. Mirrors
/// `run_resize` / `run_resize_nonraw`.
fn run_amend(args: AmendArgs, verbose: bool) -> Result<(), Box<dyn std::error::Error>> {
    let opts = parse_amend_o_options(&args.option)?;
    let probed = probe_amend_target(Path::new(&args.filename), args.format.as_deref())?;

    // Build the flag set from the parsed options + -q.
    let mut flags: u32 = 0;
    if let Some(v3) = opts.compat_v3 {
        flags |= shared::AmendConfig::FLAG_SET_COMPAT;
        if v3 {
            flags |= shared::AmendConfig::FLAG_COMPAT_V3;
        }
    }
    if let Some(on) = opts.lazy_on {
        flags |= shared::AmendConfig::FLAG_SET_LAZY;
        if on {
            flags |= shared::AmendConfig::FLAG_LAZY_ON;
        }
    }
    if args.quiet {
        flags |= shared::AmendConfig::FLAG_QUIET;
    }

    // Load the core + amend guest binaries.
    let core_path = get_binary_path("core.bin");
    let core_code = load_guest_binary(
        core_path
            .to_str()
            .ok_or("amend: core.bin path is not valid UTF-8")?,
    )?;
    let amend_path = get_binary_path("amend.bin");
    let amend_code = load_guest_binary(
        amend_path
            .to_str()
            .ok_or("amend: amend.bin path is not valid UTF-8")?,
    )?;

    // Open the target file O_RDWR as the output device. Amend
    // only rewrites the header cluster, so the existing file
    // size is the device capacity (no append past EOF). The virtio
    // capacity hint is expressed in BYTES (the device divides by
    // its sector size to advertise a sector count), matching the
    // resize/rebase convention.
    let current_file_size = std::fs::metadata(&args.filename)?.len();
    let output_capacity_hint = current_file_size;
    let output = backing::BackingStore::open_rw_existing(
        Path::new(&args.filename),
        Some(output_capacity_hint),
    )?;

    let result = run_amend_guest(
        &core_code,
        &amend_code,
        IMAGE_FORMAT_QCOW2,
        flags,
        probed.cluster_size,
        probed.current_version,
        probed.current_refcount_bits,
        probed.current_incompatible_features,
        probed.current_compatible_features,
        probed.virtual_size,
        output,
        output_capacity_hint,
        verbose,
    )?;

    if result.error != shared::AmendResult::ERROR_OK {
        return Err(format!("amend: {}", map_amend_error(result.error)).into());
    }

    // Durability fsync: a successful rewrite touched the header
    // cluster. Re-open read+write and `sync_all()` (resize's
    // pattern) so the change is on stable storage before we
    // report success. A NoOp wrote nothing, so no fsync.
    if result.action == shared::AmendResult::ACTION_AMENDED {
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&args.filename)?;
        file.sync_all()?;
    }

    render_amend_success(
        &args,
        result.target_format,
        result.action,
        result.resulting_version,
        result.resulting_lazy_refcounts,
    );
    Ok(())
}

/// Map an `AmendResult::ERROR_*` code to a user-facing string.
/// Exhaustive on the constants from `src/shared/src/lib.rs`
/// (0..=12); the trailing catch-all covers future additions only.
fn map_amend_error(code: u32) -> &'static str {
    match code {
        c if c == shared::AmendResult::ERROR_OK => "ok",
        c if c == shared::AmendResult::ERROR_UNSUPPORTED_FORMAT => {
            "only qcow2 images can be amended"
        }
        c if c == shared::AmendResult::ERROR_INVALID_OPTION => {
            "an unsupported -o option reached the guest (amend changes \
             compat and lazy_refcounts only)"
        }
        c if c == shared::AmendResult::ERROR_DOWNGRADE_BLOCKED_FEATURE => {
            "cannot downgrade to compat=0.10: image uses a v3-only \
             incompatible feature (compression, extended L2, external \
             data, or is dirty/corrupt)"
        }
        c if c == shared::AmendResult::ERROR_DOWNGRADE_REFCOUNT_WIDTH => {
            "cannot downgrade to compat=0.10: image uses refcount_bits != 16 \
             (v2 supports 16-bit refcounts only; rewriting the refcount tree \
             is out of scope)"
        }
        c if c == shared::AmendResult::ERROR_LAZY_REQUIRES_V3 => {
            "lazy_refcounts=on requires compat=1.1 (lazy refcounts are a \
             v3-only feature); upgrade with -o compat=1.1 first or in the \
             same invocation"
        }
        c if c == shared::AmendResult::ERROR_HEADER_MISMATCH => {
            "the image's header changed between the host's pre-probe and the \
             guest's read, or a guest write failed; retry, or run \
             `instar check` if the image may be corrupt"
        }
        c if c == shared::AmendResult::ERROR_PARSE_FAILED => "the image header could not be parsed",
        c if c == shared::AmendResult::ERROR_DIRTY => {
            "the image is marked dirty (another writer may hold it open); \
             run `instar check` first"
        }
        c if c == shared::AmendResult::ERROR_EXTENSION_RELOCATION_UNSUPPORTED => {
            "this compat change would have to relocate a header extension, \
             which is not yet supported; use `qemu-img amend`"
        }
        c if c == shared::AmendResult::ERROR_SCRATCH_TOO_SMALL => {
            "the image is too large for the amend scratch buffer"
        }
        c if c == shared::AmendResult::ERROR_WRITE_FAILED => "I/O error writing the image header",
        c if c == shared::AmendResult::ERROR_INTERNAL_OVERFLOW => {
            "internal size or offset computation overflowed (host or guest bug)"
        }
        _ => "unknown amend error code",
    }
}

/// Render a success line for `instar amend`. Human form prints
/// `"Image amended."` (or `"No change."` for a no-op); JSON
/// form emits a structured envelope. `--quiet` suppresses the
/// success line; errors still go to stderr. Mirrors
/// `render_resize_success`.
fn render_amend_success(
    args: &AmendArgs,
    target_format: u32,
    action: u32,
    resulting_version: u32,
    resulting_lazy_refcounts: u32,
) {
    if args.quiet {
        return;
    }
    let action_str = if action == shared::AmendResult::ACTION_AMENDED {
        "amended"
    } else {
        "noop"
    };
    let compat_str = if resulting_version == 3 {
        "1.1"
    } else {
        "0.10"
    };
    let lazy_str = if resulting_lazy_refcounts != 0 {
        "on"
    } else {
        "off"
    };
    if args.output == "json" {
        println!(
            "{{\n  \"filename\": \"{}\",\n  \"format\": \"{}\",\n  \
             \"action\": \"{}\",\n  \"compat\": \"{}\",\n  \
             \"lazy_refcounts\": \"{}\"\n}}",
            json_escape(&args.filename),
            image_format_name(target_format),
            action_str,
            compat_str,
            lazy_str,
        );
    } else if action == shared::AmendResult::ACTION_AMENDED {
        println!("Image amended.");
    } else {
        println!("No change.");
    }
}

/// Launch the amend guest binary, wait for the
/// `AmendResultMessage`. Modelled on `run_resize_guest`: one
/// 1-sector stub input at slot 0 (the core unconditionally
/// probes input device 0) and the target file (opened O_RDWR)
/// as the output at slot 1. The amend guest reads via
/// `read_output_sector` and writes via `write_output_sector`,
/// both dispatching to slot 1.
#[allow(clippy::too_many_arguments)]
fn run_amend_guest(
    core_code: &[u8],
    operation_code: &[u8],
    target_format: u32,
    flags: u32,
    cluster_size: u32,
    current_version: u32,
    current_refcount_bits: u32,
    current_incompatible_features: u64,
    current_compatible_features: u64,
    virtual_size: u64,
    output_backing: backing::BackingStore,
    output_capacity_hint: u64,
    verbose: bool,
) -> Result<AmendRunResult, Box<dyn std::error::Error>> {
    // --- KVM / VM / guest memory setup ----------------------------------
    let kvm = Kvm::new()?;
    debug!("KVM API version: {}", kvm.get_api_version());

    let kvm_stats_checker = kvm_stats::KvmStatsChecker::new(&kvm);
    kvm_stats_checker.display_status();

    let vm = kvm.create_vm()?;
    let guest_mem = create_guest_memory(GUEST_MEM_SIZE)?;

    let region = guest_mem
        .find_region(GuestAddress(0))
        .expect("guest memory has a region at address 0");
    let host_addr = region.as_ptr() as u64;
    let mem_region = kvm_userspace_memory_region {
        slot: 0,
        guest_phys_addr: 0,
        memory_size: GUEST_MEM_SIZE,
        userspace_addr: host_addr,
        flags: 0,
    };
    // SAFETY: mem_region.userspace_addr points to a valid
    // GuestMemoryMmap allocation that outlives the VM.
    unsafe {
        vm.set_user_memory_region(mem_region)?;
    }
    setup_gdt(&guest_mem)?;
    setup_page_tables(&guest_mem, GUEST_MEM_SIZE)?;
    guest_mem.write_slice(core_code, GuestAddress(GUEST_CODE_BASE))?;
    guest_mem.write_slice(operation_code, GuestAddress(OPERATION_LOAD_ADDR))?;

    // --- Write AmendConfig at OPERATION_CONFIG_ADDR ---------------------
    // Layout (must match shared::AmendConfig exactly):
    //    0: magic                         u32  ("AMND")
    //    4: target_format                 u32
    //    8: flags                         u32
    //   12: sector_size                   u32
    //   16: cluster_size                  u32
    //   20: current_version               u32
    //   24: current_refcount_bits         u32
    //   28: _pad                          u32
    //   32: current_incompatible_features u64
    //   40: current_compatible_features   u64
    //   48: virtual_size                  u64
    //   56: _reserved                     [u8; 72]
    let sector_size: u32 = 512;
    guest_mem.write_obj(
        shared::AmendConfig::MAGIC,
        GuestAddress(OPERATION_CONFIG_ADDR),
    )?;
    guest_mem.write_obj(target_format, GuestAddress(OPERATION_CONFIG_ADDR + 4))?;
    guest_mem.write_obj(flags, GuestAddress(OPERATION_CONFIG_ADDR + 8))?;
    guest_mem.write_obj(sector_size, GuestAddress(OPERATION_CONFIG_ADDR + 12))?;
    guest_mem.write_obj(cluster_size, GuestAddress(OPERATION_CONFIG_ADDR + 16))?;
    guest_mem.write_obj(current_version, GuestAddress(OPERATION_CONFIG_ADDR + 20))?;
    guest_mem.write_obj(
        current_refcount_bits,
        GuestAddress(OPERATION_CONFIG_ADDR + 24),
    )?;
    // _pad at offset 28 stays zero from the page-zeroed memory.
    guest_mem.write_obj(
        current_incompatible_features,
        GuestAddress(OPERATION_CONFIG_ADDR + 32),
    )?;
    guest_mem.write_obj(
        current_compatible_features,
        GuestAddress(OPERATION_CONFIG_ADDR + 40),
    )?;
    guest_mem.write_obj(virtual_size, GuestAddress(OPERATION_CONFIG_ADDR + 48))?;
    // _reserved at offset 56 stays zero from the page-zeroed memory.

    debug!(
        "Wrote amend config at 0x{:x} (target={}, flags=0x{:x}, cluster_size={}, \
         current_version={}, current_refcount_bits={}, incompat=0x{:x}, compat=0x{:x}, \
         virtual_size={})",
        OPERATION_CONFIG_ADDR,
        target_format,
        flags,
        cluster_size,
        current_version,
        current_refcount_bits,
        current_incompatible_features,
        current_compatible_features,
        virtual_size,
    );

    // --- Set up devices --------------------------------------------------
    // The guest core unconditionally probes input device 0
    // (see core/src/main.rs::_start), so even though amend has
    // no logical input we attach a 1-sector stub at slot 0 and
    // place the real (read-write) output at slot 1. The stub is
    // never read. Mirrors `run_resize_guest`.
    struct AmendStubInput(std::path::PathBuf);
    impl Drop for AmendStubInput {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }
    let pid = std::process::id();
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let stub_path = std::env::temp_dir().join(format!("instar-amend-stub-{pid}-{nanos}"));
    let stub_file = std::fs::OpenOptions::new()
        .create_new(true)
        .read(true)
        .write(true)
        .open(&stub_path)?;
    stub_file.set_len(sector_size as u64)?;
    drop(stub_file);
    let _stub_input = AmendStubInput(stub_path.clone());
    let input_backing = backing::BackingStore::open(&stub_path, true, None, false)?;

    let mut device_set = DeviceSet::new(&guest_mem);
    let mut io_events: Vec<IoEvent> = Vec::new();

    let input_mmio = device_set.device_mmio_base(0);
    let input_vq = device_vq_base(0);
    let input_device = VirtioBlockDevice::new(
        input_backing,
        sector_size as u64,
        sector_size as u64,
        true, // read-only
        input_mmio,
        input_vq,
    );
    let input_device = Arc::new(Mutex::new(input_device));
    device_set.add_device(Arc::clone(&input_device), true);
    io_events.push(IoEvent::new(input_mmio)?);

    let output_mmio = device_set.device_mmio_base(1);
    let output_vq = device_vq_base(1);
    let output_device = VirtioBlockDevice::new(
        output_backing,
        output_capacity_hint,
        sector_size as u64,
        false, // writable
        output_mmio,
        output_vq,
    );
    let output_device = Arc::new(Mutex::new(output_device));
    device_set.add_device(Arc::clone(&output_device), false);
    io_events.push(IoEvent::new(output_mmio)?);

    let guest_mem = Arc::new(guest_mem);
    let vmm_stats = Arc::new(Mutex::new(VmmStats::new()));

    // Try to register ioeventfds; fall back to VM exits on failure.
    let mut io_thread: Option<io_thread::IoThread> = None;
    let mut registered_count = 0usize;
    let mut registration_failed = false;
    for evt in io_events.iter_mut() {
        if let Err(e) = evt.register(&vm) {
            debug!("ioeventfd: failed to register ({e:?}), falling back to VM exits");
            registration_failed = true;
            break;
        }
        registered_count += 1;
    }
    if registration_failed {
        for evt in io_events.iter_mut().take(registered_count) {
            let _ = evt.unregister(&vm);
        }
    }
    let all_registered = !registration_failed;
    if all_registered && !io_events.is_empty() {
        let io_devices = device_set.create_io_devices(io_events);
        io_thread = Some(io_thread::IoThread::new(
            io_devices,
            Arc::clone(&guest_mem),
            Arc::clone(&vmm_stats),
        ));
    }

    // --- vCPU setup ------------------------------------------------------
    let mut vcpu = vm.create_vcpu(0)?;
    setup_cpuid(&kvm, &vcpu)?;
    let mut sregs = vcpu.get_sregs()?;
    setup_sregs(&mut sregs);
    vcpu.set_sregs(&sregs)?;
    let mut regs = vcpu.get_regs()?;
    setup_regs(&mut regs);
    vcpu.set_regs(&regs)?;

    // --- Serial decoders / transmitter / debug buffer -------------------
    let mut serial_decoder = SerialDecoder::new();
    let mut serial_transmitter = SerialTransmitter::new();
    let mut debug_buffer = DebugBuffer::new();

    // 0 inputs + 1 output; progress reporting suppressed (amend
    // rewrites a single header cluster and completes instantly).
    let config = vmm_config(sector_size, sector_size, 100);
    serial_transmitter.queue_config(&config);

    // --- Run the vCPU loop ----------------------------------------------
    let mut result_seen = false;
    let mut harvested = AmendRunResult {
        target_format,
        action: shared::AmendResult::ACTION_NOOP,
        resulting_version: 0,
        resulting_lazy_refcounts: 0,
        error: shared::AmendResult::ERROR_OK,
    };
    let mut vm_error: Option<String> = None;

    loop {
        match run_guest(&mut vcpu, &io_thread)? {
            VcpuExit::Hlt => {
                vmm_stats.lock().expect("lock poisoned").record_hlt();
                break;
            }
            VcpuExit::IoOut(port, data) => {
                vmm_stats.lock().expect("lock poisoned").record_io_out();
                if port == SERIAL_PORT {
                    for &byte in data {
                        if let Some(msg) = serial_decoder.add_byte(byte) {
                            if let Some(guest_::GuestMessage_::Payload::AmendResult(a)) =
                                &msg.payload
                            {
                                // Harvest the numeric fields; the
                                // host already knows the format code
                                // it probed, so we keep `target_format`
                                // from the arg rather than parsing the
                                // echoed string.
                                harvested.action = a.action;
                                harvested.resulting_version = a.resulting_version;
                                harvested.resulting_lazy_refcounts = a.lazy_refcounts as u32;
                                harvested.error = a.error;
                                result_seen = true;
                            } else if verbose {
                                debug!("{}", format_message(&msg));
                            }
                        }
                    }
                } else if port == DEBUG_PORT {
                    for &byte in data {
                        if let Some(line) = debug_buffer.add_byte(byte) {
                            debug!("[GUEST] {line}");
                        }
                    }
                } else {
                    debug!("IO OUT: port=0x{port:x}, data={data:?}");
                }
            }
            VcpuExit::IoIn(port, data) => {
                vmm_stats.lock().expect("lock poisoned").record_io_in();
                if port == SERIAL_PORT {
                    for byte in data.iter_mut() {
                        *byte = serial_transmitter.next_byte().unwrap_or(0);
                    }
                } else if port == SERIAL_PORT + 5 {
                    let mut lsr = 0x60u8;
                    if serial_transmitter.has_data() {
                        lsr |= 0x01;
                    }
                    data[0] = lsr;
                } else {
                    for byte in data {
                        *byte = 0;
                    }
                }
            }
            VcpuExit::MmioRead(addr, data) => {
                vmm_stats.lock().expect("lock poisoned").record_mmio_read();
                let value = device_set.mmio_read(addr);
                write_mmio_data(data, value);
            }
            VcpuExit::MmioWrite(addr, data) => {
                vmm_stats.lock().expect("lock poisoned").record_mmio_write();
                let value = read_mmio_data(data);
                if let Some((device_index, should_process)) = device_set.mmio_write(addr, value) {
                    if io_thread.is_none() && should_process {
                        device_set.process_queue_for_device(
                            device_index,
                            &guest_mem,
                            &vmm_stats,
                        )?;
                    }
                }
            }
            VcpuExit::Shutdown => {
                vmm_stats.lock().expect("lock poisoned").record_shutdown();
                vm_error = Some("VM shutdown (triple fault)".to_string());
                break;
            }
            VcpuExit::FailEntry(reason, cpu) => {
                vmm_stats.lock().expect("lock poisoned").record_fail_entry();
                vm_error = Some(format!("VM entry failed: reason=0x{reason:x}, cpu={cpu}"));
                break;
            }
            exit => {
                vmm_stats.lock().expect("lock poisoned").record_unknown();
                vm_error = Some(format!("unexpected VM exit: {exit:?}"));
                break;
            }
        }
    }

    if let Some(mut thread) = io_thread {
        thread.stop();
    }

    if log::log_enabled!(log::Level::Debug) {
        vmm_stats.lock().expect("lock poisoned").display();
    }

    if let Some(error) = vm_error {
        return Err(error.into());
    }
    if !result_seen {
        return Err(serial_decoder.no_result_error("amend").into());
    }
    Ok(harvested)
}

/// Launch the bitmap guest binary, wait for the
/// `BitmapResultMessage`. Modelled on `run_amend_guest` for the
/// KVM / memory / vCPU-loop boilerplate, but attaches the target
/// **input read-write at slot 0** (snapshot's idiom) with a
/// growth-capable capacity hint, since bitmap allocates clusters
/// (add tables, merge data, directory relocation). The
/// `BitmapConfig` scalars are written field-by-field at
/// `OPERATION_CONFIG_ADDR`; the `actions` / `name` /
/// `merge_source_lens` / `merge_source_pool` byte arrays are written
/// into the same region at their computed offsets. The result is
/// harvested via a new `Payload::BitmapResult` decode arm.
#[allow(clippy::too_many_arguments)]
fn run_bitmap_guest(
    filename: &str,
    probed: &ProbedBitmapTarget,
    actions: &[BitmapAction],
    merge_sources: &[String],
    granularity_bytes: u64,
    target_name: &str,
    sector_size: u32,
    verbose: bool,
) -> Result<BitmapRunResult, Box<dyn std::error::Error>> {
    // --- Load guest binaries --------------------------------------------
    let core_path = get_binary_path("core.bin");
    let core_code = load_guest_binary(
        core_path
            .to_str()
            .ok_or("bitmap: core.bin path is not valid UTF-8")?,
    )?;
    let bitmap_path = get_binary_path("bitmap.bin");
    let bitmap_code = load_guest_binary(
        bitmap_path
            .to_str()
            .ok_or("bitmap: bitmap.bin path is not valid UTF-8")?,
    )?;

    // --- KVM / VM / guest memory setup ----------------------------------
    let kvm = Kvm::new()?;
    debug!("KVM API version: {}", kvm.get_api_version());

    let kvm_stats_checker = kvm_stats::KvmStatsChecker::new(&kvm);
    kvm_stats_checker.display_status();

    let vm = kvm.create_vm()?;
    let guest_mem = create_guest_memory(GUEST_MEM_SIZE)?;

    let region = guest_mem
        .find_region(GuestAddress(0))
        .expect("guest memory has a region at address 0");
    let host_addr = region.as_ptr() as u64;
    let mem_region = kvm_userspace_memory_region {
        slot: 0,
        guest_phys_addr: 0,
        memory_size: GUEST_MEM_SIZE,
        userspace_addr: host_addr,
        flags: 0,
    };
    // SAFETY: mem_region.userspace_addr points to a valid
    // GuestMemoryMmap allocation that outlives the VM.
    unsafe {
        vm.set_user_memory_region(mem_region)?;
    }
    setup_gdt(&guest_mem)?;
    setup_page_tables(&guest_mem, GUEST_MEM_SIZE)?;
    guest_mem.write_slice(&core_code, GuestAddress(GUEST_CODE_BASE))?;
    guest_mem.write_slice(&bitmap_code, GuestAddress(OPERATION_LOAD_ADDR))?;

    // --- Write BitmapConfig at OPERATION_CONFIG_ADDR --------------------
    // Layout (must match shared::BitmapConfig exactly; repr(C), 3584 B):
    //      0: magic                          u32  ("BMPC")
    //      4: target_format                  u32
    //      8: flags                          u32
    //     12: sector_size                    u32
    //     16: num_actions                    u32
    //     20: name_len                       u32
    //     24: num_merge_sources              u32
    //     28: _pad0                          u32
    //     32: granularity                    u64
    //     40: current_autoclear_features     u64
    //     48: current_incompatible_features  u64
    //     56: virtual_size                   u64
    //     64: bitmap_directory_offset        u64
    //     72: bitmap_directory_size          u64
    //     80: current_version                u32
    //     84: current_refcount_bits          u32
    //     88: cluster_size                   u32
    //     92: nb_bitmaps                     u32
    //     96: actions                        [u8; 8]
    //    104: _pad1                          [u8; 8]
    //    112: name                           [u8; 1024]
    //   1136: merge_source_lens              [u16; 8]
    //   1152: merge_source_pool              [u8; 2048]
    //   3200: _reserved                      [u8; 384]
    let num_actions = actions.len() as u32;
    // A merge invocation collapses to ONE `ACTION_MERGE` action carrying
    // `merge_sources.len()` sources; `merge_sources` is empty for a
    // metadata-only invocation.
    let num_merge_sources = merge_sources.len() as u32;
    let name_bytes = target_name.as_bytes();
    let name_len = name_bytes.len();
    // These bounds were already enforced by run_bitmap's validation;
    // assert here so a future refactor cannot silently overflow the
    // fixed guest buffers.
    assert!(actions.len() <= shared::MAX_BITMAP_ACTIONS);
    assert!(name_len <= shared::BITMAP_NAME_BUF);
    assert!((num_merge_sources as usize) <= shared::MAX_MERGE_SOURCES);

    let mut flags: u32 = 0;
    if verbose {
        flags |= shared::BitmapConfig::FLAG_VERBOSE;
    }

    guest_mem.write_obj(
        shared::BitmapConfig::MAGIC,
        GuestAddress(OPERATION_CONFIG_ADDR),
    )?;
    guest_mem.write_obj(IMAGE_FORMAT_QCOW2, GuestAddress(OPERATION_CONFIG_ADDR + 4))?;
    guest_mem.write_obj(flags, GuestAddress(OPERATION_CONFIG_ADDR + 8))?;
    guest_mem.write_obj(sector_size, GuestAddress(OPERATION_CONFIG_ADDR + 12))?;
    guest_mem.write_obj(num_actions, GuestAddress(OPERATION_CONFIG_ADDR + 16))?;
    guest_mem.write_obj(name_len as u32, GuestAddress(OPERATION_CONFIG_ADDR + 20))?;
    guest_mem.write_obj(num_merge_sources, GuestAddress(OPERATION_CONFIG_ADDR + 24))?;
    // _pad0 at 28 stays zero from the page-zeroed memory.
    guest_mem.write_obj(granularity_bytes, GuestAddress(OPERATION_CONFIG_ADDR + 32))?;
    guest_mem.write_obj(
        probed.current_autoclear_features,
        GuestAddress(OPERATION_CONFIG_ADDR + 40),
    )?;
    guest_mem.write_obj(
        probed.current_incompatible_features,
        GuestAddress(OPERATION_CONFIG_ADDR + 48),
    )?;
    guest_mem.write_obj(
        probed.virtual_size,
        GuestAddress(OPERATION_CONFIG_ADDR + 56),
    )?;
    guest_mem.write_obj(
        probed.bitmap_directory_offset,
        GuestAddress(OPERATION_CONFIG_ADDR + 64),
    )?;
    guest_mem.write_obj(
        probed.bitmap_directory_size,
        GuestAddress(OPERATION_CONFIG_ADDR + 72),
    )?;
    guest_mem.write_obj(
        probed.current_version,
        GuestAddress(OPERATION_CONFIG_ADDR + 80),
    )?;
    guest_mem.write_obj(
        probed.current_refcount_bits,
        GuestAddress(OPERATION_CONFIG_ADDR + 84),
    )?;
    guest_mem.write_obj(
        probed.cluster_size,
        GuestAddress(OPERATION_CONFIG_ADDR + 88),
    )?;
    guest_mem.write_obj(probed.nb_bitmaps, GuestAddress(OPERATION_CONFIG_ADDR + 92))?;

    // actions[8] @96: one opcode byte per action, in CLI order. The
    // rest of the array stays zero (page-zeroed memory).
    for (i, action) in actions.iter().enumerate() {
        guest_mem.write_obj(
            action.opcode,
            GuestAddress(OPERATION_CONFIG_ADDR + 96 + i as u64),
        )?;
    }
    // _pad1 @104 stays zero.

    // name[1024] @112: the target name bytes (no NUL terminator; the
    // guest uses name_len).
    guest_mem.write_slice(name_bytes, GuestAddress(OPERATION_CONFIG_ADDR + 112))?;

    // merge_source_lens[8] @1136 (u16 each) + merge_source_pool[2048]
    // @1152: append each merge source's bytes to the pool in CLI order
    // and record its length in the parallel lens array. The guest reads
    // `num_merge_sources` entries and applies each source sequentially
    // into the dest bitmap as one logical merge.
    let mut pool_off = 0usize;
    for (merge_idx, src) in merge_sources.iter().enumerate() {
        let src_bytes = src.as_bytes();
        assert!(pool_off + src_bytes.len() <= shared::MERGE_SOURCE_POOL);
        guest_mem.write_obj(
            src_bytes.len() as u16,
            GuestAddress(OPERATION_CONFIG_ADDR + 1136 + (merge_idx * 2) as u64),
        )?;
        guest_mem.write_slice(
            src_bytes,
            GuestAddress(OPERATION_CONFIG_ADDR + 1152 + pool_off as u64),
        )?;
        pool_off += src_bytes.len();
    }

    debug!(
        "Wrote bitmap config at 0x{:x} (num_actions={}, name_len={}, num_merge_sources={}, \
         granularity={}, cluster_size={}, version={}, refcount_bits={}, virtual_size={}, \
         autoclear=0x{:x}, incompat=0x{:x}, nb_bitmaps={}, dir_offset={}, dir_size={})",
        OPERATION_CONFIG_ADDR,
        num_actions,
        name_len,
        num_merge_sources,
        granularity_bytes,
        probed.cluster_size,
        probed.current_version,
        probed.current_refcount_bits,
        probed.virtual_size,
        probed.current_autoclear_features,
        probed.current_incompatible_features,
        probed.nb_bitmaps,
        probed.bitmap_directory_offset,
        probed.bitmap_directory_size,
    );

    // --- Set up the target as input-RW device at slot 0 -----------------
    // Bitmap grows the file (add allocates table clusters, merge
    // allocates data clusters, directory relocation allocates), so use
    // snapshot's generous capacity hint and expose it (not the current
    // file size) as the device capacity so the guest can write past
    // EOF. The core unconditionally probes input device 0, which is the
    // real (read-write) target here — no stub is needed.
    let input_size = std::fs::metadata(filename)?.len();
    let capacity_hint = input_size.saturating_mul(2).max(1 << 30);

    let mut device_set = DeviceSet::new(&guest_mem);
    let mut io_events: Vec<IoEvent> = Vec::new();

    let input_backing =
        backing::BackingStore::open_rw_existing(Path::new(filename), Some(capacity_hint))?;
    let input_mmio = device_set.device_mmio_base(0);
    let input_vq = device_vq_base(0);
    let input_device = VirtioBlockDevice::new(
        input_backing,
        capacity_hint,
        sector_size as u64,
        false, // read-write
        input_mmio,
        input_vq,
    );
    let input_device = Arc::new(Mutex::new(input_device));
    device_set.add_device(Arc::clone(&input_device), true);
    io_events.push(IoEvent::new(input_mmio)?);

    let guest_mem = Arc::new(guest_mem);
    let vmm_stats = Arc::new(Mutex::new(VmmStats::new()));

    // Try to register ioeventfds; fall back to VM exits on failure.
    let mut io_thread: Option<io_thread::IoThread> = None;
    let mut registered_count = 0usize;
    let mut registration_failed = false;
    for evt in io_events.iter_mut() {
        if let Err(e) = evt.register(&vm) {
            debug!("ioeventfd: failed to register ({e:?}), falling back to VM exits");
            registration_failed = true;
            break;
        }
        registered_count += 1;
    }
    if registration_failed {
        for evt in io_events.iter_mut().take(registered_count) {
            let _ = evt.unregister(&vm);
        }
    }
    let all_registered = !registration_failed;
    if all_registered && !io_events.is_empty() {
        let io_devices = device_set.create_io_devices(io_events);
        io_thread = Some(io_thread::IoThread::new(
            io_devices,
            Arc::clone(&guest_mem),
            Arc::clone(&vmm_stats),
        ));
    }

    // --- vCPU setup ------------------------------------------------------
    let mut vcpu = vm.create_vcpu(0)?;
    setup_cpuid(&kvm, &vcpu)?;
    let mut sregs = vcpu.get_sregs()?;
    setup_sregs(&mut sregs);
    vcpu.set_sregs(&sregs)?;
    let mut regs = vcpu.get_regs()?;
    setup_regs(&mut regs);
    vcpu.set_regs(&regs)?;

    // --- Serial decoders / transmitter / debug buffer -------------------
    let mut serial_decoder = SerialDecoder::new();
    let mut serial_transmitter = SerialTransmitter::new();
    let mut debug_buffer = DebugBuffer::new();

    // One input device; progress reporting suppressed (bitmap metadata
    // work completes instantly).
    let config = vmm_config_input_only(sector_size);
    serial_transmitter.queue_config(&config);

    // --- Run the vCPU loop ----------------------------------------------
    let mut result_seen = false;
    let mut harvested = BitmapRunResult {
        target_format: IMAGE_FORMAT_QCOW2,
        error: shared::BitmapResult::ERROR_OK,
        action: 0,
        actions_applied: 0,
        resulting_nb_bitmaps: 0,
    };
    let mut vm_error: Option<String> = None;

    loop {
        match run_guest(&mut vcpu, &io_thread)? {
            VcpuExit::Hlt => {
                vmm_stats.lock().expect("lock poisoned").record_hlt();
                break;
            }
            VcpuExit::IoOut(port, data) => {
                vmm_stats.lock().expect("lock poisoned").record_io_out();
                if port == SERIAL_PORT {
                    for &byte in data {
                        if let Some(msg) = serial_decoder.add_byte(byte) {
                            if let Some(guest_::GuestMessage_::Payload::BitmapResult(b)) =
                                &msg.payload
                            {
                                harvested.action = b.action;
                                harvested.actions_applied = b.actions_applied;
                                harvested.resulting_nb_bitmaps = b.resulting_nb_bitmaps;
                                harvested.error = b.error;
                                result_seen = true;
                            } else if verbose {
                                debug!("{}", format_message(&msg));
                            }
                        }
                    }
                } else if port == DEBUG_PORT {
                    for &byte in data {
                        if let Some(line) = debug_buffer.add_byte(byte) {
                            debug!("[GUEST] {line}");
                        }
                    }
                } else {
                    debug!("IO OUT: port=0x{port:x}, data={data:?}");
                }
            }
            VcpuExit::IoIn(port, data) => {
                vmm_stats.lock().expect("lock poisoned").record_io_in();
                if port == SERIAL_PORT {
                    for byte in data.iter_mut() {
                        *byte = serial_transmitter.next_byte().unwrap_or(0);
                    }
                } else if port == SERIAL_PORT + 5 {
                    let mut lsr = 0x60u8;
                    if serial_transmitter.has_data() {
                        lsr |= 0x01;
                    }
                    data[0] = lsr;
                } else {
                    for byte in data {
                        *byte = 0;
                    }
                }
            }
            VcpuExit::MmioRead(addr, data) => {
                vmm_stats.lock().expect("lock poisoned").record_mmio_read();
                let value = device_set.mmio_read(addr);
                write_mmio_data(data, value);
            }
            VcpuExit::MmioWrite(addr, data) => {
                vmm_stats.lock().expect("lock poisoned").record_mmio_write();
                let value = read_mmio_data(data);
                if let Some((device_index, should_process)) = device_set.mmio_write(addr, value) {
                    if io_thread.is_none() && should_process {
                        device_set.process_queue_for_device(
                            device_index,
                            &guest_mem,
                            &vmm_stats,
                        )?;
                    }
                }
            }
            VcpuExit::Shutdown => {
                vmm_stats.lock().expect("lock poisoned").record_shutdown();
                vm_error = Some("VM shutdown (triple fault)".to_string());
                break;
            }
            VcpuExit::FailEntry(reason, cpu) => {
                vmm_stats.lock().expect("lock poisoned").record_fail_entry();
                vm_error = Some(format!("VM entry failed: reason=0x{reason:x}, cpu={cpu}"));
                break;
            }
            exit => {
                vmm_stats.lock().expect("lock poisoned").record_unknown();
                vm_error = Some(format!("unexpected VM exit: {exit:?}"));
                break;
            }
        }
    }

    if let Some(mut thread) = io_thread {
        thread.stop();
    }

    if log::log_enabled!(log::Level::Debug) {
        vmm_stats.lock().expect("lock poisoned").display();
    }

    if let Some(error) = vm_error {
        return Err(error.into());
    }
    if !result_seen {
        return Err(serial_decoder.no_result_error("bitmap").into());
    }
    Ok(harvested)
}

/// Launch the rebase guest binary, wait for the
/// `RebaseResultMessage`. Modelled on `run_resize_guest` but
/// with chain-of-inputs (old chain parents + new chain) + the
/// overlay attached as the output device.
#[allow(clippy::too_many_arguments)]
#[expect(
    clippy::too_many_lines,
    reason = "the rebase guest's whole lifecycle: chain devices, vCPU loop, result"
)]
fn run_rebase_guest(
    core_code: &[u8],
    operation_code: &[u8],
    overlay_format: u32,
    new_backing_format: u32,
    flags: u32,
    sector_size: u32,
    overlay_cluster_size: u32,
    overlay_virtual_size: u64,
    new_backing_path: &[u8],
    output_backing: BackingStore,
    output_capacity_hint: u64,
    old_chain_parents: &BackingChain,
    new_chain: Option<&BackingChain>,
    old_chain_input_devices: usize,
    new_chain_input_devices: usize,
    verbose: bool,
) -> Result<RebaseRunResult, Box<dyn std::error::Error>> {
    // --- KVM / VM / guest memory setup ----------------------------------
    let kvm = Kvm::new()?;
    debug!("KVM API version: {}", kvm.get_api_version());

    let kvm_stats_checker = kvm_stats::KvmStatsChecker::new(&kvm);
    kvm_stats_checker.display_status();

    let vm = kvm.create_vm()?;
    let guest_mem = create_guest_memory(GUEST_MEM_SIZE)?;

    let region = guest_mem
        .find_region(GuestAddress(0))
        .expect("guest memory has a region at address 0");
    let host_addr = region.as_ptr() as u64;
    let mem_region = kvm_userspace_memory_region {
        slot: 0,
        guest_phys_addr: 0,
        memory_size: GUEST_MEM_SIZE,
        userspace_addr: host_addr,
        flags: 0,
    };
    // SAFETY: mem_region.userspace_addr points to a valid
    // GuestMemoryMmap allocation that outlives the VM.
    unsafe {
        vm.set_user_memory_region(mem_region)?;
    }
    setup_gdt(&guest_mem)?;
    setup_page_tables(&guest_mem, GUEST_MEM_SIZE)?;
    guest_mem.write_slice(core_code, GuestAddress(GUEST_CODE_BASE))?;
    guest_mem.write_slice(operation_code, GuestAddress(OPERATION_LOAD_ADDR))?;

    // --- Write RebaseConfig at OPERATION_CONFIG_ADDR --------------------
    // Layout (must match shared::RebaseConfig exactly):
    //    0: magic                u32 ("REBA")
    //    4: overlay_format       u32
    //    8: new_backing_format   u32 (0 = no format stated)
    //   12: flags                u32
    //   16: sector_size          u32
    //   20: overlay_cluster_size u32
    //   24: overlay_virtual_size u64
    //   32: old_chain_first      u32
    //   36: old_chain_count      u32
    //   40: new_chain_first      u32
    //   44: new_chain_count      u32
    //   48: new_backing_path     [u8; 1024]
    // 1072: new_backing_path_len u32
    // 1076: _reserved            [u8; 60]
    let old_chain_first = 0u32;
    let old_chain_count = old_chain_input_devices as u32;
    let new_chain_first = old_chain_count;
    let new_chain_count = new_chain_input_devices as u32;
    let path_len = new_backing_path.len();
    if path_len > 1024 {
        return Err(format!("rebase: backing path is {path_len} bytes; maximum is 1024").into());
    }

    guest_mem.write_obj(REBASE_CONFIG_MAGIC, GuestAddress(OPERATION_CONFIG_ADDR))?;
    guest_mem.write_obj(overlay_format, GuestAddress(OPERATION_CONFIG_ADDR + 4))?;
    guest_mem.write_obj(new_backing_format, GuestAddress(OPERATION_CONFIG_ADDR + 8))?;
    guest_mem.write_obj(flags, GuestAddress(OPERATION_CONFIG_ADDR + 12))?;
    guest_mem.write_obj(sector_size, GuestAddress(OPERATION_CONFIG_ADDR + 16))?;
    guest_mem.write_obj(
        overlay_cluster_size,
        GuestAddress(OPERATION_CONFIG_ADDR + 20),
    )?;
    guest_mem.write_obj(
        overlay_virtual_size,
        GuestAddress(OPERATION_CONFIG_ADDR + 24),
    )?;
    guest_mem.write_obj(old_chain_first, GuestAddress(OPERATION_CONFIG_ADDR + 32))?;
    guest_mem.write_obj(old_chain_count, GuestAddress(OPERATION_CONFIG_ADDR + 36))?;
    guest_mem.write_obj(new_chain_first, GuestAddress(OPERATION_CONFIG_ADDR + 40))?;
    guest_mem.write_obj(new_chain_count, GuestAddress(OPERATION_CONFIG_ADDR + 44))?;
    if path_len > 0 {
        guest_mem.write_slice(new_backing_path, GuestAddress(OPERATION_CONFIG_ADDR + 48))?;
    }
    guest_mem.write_obj(
        path_len as u32,
        GuestAddress(OPERATION_CONFIG_ADDR + 48 + 1024),
    )?;
    // _reserved at offset 1076 stays zero from page-zeroed memory.

    debug!(
        "Wrote rebase config at 0x{:x} (overlay_format={}, flags=0x{:x}, \
         old_chain=[{}..+{}), new_chain=[{}..+{}), path_len={})",
        OPERATION_CONFIG_ADDR,
        overlay_format,
        flags,
        old_chain_first,
        old_chain_count,
        new_chain_first,
        new_chain_count,
        path_len,
    );

    // --- Set up devices --------------------------------------------------
    // Device layout (MMIO slot order):
    //   [0..old_chain_input_devices): old chain parents
    //   [old_chain_input_devices..total_inputs): new chain
    //   [total_inputs]: overlay (output, RW)
    //
    // If there are no inputs (detach with no parents and no new
    // chain) the core binary still unconditionally probes
    // input device 0 — attach a 1-sector stub at slot 0 just
    // like resize does, and place the output at slot 1.
    let total_input_devices = old_chain_input_devices + new_chain_input_devices;

    let mut device_set = DeviceSet::new(&guest_mem);
    let mut io_events: Vec<IoEvent> = Vec::new();

    struct RebaseStubInput(std::path::PathBuf);
    impl Drop for RebaseStubInput {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }
    let _stub_input: Option<RebaseStubInput> = if total_input_devices == 0 {
        let pid = std::process::id();
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let stub_path = std::env::temp_dir().join(format!("instar-rebase-stub-{pid}-{nanos}"));
        let stub_file = std::fs::OpenOptions::new()
            .create_new(true)
            .read(true)
            .write(true)
            .open(&stub_path)?;
        stub_file.set_len(sector_size as u64)?;
        drop(stub_file);
        let stub = RebaseStubInput(stub_path.clone());
        let input_backing = BackingStore::open(&stub_path, true, None, false)?;
        let input_mmio = device_set.device_mmio_base(0);
        let input_vq = device_vq_base(0);
        let input_device = VirtioBlockDevice::new(
            input_backing,
            sector_size as u64,
            sector_size as u64,
            true,
            input_mmio,
            input_vq,
        );
        let input_device = Arc::new(Mutex::new(input_device));
        device_set.add_device(Arc::clone(&input_device), true);
        io_events.push(IoEvent::new(input_mmio)?);
        Some(stub)
    } else {
        let opened = open_chain_devices(
            old_chain_parents,
            sector_size as u64,
            &mut device_set,
            &mut io_events,
            0,
            "rebase-old",
        )?;
        if let Some(chain) = new_chain {
            open_chain_devices(
                chain,
                sector_size as u64,
                &mut device_set,
                &mut io_events,
                opened,
                "rebase-new",
            )?;
        }
        None
    };

    // Output device — overlay, attached at the slot after all
    // inputs. When `total_input_devices == 0` we have a 1-slot
    // stub, so the overlay sits at slot 1; otherwise it sits at
    // `total_input_devices`.
    let output_slot = if total_input_devices == 0 {
        1
    } else {
        total_input_devices
    };
    let output_mmio = device_set.device_mmio_base(output_slot);
    let output_vq = device_vq_base(output_slot);
    let output_device = VirtioBlockDevice::new(
        output_backing,
        output_capacity_hint,
        sector_size as u64,
        false,
        output_mmio,
        output_vq,
    );
    let output_device = Arc::new(Mutex::new(output_device));
    device_set.add_device(Arc::clone(&output_device), false);
    io_events.push(IoEvent::new(output_mmio)?);

    // --- Write the combined chain config at CHAIN_CONFIG_ADDR ----------
    // The guest's safe-mode runner indexes `chain_config.devices[]`
    // by input device slot; lay the old chain down and then the new
    // chain in the same order they were attached so slot N in the
    // guest matches `devices[N]`. Unsafe mode ignores chain config.
    //
    // These are two independent chains, not one: the new backing
    // chain is not behind the old one. They get a segment each, so
    // the guest is never told that the first device of the new chain
    // is a parent of the last device of the old one. The entries are
    // written here rather than through `write_chain_config`, which
    // takes a single chain and so cannot describe this.
    let devices_base = chain_devices_base();
    let mut segments: Vec<shared::ChainSegment> = Vec::new();
    let mut written = 0usize;
    // One cursor across both chains: the guest requires the devices'
    // slices to tile the extent table from its first entry in device
    // order, so the second chain's descriptors carry on from where the
    // first's stopped.
    let mut extent_count = 0usize;
    for chain in [Some(old_chain_parents), new_chain].into_iter().flatten() {
        let count = write_chain_device_entries(
            &guest_mem,
            chain,
            devices_base,
            written,
            &mut extent_count,
        )?;
        // A detach with no parents, or a rebase onto a chain with
        // nothing to attach, contributes no devices. An empty segment
        // would be a chain with no top image, so skip it rather than
        // declare one.
        if count > 0 {
            segments.push(shared::ChainSegment {
                first: written as u32,
                count: count as u32,
            });
            written += count;
        }
    }
    // The guest derives its own device count from the RebaseConfig
    // chain extents written above, not from `device_count`, so the two
    // must agree or its segmentation check will refuse a sound config.
    // A real error rather than a debug assertion: a release build is
    // what ships, and without this the guest refuses the segmentation
    // and the user sees a generic failure with no clue that the host
    // built it wrong. `write_chain_config_header` reports a bad
    // segmentation the same way.
    let expected_devices = old_chain_input_devices + new_chain_input_devices;
    if written != expected_devices {
        return Err(format!(
            "chain config describes {written} devices but the RebaseConfig \
             chain extents describe {expected_devices} \
             ({old_chain_input_devices} old + {new_chain_input_devices} new)"
        )
        .into());
    }
    if written > 0 {
        write_chain_config_header(&guest_mem, written, &segments, extent_count)?;
        debug!(
            "Wrote chain config at 0x{CHAIN_CONFIG_ADDR:x} ({written} devices, {} chains, \
             {extent_count} extents)",
            segments.len()
        );
    }

    let guest_mem = Arc::new(guest_mem);
    let vmm_stats = Arc::new(Mutex::new(VmmStats::new()));

    let mut io_thread: Option<io_thread::IoThread> = None;
    let mut registered_count = 0usize;
    let mut registration_failed = false;
    for evt in io_events.iter_mut() {
        if let Err(e) = evt.register(&vm) {
            debug!("ioeventfd: failed to register ({e:?}), falling back to VM exits");
            registration_failed = true;
            break;
        }
        registered_count += 1;
    }
    if registration_failed {
        for evt in io_events.iter_mut().take(registered_count) {
            let _ = evt.unregister(&vm);
        }
    }
    let all_registered = !registration_failed;
    if all_registered && !io_events.is_empty() {
        let io_devices = device_set.create_io_devices(io_events);
        io_thread = Some(io_thread::IoThread::new(
            io_devices,
            Arc::clone(&guest_mem),
            Arc::clone(&vmm_stats),
        ));
    }

    // --- vCPU setup ------------------------------------------------------
    let mut vcpu = vm.create_vcpu(0)?;
    setup_cpuid(&kvm, &vcpu)?;
    let mut sregs = vcpu.get_sregs()?;
    setup_sregs(&mut sregs);
    vcpu.set_sregs(&sregs)?;
    let mut regs = vcpu.get_regs()?;
    setup_regs(&mut regs);
    vcpu.set_regs(&regs)?;

    let mut serial_decoder = SerialDecoder::new();
    let mut serial_transmitter = SerialTransmitter::new();
    let mut debug_buffer = DebugBuffer::new();

    // Inputs + output device config. If we used a stub, treat
    // the stub as a single input so the guest's core init
    // matches what's actually attached.
    let input_device_count = if total_input_devices == 0 {
        1
    } else {
        total_input_devices
    };
    let config = vmm_config_chain_with_output(sector_size, sector_size, input_device_count, 100);
    serial_transmitter.queue_config(&config);

    // --- Run the vCPU loop ----------------------------------------------
    let mut result_seen = false;
    let mut harvested = RebaseRunResult {
        overlay_format,
        mode: if flags & REBASE_CONFIG_FLAG_UNSAFE != 0 {
            shared::RebaseResult::MODE_UNSAFE
        } else {
            shared::RebaseResult::MODE_SAFE
        },
        clusters_copied: 0,
        bytes_copied: 0,
        error: shared::RebaseResult::ERROR_OK,
    };
    let mut vm_error: Option<String> = None;

    loop {
        match run_guest(&mut vcpu, &io_thread)? {
            VcpuExit::Hlt => {
                vmm_stats.lock().expect("lock poisoned").record_hlt();
                break;
            }
            VcpuExit::IoOut(port, data) => {
                vmm_stats.lock().expect("lock poisoned").record_io_out();
                if port == SERIAL_PORT {
                    for &byte in data {
                        if let Some(msg) = serial_decoder.add_byte(byte) {
                            if let Some(guest_::GuestMessage_::Payload::RebaseResult(r)) =
                                &msg.payload
                            {
                                harvested.overlay_format = match r.overlay_format.as_str() {
                                    "qcow2" => IMAGE_FORMAT_QCOW2,
                                    "vmdk" => IMAGE_FORMAT_VMDK4,
                                    "raw" => IMAGE_FORMAT_RAW,
                                    _ => overlay_format,
                                };
                                harvested.mode = match r.mode.as_str() {
                                    "unsafe" => shared::RebaseResult::MODE_UNSAFE,
                                    _ => shared::RebaseResult::MODE_SAFE,
                                };
                                harvested.clusters_copied = r.clusters_copied;
                                harvested.bytes_copied = r.bytes_copied;
                                harvested.error = r.error;
                                result_seen = true;
                            } else if verbose {
                                debug!("{}", format_message(&msg));
                            }
                        }
                    }
                } else if port == DEBUG_PORT {
                    for &byte in data {
                        if let Some(line) = debug_buffer.add_byte(byte) {
                            debug!("[GUEST] {line}");
                        }
                    }
                } else {
                    debug!("IO OUT: port=0x{port:x}, data={data:?}");
                }
            }
            VcpuExit::IoIn(port, data) => {
                vmm_stats.lock().expect("lock poisoned").record_io_in();
                if port == SERIAL_PORT {
                    for byte in data.iter_mut() {
                        *byte = serial_transmitter.next_byte().unwrap_or(0);
                    }
                } else if port == SERIAL_PORT + 5 {
                    let mut lsr = 0x60u8;
                    if serial_transmitter.has_data() {
                        lsr |= 0x01;
                    }
                    data[0] = lsr;
                } else {
                    for byte in data {
                        *byte = 0;
                    }
                }
            }
            VcpuExit::MmioRead(addr, data) => {
                vmm_stats.lock().expect("lock poisoned").record_mmio_read();
                let value = device_set.mmio_read(addr);
                write_mmio_data(data, value);
            }
            VcpuExit::MmioWrite(addr, data) => {
                vmm_stats.lock().expect("lock poisoned").record_mmio_write();
                let value = read_mmio_data(data);
                if let Some((device_index, should_process)) = device_set.mmio_write(addr, value) {
                    if io_thread.is_none() && should_process {
                        device_set.process_queue_for_device(
                            device_index,
                            &guest_mem,
                            &vmm_stats,
                        )?;
                    }
                }
            }
            VcpuExit::Shutdown => {
                vmm_stats.lock().expect("lock poisoned").record_shutdown();
                vm_error = Some("VM shutdown (triple fault)".to_string());
                break;
            }
            VcpuExit::FailEntry(reason, cpu) => {
                vmm_stats.lock().expect("lock poisoned").record_fail_entry();
                vm_error = Some(format!("VM entry failed: reason=0x{reason:x}, cpu={cpu}"));
                break;
            }
            exit => {
                vmm_stats.lock().expect("lock poisoned").record_unknown();
                vm_error = Some(format!("unexpected VM exit: {exit:?}"));
                break;
            }
        }
    }

    if let Some(mut thread) = io_thread {
        thread.stop();
    }

    if log::log_enabled!(log::Level::Debug) {
        vmm_stats.lock().expect("lock poisoned").display();
    }

    if let Some(error) = vm_error {
        return Err(error.into());
    }
    // A differencing source in the old or new chain is refused inside
    // `init_chain_states`, which then fails the run with the generic
    // ERROR_PARSE_FAILED. Prefer the captured reason, matching convert,
    // dd, compare and bench.
    if serial_decoder.last_differencing_refusal.is_some() {
        return Err(serial_decoder
            .differencing_refusal_error("rebase", DifferencingComposition::Supported)
            .into());
    }
    // A corrupt qcow2 L2 entry in the old chain is refused inside the
    // chain reader. Prefer the captured reason, matching convert, dd,
    // compare and bench.
    if serial_decoder.l2_entry_refused() {
        return Err(serial_decoder.l2_entry_refusal_error("rebase").into());
    }
    // Likewise a VHD block whose BAT entry places it on the image's own
    // structure: refused inside the chain reader, which has no result
    // struct to carry the reason either, so it travels by name.
    if serial_decoder.vhd_block_placement_refused() {
        return Err(serial_decoder
            .vhd_block_placement_refusal_error("rebase")
            .into());
    }
    if !result_seen {
        return Err(serial_decoder.no_result_error("rebase").into());
    }
    Ok(harvested)
}

/// Map a u32 image-format code (as stored in CommitConfig and
/// the per-format probe results) back to the chain crate's
/// `ImageFormat` enum so the host can build `ChainImage`
/// entries for `write_chain_config` and `open_chain_devices_rw`.
fn image_format_from_u32(code: u32) -> ImageFormat {
    match code {
        IMAGE_FORMAT_QCOW2 => ImageFormat::Qcow2,
        IMAGE_FORMAT_VMDK4 => ImageFormat::Vmdk4,
        IMAGE_FORMAT_VMDK3 => ImageFormat::Vmdk3,
        IMAGE_FORMAT_VHD => ImageFormat::Vhd,
        IMAGE_FORMAT_VHDX => ImageFormat::Vhdx,
        IMAGE_FORMAT_QCOW1 => ImageFormat::Qcow1,
        IMAGE_FORMAT_LUKS => ImageFormat::Luks,
        IMAGE_FORMAT_RAW => ImageFormat::Raw,
        _ => ImageFormat::Unknown,
    }
}

/// Launch the commit guest binary, wait for the
/// `CommitResultMessage`. Modelled on `run_rebase_guest` with
/// the device layout flipped: the overlay is input slot 0
/// opened RW (the guest uses `write_input_sector(0, ...)` for
/// the overlay-clear pass), the backing's own ancestor chain
/// fills input slots 1..N opened RO (forward-compat — v1's
/// guest ignores those slots), and the backing being committed
/// into is the output device opened RW.
#[allow(clippy::too_many_arguments)]
fn run_commit_guest(
    core_code: &[u8],
    operation_code: &[u8],
    overlay_format: u32,
    backing_format: u32,
    flags: u32,
    sector_size: u32,
    overlay_cluster_size: u32,
    backing_cluster_size: u32,
    overlay_virtual_size: u64,
    backing_virtual_size: u64,
    overlay_path: &Path,
    output_backing: BackingStore,
    output_capacity_hint: u64,
    backing_parents: &BackingChain,
    verbose: bool,
) -> Result<CommitRunResult, Box<dyn std::error::Error>> {
    // --- KVM / VM / guest memory setup ----------------------------------
    let kvm = Kvm::new()?;
    debug!("KVM API version: {}", kvm.get_api_version());

    let kvm_stats_checker = kvm_stats::KvmStatsChecker::new(&kvm);
    kvm_stats_checker.display_status();

    let vm = kvm.create_vm()?;
    let guest_mem = create_guest_memory(GUEST_MEM_SIZE)?;

    let region = guest_mem
        .find_region(GuestAddress(0))
        .expect("guest memory has a region at address 0");
    let host_addr = region.as_ptr() as u64;
    let mem_region = kvm_userspace_memory_region {
        slot: 0,
        guest_phys_addr: 0,
        memory_size: GUEST_MEM_SIZE,
        userspace_addr: host_addr,
        flags: 0,
    };
    // SAFETY: mem_region.userspace_addr points to a valid
    // GuestMemoryMmap allocation that outlives the VM.
    unsafe {
        vm.set_user_memory_region(mem_region)?;
    }
    setup_gdt(&guest_mem)?;
    setup_page_tables(&guest_mem, GUEST_MEM_SIZE)?;
    guest_mem.write_slice(core_code, GuestAddress(GUEST_CODE_BASE))?;
    guest_mem.write_slice(operation_code, GuestAddress(OPERATION_LOAD_ADDR))?;

    // --- Write CommitConfig at OPERATION_CONFIG_ADDR --------------------
    // Layout (must match shared::CommitConfig exactly):
    //    0: magic                  u32 ("COMM")
    //    4: overlay_format         u32
    //    8: backing_format         u32
    //   12: flags                  u32
    //   16: sector_size            u32
    //   20: overlay_cluster_size   u32
    //   24: backing_cluster_size   u32
    //   28: _pad                   u32
    //   32: overlay_virtual_size   u64
    //   40: backing_virtual_size   u64
    //   48: backing_chain_first    u32
    //   52: backing_chain_count    u32
    //   56: _reserved              [u8; 64]
    let backing_chain_first = 1u32; // slot 0 is the overlay
    let backing_chain_count = backing_parents.total_devices() as u32;

    guest_mem.write_obj(COMMIT_CONFIG_MAGIC, GuestAddress(OPERATION_CONFIG_ADDR))?;
    guest_mem.write_obj(overlay_format, GuestAddress(OPERATION_CONFIG_ADDR + 4))?;
    guest_mem.write_obj(backing_format, GuestAddress(OPERATION_CONFIG_ADDR + 8))?;
    guest_mem.write_obj(flags, GuestAddress(OPERATION_CONFIG_ADDR + 12))?;
    guest_mem.write_obj(sector_size, GuestAddress(OPERATION_CONFIG_ADDR + 16))?;
    guest_mem.write_obj(
        overlay_cluster_size,
        GuestAddress(OPERATION_CONFIG_ADDR + 20),
    )?;
    guest_mem.write_obj(
        backing_cluster_size,
        GuestAddress(OPERATION_CONFIG_ADDR + 24),
    )?;
    // _pad at offset 28 stays zero from page-zeroed memory.
    guest_mem.write_obj(
        overlay_virtual_size,
        GuestAddress(OPERATION_CONFIG_ADDR + 32),
    )?;
    guest_mem.write_obj(
        backing_virtual_size,
        GuestAddress(OPERATION_CONFIG_ADDR + 40),
    )?;
    guest_mem.write_obj(
        backing_chain_first,
        GuestAddress(OPERATION_CONFIG_ADDR + 48),
    )?;
    guest_mem.write_obj(
        backing_chain_count,
        GuestAddress(OPERATION_CONFIG_ADDR + 52),
    )?;
    // _reserved at offset 56 stays zero from page-zeroed memory.

    debug!(
        "Wrote commit config at 0x{:x} (overlay_format={}, backing_format={}, \
         flags=0x{:x}, backing_chain=[{}..+{}))",
        OPERATION_CONFIG_ADDR,
        overlay_format,
        backing_format,
        flags,
        backing_chain_first,
        backing_chain_count,
    );

    // --- Set up devices --------------------------------------------------
    // Device layout (MMIO slot order):
    //   0:                       overlay (input, RW)
    //   [1..1+backing_parents):  backing's parents (input, RO)
    //   [1+backing_parents]:     backing (output, RW)
    //
    // The combined chain is what the guest's per-side decoder
    // consumes via `write_chain_config`. open_chain_devices_rw
    // takes `rw_slots = &[0]` so only the overlay is RW.
    let mut device_set = DeviceSet::new(&guest_mem);
    let mut io_events: Vec<IoEvent> = Vec::new();

    // Build the overlay's ChainImage from the probe results
    // plus the file size from the filesystem. The guest's
    // chain_config consumer reads back format / virtual_size /
    // cluster_size / actual_size for each slot.
    let overlay_actual_size = std::fs::metadata(overlay_path)
        .map(|m| m.len())
        .unwrap_or(0);
    let overlay_image = ChainImage {
        path: overlay_path.to_path_buf(),
        format: image_format_from_u32(overlay_format),
        virtual_size: overlay_virtual_size,
        actual_size: overlay_actual_size,
        cluster_size: overlay_cluster_size,
        backing_file_raw: None,
        flags: 0,
        external_data_files: Vec::new(),
    };

    // The overlay the operator named is pushed first, so the combined
    // chain's top is an argument however the backing's parents were reached.
    let mut combined_chain = BackingChain::new(PathOrigin::Argument);
    combined_chain.push(overlay_image);
    for img in backing_parents.images() {
        combined_chain.push(img.clone());
    }

    let total_input_devices = open_chain_devices_rw(
        &combined_chain,
        sector_size as u64,
        &mut device_set,
        &mut io_events,
        0,
        "commit",
        &[0],
        // Commit's overlay-clear only zeroes existing L2 / refcount
        // entries in place; the RW overlay never grows, so no hint.
        None,
    )?;

    // Output device — backing, attached at the slot
    // immediately after the combined input chain.
    let output_slot = total_input_devices;
    let output_mmio = device_set.device_mmio_base(output_slot);
    let output_vq = device_vq_base(output_slot);
    let output_device = VirtioBlockDevice::new(
        output_backing,
        output_capacity_hint,
        sector_size as u64,
        false,
        output_mmio,
        output_vq,
    );
    let output_device = Arc::new(Mutex::new(output_device));
    device_set.add_device(Arc::clone(&output_device), false);
    io_events.push(IoEvent::new(output_mmio)?);

    // --- Write the combined chain config at CHAIN_CONFIG_ADDR ----------
    // The guest's per-side decoder indexes
    // `chain_config.devices[]` by input slot; the order is
    // overlay (slot 0) + backing's ancestor chain (slots 1..N).
    if combined_chain.total_devices() > 0 {
        write_chain_config(&guest_mem, &combined_chain)?;
    }

    let guest_mem = Arc::new(guest_mem);
    let vmm_stats = Arc::new(Mutex::new(VmmStats::new()));

    let mut io_thread: Option<io_thread::IoThread> = None;
    let mut registered_count = 0usize;
    let mut registration_failed = false;
    for evt in io_events.iter_mut() {
        if let Err(e) = evt.register(&vm) {
            debug!("ioeventfd: failed to register ({e:?}), falling back to VM exits");
            registration_failed = true;
            break;
        }
        registered_count += 1;
    }
    if registration_failed {
        for evt in io_events.iter_mut().take(registered_count) {
            let _ = evt.unregister(&vm);
        }
    }
    let all_registered = !registration_failed;
    if all_registered && !io_events.is_empty() {
        let io_devices = device_set.create_io_devices(io_events);
        io_thread = Some(io_thread::IoThread::new(
            io_devices,
            Arc::clone(&guest_mem),
            Arc::clone(&vmm_stats),
        ));
    }

    // --- vCPU setup ------------------------------------------------------
    let mut vcpu = vm.create_vcpu(0)?;
    setup_cpuid(&kvm, &vcpu)?;
    let mut sregs = vcpu.get_sregs()?;
    setup_sregs(&mut sregs);
    vcpu.set_sregs(&sregs)?;
    let mut regs = vcpu.get_regs()?;
    setup_regs(&mut regs);
    vcpu.set_regs(&regs)?;

    let mut serial_decoder = SerialDecoder::new();
    let mut serial_transmitter = SerialTransmitter::new();
    let mut debug_buffer = DebugBuffer::new();

    let config = vmm_config_chain_with_output(sector_size, sector_size, total_input_devices, 100);
    serial_transmitter.queue_config(&config);

    // --- Run the vCPU loop ----------------------------------------------
    let mut result_seen = false;
    let mut harvested = CommitRunResult {
        overlay_format,
        backing_format,
        clusters_committed: 0,
        bytes_committed: 0,
        overlay_clusters_cleared: 0,
        error: shared::CommitResult::ERROR_OK,
    };
    let mut vm_error: Option<String> = None;

    loop {
        match run_guest(&mut vcpu, &io_thread)? {
            VcpuExit::Hlt => {
                vmm_stats.lock().expect("lock poisoned").record_hlt();
                break;
            }
            VcpuExit::IoOut(port, data) => {
                vmm_stats.lock().expect("lock poisoned").record_io_out();
                if port == SERIAL_PORT {
                    for &byte in data {
                        if let Some(msg) = serial_decoder.add_byte(byte) {
                            if let Some(guest_::GuestMessage_::Payload::CommitResult(r)) =
                                &msg.payload
                            {
                                harvested.overlay_format = match r.overlay_format.as_str() {
                                    "qcow2" => IMAGE_FORMAT_QCOW2,
                                    "vmdk" => IMAGE_FORMAT_VMDK4,
                                    "raw" => IMAGE_FORMAT_RAW,
                                    _ => overlay_format,
                                };
                                harvested.backing_format = match r.backing_format.as_str() {
                                    "qcow2" => IMAGE_FORMAT_QCOW2,
                                    "vmdk" => IMAGE_FORMAT_VMDK4,
                                    "raw" => IMAGE_FORMAT_RAW,
                                    _ => backing_format,
                                };
                                harvested.clusters_committed = r.clusters_committed;
                                harvested.bytes_committed = r.bytes_committed;
                                harvested.overlay_clusters_cleared = r.overlay_clusters_cleared;
                                harvested.error = r.error;
                                result_seen = true;
                            } else if verbose {
                                debug!("{}", format_message(&msg));
                            }
                        }
                    }
                } else if port == DEBUG_PORT {
                    for &byte in data {
                        if let Some(line) = debug_buffer.add_byte(byte) {
                            debug!("[GUEST] {line}");
                        }
                    }
                } else {
                    debug!("IO OUT: port=0x{port:x}, data={data:?}");
                }
            }
            VcpuExit::IoIn(port, data) => {
                vmm_stats.lock().expect("lock poisoned").record_io_in();
                if port == SERIAL_PORT {
                    for byte in data.iter_mut() {
                        *byte = serial_transmitter.next_byte().unwrap_or(0);
                    }
                } else if port == SERIAL_PORT + 5 {
                    let mut lsr = 0x60u8;
                    if serial_transmitter.has_data() {
                        lsr |= 0x01;
                    }
                    data[0] = lsr;
                } else {
                    for byte in data {
                        *byte = 0;
                    }
                }
            }
            VcpuExit::MmioRead(addr, data) => {
                vmm_stats.lock().expect("lock poisoned").record_mmio_read();
                let value = device_set.mmio_read(addr);
                write_mmio_data(data, value);
            }
            VcpuExit::MmioWrite(addr, data) => {
                vmm_stats.lock().expect("lock poisoned").record_mmio_write();
                let value = read_mmio_data(data);
                if let Some((device_index, should_process)) = device_set.mmio_write(addr, value) {
                    if io_thread.is_none() && should_process {
                        device_set.process_queue_for_device(
                            device_index,
                            &guest_mem,
                            &vmm_stats,
                        )?;
                    }
                }
            }
            VcpuExit::Shutdown => {
                vmm_stats.lock().expect("lock poisoned").record_shutdown();
                vm_error = Some("VM shutdown (triple fault)".to_string());
                break;
            }
            VcpuExit::FailEntry(reason, cpu) => {
                vmm_stats.lock().expect("lock poisoned").record_fail_entry();
                vm_error = Some(format!("VM entry failed: reason=0x{reason:x}, cpu={cpu}"));
                break;
            }
            exit => {
                vmm_stats.lock().expect("lock poisoned").record_unknown();
                vm_error = Some(format!("unexpected VM exit: {exit:?}"));
                break;
            }
        }
    }

    if let Some(mut thread) = io_thread {
        thread.stop();
    }

    if log::log_enabled!(log::Level::Debug) {
        vmm_stats.lock().expect("lock poisoned").display();
    }

    if let Some(error) = vm_error {
        return Err(error.into());
    }
    if !result_seen {
        return Err(serial_decoder.no_result_error("commit").into());
    }
    Ok(harvested)
}

/// Run the config operation (display or validate configuration)
fn run_config(args: ConfigArgs) -> Result<(), Box<dyn std::error::Error>> {
    if args.validate {
        // Validate config files
        let errors = config::validate_config_files();
        if errors.is_empty() {
            println!("All configuration files are valid.");
            Ok(())
        } else {
            eprintln!("Configuration errors found:");
            for (path, error) in &errors {
                eprintln!("  {}: {}", path.display(), error);
            }
            Err("configuration validation failed".into())
        }
    } else {
        // Display effective configuration
        let tracked = config::load_config();
        let output = config::format_config(&tracked, args.show_sources);
        print!("{output}");
        Ok(())
    }
}

/// Run the info operation (format detection)
#[expect(
    clippy::too_many_lines,
    reason = "a linear VM bring-up and one result message decoded field by field"
)]
fn run_info(args: InfoArgs, verbose: bool) -> Result<(), Box<dyn std::error::Error>> {
    // Validate sector size (must be power of 2, 512 to 64KB)
    if !(512..=MAX_SECTOR_SIZE).contains(&args.sector_size) || !args.sector_size.is_power_of_two() {
        return Err(format!(
            "sector size must be a power of 2, 512 to {} (got {})",
            MAX_SECTOR_SIZE, args.sector_size
        )
        .into());
    }

    // What the argument is -- a path or a URL -- decides how the device's
    // bytes are read, and it is settled before anything is opened: an
    // argument naming a scheme instar does not serve has to say so, rather
    // than being opened as a path and reported as a missing file.
    let input_source = fetch::classify_input(&args.input)?;
    // The name a failure is reported under: the path for an input that has
    // one, and for an input that has not, the URL without its query.
    let input_display = fetch::input_display(&input_source);
    // The name the *result* is reported under, which is the whole URL: the
    // `image:` line is what `qemu-img info` prints for a remote source, and
    // it answers a question the user asked about that exact URL.
    let result_name = fetch::input_display_unredacted(&input_source);

    // Handle --chain flag: discover and display backing file chain
    if args.chain {
        // Refused for a URL rather than served. Chain discovery walks from
        // the image to its parents and opens each one on this side, so with
        // a URL naming a local file it would succeed while never reading a
        // byte through the fetcher -- a feature that looks supported and is
        // not. Discovering a chain through a fetcher is its own piece of
        // work.
        if !matches!(input_source, fetch::InputSource::Path(_)) {
            return Err(
                "instar cannot discover a backing chain over a URL yet; pass a local path".into(),
            );
        }
        let input_path: &Path = input_source.local_path()?;
        let security_config = config::load_config().config.security;

        // `info` composes nothing, so it states no composition
        // capability; `ChainUse::Report` is what decides that it
        // resolves a differencing parent, and fails soft when it
        // cannot.
        match discover_backing_chain(
            input_path,
            PathOrigin::Argument,
            args.sector_size,
            &security_config,
            ChainUse::Report,
            DifferencingComposition::Unsupported,
        ) {
            Ok(chain) => {
                if args.output == "json" {
                    print_backing_chain_json(&chain, args.ignore_quirks);
                } else {
                    print_backing_chain(&chain, args.ignore_quirks);
                }
                return Ok(());
            }
            Err(e) => {
                return Err(format!("error discovering backing chain: {e}").into());
            }
        }
    }

    // Determine output profile (from --qemu-version flag or by detection)
    let profile = resolve_output_profile(args.qemu_version.as_deref())?;

    // Auto-discover binaries in same directory as executable
    let core_path = get_binary_path("core.bin");
    let operation_path = get_binary_path("info.bin");

    // Load core binary (device init, call table setup)
    let core_code = load_guest_binary(
        core_path
            .to_str()
            .ok_or("core binary path is not valid UTF-8")?,
    )?;
    debug!(
        "Loaded core binary: {} bytes from {}",
        core_code.len(),
        core_path.display()
    );

    // Load operation binary (info)
    let operation_code = load_guest_binary(
        operation_path
            .to_str()
            .ok_or("operation binary path is not valid UTF-8")?,
    )?;
    debug!(
        "Loaded operation binary: {} bytes from {}",
        operation_code.len(),
        operation_path.display()
    );

    // Open the input, and take from the host side the two figures that are
    // not in the image: its length and its allocation.
    //
    // The length comes from the protocol for every input a fetcher serves,
    // because that is the only size a fetcher reading from somewhere other
    // than a local file can report. The allocation is `st_blocks` of a file
    // on this machine, so an input that is not one has none, and the column
    // says so rather than being given a zero.
    let mut input = fetch::open_info_input(&input_source, verbose, args.spool.directory())?;
    let input_size = input.apparent_size;

    // VMDK monolithicFlat descriptor pre-flight validation, which is also
    // where a descriptor named by a URL is refused: its extents are sibling
    // files of the descriptor and nobody can resolve a sibling of a URL.
    // After the input is opened rather than before it, because telling a
    // descriptor from any other image means reading its first bytes, and for
    // a remote input the only way to read a byte is through the fetcher.
    let vmdk_flat_resolved = fetch::vmdk_flat_preflight(&input_source, &mut input)?;
    // The redacted name, not the argument as typed: a verbose run's
    // diagnostics are stderr like any failure, and a line naming the input
    // has no more need of the credential in its query than a failure has.
    debug!(
        "Input: {} ({} bytes, {} sectors @ {} bytes/sector)",
        input_display,
        input_size,
        input_size / args.sector_size as u64,
        args.sector_size
    );

    // Parse --max-guest-memory for LUKS v2 Argon2id support
    let guest_mem_size: u64 = if let Some(ref mem_str) = args.max_guest_memory {
        let requested = parse_memory_size(mem_str)?;
        if requested < GUEST_MEM_SIZE {
            return Err(format!(
                "--max-guest-memory must be at least {}MB (got {})",
                GUEST_MEM_SIZE / (1024 * 1024),
                mem_str
            )
            .into());
        }
        debug!("Using {requested} bytes of guest memory (--max-guest-memory {mem_str})");
        requested
    } else {
        GUEST_MEM_SIZE
    };

    // Open KVM
    let kvm = Kvm::new()?;
    debug!("KVM API version: {}", kvm.get_api_version());

    // Check KVM binary statistics capability
    let kvm_stats_checker = kvm_stats::KvmStatsChecker::new(&kvm);
    kvm_stats_checker.display_status();

    // Create VM
    let vm = kvm.create_vm()?;
    debug!("Created VM");

    // Create guest memory
    let guest_mem = create_guest_memory(guest_mem_size)?;
    debug!("Allocated {guest_mem_size} bytes of guest memory");

    // Get the memory region for KVM registration
    let region = guest_mem
        .find_region(GuestAddress(0))
        .expect("guest memory has a region at address 0");
    let host_addr = region.as_ptr() as u64;

    // Set up KVM memory region
    let mem_region = kvm_userspace_memory_region {
        slot: 0,
        guest_phys_addr: 0,
        memory_size: guest_mem_size,
        userspace_addr: host_addr,
        flags: 0,
    };
    // SAFETY: mem_region.userspace_addr points to a valid GuestMemoryMmap
    // allocation that outlives the VM. The slot/guest_phys_addr are unique
    // per operation entry point. KVM requires this call to be unsafe but
    // the memory contract is satisfied.
    unsafe {
        vm.set_user_memory_region(mem_region)?;
    }
    debug!("Configured memory region");

    // Set up GDT
    setup_gdt(&guest_mem)?;
    debug!("Set up GDT at 0x{GDT_BASE:x}");

    // Set up page tables (identity map, covers guest memory + MMIO region)
    setup_page_tables(&guest_mem, guest_mem_size)?;
    debug!("Set up page tables at 0x{PAGE_TABLE_BASE:x}");

    // Load core binary at GUEST_CODE_BASE (0x10000)
    guest_mem.write_slice(&core_code, GuestAddress(GUEST_CODE_BASE))?;
    debug!("Loaded core binary at 0x{GUEST_CODE_BASE:x}");

    // Load operation binary at OPERATION_LOAD_ADDR (0x30000)
    guest_mem.write_slice(&operation_code, GuestAddress(OPERATION_LOAD_ADDR))?;
    debug!("Loaded operation binary at 0x{OPERATION_LOAD_ADDR:x}");

    // Write InfoConfig at OPERATION_CONFIG_ADDR
    // Layout: magic (u32), flags (u32), passphrase_len (u32), _pad (u32), passphrase (256 bytes)
    let mut info_flags: u32 = INFO_CONFIG_FLAG_DETAILED | INFO_CONFIG_FLAG_SECURITY_CHECK;
    if args.unsafe_quirks {
        info_flags |= INFO_CONFIG_FLAG_UNSAFE_QUIRKS;
    }
    if args.extra_detail {
        info_flags |= INFO_CONFIG_FLAG_EXTRA_DETAIL;
    }
    if verbose {
        info_flags |= INFO_CONFIG_FLAG_VERBOSE;
    }
    guest_mem.write_obj(INFO_CONFIG_MAGIC, GuestAddress(OPERATION_CONFIG_ADDR))?;
    guest_mem.write_obj(info_flags, GuestAddress(OPERATION_CONFIG_ADDR + 4))?;

    // Resolve LUKS passphrase from --luks-passphrase or --luks-passphrase-file
    let passphrase = if let Some(ref pp) = args.luks_passphrase {
        Some(pp.clone())
    } else if let Some(ref path) = args.luks_passphrase_file {
        let content = std::fs::read_to_string(path)
            .map_err(|e| format!("failed to read passphrase file '{path}': {e}"))?;
        // Strip trailing newline (like how most tools read key files)
        Some(content.trim_end_matches('\n').to_string())
    } else {
        None
    };

    // Write passphrase to guest config if provided
    if let Some(ref pp) = passphrase {
        let pp_bytes = pp.as_bytes();
        if pp_bytes.len() > shared::INFO_CONFIG_MAX_PASSPHRASE {
            return Err(format!(
                "passphrase too long ({} bytes, max {})",
                pp_bytes.len(),
                shared::INFO_CONFIG_MAX_PASSPHRASE
            )
            .into());
        }
        guest_mem.write_obj(
            pp_bytes.len() as u32,
            GuestAddress(OPERATION_CONFIG_ADDR + 8),
        )?;
        guest_mem
            .write_slice(pp_bytes, GuestAddress(OPERATION_CONFIG_ADDR + 16))
            .map_err(|e| format!("failed to write passphrase to guest memory: {e}"))?;
        debug!(
            "Wrote LUKS passphrase ({} bytes) to guest config",
            pp_bytes.len()
        );
    }

    // Write argon2_mem_size to InfoConfig (offset 272 = 4+4+4+4+256)
    let argon2_mem_size: u64 = guest_mem_size.saturating_sub(GUEST_MEM_SIZE);
    guest_mem.write_obj(argon2_mem_size, GuestAddress(OPERATION_CONFIG_ADDR + 272))?;

    // The length of the file on device 0 (offset 280), which the guest
    // counts a trailing footer and a LUKS payload back from: the device's
    // capacity is that length rounded up to a whole sector, so neither can
    // be found from the capacity. `device_size` and not `apparent_size`,
    // because a device node's stat carries no length (#1030) and a remote
    // object has only the length its protocol reported.
    guest_mem.write_obj(input.device_size, GuestAddress(OPERATION_CONFIG_ADDR + 280))?;

    debug!(
        "Wrote info config at 0x{OPERATION_CONFIG_ADDR:x} (flags=0x{info_flags:x}, \
         argon2_mem_size={argon2_mem_size}, input_byte_length={})",
        input.device_size
    );

    // Create device set for managing virtio-block devices
    let mut device_set = DeviceSet::new(&guest_mem);

    // Create virtio-block device (input only for info operation)
    // Device index 0 = primary input
    let input_mmio = device_set.device_mmio_base(0);
    let input_vq = device_vq_base(0);
    let input_device = VirtioBlockDevice::new(
        input.backing,
        input.device_size,
        args.sector_size as u64,
        true, // read-only
        input_mmio,
        input_vq,
    );
    debug!("Created virtio-block device at MMIO 0x{input_mmio:x}, VQ 0x{input_vq:x}");
    debug!("  Sector size: {} bytes", input_device.sector_size());

    // Wrap device in Arc<Mutex<>> and add to device set
    let input_device = Arc::new(Mutex::new(input_device));
    device_set.add_device(Arc::clone(&input_device), true);

    // Wrap guest memory in Arc for sharing
    let guest_mem = Arc::new(guest_mem);

    // Create shared statistics tracker
    let vmm_stats = Arc::new(Mutex::new(VmmStats::new()));

    // Set up ioeventfd for queue notifications
    let mut io_thread: Option<io_thread::IoThread> = None;
    let mut input_evt = IoEvent::new(input_mmio)?;

    match input_evt.register(&vm) {
        Ok(()) => {
            debug!("ioeventfd: enabled for queue notifications (with I/O thread)");

            // Create IoDevice entries via DeviceSet
            let io_devices = device_set.create_io_devices(vec![input_evt]);

            // Start the I/O thread
            io_thread = Some(io_thread::IoThread::new(
                io_devices,
                Arc::clone(&guest_mem),
                Arc::clone(&vmm_stats),
            ));
        }
        Err(e) => {
            debug!("ioeventfd: failed to register ({e:?}), falling back to VM exits");
        }
    }

    // Create vCPU
    let mut vcpu = vm.create_vcpu(0)?;
    setup_cpuid(&kvm, &vcpu)?;
    debug!("Created vCPU");

    // Set up registers
    let mut sregs = vcpu.get_sregs()?;
    setup_sregs(&mut sregs);
    vcpu.set_sregs(&sregs)?;
    debug!("Configured special registers for long mode");

    let mut regs = vcpu.get_regs()?;
    setup_regs(&mut regs);
    vcpu.set_regs(&regs)?;
    debug!(
        "Configured general registers (RIP=0x{:x}, RSP=0x{:x})",
        regs.rip, regs.rsp
    );

    // Create serial decoder for protobuf messages from guest
    let mut serial_decoder = SerialDecoder::new();

    // Create serial transmitter for sending config to guest
    let mut serial_transmitter = SerialTransmitter::new();

    // Create debug buffer for COM2 output
    let mut debug_buffer = DebugBuffer::new();

    // Queue the configuration message for transmission (info uses only input device)
    let config = vmm_config_input_only(args.sector_size);
    serial_transmitter.queue_config(&config);
    debug!(
        "Queued configuration message ({} bytes) for guest",
        serial_transmitter.buffer.len()
    );

    // Run the vCPU loop
    debug!("Starting guest execution");

    // Track VM errors - if set, we return an error instead of Ok(())
    let mut vm_error: Option<String> = None;
    // Whether the guest sent its result. A guest that refuses the image
    // sends none, and that must fail rather than exit 0 having printed
    // nothing.
    let mut saw_info_result = false;

    loop {
        match run_guest(&mut vcpu, &io_thread)? {
            VcpuExit::Hlt => {
                vmm_stats.lock().expect("lock poisoned").record_hlt();
                info!("Guest executed HLT");
                debug!("Info operation completed successfully!");
                break;
            }
            VcpuExit::IoOut(port, data) => {
                vmm_stats.lock().expect("lock poisoned").record_io_out();
                if port == SERIAL_PORT {
                    for &byte in data {
                        if let Some(msg) = serial_decoder.add_byte(byte) {
                            // InfoResult is always shown, other messages only in verbose mode
                            let is_info_result = matches!(
                                &msg.payload,
                                Some(guest_::GuestMessage_::Payload::InfoResult(_))
                            );
                            if is_info_result {
                                // A result arriving says nothing about
                                // whether the reads behind it worked:
                                // the guest carries on past a failed
                                // read of anything but sector zero, the
                                // VHD footer and DMG trailer probes
                                // being `if read ... {}`. The failure is
                                // recorded on the device before that
                                // read returns to the guest, so it is
                                // already here (docs/info.md,
                                // docs/remote-input.md, issue #1164).
                                if let Some(reason) = device_set.io_error_for(true) {
                                    return Err(input_read_failure_error(
                                        "info",
                                        "the input image",
                                        &input_display,
                                        &reason,
                                        "the image was not described",
                                    )
                                    .into());
                                }
                                saw_info_result = true;
                                print_info_result(
                                    &msg,
                                    &result_name,
                                    input_size,
                                    input.disk_size,
                                    args.ignore_quirks,
                                    args.extra_detail,
                                    &profile,
                                    &args.output,
                                    vmdk_flat_resolved.as_ref(),
                                    matches!(input_source, fetch::InputSource::Url(_)),
                                )?;
                            } else {
                                debug!("{}", format_message(&msg));
                            }
                        }
                    }
                } else if port == DEBUG_PORT {
                    for &byte in data {
                        if let Some(line) = debug_buffer.add_byte(byte) {
                            debug!("[GUEST] {line}");
                        }
                    }
                } else {
                    debug!("IO OUT: port=0x{port:x}, data={data:?}");
                }
            }
            VcpuExit::IoIn(port, data) => {
                vmm_stats.lock().expect("lock poisoned").record_io_in();
                if port == SERIAL_PORT {
                    for byte in data.iter_mut() {
                        *byte = serial_transmitter.next_byte().unwrap_or(0);
                    }
                } else if port == SERIAL_PORT + 5 {
                    let mut lsr = 0x60u8;
                    if serial_transmitter.has_data() {
                        lsr |= 0x01;
                    }
                    data[0] = lsr;
                } else {
                    for byte in data {
                        *byte = 0;
                    }
                }
            }
            VcpuExit::MmioRead(addr, data) => {
                vmm_stats.lock().expect("lock poisoned").record_mmio_read();
                let value = device_set.mmio_read(addr);
                write_mmio_data(data, value);
            }
            VcpuExit::MmioWrite(addr, data) => {
                vmm_stats.lock().expect("lock poisoned").record_mmio_write();
                let value = read_mmio_data(data);
                if let Some((device_index, should_process)) = device_set.mmio_write(addr, value) {
                    if io_thread.is_none() && should_process {
                        device_set.process_queue_for_device(
                            device_index,
                            &guest_mem,
                            &vmm_stats,
                        )?;
                    }
                }
            }
            VcpuExit::Shutdown => {
                vmm_stats.lock().expect("lock poisoned").record_shutdown();
                eprintln!("\n--- VM Shutdown (triple fault?) ---");
                let regs = vcpu.get_regs()?;
                let sregs = vcpu.get_sregs()?;
                eprintln!(
                    "RIP=0x{:x}, RSP=0x{:x}, RBP=0x{:x}",
                    regs.rip, regs.rsp, regs.rbp
                );
                eprintln!(
                    "CR0=0x{:x}, CR3=0x{:x}, CR4=0x{:x}",
                    sregs.cr0, sregs.cr3, sregs.cr4
                );
                if regs.rsp < STACK_BASE || regs.rsp > STACK_TOP {
                    eprintln!();
                    eprintln!("*** LIKELY STACK OVERFLOW ***");
                    eprintln!("  RSP (0x{:x}) is outside stack region", regs.rsp);
                    eprintln!(
                        "  Stack region: 0x{STACK_BASE:x} - 0x{STACK_TOP:x} ({STACK_SIZE} bytes)"
                    );
                }
                vm_error = Some("VM shutdown (triple fault)".to_string());
                break;
            }
            VcpuExit::FailEntry(reason, cpu) => {
                vmm_stats.lock().expect("lock poisoned").record_fail_entry();
                eprintln!("VM Entry Failed! reason=0x{reason:x}, cpu={cpu}");
                vm_error = Some(format!("VM entry failed: reason=0x{reason:x}, cpu={cpu}"));
                break;
            }
            exit => {
                vmm_stats.lock().expect("lock poisoned").record_unknown();
                eprintln!("Unexpected VM exit: {exit:?}");
                vm_error = Some(format!("unexpected VM exit: {exit:?}"));
                break;
            }
        }
    }

    if let Some(mut thread) = io_thread {
        thread.stop();
    }

    if log::log_enabled!(log::Level::Debug) {
        vmm_stats.lock().expect("lock poisoned").display();
    }

    // Return error if VM crashed or failed
    if let Some(error) = vm_error {
        return Err(error.into());
    }
    let read_failure = device_set.io_error_for(true);
    if !saw_info_result {
        return Err(info_without_a_result(
            &serial_decoder,
            &input_display,
            read_failure.as_deref(),
        )
        .into());
    }
    // A failure recorded after the result was printed: the description is
    // already on stdout and cannot be taken back. No test reaches this arm,
    // which needs a fault between the result and HLT; HTTP faults key on
    // request ranges, not guest progress.
    if let Some(reason) = read_failure {
        return Err(input_read_failure_error(
            "info",
            "the input image",
            &input_display,
            &reason,
            "the description printed above was complete before the failure was known",
        )
        .into());
    }

    Ok(())
}

/// Run the copy operation
#[expect(
    clippy::too_many_lines,
    reason = "a linear VM bring-up: binaries, backing stores, KVM, devices, run loop"
)]
fn run_copy(args: CopyArgs, verbose: bool) -> Result<(), Box<dyn std::error::Error>> {
    // Validate sector sizes (must be powers of 2, 512 to 64KB)
    for (name, size) in [
        ("input", args.input_sector_size),
        ("output", args.output_sector_size),
    ] {
        if !(512..=MAX_SECTOR_SIZE).contains(&size) || !size.is_power_of_two() {
            return Err(format!(
                "{name} sector size must be a power of 2, 512 to {MAX_SECTOR_SIZE} (got {size})"
            )
            .into());
        }
    }

    // Determine if output should be sparse (default) or pre-allocated
    let sparse_output = !args.preallocate_output;

    // Auto-discover binaries in same directory as executable
    let core_path = get_binary_path("core.bin");
    let operation_path = get_binary_path("copy.bin");

    // Load core binary (device init, call table setup)
    let core_code = load_guest_binary(
        core_path
            .to_str()
            .ok_or("core binary path is not valid UTF-8")?,
    )?;
    debug!(
        "Loaded core binary: {} bytes from {}",
        core_code.len(),
        core_path.display()
    );

    // Load operation binary (copy)
    let operation_code = load_guest_binary(
        operation_path
            .to_str()
            .ok_or("operation binary path is not valid UTF-8")?,
    )?;
    debug!(
        "Loaded operation binary: {} bytes from {}",
        operation_code.len(),
        operation_path.display()
    );

    // What the argument is -- a path or a URL -- decides how the input's
    // bytes are read, and it is settled before anything is opened, as
    // `run_info` does it. `copy` copies sectors verbatim and parses no
    // header, so it has no chain to discover and nothing about the input
    // beyond its length to learn: one open answers it.
    let input_source = fetch::classify_input(&args.input)?;
    let input_name = fetch::input_display(&input_source);

    // One open, one measurement, and the fetcher a URL needs started before
    // `/dev/kvm` is opened below: a child cannot inherit a descriptor its
    // parent has not opened yet. `device_size` is both the length the input
    // is reported at and the capacity its device advertises, so the two
    // cannot disagree -- and it is the only length an input that is not a
    // file on this machine has.
    let input = fetch::open_info_input(&input_source, verbose, args.spool.directory())?;
    let input_size = input.device_size;
    debug!(
        "Input file: {} ({} bytes, {} sectors @ {} bytes/sector)",
        input_name,
        input_size,
        input_size / args.input_sector_size as u64,
        args.input_sector_size
    );

    // Determine output capacity (default to input size)
    let output_capacity = args.max_output_size.unwrap_or(input_size);

    // Open the output. The input is already open above, so a remote input
    // that cannot be reached fails before this creates anything.
    let input_backing = input.backing;
    let output_backing = BackingStore::open(
        Path::new(&args.output),
        false,
        Some(output_capacity),
        sparse_output,
    )?;
    // `copy` always creates or truncates its output, so the file is
    // always this run's to remove if the run fails and leaves it empty.
    let output_cleanup = EmptyOutputCleanup::new(vec![Path::new(&args.output).to_path_buf()]);

    let output_mode_desc = if sparse_output {
        "sparse, grows on demand"
    } else {
        "pre-allocated"
    };
    debug!(
        "Output file: {} (capacity {} bytes, {} sectors @ {} bytes/sector, {})",
        args.output,
        output_capacity,
        output_capacity / args.output_sector_size as u64,
        args.output_sector_size,
        output_mode_desc
    );

    // Open KVM
    let kvm = Kvm::new()?;
    debug!("KVM API version: {}", kvm.get_api_version());

    // Check KVM binary statistics capability
    let kvm_stats_checker = kvm_stats::KvmStatsChecker::new(&kvm);
    kvm_stats_checker.display_status();

    let vm = kvm.create_vm()?;
    debug!("Created VM");

    let guest_mem = create_guest_memory(GUEST_MEM_SIZE)?;
    debug!("Allocated {GUEST_MEM_SIZE} bytes of guest memory");

    let region = guest_mem
        .find_region(GuestAddress(0))
        .expect("guest memory has a region at address 0");
    let host_addr = region.as_ptr() as u64;

    let mem_region = kvm_userspace_memory_region {
        slot: 0,
        guest_phys_addr: 0,
        memory_size: GUEST_MEM_SIZE,
        userspace_addr: host_addr,
        flags: 0,
    };
    // SAFETY: mem_region.userspace_addr points to a valid GuestMemoryMmap
    // allocation that outlives the VM. The slot/guest_phys_addr are unique
    // per operation entry point. KVM requires this call to be unsafe but
    // the memory contract is satisfied.
    unsafe {
        vm.set_user_memory_region(mem_region)?;
    }
    debug!("Configured memory region");

    setup_gdt(&guest_mem)?;
    debug!("Set up GDT at 0x{GDT_BASE:x}");

    setup_page_tables(&guest_mem, GUEST_MEM_SIZE)?;
    debug!("Set up page tables at 0x{PAGE_TABLE_BASE:x}");

    guest_mem.write_slice(&core_code, GuestAddress(GUEST_CODE_BASE))?;
    debug!("Loaded core binary at 0x{GUEST_CODE_BASE:x}");

    guest_mem.write_slice(&operation_code, GuestAddress(OPERATION_LOAD_ADDR))?;
    debug!("Loaded operation binary at 0x{OPERATION_LOAD_ADDR:x}");

    // Write CopyConfig at OPERATION_CONFIG_ADDR
    let mut copy_flags: u32 = 0;
    if args.verify {
        copy_flags |= COPY_CONFIG_FLAG_VERIFY;
    }
    if args.skip_zeros {
        copy_flags |= COPY_CONFIG_FLAG_SKIP_ZEROS;
    }
    if verbose {
        copy_flags |= COPY_CONFIG_FLAG_VERBOSE;
    }

    guest_mem.write_obj(COPY_CONFIG_MAGIC, GuestAddress(OPERATION_CONFIG_ADDR))?;
    guest_mem.write_obj(copy_flags, GuestAddress(OPERATION_CONFIG_ADDR + 4))?;
    guest_mem.write_obj(args.start_sector, GuestAddress(OPERATION_CONFIG_ADDR + 8))?;
    guest_mem.write_obj(args.sector_count, GuestAddress(OPERATION_CONFIG_ADDR + 16))?;
    debug!(
        "Wrote copy config at 0x{:x} (flags=0x{:x}, start={}, count={})",
        OPERATION_CONFIG_ADDR, copy_flags, args.start_sector, args.sector_count
    );

    // Create device set for managing virtio-block devices
    let mut device_set = DeviceSet::new(&guest_mem);

    // Create virtio-block devices
    // Device 0: input (read-only)
    // Device 1: output (writable)
    let input_mmio = device_set.device_mmio_base(0);
    let input_vq = device_vq_base(0);
    let output_mmio = device_set.device_mmio_base(1);
    let output_vq = device_vq_base(1);

    let input_device = VirtioBlockDevice::new(
        input_backing,
        input_size,
        args.input_sector_size as u64,
        true,
        input_mmio,
        input_vq,
    );
    let output_device = VirtioBlockDevice::new(
        output_backing,
        output_capacity,
        args.output_sector_size as u64,
        false,
        output_mmio,
        output_vq,
    );
    debug!("Created virtio-block devices at MMIO 0x{input_mmio:x} and 0x{output_mmio:x}");
    debug!(
        "  Input sector size: {} bytes, Output sector size: {} bytes",
        input_device.sector_size(),
        output_device.sector_size()
    );

    // Wrap devices and add to device set
    let input_device = Arc::new(Mutex::new(input_device));
    let output_device = Arc::new(Mutex::new(output_device));
    device_set.add_device(Arc::clone(&input_device), true); // is_input = true
    device_set.add_device(Arc::clone(&output_device), false); // is_input = false

    let guest_mem = Arc::new(guest_mem);
    let vmm_stats = Arc::new(Mutex::new(VmmStats::new()));

    // Set up ioeventfd for queue notifications
    let mut io_thread: Option<io_thread::IoThread> = None;
    let mut input_evt = IoEvent::new(input_mmio)?;
    let mut output_evt = IoEvent::new(output_mmio)?;

    match (input_evt.register(&vm), output_evt.register(&vm)) {
        (Ok(()), Ok(())) => {
            debug!("ioeventfd: enabled for queue notifications (with I/O thread)");

            // Create IoDevice entries via DeviceSet
            let io_devices = device_set.create_io_devices(vec![input_evt, output_evt]);

            // Start the I/O thread
            io_thread = Some(io_thread::IoThread::new(
                io_devices,
                Arc::clone(&guest_mem),
                Arc::clone(&vmm_stats),
            ));
        }
        (Err(e), _) | (_, Err(e)) => {
            debug!("ioeventfd: failed to register ({e:?}), falling back to VM exits");
        }
    }

    let mut vcpu = vm.create_vcpu(0)?;
    setup_cpuid(&kvm, &vcpu)?;
    debug!("Created vCPU");

    let mut sregs = vcpu.get_sregs()?;
    setup_sregs(&mut sregs);
    vcpu.set_sregs(&sregs)?;
    debug!("Configured special registers for long mode");

    let mut regs = vcpu.get_regs()?;
    setup_regs(&mut regs);
    vcpu.set_regs(&regs)?;
    debug!(
        "Configured general registers (RIP=0x{:x}, RSP=0x{:x})",
        regs.rip, regs.rsp
    );

    let mut serial_decoder = SerialDecoder::new();
    let mut serial_transmitter = SerialTransmitter::new();
    let mut debug_buffer = DebugBuffer::new();

    let config = vmm_config(
        args.input_sector_size,
        args.output_sector_size,
        args.progress_percent,
    );
    serial_transmitter.queue_config(&config);
    let progress_desc = match args.progress_percent {
        0 => "every 10 sectors (legacy)".to_string(),
        100 => "none".to_string(),
        n => format!("every {n}%"),
    };
    debug!(
        "Queued configuration message ({} bytes) for guest, progress: {}",
        serial_transmitter.buffer.len(),
        progress_desc
    );

    // Run the vCPU loop
    debug!("Starting guest execution");

    // Track VM errors - if set, we return an error instead of Ok(())
    let mut vm_error: Option<String> = None;

    // The guest's verdict on the copy, which is the completion's success
    // flag. `None` until a completion arrives, because an absent
    // completion is a failure too: the operation sends one on every exit
    // from `_start`, so nothing at all means the guest died before it
    // could report.
    let mut copy_completion: Option<bool> = None;

    loop {
        match run_guest(&mut vcpu, &io_thread)? {
            VcpuExit::Hlt => {
                vmm_stats.lock().expect("lock poisoned").record_hlt();
                info!("Guest executed HLT");
                debug!("Copy operation reached HLT");
                break;
            }
            VcpuExit::IoOut(port, data) => {
                vmm_stats.lock().expect("lock poisoned").record_io_out();
                if port == SERIAL_PORT {
                    for &byte in data {
                        if let Some(msg) = serial_decoder.add_byte(byte) {
                            if let Some(guest_::GuestMessage_::Payload::Complete(comp)) =
                                &msg.payload
                            {
                                if comp.operation == "copy" {
                                    copy_completion = Some(comp.success);
                                }
                            }
                            debug!("{}", format_message(&msg));
                        }
                    }
                } else if port == DEBUG_PORT {
                    for &byte in data {
                        if let Some(line) = debug_buffer.add_byte(byte) {
                            debug!("[GUEST] {line}");
                        }
                    }
                } else {
                    debug!("IO OUT: port=0x{port:x}, data={data:?}");
                }
            }
            VcpuExit::IoIn(port, data) => {
                vmm_stats.lock().expect("lock poisoned").record_io_in();
                if port == SERIAL_PORT {
                    for byte in data.iter_mut() {
                        *byte = serial_transmitter.next_byte().unwrap_or(0);
                    }
                } else if port == SERIAL_PORT + 5 {
                    let mut lsr = 0x60u8;
                    if serial_transmitter.has_data() {
                        lsr |= 0x01;
                    }
                    data[0] = lsr;
                } else {
                    for byte in data {
                        *byte = 0;
                    }
                }
            }
            VcpuExit::MmioRead(addr, data) => {
                vmm_stats.lock().expect("lock poisoned").record_mmio_read();
                let value = device_set.mmio_read(addr);
                write_mmio_data(data, value);
            }
            VcpuExit::MmioWrite(addr, data) => {
                vmm_stats.lock().expect("lock poisoned").record_mmio_write();
                let value = read_mmio_data(data);
                if let Some((device_index, should_process)) = device_set.mmio_write(addr, value) {
                    if io_thread.is_none() && should_process {
                        device_set.process_queue_for_device(
                            device_index,
                            &guest_mem,
                            &vmm_stats,
                        )?;
                    }
                }
            }
            VcpuExit::Shutdown => {
                vmm_stats.lock().expect("lock poisoned").record_shutdown();
                eprintln!("\n--- VM Shutdown (triple fault?) ---");
                let regs = vcpu.get_regs()?;
                let sregs = vcpu.get_sregs()?;
                eprintln!(
                    "RIP=0x{:x}, RSP=0x{:x}, RBP=0x{:x}",
                    regs.rip, regs.rsp, regs.rbp
                );
                eprintln!(
                    "CR0=0x{:x}, CR3=0x{:x}, CR4=0x{:x}",
                    sregs.cr0, sregs.cr3, sregs.cr4
                );
                if regs.rsp < STACK_BASE || regs.rsp > STACK_TOP {
                    eprintln!();
                    eprintln!("*** LIKELY STACK OVERFLOW ***");
                    eprintln!("  RSP (0x{:x}) is outside stack region", regs.rsp);
                    eprintln!(
                        "  Stack region: 0x{STACK_BASE:x} - 0x{STACK_TOP:x} ({STACK_SIZE} bytes)"
                    );
                    if regs.rsp < STACK_BASE {
                        let underflow = STACK_BASE - regs.rsp;
                        eprintln!("  Stack underflowed by {underflow} bytes");
                    }
                } else {
                    let stack_used = STACK_TOP - regs.rsp;
                    let stack_percent = (stack_used * 100) / STACK_SIZE;
                    eprintln!();
                    eprintln!("Stack usage: {stack_used} / {STACK_SIZE} bytes ({stack_percent}%)");
                    if stack_percent > 90 {
                        eprintln!("*** WARNING: Stack was nearly exhausted ***");
                    }
                }
                eprintln!();
                eprintln!("Guest memory: {GUEST_MEM_SIZE} bytes (0x{GUEST_MEM_SIZE:x})");
                eprintln!("Code base: 0x{GUEST_CODE_BASE:x}");
                vm_error = Some("VM shutdown (triple fault)".to_string());
                break;
            }
            VcpuExit::FailEntry(reason, cpu) => {
                vmm_stats.lock().expect("lock poisoned").record_fail_entry();
                eprintln!("VM Entry Failed! reason=0x{reason:x}, cpu={cpu}");
                vm_error = Some(format!("VM entry failed: reason=0x{reason:x}, cpu={cpu}"));
                break;
            }
            exit => {
                vmm_stats.lock().expect("lock poisoned").record_unknown();
                eprintln!("Unexpected VM exit: {exit:?}");
                vm_error = Some(format!("unexpected VM exit: {exit:?}"));
                break;
            }
        }
    }

    if let Some(mut thread) = io_thread {
        thread.stop();
    }

    if log::log_enabled!(log::Level::Debug) {
        vmm_stats.lock().expect("lock poisoned").display();
    }

    // Return error if VM crashed or failed
    if let Some(error) = vm_error {
        return Err(error.into());
    }

    // A copy is a success only if the guest said so. The operation sends
    // a completion on every exit, carrying false for a failure, so
    // anything other than a successful completion -- a failed one, or
    // none at all -- is a failed run. This used to be inferred from the
    // guest reaching HLT, which every failure path also does, so a
    // failed read gave exit 0, nothing on stderr, and an output file
    // holding only the sectors copied before it (issue #930). The guest
    // reports a failed host read as `IoFailure` as well, so the message
    // can name the image, the offset and the errno the way `convert`'s
    // does; a failure the guest raised for its own reasons renders the
    // generic text.
    if copy_completion != Some(true) {
        return Err(serial_decoder
            .io_failure_error(
                "copy",
                &IoFailureContext {
                    input: IoFailureSide {
                        path: &input_name,
                        sector_size: args.input_sector_size,
                        reason: device_set.io_error_for(true),
                    },
                    output: IoFailureSide {
                        path: &args.output,
                        sector_size: args.output_sector_size,
                        reason: device_set.io_error_for(false),
                    },
                },
            )
            .into());
    }

    output_cleanup.succeeded();
    Ok(())
}

/// Post-repair check counts captured from the guest's `CheckResult`,
/// used to map the operation to a qemu-img-parity process exit code.
///
/// These are the *post-repair* values: when `--repair` reclaims leaked
/// clusters the guest decrements `leaks`/`total_errors` before sending
/// the result, so a fully-repaired image reports zero here and exits 0,
/// matching `qemu-img check -r`'s re-check semantics.
struct CheckExit {
    corruptions: u32,
    refcount_errors: u32,
    chain_errors: u32,
    leaks: u32,
    not_supported: bool,
}

/// The one image `check` reads when it discovered no chain: its bytes, the
/// capacity the device advertises, and whether it was opened to be written.
struct CheckInput {
    /// Where the bytes come from. For a URL this owns the fetcher, so the
    /// child is waited for when the device holding it is dropped.
    backing: BackingStore,
    /// The capacity the virtio device advertises, which is also the capacity
    /// hint a repair's open was given.
    size: u64,
    /// True when the image was opened read-write for `--repair`.
    repair: bool,
}

/// Open the single image `check` was given.
///
/// Two opens, not one, because a repair writes to the image it checked: it
/// needs the file read-write and the scope policy refuses a URL for it. That
/// refusal is asserted here rather than assumed -- a repair that reached this
/// with an input it cannot write would otherwise fall through to a read-only
/// open and report a repair it never made.
///
/// A read goes through the shared input open, so a path, a `file://` URL and
/// an `http` URL are opened the one way and the device's capacity is the
/// length the protocol reported rather than a second measurement of it.
fn open_check_input(
    source: &fetch::InputSource,
    name: &str,
    repair: bool,
    verbose: bool,
    spool: Option<&Path>,
) -> Result<CheckInput, Box<dyn std::error::Error>> {
    if repair {
        let fetch::InputSource::Path(path) = source else {
            return Err(format!(
                "check: instar cannot repair {name}, because a repair writes to the image it \
                 checked and instar writes only to a local file; pass a local path"
            )
            .into());
        };
        // Leak reclamation only zeroes refcount entries in place and never
        // grows the file, so the capacity hint is the current file size (the
        // same value the read path passes as the device capacity). Mirrors
        // run_snapshot_mutating_guest's read-write open
        // (BackingStore::open_rw_existing + VirtioBlockDevice::new(..,
        // false)).
        let size = std::fs::metadata(path)?.len();
        return Ok(CheckInput {
            backing: BackingStore::open_rw_existing(path, Some(size))?,
            size,
            repair: true,
        });
    }

    let mut opened = fetch::open_info_input(source, verbose, spool)?;
    // A VMDK monolithicFlat descriptor names its extents as siblings of
    // itself, and a path-shaped input reaches the chain path above for
    // exactly that reason. An input with no path cannot: nobody can resolve
    // a sibling of a URL, so it is refused by name rather than checked as
    // though the descriptor text were the image's own bytes. Asked of the
    // bytes rather than of the request target, because what a URL ends in is
    // a guess about somebody else's naming.
    if !matches!(source, fetch::InputSource::Path(_))
        && fetch::reads_as_vmdk_descriptor(&mut opened.backing)
    {
        return Err(format!(
            "check: instar cannot check {name} because it is a VMDK descriptor, whose extents \
             are sibling files named relative to the descriptor, and so further objects a URL \
             cannot name; pass a local path"
        )
        .into());
    }
    Ok(CheckInput {
        backing: opened.backing,
        size: opened.device_size,
        repair: false,
    })
}

#[cfg(test)]
mod resize_probe_tests;

#[cfg(test)]
mod check_input_tests {
    //! How `check` opens the one image it was given. The repair cases are
    //! the ones worth asserting: a repair writes to the image it checked,
    //! so an input it cannot write to must never reach a read-only open and
    //! be reported as repaired.
    use super::*;

    /// A repair of an input with no path is refused where the open happens,
    /// not left to the scope policy that already refused it on the command
    /// line. Both of the URL shapes are refused, `file://` included: it is
    /// served through a fetcher like any other URL, so it is not a file
    /// this process can open read-write either.
    #[test]
    fn a_repair_of_an_input_with_no_path_is_refused_by_name() {
        for arg in ["https://host/image.qcow2", "file:///images/image.qcow2"] {
            let source = fetch::classify_input(arg).expect("a URL instar serves");
            // Matched rather than unwrapped: the success value owns an open
            // store and is not printable, and a repair that opened one is
            // the failure this asserts against.
            let message = match open_check_input(&source, arg, true, false, None) {
                Ok(_) => panic!("a repair opened an input it cannot write to: {arg}"),
                Err(err) => err.to_string(),
            };
            assert!(
                message.starts_with("check: instar cannot repair"),
                "the refusal does not say a repair is what was refused: {message}"
            );
            assert!(
                message.ends_with("pass a local path"),
                "the refusal does not say what to pass instead: {message}"
            );
        }
    }

    /// A repair of a file opens it read-write, with the file's own length as
    /// the capacity: leak reclamation zeroes refcount entries in place and
    /// never grows the image.
    #[test]
    fn a_repair_of_a_file_opens_it_read_write_at_its_own_length() {
        let dir = tempfile::TempDir::new().expect("temp dir");
        let path = dir.path().join("image.qcow2");
        std::fs::write(&path, vec![0u8; 8192]).expect("write image");
        let input = open_check_input(
            &fetch::InputSource::Path(path),
            "image.qcow2",
            true,
            false,
            None,
        )
        .expect("a repair of a file");
        assert!(input.repair, "a repair must be marked as one");
        assert_eq!(input.size, 8192);
    }

    /// A read takes the shared input open, so the device's capacity is the
    /// length the protocol reported rather than a second measurement.
    #[test]
    fn a_read_of_a_file_opens_it_read_only_at_the_reported_length() {
        let dir = tempfile::TempDir::new().expect("temp dir");
        let path = dir.path().join("image.qcow2");
        std::fs::write(&path, vec![0u8; 4096]).expect("write image");
        let input = open_check_input(
            &fetch::InputSource::Path(path),
            "image.qcow2",
            false,
            false,
            None,
        )
        .expect("a read of a file");
        assert!(!input.repair);
        assert_eq!(input.size, 4096);
    }
}

/// Run the check operation (image integrity validation)
#[expect(
    clippy::too_many_lines,
    reason = "a linear VM bring-up, then check's result reduced to qemu-img's exits"
)]
fn run_check(args: CheckArgs, verbose: bool) -> Result<(), Box<dyn std::error::Error>> {
    // Validate sector size (must be power of 2, 512 to 64KB)
    if !(512..=MAX_SECTOR_SIZE).contains(&args.sector_size) || !args.sector_size.is_power_of_two() {
        return Err(format!(
            "sector size must be a power of 2, 512 to {} (got {})",
            MAX_SECTOR_SIZE, args.sector_size
        )
        .into());
    }

    // --repair and --chain are mutually exclusive: repair opens the
    // single input read-write to reclaim clusters in place, whereas the
    // chain path opens every chain image read-only. Combining them would
    // silently set the repair flag against a read-only device (repair
    // would fail-safe to INCOMPLETE), so reject the combination up front
    // with a clear message before any device is opened.
    if args.repair.is_some() && args.chain {
        return Err(
            "check: --repair cannot be combined with --chain (repair operates on a single image)"
                .into(),
        );
    }

    // --repair=all is the lossy tier: it rewrites image metadata in
    // place. Print a one-line stderr nudge before launching the guest so
    // the in-the-moment risk is visible (qemu-img does not prompt either).
    if matches!(args.repair, Some(RepairMode::All)) {
        eprintln!(
            "warning: --repair=all rewrites image metadata in place; back up valuable images first"
        );
    }

    // Auto-discover binaries in same directory as executable
    let core_path = get_binary_path("core.bin");
    let operation_path = get_binary_path("check.bin");

    // Load core binary (device init, call table setup)
    let core_code = load_guest_binary(
        core_path
            .to_str()
            .ok_or("core binary path is not valid UTF-8")?,
    )?;
    debug!(
        "Loaded core binary: {} bytes from {}",
        core_code.len(),
        core_path.display()
    );

    // Load operation binary (check)
    let operation_code = load_guest_binary(
        operation_path
            .to_str()
            .ok_or("operation binary path is not valid UTF-8")?,
    )?;
    debug!(
        "Loaded operation binary: {} bytes from {}",
        operation_code.len(),
        operation_path.display()
    );

    // What the argument is -- a path or a URL -- decides how the image's
    // bytes are read, and it is settled before anything is opened, as
    // `run_info` does it.
    let input_source = fetch::classify_input(&args.input)?;
    // The name a refusal or a failure is reported under: the path for an
    // input that has one, and for an input that has not, the URL without its
    // query.
    let input_name = fetch::input_display(&input_source);
    // The name the *result* is reported under, which is the whole URL: the
    // JSON report's `filename` member names the image that was checked, so
    // it has to be the one the user asked about.
    let result_name = fetch::input_display_unredacted(&input_source);

    // A DMG is identified by its trailer, which the guest's header probe
    // cannot see, so the question is put here, where the file's real
    // length makes the trailer findable. The refusal is rendered as the
    // guest renders every other unsupported format, line for line and
    // exit for exit, because a caller cannot tell which side of the
    // boundary answered. `--repair` is not consulted: a format with no
    // check has no repair either.
    //
    // Only a source with a path is asked; an `http(s)://` source keeps
    // the raw answer, for the reason docs/quirks/detection.md gives.
    if let Ok(input_path) = input_source.local_path() {
        if chain::peek_is_dmg(input_path).unwrap_or(false) {
            let abs = std::fs::canonicalize(input_path)
                .map(|p| p.to_string_lossy().to_string())
                .unwrap_or_else(|_| args.input.clone());
            let msg = guest_::GuestMessage {
                payload: Some(guest_::GuestMessage_::Payload::CheckResult(
                    guest_::CheckResultMessage {
                        format: "dmg".parse().expect("\"dmg\" fits the format field"),
                        flags: CHECK_RESULT_FLAG_NOT_SUPPORTED,
                        ..Default::default()
                    },
                )),
                ..Default::default()
            };
            print_check_result(&msg, &abs, &args.output, args.unsafe_quirks);
            return Err(ExitCodeError(63).into());
        }
    }

    // An input with no path has no chain, and `--chain` is refused for one
    // rather than answered about the top image alone. A backing reference is
    // resolved against the directory of the image that named it, so with a
    // URL naming a local file the walk would succeed while never reading a
    // byte through the fetcher -- a feature that looks supported and is not.
    // `info --chain` refuses it for the same reason, and `bench` reads such
    // an input as the one image it is.
    let input_path = match &input_source {
        fetch::InputSource::Path(path) => Some(path.as_path()),
        fetch::InputSource::FileUrl(_) | fetch::InputSource::Url(_) => {
            if args.chain {
                return Err(format!(
                    "check: instar cannot check the backing chain of {input_name}, because a \
                     backing reference is resolved against the directory of the image that \
                     named it, which a URL has not got; pass a local path"
                )
                .into());
            }
            None
        }
    };

    // Handle --chain flag: discover backing chain before launching guest.
    //
    // Chain discovery is also forced when the top input is a VMDK
    // monolithicFlat descriptor: that format inherently needs two
    // devices (descriptor + flat extent) so the single-device fast
    // path below can't represent it. The chain machinery then
    // treats the descriptor as a terminal chain node with an
    // external data file pointing at the flat extent.
    //
    // Only an input that is a file reaches either path. A descriptor with
    // no path is refused by name as the input is opened below -- its
    // extents are siblings of the descriptor and a URL names no siblings --
    // so nothing reaches the forced chain without a directory to resolve
    // those extents against.
    let force_chain_for_descriptor =
        input_path.is_some_and(|path| peek_is_vmdk_descriptor(path).unwrap_or(false));
    let chain = match input_path {
        Some(input_path) if args.chain || force_chain_for_descriptor => {
            let security_config = config::load_config().config.security;
            // `check` refuses a differencing VHD or VHDX source by name,
            // with its own typed refusal, so it must not resolve a parent
            // it is never going to validate.
            match discover_backing_chain(
                input_path,
                PathOrigin::Argument,
                args.sector_size,
                &security_config,
                ChainUse::Compose,
                DifferencingComposition::Unsupported,
            ) {
                Ok(chain) => {
                    if verbose {
                        print_backing_chain(&chain, false);
                    }
                    Some(chain)
                }
                Err(e) => {
                    return Err(format!("error discovering backing chain: {e}").into());
                }
            }
        }
        _ => None,
    };

    // Refuse an over-deep chain before KVM is opened below. check attaches
    // every discovered device read-only and no output device, so the
    // chain's own device count is the whole budget. Measured against a
    // pre-guard binary, a 17-device chain did not corrupt anything: the
    // 17th device hit DeviceSet::add_device's own defensive assert and
    // panicked with exit 101, after KVM and the VM had already been
    // created. What this guard closes is therefore an unhandled crash
    // mid-launch, not a memory-safety hole. The assert it keeps the
    // user from ever reaching exists because src/shared/src/lib.rs
    // sizes VQ_BASE_START..DMA_POOL_BASE for exactly 16 virtqueues, so
    // a 17th would land on the DMA pool.
    if let Some(chain_device_count) = chain.as_ref().map(|c| c.total_devices()) {
        if chain_device_count > MAX_CHAIN_DEVICES {
            return Err(format!(
                "check: chain depth {chain_device_count} exceeds maximum of {MAX_CHAIN_DEVICES} devices"
            )
            .into());
        }
    }

    // A repair writes, so it must not start on an image qemu-img would
    // refuse to open for want of its backing file. The guest reports
    // whether an image names one only once it has run, which is too late
    // here, so a repair asks before launch, and pays a probe even when
    // the image turns out to have no backing file.
    if args.repair.is_some() && chain.is_none() {
        if let Some(path) = input_path {
            confirm_backing_opens(path, args.sector_size)?;
        }
    }

    // The one image to check, opened here when no chain was discovered.
    //
    // Before `/dev/kvm` is opened, which is the ordering that matters: the
    // open starts the fetcher a URL is served by, and a child cannot
    // inherit a descriptor its parent has not opened yet, so none of the
    // VM's descriptors may be created first. A chain opens its members
    // further down, where only a file can be, and needs no fetcher.
    let single_input = if chain.is_some() {
        None
    } else {
        Some(open_check_input(
            &input_source,
            &input_name,
            args.repair.is_some(),
            verbose,
            args.spool.directory(),
        )?)
    };
    if let Some(ref input) = single_input {
        debug!(
            "Input file: {} ({} bytes, {} sectors @ {} bytes/sector)",
            input_name,
            input.size,
            input.size / args.sector_size as u64,
            args.sector_size
        );
    }

    // Open KVM
    let kvm = Kvm::new()?;
    debug!("KVM API version: {}", kvm.get_api_version());

    // Check KVM binary statistics capability
    let kvm_stats_checker = kvm_stats::KvmStatsChecker::new(&kvm);
    kvm_stats_checker.display_status();

    // Create VM
    let vm = kvm.create_vm()?;
    debug!("Created VM");

    // Create guest memory
    let guest_mem = create_guest_memory(GUEST_MEM_SIZE)?;
    debug!("Allocated {GUEST_MEM_SIZE} bytes of guest memory");

    // Get the memory region for KVM registration
    let region = guest_mem
        .find_region(GuestAddress(0))
        .expect("guest memory has a region at address 0");
    let host_addr = region.as_ptr() as u64;

    // Set up KVM memory region
    let mem_region = kvm_userspace_memory_region {
        slot: 0,
        guest_phys_addr: 0,
        memory_size: GUEST_MEM_SIZE,
        userspace_addr: host_addr,
        flags: 0,
    };
    // SAFETY: mem_region.userspace_addr points to a valid GuestMemoryMmap
    // allocation that outlives the VM. The slot/guest_phys_addr are unique
    // per operation entry point. KVM requires this call to be unsafe but
    // the memory contract is satisfied.
    unsafe {
        vm.set_user_memory_region(mem_region)?;
    }
    debug!("Configured memory region");

    // Set up GDT
    setup_gdt(&guest_mem)?;
    debug!("Set up GDT at 0x{GDT_BASE:x}");

    // Set up page tables (identity map)
    setup_page_tables(&guest_mem, GUEST_MEM_SIZE)?;
    debug!("Set up page tables at 0x{PAGE_TABLE_BASE:x}");

    // Load core binary at GUEST_CODE_BASE (0x10000)
    guest_mem.write_slice(&core_code, GuestAddress(GUEST_CODE_BASE))?;
    debug!("Loaded core binary at 0x{GUEST_CODE_BASE:x}");

    // Load operation binary at OPERATION_LOAD_ADDR (0x30000)
    guest_mem.write_slice(&operation_code, GuestAddress(OPERATION_LOAD_ADDR))?;
    debug!("Loaded operation binary at 0x{OPERATION_LOAD_ADDR:x}");

    // Write CheckConfig at OPERATION_CONFIG_ADDR
    // Layout: magic (u32), flags (u32), input_byte_length (u64)
    let mut check_flags: u32 = 0;
    if args.quiet {
        check_flags |= CHECK_CONFIG_FLAG_QUIET;
    }
    if verbose {
        check_flags |= CHECK_CONFIG_FLAG_VERBOSE;
    }
    if args.unsafe_quirks {
        check_flags |= CHECK_CONFIG_FLAG_UNSAFE_QUIRKS;
    }
    if args.chain {
        check_flags |= CHECK_CONFIG_FLAG_CHAIN;
    }
    if args.repair.is_some() {
        // Any --repair[=MODE] selects the base repair flag (read-write
        // open + leaks tier). --repair=all additionally sets
        // FLAG_REPAIR_ALL to request the lossy recount + COPIED tier;
        // the guest still falls back to the leaks tier when the all
        // tier is unsupported for the image.
        check_flags |= CHECK_CONFIG_FLAG_REPAIR;
        if matches!(args.repair, Some(RepairMode::All)) {
            check_flags |= CHECK_CONFIG_FLAG_REPAIR_ALL;
        }
    }
    // The length of the file on device 0, which the guest counts a
    // trailing footer back from: the device's capacity is rounded up to a
    // whole sector, so it cannot. A descriptor's device 0 holds its extents,
    // each of which carries its own length, so zero is written for one.
    let input_byte_length = match (&single_input, &chain) {
        (Some(input), _) => input.size,
        (None, Some(chain)) if !force_chain_for_descriptor => {
            let top = chain
                .images
                .first()
                .ok_or("internal error: check discovered an empty chain")?;
            input_byte_length(&top.path)?
        }
        _ => 0,
    };
    guest_mem.write_obj(CHECK_CONFIG_MAGIC, GuestAddress(OPERATION_CONFIG_ADDR))?;
    guest_mem.write_obj(check_flags, GuestAddress(OPERATION_CONFIG_ADDR + 4))?;
    guest_mem.write_obj(input_byte_length, GuestAddress(OPERATION_CONFIG_ADDR + 8))?;
    debug!(
        "Wrote check config at 0x{OPERATION_CONFIG_ADDR:x} (flags=0x{check_flags:x}, \
         input_byte_length={input_byte_length})"
    );

    // Create device set for managing virtio-block devices
    let mut device_set = DeviceSet::new(&guest_mem);

    // Set up devices: either multi-device chain or single input
    let mut io_events: Vec<IoEvent> = Vec::new();

    if let Some(ref chain) = chain {
        // Multi-device chain mode: open each chain image as a separate device.
        // All devices use the same sector_size: this is the virtio-block
        // transport sector size (I/O granularity), not a format-level property.
        // The guest reconstructs file size as capacity * sector_size, which
        // works correctly regardless of the chosen sector_size value.
        // If the top image has an external data file, it's opened as a
        // separate device between the top image and the backing chain.
        open_chain_devices(
            chain,
            args.sector_size as u64,
            &mut device_set,
            &mut io_events,
            0,
            "chain",
        )?;

        // Write chain config to guest memory
        write_chain_config(&guest_mem, chain)?;
    } else {
        // Single-device mode: the input opened above, attached read-write
        // for a repair and read-only for everything else.
        let input =
            single_input.ok_or("internal error: check discovered no chain and opened no input")?;
        let read_only = !input.repair;
        let input_mmio = device_set.device_mmio_base(0);
        let input_vq = device_vq_base(0);
        let input_device = VirtioBlockDevice::new(
            input.backing,
            input.size,
            args.sector_size as u64,
            read_only,
            input_mmio,
            input_vq,
        );
        if read_only {
            debug!("Created virtio-block device at MMIO 0x{input_mmio:x}, VQ 0x{input_vq:x}");
        } else {
            debug!(
                "Created read-write virtio-block device at MMIO 0x{input_mmio:x}, \
                 VQ 0x{input_vq:x}"
            );
        }
        debug!("  Sector size: {} bytes", input_device.sector_size());
        let input_device = Arc::new(Mutex::new(input_device));
        device_set.add_device(Arc::clone(&input_device), true);
        io_events.push(IoEvent::new(input_mmio)?);
    }

    // Wrap guest memory in Arc for sharing
    let guest_mem = Arc::new(guest_mem);

    // Create shared statistics tracker
    let vmm_stats = Arc::new(Mutex::new(VmmStats::new()));

    // Set up ioeventfd for queue notifications
    let mut io_thread: Option<io_thread::IoThread> = None;

    // Try to register all IoEvents with KVM.
    // Track how many succeeded so we can roll back on partial failure.
    let mut registered_count = 0usize;
    let mut registration_failed = false;
    for evt in io_events.iter_mut() {
        if let Err(e) = evt.register(&vm) {
            debug!("ioeventfd: failed to register ({e:?}), falling back to VM exits");
            registration_failed = true;
            break;
        }
        registered_count += 1;
    }

    // If registration failed partway through, unregister the ones that
    // succeeded so they don't silently consume MMIO writes when falling
    // back to VM exits.
    if registration_failed {
        for evt in io_events.iter_mut().take(registered_count) {
            if let Err(e) = evt.unregister(&vm) {
                warn!("ioeventfd: failed to unregister during rollback: {e:?}");
            }
        }
    }

    let all_registered = !registration_failed;

    if all_registered && !io_events.is_empty() {
        debug!(
            "ioeventfd: enabled for {} device(s) (with I/O thread)",
            io_events.len()
        );

        // Create IoDevice entries via DeviceSet
        let io_devices = device_set.create_io_devices(io_events);

        // Start the I/O thread
        io_thread = Some(io_thread::IoThread::new(
            io_devices,
            Arc::clone(&guest_mem),
            Arc::clone(&vmm_stats),
        ));
    }

    // Create vCPU
    let mut vcpu = vm.create_vcpu(0)?;
    setup_cpuid(&kvm, &vcpu)?;
    debug!("Created vCPU");

    // Set up registers
    let mut sregs = vcpu.get_sregs()?;
    setup_sregs(&mut sregs);
    vcpu.set_sregs(&sregs)?;
    debug!("Configured special registers for long mode");

    let mut regs = vcpu.get_regs()?;
    setup_regs(&mut regs);
    vcpu.set_regs(&regs)?;
    debug!(
        "Configured general registers (RIP=0x{:x}, RSP=0x{:x})",
        regs.rip, regs.rsp
    );

    // Create serial decoder for protobuf messages from guest
    let mut serial_decoder = SerialDecoder::new();

    // Create serial transmitter for sending config to guest
    let mut serial_transmitter = SerialTransmitter::new();

    // Create debug buffer for COM2 output
    let mut debug_buffer = DebugBuffer::new();

    // Queue the configuration message for transmission
    let config = if let Some(ref chain) = chain {
        vmm_config_chain(args.sector_size, chain.total_devices())
    } else {
        vmm_config_input_only(args.sector_size)
    };
    serial_transmitter.queue_config(&config);
    debug!(
        "Queued configuration message ({} bytes) for guest",
        serial_transmitter.buffer.len()
    );

    // Track check result for exit code (default to false - require explicit pass)
    let mut check_passed = false;

    // The report, held until the guest has finished: an image whose
    // backing file cannot be opened is refused instead of reported. A
    // run produces one result; a later one would replace an earlier.
    let mut pending_report: Option<guest_::GuestMessage> = None;
    let mut names_backing = false;

    // Capture the post-repair result counts for qemu-img-parity exit-code
    // mapping in the tail. None until a CheckResult arrives; a missing
    // result is treated as a failure (Err) below.
    let mut check_exit: Option<CheckExit> = None;

    // Track VM errors - if set, we return an error instead of Ok(())
    let mut vm_error: Option<String> = None;

    // Run the vCPU loop
    debug!("Starting guest execution");

    loop {
        match run_guest(&mut vcpu, &io_thread)? {
            VcpuExit::Hlt => {
                vmm_stats.lock().expect("lock poisoned").record_hlt();
                info!("Guest executed HLT");
                debug!("Check operation completed!");
                break;
            }
            VcpuExit::IoOut(port, data) => {
                vmm_stats.lock().expect("lock poisoned").record_io_out();
                if port == SERIAL_PORT {
                    for &byte in data {
                        if let Some(msg) = serial_decoder.add_byte(byte) {
                            // CheckResult is always shown (unless quiet), other messages only in verbose mode
                            let is_check_result = matches!(
                                &msg.payload,
                                Some(guest_::GuestMessage_::Payload::CheckResult(_))
                            );
                            if is_check_result {
                                if let Some(guest_::GuestMessage_::Payload::CheckResult(result)) =
                                    &msg.payload
                                {
                                    // Track if check passed
                                    check_passed = (result.flags & CHECK_RESULT_FLAG_VALID) != 0
                                        && result.total_errors == 0
                                        && result.chain_errors == 0;

                                    // Capture the post-repair counts for the
                                    // exit-code mapping in the tail. These are
                                    // already post-repair: the guest decrements
                                    // leaks/total_errors for clusters it
                                    // reclaimed before sending the result.
                                    check_exit = Some(CheckExit {
                                        corruptions: result.corruptions,
                                        refcount_errors: result.refcount_errors,
                                        chain_errors: result.chain_errors,
                                        leaks: result.leaks,
                                        not_supported: (result.flags
                                            & CHECK_RESULT_FLAG_NOT_SUPPORTED)
                                            != 0,
                                    });

                                    names_backing =
                                        (result.flags & CHECK_RESULT_FLAG_HAS_BACKING) != 0;
                                }
                                // A refused differencing source produced
                                // no findings to report; the tail renders
                                // the refusal instead, so printing a result
                                // here would only add noise before it.
                                if (!args.quiet || !check_passed)
                                    && serial_decoder.last_differencing_refusal.is_none()
                                {
                                    pending_report = Some(msg);
                                }
                            } else {
                                debug!("{}", format_message(&msg));
                            }
                        }
                    }
                } else if port == DEBUG_PORT {
                    for &byte in data {
                        if let Some(line) = debug_buffer.add_byte(byte) {
                            debug!("[GUEST] {line}");
                        }
                    }
                } else {
                    debug!("IO OUT: port=0x{port:x}, data={data:?}");
                }
            }
            VcpuExit::IoIn(port, data) => {
                vmm_stats.lock().expect("lock poisoned").record_io_in();
                if port == SERIAL_PORT {
                    for byte in data.iter_mut() {
                        *byte = serial_transmitter.next_byte().unwrap_or(0);
                    }
                } else if port == SERIAL_PORT + 5 {
                    let mut lsr = 0x60u8;
                    if serial_transmitter.has_data() {
                        lsr |= 0x01;
                    }
                    data[0] = lsr;
                } else {
                    for byte in data {
                        *byte = 0;
                    }
                }
            }
            VcpuExit::MmioRead(addr, data) => {
                vmm_stats.lock().expect("lock poisoned").record_mmio_read();
                let value = device_set.mmio_read(addr);
                write_mmio_data(data, value);
            }
            VcpuExit::MmioWrite(addr, data) => {
                vmm_stats.lock().expect("lock poisoned").record_mmio_write();
                let value = read_mmio_data(data);
                if let Some((device_index, should_process)) = device_set.mmio_write(addr, value) {
                    if io_thread.is_none() && should_process {
                        device_set.process_queue_for_device(
                            device_index,
                            &guest_mem,
                            &vmm_stats,
                        )?;
                    }
                }
            }
            VcpuExit::Shutdown => {
                vmm_stats.lock().expect("lock poisoned").record_shutdown();
                eprintln!("\n--- VM Shutdown (triple fault?) ---");
                vm_error = Some("VM shutdown (triple fault)".to_string());
                break;
            }
            VcpuExit::FailEntry(reason, cpu) => {
                vmm_stats.lock().expect("lock poisoned").record_fail_entry();
                eprintln!("VM Entry Failed! reason=0x{reason:x}, cpu={cpu}");
                vm_error = Some(format!("VM entry failed: reason=0x{reason:x}, cpu={cpu}"));
                break;
            }
            exit => {
                vmm_stats.lock().expect("lock poisoned").record_unknown();
                eprintln!("Unexpected VM exit: {exit:?}");
                vm_error = Some(format!("unexpected VM exit: {exit:?}"));
                break;
            }
        }
    }

    if let Some(mut thread) = io_thread {
        thread.stop();
    }

    if log::log_enabled!(log::Level::Debug) {
        vmm_stats.lock().expect("lock poisoned").display();
    }

    // A repair confirmed the backing file before launch, and a chain was
    // discovered whole, so only a plain check of a local file is left.
    if vm_error.is_none() && names_backing && chain.is_none() && args.repair.is_none() {
        if let Some(path) = input_path {
            confirm_backing_opens(path, args.sector_size)?;
        }
    }
    // A result arriving says nothing about whether the reads behind it
    // worked: the guest carries on past a failed read of anything but
    // sector zero -- a VMDK extent header, a VMDK descriptor sector and a
    // VHD's trailing footer copy are each read through an `if read ... {}`
    // -- so a verdict can be missing exactly the comparison the failed
    // read was for and say nothing about it. The failure is recorded on
    // the device before that read returns to the guest, so it is already
    // here, and it is asked before the result is printed because a verdict
    // derived partly from a failed read is not one to print. `run_info`
    // asks the same question for the same reason (issues #1164 and #1176).
    //
    // Only once the VM is known to have run: a device poisoned by a
    // panicking I/O thread panics in `io_error_for`, and a crashed VM is
    // reported as the crash.
    let read_failure = if vm_error.is_none() {
        device_set.io_error_for(true)
    } else {
        None
    };
    if read_failure.is_none() {
        if let Some(msg) = pending_report {
            print_check_result(&msg, &result_name, &args.output, args.unsafe_quirks);
        }
    }

    // Return error if VM crashed or failed (genuine VM/I-O failures keep
    // returning Err, i.e. exit 1, regardless of any check counts).
    if let Some(error) = vm_error {
        return Err(error.into());
    }

    // Which file the reason came from is not recorded: a chain is attached
    // as one input device per member, the first with a recorded failure is
    // the one reported, and `input_name` is always the top of the chain. So
    // a chain is named as a chain rather than having a backing member's
    // failure blamed on the overlay. A single input is one device and the
    // name is exact.
    if let Some(reason) = read_failure {
        return Err(input_read_failure_error(
            "check",
            if chain.is_some() {
                "the input image or its backing chain"
            } else {
                "the input image"
            },
            &input_name,
            &reason,
            // A repair rewrites metadata in place, so what a failed read
            // leaves behind is an unfinished repair rather than an image
            // that was simply not checked.
            if args.repair.is_some() {
                "the repair may be incomplete"
            } else {
                "the image was not checked"
            },
        )
        .into());
    }

    // A differencing source is refused rather than checked: check
    // validates the structure of one image, and a differencing child's
    // own structure is almost always intact while the image as a whole
    // is unusable without its parent, so a clean verdict would present
    // that partial view as though it were whole. The guest marks the
    // check incomplete rather than counting a corruption. Returning Err
    // (exit 1) is what keeps "refused" distinct from both "clean"
    // (exit 0) and "corrupt" (exit 2).
    if serial_decoder.last_differencing_refusal.is_some() {
        return Err(serial_decoder
            .differencing_refusal_error("check", DifferencingComposition::Unsupported)
            .into());
    }

    // Map the post-repair CheckResult to a qemu-img-parity process exit
    // code. An ordinary `Err` always means exit 1, so the 0/2/3/63 cases
    // cannot use one: they travel to `main` as an ExitCodeError instead,
    // which carries the code out through every frame so that each `Drop`
    // on the way — notably the one that reaps a remote input's fetcher —
    // still runs. Exiting the process here would skip all of them.
    //
    // qemu-img check exit codes: 0 = clean, 2 = corruptions/errors,
    // 3 = leaks only. We compute these from the post-repair counts.
    match check_exit {
        // No result was received from the guest, and no read failed on the
        // way: a failed read is reported above, whether or not a result
        // arrived behind it.
        None => Err("image check failed: no result received".into()),
        Some(exit) => {
            // Unsupported format: mirror `qemu-img check`, which exits 63
            // (EXIT_NOT_SUPPORTED) with a "does not support checks"
            // message. The not-supported message is already rendered above.
            if exit.not_supported {
                return Err(ExitCodeError(63).into());
            }

            let errors = exit.corruptions > 0 || exit.refcount_errors > 0 || exit.chain_errors > 0;
            if errors {
                // Corruptions / refcount / chain errors => exit 2.
                return Err(ExitCodeError(2).into());
            }
            if exit.leaks > 0 {
                // Leaks only (no other error class) => exit 3.
                return Err(ExitCodeError(3).into());
            }

            // Clean image => exit 0.
            Ok(())
        }
    }
}

/// What a `check` discovery failure is about, for [`confirm_backing_opens`].
enum ProbeVerdict {
    /// A backing reference will not open. `qemu-img check` would refuse
    /// the image too, so the command ends before the guest starts.
    BackingWillNotOpen,
    /// The image `check` was given, or the probe of it, rather than a
    /// reference it names. The guest renders these in its own words.
    GuestAnswers,
}

/// Classify a discovery failure, so that only the first kind refuses.
///
/// Discovery fails for many reasons that have nothing to do with a
/// backing reference, and most describe the image itself: a format with
/// no read path, an image the sandboxed `info` probe cannot parse, a path
/// that does not resolve. None of those names a backing file, and a
/// damaged qcow2 is the very class `--repair` exists for, so they are
/// left to the guest. Matched exhaustively so a new variant has to be
/// placed; the parent-format one cannot arise here.
fn classify_probe_failure(error: &ChainError) -> ProbeVerdict {
    match error {
        ChainError::BackingFileNotAllowed { .. }
        | ChainError::BackingFileNotFound(_)
        | ChainError::ChainTooDeep { .. }
        | ChainError::CircularReference(_)
        | ChainError::WindowsReference { .. }
        | ChainError::SchemeReference { .. }
        | ChainError::DifferencingParentFormat { .. } => ProbeVerdict::BackingWillNotOpen,
        // `ExtentFileNotFound` is a VMDK's own data, not a backing file,
        // and `DescriptorTooLong` is its own descriptor: refusing here
        // would report either as a backing chain that will not open,
        // which names the wrong fault. Discovery raises the length
        // refusal again on the path that reads the image, and that one
        // says what it is.
        // `UnroundableLength` is a length within 511 bytes of
        // `u64::MAX`, which no file on disk has: the guest refuses the
        // same value for the top image, and a backing file cannot reach
        // it.
        ChainError::InfoOperationFailed(_)
        | ChainError::ExtentFileNotFound(_)
        | ChainError::DescriptorTooLong { .. }
        | ChainError::PathResolutionError(_)
        | ChainError::UnsupportedInputFormat(_)
        | ChainError::UnroundableLength { .. }
        | ChainError::IoError(_) => ProbeVerdict::GuestAnswers,
    }
}

/// Refuse an image whose backing file cannot be opened, as qemu-img check
/// does.
///
/// qemu-img check opens the whole chain and exits 1 when a backing file is
/// missing or unreadable; instar checks only the image it was given, so
/// without this a missing backing file passed. Confirmed by the same
/// sandboxed discovery `--chain` uses, which also applies the backing path
/// allowlist: a backing file outside it is refused here too, and a missing
/// absolute reference is found beside the image as every chain reader
/// finds it. Only the top image is read, so an ancestor's external data
/// file, which a composing read refuses, is not refused here.
fn confirm_backing_opens(path: &Path, sector_size: u32) -> Result<(), Box<dyn std::error::Error>> {
    let security_config = config::load_config().config.security;
    match discover_backing_chain(
        path,
        PathOrigin::Argument,
        sector_size,
        &security_config,
        ChainUse::ComposeTopOnly,
        DifferencingComposition::Unsupported,
    ) {
        Ok(_) => Ok(()),
        Err(e) => match classify_probe_failure(&e) {
            ProbeVerdict::BackingWillNotOpen => {
                let message = format!(
                    "check: could not open the backing chain of {}: {e}",
                    terminal_safe_path(path)
                );
                Err(message.into())
            }
            ProbeVerdict::GuestAnswers => {
                debug!(
                    "check: backing confirmation left to the guest for {}: {e}",
                    terminal_safe_path(path)
                );
                Ok(())
            }
        },
    }
}

/// Print check result in human-readable or JSON format
fn print_check_result(
    msg: &guest_::GuestMessage,
    filename: &str,
    output_format: &str,
    unsafe_quirks: bool,
) {
    if let Some(guest_::GuestMessage_::Payload::CheckResult(result)) = &msg.payload {
        // Get absolute path for filename
        let abs_path = std::fs::canonicalize(filename)
            .map(|p| p.to_string_lossy().to_string())
            .unwrap_or_else(|_| filename.to_string());

        if output_format == "json" {
            print_check_result_json(result, &abs_path, unsafe_quirks);
            return;
        }

        // Human-readable output (similar to qemu-img check)
        let has_errors = result.total_errors > 0;
        let is_valid = (result.flags & CHECK_RESULT_FLAG_VALID) != 0;
        let not_supported = (result.flags & CHECK_RESULT_FLAG_NOT_SUPPORTED) != 0;

        if not_supported {
            println!(
                "This image format ({}) does not support checks",
                terminal_safe(&result.format)
            );
            return;
        }

        if has_errors {
            if result.corruptions > 0 {
                println!("{} errors were found on the image.", result.total_errors);
                println!("Data may be corrupted, or the image has been written incompletely.");
            }
            if result.leaks > 0 {
                println!("{} leaked clusters were found on the image.", result.leaks);
                println!("This means waste of disk space, but no harm to data.");
            }
        } else if is_valid && result.chain_errors == 0 {
            println!("No errors were found on the image.");
        }

        if result.chain_errors > 0 {
            println!("{} backing chain error(s) were found.", result.chain_errors);
        }

        if result.subcluster_errors > 0 {
            println!(
                "{} subcluster bitmap error(s) were found.",
                result.subcluster_errors
            );
        }

        // Repair section. The per-class repaired_* counters travel on the
        // CheckResultMessage protobuf, so a repair run reports what it
        // fixed; the post-repair leaks/errors counts above already reflect
        // those fixes (reclaimed clusters are subtracted before the result
        // is sent). The summary line is printed only when a repair
        // actually changed something, so a read-only check is unaffected.
        let repaired_total = result
            .repaired_leaks
            .saturating_add(result.repaired_refcounts)
            .saturating_add(result.repaired_corruptions);
        if repaired_total > 0 {
            println!(
                "Repaired {} leaked cluster(s), {} refcount correction(s), \
                 {} corruption(s).",
                result.repaired_leaks, result.repaired_refcounts, result.repaired_corruptions
            );
        }
        if (result.flags & CHECK_RESULT_FLAG_REPAIR_INCOMPLETE) != 0 {
            println!("Repair did not complete; some issues remain (re-run or use qemu-img).");
        }

        for line in check_report::figure_lines(result) {
            println!("{line}");
        }
    }
}

/// Print check result in JSON format
///
/// When `unsafe_quirks` is true, fields with zero values (corruptions,
/// leaks, refcount-errors and the `check_report::figure_fields` figures)
/// are omitted to match qemu-img check's conditional schema. When false, all fields are always emitted for a
/// consistent, predictable JSON schema.
fn print_check_result_json(
    result: &guest_protocol::guest_::CheckResultMessage,
    filename: &str,
    unsafe_quirks: bool,
) {
    // Extract flags for boolean fields
    let is_dirty = (result.flags & CHECK_RESULT_FLAG_DIRTY) != 0;
    let is_corrupt = (result.flags & CHECK_RESULT_FLAG_CORRUPT_BIT) != 0;

    println!("{{");
    println!("    \"filename\": \"{}\",", json_escape(filename));
    println!("    \"format\": \"{}\",", json_escape(&result.format));
    println!("    \"check-errors\": {},", result.total_errors);
    if !unsafe_quirks || result.corruptions > 0 {
        println!("    \"corruptions\": {},", result.corruptions);
    }
    if !unsafe_quirks || result.leaks > 0 {
        println!("    \"leaks\": {},", result.leaks);
    }
    if !unsafe_quirks || result.refcount_errors > 0 {
        println!("    \"refcount-errors\": {},", result.refcount_errors);
    }
    for (key, value) in check_report::figure_fields(result, unsafe_quirks) {
        println!("    \"{key}\": {value},");
    }
    // QCOW2-specific flags (dirty bit = unclean shutdown, corrupt bit = known corruption)
    println!("    \"dirty\": {is_dirty},");
    println!("    \"corrupt\": {is_corrupt},");
    println!("    \"chain-errors\": {},", result.chain_errors);
    println!("    \"subcluster-errors\": {},", result.subcluster_errors);
    // Per-class repair counters, carried on the CheckResultMessage
    // protobuf. Emitted only when a repair actually fixed something, so a
    // read-only check keeps its existing key set (the qemu-img parity
    // schema and the check-json baselines are unaffected).
    if result.repaired_leaks > 0 {
        println!("    \"repaired-leaks\": {},", result.repaired_leaks);
    }
    if result.repaired_refcounts > 0 {
        println!("    \"repaired-refcounts\": {},", result.repaired_refcounts);
    }
    if result.repaired_corruptions > 0 {
        println!(
            "    \"repaired-corruptions\": {},",
            result.repaired_corruptions
        );
    }
    // Repair signal. The incomplete flag is carried inside result.flags;
    // appended last (no trailing comma) after the existing keys so the
    // schema the parity tests parse is unchanged.
    let repair_incomplete = (result.flags & CHECK_RESULT_FLAG_REPAIR_INCOMPLETE) != 0;
    println!("    \"repair-incomplete\": {repair_incomplete}");
    println!("}}");
}

/// Print measure result in human-readable or JSON format.
///
/// `target_qcow2_with_source` is true when the target format is qcow2
/// AND there is a real source image (not `--size` mode). qemu-img emits
/// a `bitmaps` field in that case to report the count of persistent
/// QCOW2 bitmaps that the conversion would carry across; for our
/// purposes the value is always 0 because instar's source-scanning
/// path does not load bitmap metadata.
fn print_measure_result(
    msg: &guest_::GuestMessage,
    output_format: &str,
    target_qcow2_with_source: bool,
) {
    if let Some(guest_::GuestMessage_::Payload::MeasureResult(result)) = &msg.payload {
        // Error path: emit a clear stderr message; print nothing on stdout.
        if result.error != MEASURE_RESULT_ERROR_OK {
            // The same detail `run_measure` returns as the failure the
            // process exits on; this is the line printed as the result
            // arrives. Both are reachable, and both once said "unknown
            // error" for a code only one of them knew about, so they
            // share one table.
            eprintln!("measure: {}", measure_error_detail(result.error));
            return;
        }

        if output_format == "json" {
            print_measure_result_json(result, target_qcow2_with_source);
        } else {
            // Human format must match qemu-img byte-for-byte:
            //   required size: <N>\n
            //   fully allocated size: <N>\n
            //   bitmaps size: 0\n              (qcow2 target + source only)
            println!("required size: {}", result.required);
            println!("fully allocated size: {}", result.fully_allocated);
            if target_qcow2_with_source {
                println!("bitmaps size: 0");
            }
        }
    }
}

/// Print measure result in JSON format matching qemu-img byte-for-byte.
///
/// 4-space indent, hyphenated `fully-allocated` key. When
/// `target_qcow2_with_source` is true, a leading `"bitmaps": 0,` field
/// is emitted to match `qemu-img measure -O qcow2 <source>`.
fn print_measure_result_json(
    result: &guest_::MeasureResultMessage,
    target_qcow2_with_source: bool,
) {
    println!("{{");
    if target_qcow2_with_source {
        println!("    \"bitmaps\": 0,");
    }
    println!("    \"required\": {},", result.required);
    println!("    \"fully-allocated\": {}", result.fully_allocated);
    println!("}}");
}

/// A compare failure that happened while reading, after both images
/// had been opened. Carried as its own error type so [`run_compare`]
/// can give it qemu-img's read-error exit code rather than the
/// open-error one. `Debug` prints the message the way a `String` error
/// prints, so the `Error: "..."` line on stderr reads the same as every
/// other error's.
struct CompareReadError(String);

impl std::fmt::Debug for CompareReadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:?}", self.0)
    }
}

impl std::fmt::Display for CompareReadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for CompareReadError {}

/// qemu-img compare's exit code for an image it could not open, and
/// instar's for every compare error that is not a read failure.
const COMPARE_EXIT_OPEN_ERROR: u8 = 2;
/// qemu-img compare's exit code for a read that failed mid-comparison.
const COMPARE_EXIT_READ_ERROR: u8 = 4;

/// The exit code for a compare that ended in `err`.
///
/// Exit 1 means "the images differ", and only a comparison that found a
/// difference may claim it. Every error used to leave `main` as exit 1
/// too, so a script reading that code was told two images differed when
/// instar had never compared them (issue #807). qemu-img compare
/// reserves 1 for a difference and gives errors their own codes: 2 for
/// an image it cannot open, 4 for a failed read (measured with qemu-img
/// 10.0.13, the read error injected with blkdebug).
fn compare_error_exit_code(err: &(dyn std::error::Error + 'static)) -> u8 {
    if err.is::<CompareReadError>() {
        COMPARE_EXIT_READ_ERROR
    } else {
        COMPARE_EXIT_OPEN_ERROR
    }
}

fn run_compare(args: CompareArgs, verbose: bool) -> Result<(), Box<dyn std::error::Error>> {
    match compare_images(args, verbose) {
        Ok(()) => Ok(()),
        // A verdict `compare_images` has already turned into an exit
        // code — the images differ — is not an error to report, so it
        // passes straight through to `main`.
        Err(err) if err.is::<ExitCodeError>() => Err(err),
        Err(err) => {
            eprintln!("Error: {err:?}");
            // The code travels to `main` rather than ending the process
            // here, so that every frame unwinds and every `Drop` runs.
            Err(ExitCodeError(compare_error_exit_code(err.as_ref())).into())
        }
    }
}

/// Compare two images and print the verdict. Returns `Ok` when they
/// are identical, an [`ExitCodeError`] of 1 when they differ, and
/// returns `Err` for anything that is not a verdict; [`run_compare`]
/// picks that error's exit code.
#[expect(
    clippy::too_many_lines,
    reason = "every divergence between two images is its own verdict and exit code"
)]
fn compare_images(args: CompareArgs, verbose: bool) -> Result<(), Box<dyn std::error::Error>> {
    // Validate sector size (must be power of 2, 512 to 64KB)
    if !(512..=MAX_SECTOR_SIZE).contains(&args.sector_size) || !args.sector_size.is_power_of_two() {
        return Err(format!(
            "sector size must be a power of 2, 512 to {} (got {})",
            MAX_SECTOR_SIZE, args.sector_size
        )
        .into());
    }

    // Auto-discover binaries in same directory as executable
    let core_path = get_binary_path("core.bin");
    let operation_path = get_binary_path("compare.bin");

    // Load core binary (device init, call table setup)
    let core_code = load_guest_binary(
        core_path
            .to_str()
            .ok_or("core binary path is not valid UTF-8")?,
    )?;
    debug!(
        "Loaded core binary: {} bytes from {}",
        core_code.len(),
        core_path.display()
    );

    // Load operation binary (compare)
    let operation_code = load_guest_binary(
        operation_path
            .to_str()
            .ok_or("operation binary path is not valid UTF-8")?,
    )?;
    debug!(
        "Loaded operation binary: {} bytes from {}",
        operation_code.len(),
        operation_path.display()
    );

    // What each argument is -- a path or a URL -- decides how its bytes are
    // read, and both are settled before anything is opened, as `run_info`
    // does it.
    let source1 = fetch::classify_input(&args.image1)?;
    let source2 = fetch::classify_input(&args.image2)?;
    // The names the two images are reported under: a path for an input that
    // has one, and the URL for an input that has not.
    let name1 = fetch::input_display(&source1);
    let name2 = fetch::input_display(&source2);

    // Each input resolved on its own: a discovered backing chain for a file,
    // or the one image an input with no path reduces to.
    //
    // Compare resolves twice, so its second fetcher is spawned after a
    // `/dev/kvm` has been opened and closed: close-on-exec carries the
    // guarantee there, not the ordering. See `resolve_image_input`.
    //
    // Two URLs mean two fetchers alive together, which no other operation
    // produces. They cannot collide over descriptor numbers: each child's
    // socket is staged clear of the numbers it has to land on before the
    // fork, and the staging is done per spawn against the parent's
    // descriptor table as it is at that moment. Each fetcher is owned by the
    // store it serves, and each store by the device it feeds, so both are
    // reaped as those devices drop, on every way out of this function.
    let spool = args.spool.directory();
    let input1 = resolve_image_input(
        &source1,
        &name1,
        args.sector_size,
        verbose,
        spool,
        |e| match e {
            ChainError::UnsupportedInputFormat(_) => format!("compare: {e}"),
            _ => format!("error discovering backing chain for {name1}: {e}"),
        },
    )?;
    let input2 = resolve_image_input(
        &source2,
        &name2,
        args.sector_size,
        verbose,
        spool,
        |e| match e {
            ChainError::UnsupportedInputFormat(_) => format!("compare: {e}"),
            _ => format!("error discovering backing chain for {name2}: {e}"),
        },
    )?;

    if verbose {
        // An input with no path has no chain to print, and says so where it
        // was resolved rather than printing a chain of one here.
        if let ImageInput::Chain(chain1) = &input1 {
            debug!("Image 1 chain ({} image(s)):", chain1.len());
            print_backing_chain(chain1, false);
        }
        if let ImageInput::Chain(chain2) = &input2 {
            debug!("Image 2 chain ({} image(s)):", chain2.len());
            print_backing_chain(chain2, false);
        }
    }

    let total_devices = input1.total_devices() + input2.total_devices();
    debug!(
        "Total devices: {} (image1: {} + image2: {})",
        total_devices,
        input1.total_devices(),
        input2.total_devices()
    );

    if total_devices > MAX_CHAIN_DEVICES {
        return Err(format!(
            "combined chain depth {} (image1: {} + image2: {}) exceeds maximum of {} devices",
            total_devices,
            input1.total_devices(),
            input2.total_devices(),
            MAX_CHAIN_DEVICES
        )
        .into());
    }

    // Open KVM
    let kvm = Kvm::new()?;
    debug!("KVM API version: {}", kvm.get_api_version());

    // Check KVM binary statistics capability
    let kvm_stats_checker = kvm_stats::KvmStatsChecker::new(&kvm);
    kvm_stats_checker.display_status();

    // Create VM
    let vm = kvm.create_vm()?;
    debug!("Created VM");

    // Create guest memory
    let guest_mem = create_guest_memory(GUEST_MEM_SIZE)?;
    debug!("Allocated {GUEST_MEM_SIZE} bytes of guest memory");

    // Get the memory region for KVM registration
    let region = guest_mem
        .find_region(GuestAddress(0))
        .expect("guest memory has a region at address 0");
    let host_addr = region.as_ptr() as u64;

    // Set up KVM memory region
    let mem_region = kvm_userspace_memory_region {
        slot: 0,
        guest_phys_addr: 0,
        memory_size: GUEST_MEM_SIZE,
        userspace_addr: host_addr,
        flags: 0,
    };
    // SAFETY: mem_region.userspace_addr points to a valid GuestMemoryMmap
    // allocation that outlives the VM. The slot/guest_phys_addr are unique
    // per operation entry point. KVM requires this call to be unsafe but
    // the memory contract is satisfied.
    unsafe {
        vm.set_user_memory_region(mem_region)?;
    }
    debug!("Configured memory region");

    // Set up GDT
    setup_gdt(&guest_mem)?;
    debug!("Set up GDT at 0x{GDT_BASE:x}");

    // Set up page tables (identity map)
    setup_page_tables(&guest_mem, GUEST_MEM_SIZE)?;
    debug!("Set up page tables at 0x{PAGE_TABLE_BASE:x}");

    // Load core binary at GUEST_CODE_BASE (0x10000)
    guest_mem.write_slice(&core_code, GuestAddress(GUEST_CODE_BASE))?;
    debug!("Loaded core binary at 0x{GUEST_CODE_BASE:x}");

    // Load operation binary at OPERATION_LOAD_ADDR (0x30000)
    guest_mem.write_slice(&operation_code, GuestAddress(OPERATION_LOAD_ADDR))?;
    debug!("Loaded operation binary at 0x{OPERATION_LOAD_ADDR:x}");

    // Write CompareConfig at OPERATION_CONFIG_ADDR
    // Layout: magic (u32), flags (u32), image1_device_count (u32), image2_device_count (u32)
    let mut compare_flags: u32 = 0;
    if args.strict {
        compare_flags |= COMPARE_CONFIG_FLAG_STRICT;
    }
    if args.quiet {
        compare_flags |= COMPARE_CONFIG_FLAG_QUIET;
    }
    if verbose {
        compare_flags |= COMPARE_CONFIG_FLAG_VERBOSE;
    }
    guest_mem.write_obj(COMPARE_CONFIG_MAGIC, GuestAddress(OPERATION_CONFIG_ADDR))?;
    guest_mem.write_obj(compare_flags, GuestAddress(OPERATION_CONFIG_ADDR + 4))?;
    // These two counts come from `total_devices()`, while the
    // ChainConfig segments further down come from what the entry
    // writer reports it wrote. The two cannot disagree: truncation in
    // the entry writer is the only thing that would separate them, and
    // the combined-depth check above has already refused anything that
    // would truncate, naming both chain depths and the limit.
    // `total_devices()` counts exactly the slots that writer emits --
    // one per image plus one per external data file.
    //
    // Deriving these from the written counts instead would be a
    // regression rather than a tightening: it would turn that refusal
    // into a silently truncated comparison, which is the one answer
    // `compare` must never give.
    guest_mem.write_obj(
        input1.total_devices() as u32,
        GuestAddress(OPERATION_CONFIG_ADDR + 8),
    )?;
    guest_mem.write_obj(
        input2.total_devices() as u32,
        GuestAddress(OPERATION_CONFIG_ADDR + 12),
    )?;

    // Resolve QCOW2 AES passphrase (--qcow2-password or --qcow2-password-file)
    let qcow2_passphrase = if let Some(ref pass) = args.qcow2_password {
        Some(pass.clone())
    } else if let Some(ref path) = args.qcow2_password_file {
        let mut data = std::fs::read_to_string(path)?;
        if data.ends_with('\n') {
            data.pop();
        }
        Some(data)
    } else {
        None
    };

    // Resolve LUKS passphrase (--luks-passphrase or --luks-passphrase-file)
    let luks_passphrase = if let Some(ref pp) = args.luks_passphrase {
        Some(pp.clone())
    } else if let Some(ref path) = args.luks_passphrase_file {
        let content = std::fs::read_to_string(path)
            .map_err(|e| format!("failed to read LUKS passphrase file '{path}': {e}"))?;
        Some(content.trim_end_matches('\n').to_string())
    } else {
        None
    };

    // Use LUKS passphrase if no QCOW2 passphrase was provided
    let effective_passphrase = qcow2_passphrase.or(luks_passphrase);

    if let Some(ref passphrase) = effective_passphrase {
        let pass_bytes = passphrase.as_bytes();
        if pass_bytes.len() > 256 {
            return Err("passphrase too long (max 256 bytes)".into());
        }
        guest_mem.write_obj(
            pass_bytes.len() as u32,
            GuestAddress(OPERATION_CONFIG_ADDR + 16),
        )?;
        // _pad at offset 20 is zero-initialized
        guest_mem.write_slice(pass_bytes, GuestAddress(OPERATION_CONFIG_ADDR + 24))?;
        debug!(
            "Wrote passphrase ({} bytes) to compare config",
            pass_bytes.len()
        );
    }

    debug!(
        "Wrote compare config at 0x{:x} (flags=0x{:x}, chain1={}, chain2={})",
        OPERATION_CONFIG_ADDR,
        compare_flags,
        input1.total_devices(),
        input2.total_devices()
    );

    // Write ChainConfig with format metadata for all chain images
    // Devices are laid out: [chain1 devices...] [chain2 devices...]
    // Each chain may include an external data file device after its top image.
    //
    // The two chains are independent — image2 is not behind image1 —
    // so each gets its own segment. Both the device count and the
    // segment bounds come from what `write_chain_device_entries`
    // reports it wrote, not from `total_devices()`: the entry writer
    // inserts a slot per external data file and stops at
    // MAX_CHAIN_DEVICES, so a segment derived from the chain itself
    // can name slots the guest was never given.
    let devices_base = chain_devices_base();
    // One cursor across both chains: the guest requires the devices'
    // slices to tile the extent table from its first entry in device
    // order, so the second input's descriptors carry on from where the
    // first's stopped.
    let mut extent_count = 0usize;
    let chain1_written =
        write_image_input_device_entries(&guest_mem, &input1, devices_base, 0, &mut extent_count)?;
    let chain2_written = write_image_input_device_entries(
        &guest_mem,
        &input2,
        devices_base,
        chain1_written,
        &mut extent_count,
    )?;

    let segments = [
        shared::ChainSegment {
            first: 0,
            count: chain1_written as u32,
        },
        shared::ChainSegment {
            first: chain1_written as u32,
            count: chain2_written as u32,
        },
    ];
    write_chain_config_header(
        &guest_mem,
        chain1_written + chain2_written,
        &segments,
        extent_count,
    )?;

    debug!(
        "Wrote chain config at 0x{:x}: device_count={}, chain1={}, chain2={}",
        CHAIN_CONFIG_ADDR,
        chain1_written + chain2_written,
        chain1_written,
        chain2_written
    );

    // Create device set for managing virtio-block devices
    let mut device_set = DeviceSet::new(&guest_mem);
    let mut io_events: Vec<IoEvent> = Vec::new();

    // Set up devices for image1 (its chain's data files included), then for
    // image2 in the slots after them. Each input is moved in: a remote one
    // hands its fetcher to the device, which is what reaps it.
    let chain1_devs = open_image_input_devices(
        input1,
        args.sector_size as u64,
        &mut device_set,
        &mut io_events,
        0,
        "chain1",
    )?;

    open_image_input_devices(
        input2,
        args.sector_size as u64,
        &mut device_set,
        &mut io_events,
        chain1_devs,
        "chain2",
    )?;

    // Wrap guest memory in Arc for sharing
    let guest_mem = Arc::new(guest_mem);

    // Create shared statistics tracker
    let vmm_stats = Arc::new(Mutex::new(VmmStats::new()));

    // Set up ioeventfd for queue notifications
    let mut io_thread: Option<io_thread::IoThread> = None;

    let mut registered_count = 0usize;
    let mut registration_failed = false;
    for evt in io_events.iter_mut() {
        if let Err(e) = evt.register(&vm) {
            debug!("ioeventfd: failed to register ({e:?}), falling back to VM exits");
            registration_failed = true;
            break;
        }
        registered_count += 1;
    }

    if registration_failed {
        for evt in io_events.iter_mut().take(registered_count) {
            if let Err(e) = evt.unregister(&vm) {
                warn!("ioeventfd: failed to unregister during rollback: {e:?}");
            }
        }
    }

    let all_registered = !registration_failed;

    if all_registered && !io_events.is_empty() {
        debug!(
            "ioeventfd: enabled for {} device(s) (with I/O thread)",
            io_events.len()
        );

        let io_devices = device_set.create_io_devices(io_events);

        io_thread = Some(io_thread::IoThread::new(
            io_devices,
            Arc::clone(&guest_mem),
            Arc::clone(&vmm_stats),
        ));
    }

    // Create vCPU
    let mut vcpu = vm.create_vcpu(0)?;
    setup_cpuid(&kvm, &vcpu)?;
    debug!("Created vCPU");

    // Set up registers
    let mut sregs = vcpu.get_sregs()?;
    setup_sregs(&mut sregs);
    vcpu.set_sregs(&sregs)?;
    debug!("Configured special registers for long mode");

    let mut regs = vcpu.get_regs()?;
    setup_regs(&mut regs);
    vcpu.set_regs(&regs)?;
    debug!(
        "Configured general registers (RIP=0x{:x}, RSP=0x{:x})",
        regs.rip, regs.rsp
    );

    // Create serial decoder for protobuf messages from guest
    let mut serial_decoder = SerialDecoder::new();

    // Create serial transmitter for sending config to guest
    let mut serial_transmitter = SerialTransmitter::new();

    // Create debug buffer for COM2 output
    let mut debug_buffer = DebugBuffer::new();

    // Queue the configuration message for transmission (all chain devices)
    let config = vmm_config_chain(args.sector_size, total_devices);
    serial_transmitter.queue_config(&config);
    debug!(
        "Queued configuration message ({} bytes) for guest",
        serial_transmitter.buffer.len()
    );

    // Track compare result for exit code
    let mut compare_identical = false;
    let mut compare_result_received = false;
    // A result whose flags say the guest could not compare, as
    // `(flags, offset of the failed read)`. It carries no verdict.
    let mut compare_failure: Option<(u32, u64)> = None;

    // Track VM errors
    let mut vm_error: Option<String> = None;

    // Run the vCPU loop
    debug!("Starting guest execution");

    loop {
        match run_guest(&mut vcpu, &io_thread)? {
            VcpuExit::Hlt => {
                vmm_stats.lock().expect("lock poisoned").record_hlt();
                info!("Guest executed HLT");
                debug!("Compare operation completed!");
                break;
            }
            VcpuExit::IoOut(port, data) => {
                vmm_stats.lock().expect("lock poisoned").record_io_out();
                if port == SERIAL_PORT {
                    for &byte in data {
                        if let Some(msg) = serial_decoder.add_byte(byte) {
                            let is_compare_result = matches!(
                                &msg.payload,
                                Some(guest_::GuestMessage_::Payload::CompareResult(_))
                            );
                            if is_compare_result {
                                if let Some(guest_::GuestMessage_::Payload::CompareResult(result)) =
                                    &msg.payload
                                {
                                    if shared::CompareResult::flags_report_failure(result.flags) {
                                        compare_failure =
                                            Some((result.flags, result.first_mismatch_offset));
                                    } else {
                                        let size_mismatch = (result.flags
                                            & shared::CompareResult::FLAG_SIZE_MISMATCH)
                                            != 0;
                                        // In strict mode, size mismatch means not
                                        // identical regardless of content
                                        compare_identical =
                                            result.identical && !(args.strict && size_mismatch);
                                    }
                                    compare_result_received = true;
                                }
                                // A differencing source makes the guest
                                // send a default (non-identical) result, so
                                // printing it would claim "Content mismatch
                                // at offset 0!" for a refusal (issue #548).
                                // A corrupt qcow2 L2 entry refused mid-read
                                // does the same. The tail renders the
                                // captured reason instead. Any other
                                // failure is flagged on the result
                                // itself, and is not a verdict either
                                // (issue #807).
                                if compare_failure.is_none()
                                    && serial_decoder.last_differencing_refusal.is_none()
                                    && !serial_decoder.l2_entry_refused()
                                {
                                    print_compare_result(&msg, &args.output, args.strict);
                                }
                            } else {
                                debug!("{}", format_message(&msg));
                            }
                        }
                    }
                } else if port == DEBUG_PORT {
                    for &byte in data {
                        if let Some(line) = debug_buffer.add_byte(byte) {
                            debug!("[GUEST] {line}");
                        }
                    }
                } else {
                    debug!("IO OUT: port=0x{port:x}, data={data:?}");
                }
            }
            VcpuExit::IoIn(port, data) => {
                vmm_stats.lock().expect("lock poisoned").record_io_in();
                if port == SERIAL_PORT {
                    for byte in data.iter_mut() {
                        *byte = serial_transmitter.next_byte().unwrap_or(0);
                    }
                } else if port == SERIAL_PORT + 5 {
                    let mut lsr = 0x60u8;
                    if serial_transmitter.has_data() {
                        lsr |= 0x01;
                    }
                    data[0] = lsr;
                } else {
                    for byte in data {
                        *byte = 0;
                    }
                }
            }
            VcpuExit::MmioRead(addr, data) => {
                vmm_stats.lock().expect("lock poisoned").record_mmio_read();
                let value = device_set.mmio_read(addr);
                write_mmio_data(data, value);
            }
            VcpuExit::MmioWrite(addr, data) => {
                vmm_stats.lock().expect("lock poisoned").record_mmio_write();
                let value = read_mmio_data(data);
                if let Some((device_index, should_process)) = device_set.mmio_write(addr, value) {
                    if io_thread.is_none() && should_process {
                        device_set.process_queue_for_device(
                            device_index,
                            &guest_mem,
                            &vmm_stats,
                        )?;
                    }
                }
            }
            VcpuExit::Shutdown => {
                vmm_stats.lock().expect("lock poisoned").record_shutdown();
                eprintln!("\n--- VM Shutdown (triple fault?) ---");
                vm_error = Some("VM shutdown (triple fault)".to_string());
                break;
            }
            VcpuExit::FailEntry(reason, cpu) => {
                vmm_stats.lock().expect("lock poisoned").record_fail_entry();
                eprintln!("VM Entry Failed! reason=0x{reason:x}, cpu={cpu}");
                vm_error = Some(format!("VM entry failed: reason=0x{reason:x}, cpu={cpu}"));
                break;
            }
            exit => {
                vmm_stats.lock().expect("lock poisoned").record_unknown();
                eprintln!("Unexpected VM exit: {exit:?}");
                vm_error = Some(format!("unexpected VM exit: {exit:?}"));
                break;
            }
        }
    }

    if let Some(mut thread) = io_thread {
        thread.stop();
    }

    if log::log_enabled!(log::Level::Debug) {
        vmm_stats.lock().expect("lock poisoned").display();
    }

    // Return error if VM crashed or failed
    if let Some(error) = vm_error {
        return Err(error.into());
    }

    // A differencing source is refused inside `init_chain_states`, which
    // sends a default result the loop above suppressed. Render the
    // captured reason rather than the generic text: reporting
    // "Content mismatch at offset 0!" for an image it declined to read
    // is what issue #548 was filed over.
    if serial_decoder.last_differencing_refusal.is_some() {
        return Err(serial_decoder
            .differencing_refusal_error("compare", DifferencingComposition::Supported)
            .into());
    }
    // Likewise for a corrupt qcow2 L2 entry refused inside the chain
    // reader: the guest's result for a failed read is not a comparison.
    if serial_decoder.l2_entry_refused() {
        return Err(Box::new(CompareReadError(
            serial_decoder.l2_entry_refusal_error("compare"),
        )));
    }
    // And for a VHD block whose BAT entry places it on the image's own
    // structure, which the chain reader refuses for the same reason.
    if serial_decoder.vhd_block_placement_refused() {
        return Err(Box::new(CompareReadError(
            serial_decoder.vhd_block_placement_refusal_error("compare"),
        )));
    }

    // Any other failure the guest flagged on its result.
    if let Some((flags, offset)) = compare_failure {
        return Err(compare_failure_error(&name1, &name2, flags, offset));
    }

    // Return error if no result was received
    if !compare_result_received {
        return Err("compare operation failed: no result received".into());
    }

    // Exit with code 1 if images differ (no error message, matching
    // qemu-img compare which just prints the mismatch info to stdout).
    // The code is carried out as an error so that it reaches `main`
    // only after every frame has unwound and every `Drop` has run;
    // nothing prints it.
    if !compare_identical {
        return Err(ExitCodeError(1).into());
    }

    Ok(())
}

/// Parameters for LUKS-encrypted output (`--luks-encrypt-passphrase`).
/// Only populated when the convert/dd output is to be LUKS-encrypted.
struct LuksEncryptParams {
    passphrase: String,
    iterations: u32,
}

/// Everything `execute_convert` needs to reproduce the convert
/// guest-launch + vCPU-loop machinery. `run_convert` builds this from
/// validated `ConvertArgs`; a future `run_dd` builds it from parsed
/// operands. Every field mirrors a value `run_convert` previously
/// threaded inline, so convert behaviour is preserved bit-for-bit.
struct ConvertExecution {
    /// The images the conversion reads, already resolved: the discovered
    /// backing chain, or the one image an input with no path reduces to.
    ///
    /// Resolved by the caller rather than here, because `dd` needs the
    /// input's virtual size to compute its window before it can describe the
    /// conversion at all. Resolving once and passing the result is what
    /// keeps `dd` from walking the chain twice -- and, for a URL, from
    /// opening it twice as many times as `convert` does.
    images: ImageInput,
    /// The name the input is reported under: its path, or the URL the
    /// request was built from.
    input: String,
    /// Output image path (or VMDK descriptor path for monolithicFlat).
    output: String,
    /// Output `ImageFormat` value (1=raw, 2=qcow2, 3=vmdk, 5=vpc, 6=vhdx).
    target_format: u32,
    /// ConvertConfig flag bits, already assembled: SKIP_ZEROS, COMPRESS,
    /// EXTENDED_L2, ENCRYPT_LUKS. VERBOSE is added from the `verbose`
    /// parameter and DD_WINDOW is added when `window` is `Some`.
    flags: u32,
    /// QCOW2 output cluster size as bit shift (0 for non-qcow2 output).
    output_cluster_bits: u32,
    /// VMDK output grain size in bytes (config offset 392).
    output_grain_size: u32,
    /// VHD/VHDX output block size in bytes (config offset 396).
    output_block_size: u32,
    /// I/O sector size for the chain + output devices.
    sector_size: u32,
    /// Progress update interval, in percent.
    progress_percent: u32,
    /// True for VMDK monolithicFlat output (descriptor + flat extent),
    /// which cannot be derived from `target_format` alone.
    is_vmdk_flat_output: bool,
    /// True for VMDK twoGbMaxExtentFlat output: a descriptor and one
    /// flat extent file per two gigabytes of virtual disk. Separate from
    /// `is_vmdk_flat_output` because the two share the trick of handing
    /// the guest a raw device and writing the descriptor afterwards, and
    /// nothing else: one output file against a set of derived ones, one
    /// extent name in the descriptor against a line per extent, and a
    /// device that is one file against a device that is a concatenation
    /// the guest must not write across.
    is_vmdk_split_flat_output: bool,
    /// True for VMDK twoGbMaxExtentSparse output: the same descriptor
    /// and set of extent files, with every extent a sparse VMDK in its
    /// own right. Separate from `is_vmdk_split_flat_output` because the
    /// guest writes them, which is the one difference between the two
    /// that reaches past the host: a flat output's guest is handed a raw
    /// device, and this one's is handed the extent table and a flag
    /// saying to write a VMDK into each of its runs.
    is_vmdk_split_sparse_output: bool,
    /// Don't create the output file (`-n`); it must already exist.
    no_create: bool,
    /// Resolved input decrypt passphrase (QCOW2 AES or LUKS). Mutually
    /// exclusive with `luks_encrypt` (clap enforces this).
    decrypt_passphrase: Option<String>,
    /// LUKS output-encryption parameters, when encrypting the output.
    luks_encrypt: Option<LuksEncryptParams>,
    /// Snapshot ID/name to extract instead of the active image.
    snapshot: Option<String>,
    /// `--max-guest-memory` string for LUKS v2 Argon2id, if provided.
    max_guest_memory: Option<String>,
    /// dd window `(window_start, window_end)`; `None` for convert. When
    /// `Some`, the bounds are written to config offsets 400/408 and
    /// `FLAG_DD_WINDOW` is set; when `None`, zeros are written and the
    /// flag is clear (the guest ignores the window without the flag).
    window: Option<(u64, u64)>,
    /// Output virtual size override (dd's `out_vsize`). `None` ⇒ use the
    /// input chain's virtual size, reproducing convert behaviour.
    output_vsize_override: Option<u64>,
}

/// Parse a convert/dd output format string into its `ImageFormat` value.
fn parse_output_format(s: &str) -> Result<u32, Box<dyn std::error::Error>> {
    match s {
        "raw" => Ok(1u32),   // ImageFormat::Raw
        "qcow2" => Ok(2u32), // ImageFormat::Qcow2
        "vmdk" => Ok(3u32),  // ImageFormat::Vmdk4
        "vpc" => Ok(5u32),   // ImageFormat::Vhd
        "vhdx" => Ok(6u32),  // ImageFormat::Vhdx
        other => Err(format!(
            "unsupported output format '{other}' \
             (supported: 'raw', 'qcow2', 'vmdk', 'vpc', 'vhdx')"
        )
        .into()),
    }
}

/// Compute the output file capacity (with format-specific metadata
/// headroom) for a given target format and output virtual size.
///
/// `block_size` is the requested output block size, 0 when none was
/// given. Only VHDX output reads it, and passes it to `vhdx::layout`
/// as it is: the guest writer does the same, so an unset block size
/// resolves to the same qemu default for the size on both sides.
fn compute_output_capacity(
    target_format: u32,
    vsize: u64,
    block_size: u32,
    vhdx_fixed: bool,
) -> u64 {
    let is_qcow2_output = target_format == IMAGE_FORMAT_QCOW2;
    let is_vmdk_output = target_format == IMAGE_FORMAT_VMDK4;
    let is_vhd_output = target_format == IMAGE_FORMAT_VHD;
    let is_vhdx_output = target_format == IMAGE_FORMAT_VHDX;
    let is_structured_output = is_qcow2_output || is_vmdk_output || is_vhd_output || is_vhdx_output;
    if is_vhdx_output && vhdx_fixed {
        // A fixed VHDX is exactly as long as qemu-img's: the fixed data
        // start plus the virtual size. The host extends the file to this
        // length before the guest runs, so it is both the device capacity
        // and the final file size. Sized from the same layout the guest
        // streams its BAT from, so the two cannot disagree about the
        // length. A size or block size the layout refuses falls through to
        // the dynamic estimate below; convert refuses both on the host
        // (`check_vhdx_virtual_size` and the block size validation) before
        // it gets here.
        if let Ok(geometry) = vhdx::layout(vsize, block_size, false) {
            return geometry.fixed_file_length;
        }
    }
    if is_vhdx_output {
        // The largest file convert's packed writer produces: everything
        // up to the end of the metadata region, then every payload block
        // allocated (dd never skips a zero block), each a whole block
        // long. Sized from the same layout the guest places its regions
        // with, so a large BAT at a small block size is counted: at
        // 1 MiB blocks the BAT region alone passes 7 MiB from about
        // 896 GiB of virtual size, which a fixed allowance would not
        // cover.
        match vhdx::layout(vsize, block_size, false) {
            Ok(geometry) => u64::from(geometry.payload_blocks)
                .saturating_mul(u64::from(geometry.block_size))
                .saturating_add(geometry.data_start),
            // A size or block size the layout refuses. convert and dd
            // refuse both on the host before they get here
            // (`check_vhdx_virtual_size` and the block size validation),
            // and the guest refuses them again before it writes anything,
            // so the capacity is never used to hold an image; it only
            // needs to be some value. Keep a block-rounded estimate with a
            // fixed allowance for the structures before the payload, as
            // for an unchecked size, rounded to qemu's default block for
            // the size, which is never 0.
            Err(_) => {
                let vhdx_block = u64::from(vhdx::default_block_size(vsize));
                vsize
                    .div_ceil(vhdx_block)
                    .saturating_mul(vhdx_block)
                    .saturating_add(10 * 1024 * 1024)
            }
        }
    } else if is_vhd_output {
        // Dynamic VHD writes a per-block sector bitmap immediately before
        // each block's payload, and the (bitmap + block) region is padded
        // up to the output sector size (64KB). A *dense* output (dd, which
        // never skips zero blocks; or a fully-allocated convert) therefore
        // costs the full virtual size PLUS one output-sector of bitmap/
        // alignment overhead per block. With the default 2MB block size
        // that is up to 64KB per 2MB — ~32MB on a 1GB image — far more
        // than the flat `vsize/100 + 10MB` headroom the other structured
        // formats use, so size it explicitly. (Sparse convert allocates
        // fewer blocks and stays well under this bound.)
        let vhd_block: u64 = 2 * 1024 * 1024;
        let oss: u64 = MAX_SECTOR_SIZE as u64;
        let n_blocks = vsize.div_ceil(vhd_block);
        // Per-block overhead: the bitmap pushes each block's region over a
        // sector boundary, so it rounds up by at most one output sector.
        let per_block_overhead = n_blocks.saturating_mul(oss);
        vsize
            .saturating_add(per_block_overhead)
            .saturating_add(10 * 1024 * 1024)
    } else if is_structured_output {
        // QCOW2 and VMDK need headroom for metadata (tables,
        // headers, descriptor, alignment padding).
        vsize
            .saturating_add(vsize / 100)
            .saturating_add(10 * 1024 * 1024)
    } else {
        vsize
    }
}

fn run_convert(args: ConvertArgs, verbose: bool) -> Result<(), Box<dyn std::error::Error>> {
    // Parse and validate output format
    let target_format = parse_output_format(&args.output_format)?;
    let is_qcow2_output = target_format == IMAGE_FORMAT_QCOW2;
    let is_vmdk_output = target_format == IMAGE_FORMAT_VMDK4;
    let is_vhd_output = target_format == IMAGE_FORMAT_VHD;
    let is_vhdx_output = target_format == IMAGE_FORMAT_VHDX;

    // Validate sector size (must be power of 2, 512 to 64KB)
    if !(512..=MAX_SECTOR_SIZE).contains(&args.sector_size) || !args.sector_size.is_power_of_two() {
        return Err(format!(
            "sector size must be a power of 2, 512 to {} (got {})",
            MAX_SECTOR_SIZE, args.sector_size
        )
        .into());
    }

    // Validate cluster size for QCOW2 output
    if is_qcow2_output
        && (!(512..=2097152).contains(&args.cluster_size) || !args.cluster_size.is_power_of_two())
    {
        return Err(format!(
            "cluster size must be a power of 2, \
             512 to 2097152 (got {})",
            args.cluster_size
        )
        .into());
    }

    // Validate -c requires -O qcow2 or -O vmdk
    if args.compress && !is_qcow2_output && !is_vmdk_output {
        return Err("compression (-c) is only supported with \
             QCOW2 (-O qcow2) or VMDK (-O vmdk) output"
            .into());
    }

    // Validate --extended-l2 requires -O qcow2
    if args.extended_l2 && !is_qcow2_output {
        return Err("--extended-l2 is only supported with QCOW2 (-O qcow2) output".into());
    }

    // Validate --grain-size for VMDK output
    if is_vmdk_output
        && (!(4096..=65536).contains(&args.grain_size) || !args.grain_size.is_power_of_two())
    {
        return Err(format!(
            "grain size must be a power of 2, \
             4096 to 65536 (got {})",
            args.grain_size
        )
        .into());
    }
    if args.grain_size != 65536 && !is_vmdk_output {
        return Err("--grain-size is only supported with VMDK (-O vmdk) output".into());
    }

    // Validate --subformat for VMDK or VHDX output.
    //
    // VMDK takes monolithicSparse / streamOptimized / monolithicFlat /
    // twoGbMaxExtentFlat / twoGbMaxExtentSparse; VHDX takes dynamic /
    // fixed. Any other target refuses a non-empty --subformat, and each
    // target refuses the subformats of the other.
    let (
        is_vmdk_flat_output,
        is_vmdk_split_flat_output,
        is_vmdk_split_sparse_output,
        is_vhdx_fixed,
    ) = if !args.subformat.is_empty() {
        if is_vhdx_output {
            match args.subformat.as_str() {
                "dynamic" => (false, false, false, false),
                "fixed" => (false, false, false, true),
                other => {
                    return Err(format!(
                        "unsupported VHDX subformat '{other}' (supported: \
                         'dynamic', 'fixed')"
                    )
                    .into());
                }
            }
        } else if is_vmdk_output {
            match args.subformat.as_str() {
                "monolithicFlat" => {
                    if args.compress {
                        return Err(
                            "compression (-c) is not supported with monolithicFlat subformat"
                                .into(),
                        );
                    }
                    (true, false, false, false)
                }
                // Neither split subformat can be compressed, and not
                // because nothing has written it yet: compression
                // packs grains at 512-byte granularity, which forces
                // a 512-byte output device sector, and a split
                // output's extent boundaries are laid out as whole
                // device sectors. The two layouts are different
                // images. qemu-img 10.0.13 refuses the combination
                // too, with "invalid cluster size" -- measured -- but
                // leaves two zero-length files where it had begun to
                // create the output, which is the half-made output
                // refusing here avoids.
                "twoGbMaxExtentFlat" => {
                    if args.compress {
                        return Err(
                            "compression (-c) is not supported with twoGbMaxExtentFlat subformat"
                                .into(),
                        );
                    }
                    (false, true, false, false)
                }
                "twoGbMaxExtentSparse" => {
                    if args.compress {
                        return Err(
                            "compression (-c) is not supported with twoGbMaxExtentSparse subformat"
                                .into(),
                        );
                    }
                    (false, false, true, false)
                }
                "monolithicSparse" | "streamOptimized" => (false, false, false, false),
                other => {
                    return Err(format!(
                        "unsupported VMDK subformat '{other}' (supported: \
                         'monolithicSparse', 'streamOptimized', \
                         'monolithicFlat', 'twoGbMaxExtentFlat', \
                         'twoGbMaxExtentSparse')"
                    )
                    .into());
                }
            }
        } else {
            return Err(
                "--subformat is only supported with VMDK (-O vmdk) or VHDX (-O vhdx) output".into(),
            );
        }
    } else {
        (false, false, false, false)
    };

    // Validate --block-size for VHD/VHDX output
    if args.block_size != 0 {
        if !is_vhd_output && !is_vhdx_output {
            return Err("--block-size is only supported with \
                 VHD (-O vpc) or VHDX (-O vhdx) output"
                .into());
        }
        if !args.block_size.is_power_of_two() {
            return Err(
                format!("block size must be a power of 2 (got {})", args.block_size).into(),
            );
        }
        if is_vhd_output && (args.block_size < 512 * 1024 || args.block_size > 256 * 1024 * 1024) {
            return Err(format!(
                "VHD block size must be 524288 to \
                 268435456 (got {})",
                args.block_size
            )
            .into());
        }
        if is_vhdx_output && (args.block_size < 1024 * 1024 || args.block_size > 256 * 1024 * 1024)
        {
            return Err(format!(
                "VHDX block size must be 1048576 to \
                 268435456 (got {})",
                args.block_size
            )
            .into());
        }
    }

    // Resolve LUKS encrypt passphrase
    let luks_encrypt_passphrase = if let Some(ref pp) = args.luks_encrypt_passphrase {
        Some(pp.clone())
    } else if let Some(ref path) = args.luks_encrypt_passphrase_file {
        let mut data = std::fs::read_to_string(path)?;
        if data.ends_with('\n') {
            data.pop();
        }
        Some(data)
    } else {
        None
    };

    // Validate --luks-encrypt-passphrase requires -O qcow2
    if luks_encrypt_passphrase.is_some() && !is_qcow2_output {
        return Err(
            "--luks-encrypt-passphrase is only supported with QCOW2 (-O qcow2) output".into(),
        );
    }

    // Validate --luks-encrypt-passphrase conflicts with -c
    if luks_encrypt_passphrase.is_some() && args.compress {
        return Err("--luks-encrypt-passphrase cannot be combined with -c (compression)".into());
    }

    // Resolve QCOW2 AES passphrase (--qcow2-password or --qcow2-password-file)
    let qcow2_passphrase = if let Some(ref pass) = args.qcow2_password {
        Some(pass.clone())
    } else if let Some(ref path) = args.qcow2_password_file {
        let mut data = std::fs::read_to_string(path)?;
        if data.ends_with('\n') {
            data.pop();
        }
        Some(data)
    } else {
        None
    };

    // Resolve LUKS passphrase (--luks-passphrase or --luks-passphrase-file)
    let luks_passphrase = if let Some(ref pp) = args.luks_passphrase {
        Some(pp.clone())
    } else if let Some(ref path) = args.luks_passphrase_file {
        let content = std::fs::read_to_string(path)
            .map_err(|e| format!("failed to read LUKS passphrase file '{path}': {e}"))?;
        Some(content.trim_end_matches('\n').to_string())
    } else {
        None
    };
    // Same config field is used for both crypt_method=1 and =2 decrypt.
    let decrypt_passphrase = qcow2_passphrase.or(luks_passphrase);

    // Resolve skip_zeros for the convert flags:
    //   CLI --no-skip-zeros > CLI --skip-zeros/-S > config convert.sparse > default(true)
    let requested_skip_zeros = if args.no_skip_zeros {
        false
    } else if args.skip_zeros {
        true
    } else {
        config::load_config().config.convert.sparse.unwrap_or(true)
    };

    // Not into a `--no-create` target that is not structured.
    //
    // Skipping a zero range of the source is only the same image when
    // the destination already reads as zero there, which is true of a
    // file this run created and false of one the user supplied: the
    // target's old bytes show through every hole the source has. The
    // result is not a sparser copy of the source, it is a different
    // image -- and a byte-for-byte comparison against the source does
    // not see it, because the comparison stops at the source's own
    // length and the holes are inside it. qemu-img 10.0.13 writes the
    // zeros: measured with a 1 MiB source holding 512 KiB of interior
    // zeros, converted into a target pre-filled with 0xcd, qemu-img's
    // target reads zero across the hole and instar's read 0xcd.
    //
    // Only for a non-structured target. A structured one is rewritten
    // from offset zero, metadata included, so a range the writer leaves
    // unallocated reads as zero through the new header rather than as
    // whatever the old file held there.
    let target_is_structured = structured_convert_target(target_format, is_vmdk_flat_output);
    let skip_zeros = requested_skip_zeros && !(args.no_create && !target_is_structured);

    // QCOW2 output cluster size as a bit shift (0 for non-qcow2 output).
    let output_cluster_bits: u32 = if is_qcow2_output {
        args.cluster_size.trailing_zeros()
    } else {
        0
    };

    // Assemble the ConvertConfig flag bits. VERBOSE is added by
    // execute_convert from its `verbose` parameter; DD_WINDOW is added
    // there when a window is present (never for convert).
    let mut flags: u32 = 0;
    if skip_zeros {
        flags |= CONVERT_CONFIG_FLAG_SKIP_ZEROS;
    }
    if args.compress {
        flags |= CONVERT_CONFIG_FLAG_COMPRESS;
    }
    if args.extended_l2 {
        flags |= CONVERT_CONFIG_FLAG_EXTENDED_L2;
    }
    if luks_encrypt_passphrase.is_some() {
        flags |= CONVERT_CONFIG_FLAG_ENCRYPT_LUKS;
    }
    if is_vhdx_fixed {
        flags |= CONVERT_CONFIG_FLAG_VHDX_FIXED;
    }

    let luks_encrypt = luks_encrypt_passphrase.map(|passphrase| LuksEncryptParams {
        passphrase,
        iterations: args.luks_encrypt_iterations,
    });

    // What the input argument is -- a path or a URL -- decides how its bytes
    // are read, and it is settled before anything is opened, as `run_info`
    // does it. The resolve is here rather than inside `execute_convert`
    // because `dd` has to resolve before it can describe the conversion,
    // and one resolve for both subcommands is one fetcher for a URL.
    let input_source = fetch::classify_input(&args.input)?;
    let input_name = fetch::input_display(&input_source);
    let images = resolve_image_input(
        &input_source,
        &input_name,
        args.sector_size,
        verbose,
        args.spool.directory(),
        |e| match e {
            ChainError::UnsupportedInputFormat(_) => format!("convert: {e}"),
            _ => format!("error discovering backing chain for {input_name}: {e}"),
        },
    )?;

    let exec = ConvertExecution {
        images,
        input: input_name,
        output: args.output,
        target_format,
        flags,
        output_cluster_bits,
        output_grain_size: args.grain_size,
        output_block_size: args.block_size,
        sector_size: args.sector_size,
        progress_percent: args.progress_percent,
        is_vmdk_flat_output,
        is_vmdk_split_flat_output,
        is_vmdk_split_sparse_output,
        no_create: args.no_create,
        decrypt_passphrase,
        luks_encrypt,
        snapshot: args.snapshot,
        max_guest_memory: args.max_guest_memory,
        window: None,
        output_vsize_override: None,
    };

    execute_convert(exec, verbose)
}

/// Launch the convert guest, run the vCPU loop, and finalise the output.
/// Shared by `run_convert` (window `None`) and `run_dd` (window `Some`).
/// Behaviour for convert is identical to the previous inline body.
#[expect(
    clippy::too_many_lines,
    reason = "the whole convert lifecycle, shared by convert and dd through one window"
)]
fn execute_convert(
    exec: ConvertExecution,
    verbose: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let target_format = exec.target_format;
    let is_qcow2_output = target_format == IMAGE_FORMAT_QCOW2;
    let is_vmdk_output = target_format == IMAGE_FORMAT_VMDK4;
    let is_vhd_output = target_format == IMAGE_FORMAT_VHD;
    let is_vhdx_output = target_format == IMAGE_FORMAT_VHDX;
    let is_vmdk_flat_output = exec.is_vmdk_flat_output;
    // A fixed VHDX output: the host sizes and extends the output to the
    // layout's file length before the guest runs, and the guest streams a
    // fully-present BAT and writes payload in place. The flag is set only
    // for -O vhdx (the arg validation gates it), so guarding on
    // `is_vhdx_output` here is belt and braces.
    let is_vhdx_fixed = is_vhdx_output && exec.flags & CONVERT_CONFIG_FLAG_VHDX_FIXED != 0;
    // skip_zeros drives sparse output sizing + the raw truncate below.
    let skip_zeros = exec.flags & CONVERT_CONFIG_FLAG_SKIP_ZEROS != 0;

    // `--no-create` into a monolithicFlat VMDK is refused, before
    // anything is opened.
    //
    // A flat VMDK is two files and only one of them is the path the
    // user named: the descriptor names an extent, and instar *derives*
    // the extent's path from the descriptor's name (`vmdk_flat_extent_path`)
    // rather than reading it out of the descriptor the target already
    // has. So there is no way to write into the pair the user supplied
    // without rewriting the descriptor to name the extent instar chose
    // -- creating it where it was absent, and repointing it where it
    // named a different extent. Both are the create `--no-create`
    // promises not to make, and the second is worse than the file
    // damage: it leaves the user an image naming a file this run never
    // wrote.
    //
    // Gating the two post-passes instead -- skipping the descriptor
    // write and holding the extent to its measured length -- stops the
    // damage and keeps that worse half, because the conversion would
    // still write the source into the derived extent on the strength of
    // a descriptor it never read. Refusing says so at the start, while
    // the user still has the choice, and costs nothing that worked:
    // before this, `-n` into a flat target created the descriptor it
    // was not given, resized the extent it was given, and exited 0.
    //
    // qemu-img 10.0.13 does support the case, because it opens the
    // descriptor as an image and writes through the extent *that
    // descriptor* names: measured, a `-n` conversion into a 2 MiB flat
    // pair keeps the extent 2 MiB long with the source at offset 0,
    // rewrites the descriptor but keeps the extent name it read out of
    // it, and exits 0. The divergence is recorded in docs/convert.md.
    if exec.no_create && is_vmdk_flat_output {
        return Err(format!(
            "convert: --no-create cannot write into the monolithicFlat VMDK target \
             {}: a flat VMDK is a descriptor plus a separate extent file whose name \
             instar derives from the descriptor's rather than reading it out of the \
             descriptor, so converting into it would rewrite the descriptor. Convert \
             without --no-create, or write the extent file itself with -O raw",
            exec.output
        )
        .into());
    }
    // And into either split VMDK, for the same reason over again and
    // more of it: every one of their extent names is derived rather than
    // read out of the descriptor the target already has, so a `-n`
    // conversion would repoint the descriptor at a whole set of files it
    // never named.
    if exec.no_create && (exec.is_vmdk_split_flat_output || exec.is_vmdk_split_sparse_output) {
        return Err(format!(
            "convert: --no-create cannot write into the {} VMDK target \
             {}: a split VMDK is a descriptor plus one extent file per two gigabytes, \
             each named by instar rather than read out of the descriptor, so converting \
             into it would rewrite the descriptor to name the extents instar chose. \
             Convert without --no-create",
            if exec.is_vmdk_split_flat_output {
                "twoGbMaxExtentFlat"
            } else {
                "twoGbMaxExtentSparse"
            },
            exec.output
        )
        .into());
    }

    // Auto-discover binaries
    let core_path = get_binary_path("core.bin");
    let operation_path = get_binary_path("convert.bin");

    let core_code = load_guest_binary(
        core_path
            .to_str()
            .ok_or("core binary path is not valid UTF-8")?,
    )?;
    debug!(
        "Loaded core binary: {} bytes from {}",
        core_code.len(),
        core_path.display()
    );

    let operation_code = load_guest_binary(
        operation_path
            .to_str()
            .ok_or("operation binary path is not valid UTF-8")?,
    )?;
    debug!(
        "Loaded operation binary: {} bytes from {}",
        operation_code.len(),
        operation_path.display()
    );

    // The input was resolved by the caller: `run_convert` and `run_dd` each
    // discover the chain, or describe the one image an input with no path
    // reduces to, and word a failure as their own subcommand.
    if verbose {
        if let ImageInput::Chain(chain) = &exec.images {
            debug!("Input chain ({} image(s)):", chain.len());
            print_backing_chain(chain, false);
        }
    }

    let input_device_count = exec.images.total_devices();
    // Reserve one device slot for the output device to prevent its VQ
    // memory from colliding with DMA_POOL_BASE.
    if input_device_count + 1 > MAX_CHAIN_DEVICES {
        return Err(format!(
            "chain depth {input_device_count} plus output device exceeds maximum of {MAX_CHAIN_DEVICES} devices"
        )
        .into());
    }

    // Reject images with cluster_size > MAX_CLUSTER_SIZE (2MB).
    // Large clusters are processed in MAX_SECTOR_SIZE-sized chunks by
    // the guest, but the QCOW2 header parser limits at MAX_CLUSTER_SIZE.
    // VHD and VHDX report their block_size in cluster_size which can
    // be much larger (up to 256MB for VHDX) — these formats use their
    // own block_lookup path that handles large blocks correctly.
    for (name, format, cluster_size) in exec.images.members() {
        if matches!(format, ImageFormat::Vhd | ImageFormat::Vhdx) {
            continue;
        }
        if cluster_size as usize > MAX_CLUSTER_SIZE {
            return Err(format!(
                "cluster size {}KB in {} exceeds maximum supported {}KB",
                cluster_size / 1024,
                name,
                MAX_CLUSTER_SIZE / 1024
            )
            .into());
        }
    }

    // Convert sizes the output to the top image's virtual size; dd overrides
    // it with its window (output_vsize_override), but chain reads need both.
    // Zero converts to an empty output, as in qemu-img, but not from a sparse
    // VMDK, which qemu-img and the guest's reader both refuse: this says why.
    let virtual_size = exec.images.top_virtual_size();
    if virtual_size == 0 && exec.images.top_format() == ImageFormat::Vmdk4 {
        return Err("input is an empty sparse VMDK, which qemu-img cannot open either".into());
    }
    // Output virtual size: input's for convert, dd's out_vsize otherwise.
    let out_vsize = exec.output_vsize_override.unwrap_or(virtual_size);
    // Before the output is opened, so a refused VHDX leaves no file.
    // `execute_convert` serves both subcommands, and only dd passes a
    // window, so that names the one the user ran.
    if is_vhdx_output {
        let op = if exec.window.is_some() {
            "dd"
        } else {
            "convert"
        };
        check_vhdx_virtual_size(op, out_vsize)?;
    }

    // The host declares the LUKS payload's size; the guest writes the image
    // inside it, whose size only decryption reveals, so a wrapped QCOW2 disagrees.
    let vmdk_subformat = match (is_vmdk_flat_output, exec.is_vmdk_split_flat_output) {
        (true, _) => Some("monolithicFlat"),
        (_, true) => Some("twoGbMaxExtentFlat"),
        _ if exec.is_vmdk_split_sparse_output => Some("twoGbMaxExtentSparse"),
        _ => None,
    };
    if let (Some(subformat), ImageFormat::Luks) = (vmdk_subformat, exec.images.top_format()) {
        let declares = match subformat {
            "monolithicFlat" => "a flat image's descriptor declares its one extent's size",
            _ => "a split image is cut into extents by the size its descriptor declares",
        };
        return Err(format!(
            "convert: cannot write the {subformat} VMDK target {} from the LUKS container \
             {}: {declares}, the host takes that size before decryption, and a LUKS \
             container's is the size of the image inside it, which only the decryption \
             inside the sandbox can read. Convert it to a single-file image first, then convert that",
            exec.output, exec.input
        ).into());
    }

    // The split output's extents, cut and laid out before anything is
    // created, so a size past instar's own extent ceiling is refused
    // with nothing on disk. The cut is derived from `out_vsize`, which
    // is settled above, rather than measured from an output that does
    // not exist yet.
    let split_output = if exec.is_vmdk_split_flat_output {
        Some(vmdk_convert::SplitOutput::derive_flat(
            Path::new(&exec.output),
            out_vsize,
            u64::from(exec.sector_size),
        )?)
    } else if exec.is_vmdk_split_sparse_output {
        Some(vmdk_convert::SplitOutput::derive_sparse(
            Path::new(&exec.output),
            out_vsize,
            u64::from(exec.sector_size),
            u64::from(exec.output_grain_size),
        )?)
    } else {
        None
    };
    // Which of a split output's extent files this run created, as
    // against found and truncated. Only the opener writes to it, and
    // only it reads it back, but it has to outlive the open so that a
    // failure part-way through removes exactly this run's files.
    let mut split_opened = created_files::CreatedOutputFiles::default();

    // Open output file.
    // For QCOW2 output the file is always sparse (the guest
    // writes clusters on demand) and the capacity needs headroom
    // for metadata (L1/L2 tables, refcount structures).
    // For either flat VMDK subformat the guest writes raw sectors and
    // the host writes the descriptor afterwards, so the target format
    // is overridden to Raw. monolithicFlat also derives its one extent
    // filename here; a split output's extents are derived above,
    // because their count is what the extent ceiling is applied to.
    // The split *sparse* subformat keeps the VMDK target, because the
    // guest writes a VMDK into every run of the device, and is told
    // which of the two VMDK layouts by a config flag rather than by the
    // format -- the format cannot tell them apart.
    let (effective_target_format, flat_extent_path) = if is_vmdk_flat_output {
        let (flat_path, flat_name) = vmdk_flat_extent_path(Path::new(&exec.output), "convert")?;
        (1u32, Some((flat_path, flat_name))) // ImageFormat::Raw
    } else if exec.is_vmdk_split_flat_output {
        (1u32, None) // ImageFormat::Raw
    } else {
        (target_format, None)
    };

    let is_structured_output = structured_convert_target(target_format, is_vmdk_flat_output);
    // A structured `--no-create` target is held to its format and its
    // declared virtual size, as qemu-img holds it.
    if exec.no_create && is_structured_output {
        check_structured_no_create_target(
            &exec.output,
            image_format_name(target_format),
            out_vsize,
        )?;
    }
    // The guest VHD writer declares a CHS-rounded virtual size for a
    // windowed dd copy (it stamps `chs_rounded_size(out_vsize)`, matching
    // qemu-img dd; see convert/main.rs ImageFormat::Vhd). That rounding can
    // bump the size over a block boundary, adding an extra BAT entry whose
    // payload block + trailing footer land beyond `out_vsize`. The output
    // device capacity must cover the declared size, not the unrounded
    // window, or the guest's final write runs past the virtio device's
    // capacity and the I/O times out. Whole-image convert keeps the
    // verbatim size (already CHS-aligned for normal images), so only the
    // dd-window path (`exec.window.is_some()`) needs the round-up.
    let capacity_vsize = if is_vhd_output && exec.window.is_some() {
        vhd::chs_rounded_size(out_vsize)
    } else {
        out_vsize
    };
    // Use the effective format so monolithicFlat (effective Raw) sizes
    // as a raw extent, matching the original inline capacity logic.
    //
    // A split output's capacity is its extent table's, and is not
    // computed from the virtual size a second time: the table's runs
    // tile the device, so a capacity derived any other way would leave
    // the last extent's run hanging off the end of it.
    let output_capacity = match &split_output {
        Some(split) => split.table().device_capacity(),
        None => compute_output_capacity(
            effective_target_format,
            capacity_vsize,
            exec.output_block_size,
            is_vhdx_fixed,
        ),
    };

    // For monolithicFlat, the output device is the flat extent file.
    let output_file_path = if let Some((ref flat_path, _)) = flat_extent_path {
        flat_path.clone()
    } else {
        Path::new(&exec.output).to_path_buf()
    };

    // The length of a `--no-create` raw target as the user set it, kept
    // so the run can be held to it. `None` for anything that is not a
    // regular file measured here: a structured target (which grows by
    // design), a device node, or a target that is not there at all.
    let mut no_create_target_len: Option<u64> = None;
    // What a `--no-create` target must be given back once the guest has
    // finished with it: its own length, and its own bytes under the
    // zero-padded final sector the guest writes. Measured below, once
    // the target is open and has been held to the size the conversion
    // needs, and applied by the single post-pass that finishes a `-n`
    // target. `None` for anything with no end of its own to be held to:
    // a structured target, which grows by design, and a device with no
    // capacity.
    let mut no_create_finish: Option<NoCreateFinish> = None;
    // The length a fixed VHDX's file must be left at, when this run opened
    // one. Its device is opened longer than this -- see the branch below --
    // so the file is cut back to it once the guest has finished.
    let mut vhdx_fixed_file_length: Option<u64> = None;
    let output_backing = if exec.no_create {
        // `--no-create` writes into a target the user supplied, so the
        // target has to be opened as it stands. `BackingStore::open`
        // creates and, once locked, empties the file, so the capacity
        // taken from its now-zero length refused the very first write
        // with the user's image already gone (issue #951). `resize` uses
        // `open_rw_existing`, which neither creates nor truncates.
        //
        // The capacity is the one a created target would get, which
        // `open_rw_existing` floors at the file's own length. A target
        // must be allowed to grow: measured against qemu-img 10.0.13,
        // `convert -n -O qcow2` into a 196,616-byte target leaves a
        // 1,376,256-byte one. Taking the capacity from the file's current
        // length instead would refuse every write past it.
        let capacity = if is_structured_output {
            output_capacity
        } else {
            sector_rounded(out_vsize, exec.sector_size)
                .ok_or_else(|| unroundable("virtual size", out_vsize, exec.sector_size.into()))?
        };
        // A raw target shorter than the conversion needs is refused,
        // as qemu-img refuses it ("output file is smaller than input
        // file"), rather than grown. The target is the user's file and
        // `--no-create` is the promise not to make a new one; silently
        // extending it past the size they set is the same class of
        // surprise as truncating it. For a raw target the file's length
        // is its virtual size, so the comparison can be made here; a
        // structured target was held to its declared virtual size
        // above.
        //
        // Three things the length of a path is not:
        //
        // * A target that is not there at all is left to the open below,
        //   which names it with the operating system's own ENOENT. It is
        //   not a short file, and calling it 0 bytes would say the wrong
        //   thing about it.
        // * A block or character device has an `st_size` of 0 and a
        //   capacity that is not its `st_size`, so measuring it as a
        //   file refuses `convert -n -O raw src /dev/sdX` -- the
        //   canonical use of `-n` -- as "0 bytes". Only a regular file
        //   is measured here; a device node is let through to the open
        //   and then measured from the descriptor, below, because a
        //   device's capacity can only be had from the open file. That
        //   is the same rule `remove_output_file` applies to a node:
        //   what a node is, a stat of the path does not say.
        // * A symlink's own `st_size` is the length of the path it
        //   holds, a few bytes, so `symlink_metadata` refused a link to
        //   a target large enough. `metadata` follows the link, as
        //   qemu-img does and as the open below does.
        //
        // The threshold is `out_vsize`, the source's virtual size, not
        // the sector-rounded `capacity` above: docs/convert.md promises
        // that a target "exactly the source's size" is written into, and
        // `--sector-size` defaults to 65536, so every source whose
        // virtual size is not a multiple of 64 KiB had its
        // exactly-sized target refused. `capacity` stays rounded because
        // it is the window virtio exposes and the guest writes whole
        // sectors -- which is also why such a run can leave the target
        // longer than the user set it, held back below.
        //
        // `output_file_path` is the file the error names, and under
        // `--no-create` it is always `exec.output`: a flat VMDK is the
        // one output whose device file is not the path the user named,
        // and it is refused at the top of this function. Measuring the
        // derived extent while naming the descriptor would quote two
        // sizes belonging to a file the message does not mention.
        if !is_structured_output {
            if let Ok(meta) = std::fs::metadata(&output_file_path) {
                if meta.file_type().is_file() {
                    if meta.len() < out_vsize {
                        return Err(no_create_short_target_error(
                            &exec.output,
                            meta.len(),
                            out_vsize,
                        )
                        .into());
                    }
                    no_create_target_len = Some(meta.len());
                }
            }
        }
        let mut store =
            BackingStore::open_rw_existing(&output_file_path, Some(capacity)).map_err(|e| {
                image_lock::open_failure(
                    || {
                        format!(
                            "convert: open '{}' for write failed",
                            output_file_path.display()
                        )
                    },
                    &e,
                )
            })?;
        // A device too short for the conversion is refused as a short
        // file is, measured from the descriptor just opened because a
        // device has no length to stat. Nothing has been written yet:
        // opening a device `O_RDWR` changes nothing on it, so refusing
        // here leaves it exactly as it was -- which is the whole point,
        // since `convert -n -O raw src /dev/sdX` is the canonical use of
        // `-n` and a part-way failure overwrites bytes that were the
        // user's and cannot be put back.
        //
        // `device_capacity` answers `None` for everything that is not a
        // device with a size of its own, so this is the device arm and
        // only the device arm: a regular file was measured above, and
        // `/dev/null` has no capacity to be held to -- calling its zero
        // a capacity would refuse every `-n` conversion into it, which
        // is the mistake measuring a device as a file made.
        //
        // The threshold is `out_vsize` and not the sector-rounded
        // `capacity`, for the reason the file arm uses `out_vsize`:
        // docs/convert.md promises a target "exactly the source's size"
        // is written into.
        if !is_structured_output {
            let device_capacity = store.device_capacity();
            if let Some(have) = device_capacity {
                if have < out_vsize {
                    return Err(no_create_short_target_error(&exec.output, have, out_vsize).into());
                }
            }
            // What the target has to be given back, measured now, while
            // it still holds it. The two promises the sector rounding
            // above breaks, and why putting them back takes a read
            // before the guest runs, are `NoCreateFinish`'s own
            // documentation; the decision to take the measurement is
            // this one.
            //
            // The target's end is its own length for a regular file and
            // its capacity for a device, which is why both are in hand
            // here and neither is measured twice; `hold_length` is the
            // difference between them -- a length a file may be
            // shortened back to, against a capacity that is not a
            // length. A device with no capacity of its own, as
            // `/dev/null` has none, has no end and so no window: there
            // is nothing to hold it to, which is the same answer the
            // short-target guard above gives it.
            if let Some(target_end) = no_create_target_len.or(device_capacity) {
                no_create_finish = Some(
                    NoCreateFinish::measure(
                        &output_file_path,
                        out_vsize,
                        exec.sector_size,
                        target_end,
                        no_create_target_len.is_some(),
                    )
                    .map_err(|e| {
                        format!(
                            "convert: reading what '{}' holds past the end of the image, \
                             to give it back afterwards, failed: {e}",
                            output_file_path.display()
                        )
                    })?,
                );
            }
        }
        store
    } else if let Some(split) = &split_output {
        // Every extent file opened as the one device the guest writes
        // the whole image through, with the boundaries it refuses to
        // write across coming from the table the device's capacity came
        // from. `split_opened` records which of the files this run
        // created, which is what tells a pre-existing extent -- kept,
        // emptied and extended in place, as qemu-img leaves one -- from
        // a file only this conversion put there.
        split.open(&mut split_opened)?
    } else if is_vhdx_fixed {
        // A fixed VHDX's file is as long as qemu-img's from the start, so
        // the file is extended to its final length -- rounded up to a whole
        // output sector -- before the guest runs, and cut back to the layout's
        // file length afterwards. `output_capacity` is that file length
        // (compute_output_capacity's fixed branch). The layout is
        // computed here, as create computes its own, so both pass the
        // same geometry to the shared opener; an EFBIG from the
        // filesystem is then refused by name for both.
        let geometry =
            vhdx::layout(capacity_vsize, exec.output_block_size, false).map_err(|e| {
                format!("convert: cannot lay out a fixed VHDX of {capacity_vsize} bytes: {e:?}")
            })?;
        vhdx_fixed_file_length = Some(geometry.fixed_file_length);
        // convert's own cleanup is `output_cleanup` below, which keeps
        // an output holding bytes; this record exists only so a refused
        // `set_len` does not remove a file the user already had.
        let mut opened = created_files::CreatedOutputFiles::default();
        open_fixed_vhdx_output(
            "convert",
            &output_file_path,
            &exec.output,
            &geometry,
            // The guest writes whole output sectors, so the last write of a
            // file that ends inside one is a padded full sector. The device
            // has to take it; the file is cut back to its real length once
            // the guest finishes.
            sector_rounded(geometry.fixed_file_length, exec.sector_size).ok_or_else(|| {
                unroundable(
                    "VHDX file length",
                    geometry.fixed_file_length,
                    exec.sector_size.into(),
                )
            })?,
            &mut opened,
        )?
    } else if is_structured_output {
        BackingStore::open(
            &output_file_path,
            false,
            Some(output_capacity),
            true, // always sparse for structured formats
        )?
    } else {
        // Raw output. The guest addresses the output in whole sectors and
        // writes a full (zero-padded) final sector when out_vsize is not a
        // multiple of the output sector size — as happens for a windowed dd
        // copy. The virtio device advertises capacity rounded up to a whole
        // sector (div_ceil), so the backing store must accept that final
        // padded sector too; otherwise the guest's last write is rejected
        // (write beyond capacity) and the conversion stalls. Round the
        // backing capacity up to the output sector size; the file is
        // truncated back to out_vsize after the guest finishes.
        let raw_capacity = sector_rounded(out_vsize, exec.sector_size)
            .ok_or_else(|| unroundable("virtual size", out_vsize, exec.sector_size.into()))?;
        BackingStore::open(
            &output_file_path,
            false,
            Some(raw_capacity),
            // sparse when skipping zeros (default: true)
            skip_zeros,
        )?
    };

    // An output this run owns and leaves empty is removed whatever
    // fails from here on. `!no_create` is the test for "convert owns
    // this path": without `--no-create`, `BackingStore::open` has just
    // created *or truncated* the target, so nothing that was in it
    // survives either way. Under `--no-create` the target is an image
    // the user supplied for us to write into, which is never ours to
    // delete. See `output_file::remove_empty_output` for why an output holding
    // bytes stays.
    let output_cleanup = EmptyOutputCleanup::new(if exec.no_create {
        Vec::new()
    } else {
        let mut paths = vec![Path::new(&exec.output).to_path_buf()];
        if let Some((ref flat_path, _)) = flat_extent_path {
            paths.push(flat_path.clone());
        }
        if let Some(split) = &split_output {
            paths.extend(split.extent_paths().map(Path::to_path_buf));
        }
        paths
    });

    debug!(
        "Output file: {} (capacity {} bytes)",
        output_file_path.display(),
        output_capacity
    );

    // Parse --max-guest-memory for LUKS v2 Argon2id support
    let guest_mem_size: u64 = if let Some(ref mem_str) = exec.max_guest_memory {
        let requested = parse_memory_size(mem_str)?;
        if requested < GUEST_MEM_SIZE {
            return Err(format!(
                "--max-guest-memory must be at least {}MB (got {})",
                GUEST_MEM_SIZE / (1024 * 1024),
                mem_str
            )
            .into());
        }
        debug!("Using {requested} bytes of guest memory (--max-guest-memory {mem_str})");
        requested
    } else {
        GUEST_MEM_SIZE
    };

    // Open KVM
    let kvm = Kvm::new()?;
    debug!("KVM API version: {}", kvm.get_api_version());

    let kvm_stats_checker = kvm_stats::KvmStatsChecker::new(&kvm);
    kvm_stats_checker.display_status();

    let vm = kvm.create_vm()?;
    debug!("Created VM");

    let guest_mem = create_guest_memory(guest_mem_size)?;
    debug!("Allocated {guest_mem_size} bytes of guest memory");

    let region = guest_mem
        .find_region(GuestAddress(0))
        .expect("guest memory has a region at address 0");
    let host_addr = region.as_ptr() as u64;

    let mem_region = kvm_userspace_memory_region {
        slot: 0,
        guest_phys_addr: 0,
        memory_size: guest_mem_size,
        userspace_addr: host_addr,
        flags: 0,
    };
    // SAFETY: mem_region.userspace_addr points to a valid GuestMemoryMmap
    // allocation that outlives the VM. The slot/guest_phys_addr are unique
    // per operation entry point. KVM requires this call to be unsafe but
    // the memory contract is satisfied.
    unsafe {
        vm.set_user_memory_region(mem_region)?;
    }
    debug!("Configured memory region");

    setup_gdt(&guest_mem)?;
    debug!("Set up GDT at 0x{GDT_BASE:x}");

    setup_page_tables(&guest_mem, guest_mem_size)?;
    debug!("Set up page tables at 0x{PAGE_TABLE_BASE:x}");

    guest_mem.write_slice(&core_code, GuestAddress(GUEST_CODE_BASE))?;
    debug!("Loaded core binary at 0x{GUEST_CODE_BASE:x}");

    guest_mem.write_slice(&operation_code, GuestAddress(OPERATION_LOAD_ADDR))?;
    debug!("Loaded operation binary at 0x{OPERATION_LOAD_ADDR:x}");

    // Write ConvertConfig at OPERATION_CONFIG_ADDR. The caller assembled
    // SKIP_ZEROS/COMPRESS/EXTENDED_L2/ENCRYPT_LUKS in exec.flags; add
    // VERBOSE here, and DD_WINDOW when a window is present.
    let mut convert_flags: u32 = exec.flags;
    if verbose {
        convert_flags |= CONVERT_CONFIG_FLAG_VERBOSE;
    }
    if exec.window.is_some() {
        convert_flags |= CONVERT_CONFIG_FLAG_DD_WINDOW;
    }
    // The bit that routes the guest's VMDK target at the split sparse
    // writer. Without it the guest writes a whole single-file VMDK at
    // the start of the device -- which is the first extent's file -- and
    // reports success, because a split image and a monolithic one are
    // the same target format.
    if split_output
        .as_ref()
        .is_some_and(vmdk_convert::SplitOutput::is_sparse)
    {
        convert_flags |= CONVERT_CONFIG_FLAG_VMDK_SPLIT_SPARSE;
    }
    let output_cluster_bits = exec.output_cluster_bits;

    guest_mem.write_obj(CONVERT_CONFIG_MAGIC, GuestAddress(OPERATION_CONFIG_ADDR))?;
    guest_mem.write_obj(convert_flags, GuestAddress(OPERATION_CONFIG_ADDR + 4))?;
    guest_mem.write_obj(
        input_device_count as u32,
        GuestAddress(OPERATION_CONFIG_ADDR + 8),
    )?;
    guest_mem.write_obj(
        effective_target_format,
        GuestAddress(OPERATION_CONFIG_ADDR + 12),
    )?;
    guest_mem.write_obj(
        output_cluster_bits,
        GuestAddress(OPERATION_CONFIG_ADDR + 16),
    )?;

    // Write passphrase to ConvertConfig (same field for both crypt_method=1 and =2)
    let effective_passphrase = exec.decrypt_passphrase.clone();
    if let Some(ref passphrase) = effective_passphrase {
        let pass_bytes = passphrase.as_bytes();
        if pass_bytes.len() > 256 {
            return Err("passphrase too long (max 256 bytes)".into());
        }
        guest_mem.write_obj(
            pass_bytes.len() as u32,
            GuestAddress(OPERATION_CONFIG_ADDR + 20),
        )?;
        // _pad at offset 24 is zero-initialized
        guest_mem.write_slice(pass_bytes, GuestAddress(OPERATION_CONFIG_ADDR + 28))?;
        debug!(
            "Wrote passphrase ({} bytes) to convert config",
            pass_bytes.len()
        );
    }

    // Write snapshot ID if specified
    if let Some(ref snapshot_id) = exec.snapshot {
        let snap_bytes = snapshot_id.as_bytes();
        if snap_bytes.len() > 64 {
            return Err("Snapshot ID too long (max 64 bytes)".into());
        }
        // snapshot_id_len at offset 284 (28 + 256)
        guest_mem.write_obj(
            snap_bytes.len() as u32,
            GuestAddress(OPERATION_CONFIG_ADDR + 284),
        )?;
        // _pad2 at offset 288 is zero-initialized
        // snapshot_id at offset 292
        guest_mem.write_slice(snap_bytes, GuestAddress(OPERATION_CONFIG_ADDR + 292))?;
        debug!(
            "Wrote snapshot ID '{}' ({} bytes) to convert config",
            snapshot_id,
            snap_bytes.len()
        );
    }

    // Write argon2_mem_size to ConvertConfig (offset 360 = 292 + 64 + 4 pad)
    let argon2_mem_size: u64 = guest_mem_size.saturating_sub(GUEST_MEM_SIZE);
    guest_mem.write_obj(argon2_mem_size, GuestAddress(OPERATION_CONFIG_ADDR + 360))?;

    // Write LUKS encrypt config fields (offsets 368-391)
    if let Some(ref luks_encrypt) = exec.luks_encrypt {
        let encrypt_pp = &luks_encrypt.passphrase;
        use rand::RngExt;
        let mut rng = rand::rng();

        let key_bytes: usize = 64; // AES-256-XTS
        let stripes: usize = 4000;
        let af_random_size = (stripes - 1) * key_bytes;

        // Generate random data: master_key(64) + mk_salt(32) + slot_salt(32) + uuid(36)
        let random_header_size = 64 + 32 + 32 + 36;
        let total_random = random_header_size + af_random_size;

        let mut random_data = vec![0u8; total_random];
        rng.fill(&mut random_data[..]);

        // Format UUID as ASCII hex (bytes 128..164)
        let uuid_offset = 64 + 32 + 32;
        let uuid_template = b"00000000-0000-4000-8000-000000000000";
        random_data[uuid_offset..uuid_offset + 36].copy_from_slice(uuid_template);
        // Fill UUID hex digits from separate random bytes (not master key)
        let hex_chars = b"0123456789abcdef";
        let mut uuid_rand = [0u8; 32];
        rng.fill(&mut uuid_rand[..]);
        let mut ri = 0usize;
        for i in 0..36 {
            let c = random_data[uuid_offset + i];
            if c == b'-' {
                continue;
            }
            // Use random byte for hex positions (skip version/variant bits)
            if i == 14 {
                random_data[uuid_offset + i] = b'4'; // version
            } else if i == 19 {
                random_data[uuid_offset + i] = hex_chars[(8 + (uuid_rand[ri] & 0x03)) as usize]; // variant
                ri += 1;
            } else {
                random_data[uuid_offset + i] = hex_chars[(uuid_rand[ri] & 0x0F) as usize];
                ri += 1;
            }
        }

        // Write passphrase into ConvertConfig passphrase field
        // (reuses the existing passphrase field for LUKS encrypt passphrase)
        let pp_bytes = encrypt_pp.as_bytes();
        let pp_len = pp_bytes.len().min(256);
        guest_mem.write_obj(pp_len as u32, GuestAddress(OPERATION_CONFIG_ADDR + 20))?;
        guest_mem.write_slice(
            &pp_bytes[..pp_len],
            GuestAddress(OPERATION_CONFIG_ADDR + 28),
        )?;

        // Write LUKS encrypt config fields
        guest_mem.write_obj(
            luks_encrypt.iterations,
            GuestAddress(OPERATION_CONFIG_ADDR + 368),
        )?;
        guest_mem.write_obj(key_bytes as u32, GuestAddress(OPERATION_CONFIG_ADDR + 372))?;
        let luks_data_addr = shared::LUKS_ENCRYPT_DATA_ADDR as u64;
        guest_mem.write_obj(luks_data_addr, GuestAddress(OPERATION_CONFIG_ADDR + 376))?;
        guest_mem.write_obj(
            total_random as u64,
            GuestAddress(OPERATION_CONFIG_ADDR + 384),
        )?;

        // Write random data to guest memory
        guest_mem.write_slice(&random_data, GuestAddress(luks_data_addr))?;

        debug!(
            "LUKS encrypt: key_bytes={}, iterations={}, random_data={}B at 0x{:x}",
            key_bytes, luks_encrypt.iterations, total_random, luks_data_addr
        );
    }

    // Write grain size and block size at offsets 392 and 396
    guest_mem.write_obj(
        exec.output_grain_size,
        GuestAddress(OPERATION_CONFIG_ADDR + 392),
    )?;
    guest_mem.write_obj(
        exec.output_block_size,
        GuestAddress(OPERATION_CONFIG_ADDR + 396),
    )?;

    // --- Write the output extent table, for an output of several files ---
    // Where each extent's file begins on the one device the guest
    // writes them all through. Nothing in the data says it: a guest
    // without this page lays every extent's header and grain tables at
    // the start of the device, which is the first extent's file, and
    // the split sparse writer declines to run at all rather than do
    // that. The table is published for a flat output too, so there is
    // one call site and not one per subformat.
    if let Some(split) = &split_output {
        write_output_config(&guest_mem, split.table())?;
    }

    // Write the dd window at offsets 400/408. For convert (window None)
    // these are zeros and FLAG_DD_WINDOW is clear, so the guest ignores
    // them — byte-identical to the pre-refactor config. The guest honours
    // the window for every output format.
    let (window_start, window_end) = exec.window.unwrap_or((0, 0));
    guest_mem.write_obj(window_start, GuestAddress(OPERATION_CONFIG_ADDR + 400))?;
    guest_mem.write_obj(window_end, GuestAddress(OPERATION_CONFIG_ADDR + 408))?;

    debug!(
        "Wrote convert config at 0x{:x} \
         (flags=0x{:x}, chain={}, format={}, cluster_bits={}, \
         grain_size={}, block_size={}, argon2_mem_size={})",
        OPERATION_CONFIG_ADDR,
        convert_flags,
        input_device_count,
        target_format,
        output_cluster_bits,
        exec.output_grain_size,
        exec.output_block_size,
        argon2_mem_size,
    );

    // Create device set: input devices + output device
    let mut device_set = DeviceSet::new(&guest_mem);
    let mut io_events: Vec<IoEvent> = Vec::new();

    // Set up the input devices (read-only), including a data file if
    // present, and write the ChainConfig describing them.
    attach_image_input_read_only(
        exec.images,
        &guest_mem,
        &mut device_set,
        &mut io_events,
        exec.sector_size,
        "input",
    )?;

    // Set up output device (writable).
    // For compressed QCOW2/VMDK output, use 512-byte sectors so
    // compressed clusters/grains can be packed at sector granularity.
    // For uncompressed QCOW2, use min(sector_size, cluster_size)
    // so that cluster writes align to whole sectors.
    // For uncompressed VMDK and raw, use sector_size (VMDK GTEs
    // always reference 512-byte sectors internally).
    let compress = exec.flags & CONVERT_CONFIG_FLAG_COMPRESS != 0;
    // For qcow2, recover the cluster size from its bit shift.
    let output_cluster_size: u32 = 1u32 << output_cluster_bits;
    // A split output's sector size is the one its extent runs were
    // rounded up to, read off the table rather than derived again: a device
    // whose sectors were not the ones the runs were tiled with has a
    // boundary inside a sector, which is a sector of the device no
    // write can reach. For a sparse output that is also where the rule
    // that a grain is never larger than a device sector is applied.
    let output_sector_size = if let Some(split) = &split_output {
        // Exact: the table's sector size is a power of two in
        // 512..=65536, which is where this one came from.
        split.table().sector_size() as u32
    } else if (is_qcow2_output || is_vmdk_output) && compress {
        512
    } else if is_qcow2_output {
        core::cmp::min(exec.sector_size, output_cluster_size)
    } else {
        exec.sector_size
    };
    let output_idx = input_device_count;
    let output_mmio = device_set.device_mmio_base(output_idx);
    let output_vq = device_vq_base(output_idx);
    let output_device = VirtioBlockDevice::new(
        output_backing,
        output_capacity,
        output_sector_size as u64,
        false, // writable
        output_mmio,
        output_vq,
    );
    debug!(
        "Created output device [{}] at MMIO 0x{:x}: {}",
        output_idx, output_mmio, exec.output
    );
    let output_device = Arc::new(Mutex::new(output_device));
    device_set.add_device(Arc::clone(&output_device), false);
    io_events.push(IoEvent::new(output_mmio)?);

    let guest_mem = Arc::new(guest_mem);
    let vmm_stats = Arc::new(Mutex::new(VmmStats::new()));

    // Set up ioeventfd for queue notifications
    let mut io_thread: Option<io_thread::IoThread> = None;

    let mut registered_count = 0usize;
    let mut registration_failed = false;
    for evt in io_events.iter_mut() {
        if let Err(e) = evt.register(&vm) {
            debug!("ioeventfd: failed to register ({e:?}), falling back to VM exits");
            registration_failed = true;
            break;
        }
        registered_count += 1;
    }

    if registration_failed {
        for evt in io_events.iter_mut().take(registered_count) {
            if let Err(e) = evt.unregister(&vm) {
                warn!("ioeventfd: failed to unregister during rollback: {e:?}");
            }
        }
    }

    let all_registered = !registration_failed;

    if all_registered && !io_events.is_empty() {
        debug!(
            "ioeventfd: enabled for {} device(s) (with I/O thread)",
            io_events.len()
        );

        let io_devices = device_set.create_io_devices(io_events);

        io_thread = Some(io_thread::IoThread::new(
            io_devices,
            Arc::clone(&guest_mem),
            Arc::clone(&vmm_stats),
        ));
    }

    // Create vCPU
    let mut vcpu = vm.create_vcpu(0)?;
    setup_cpuid(&kvm, &vcpu)?;
    debug!("Created vCPU");

    let mut sregs = vcpu.get_sregs()?;
    setup_sregs(&mut sregs);
    vcpu.set_sregs(&sregs)?;
    debug!("Configured special registers for long mode");

    let mut regs = vcpu.get_regs()?;
    setup_regs(&mut regs);
    vcpu.set_regs(&regs)?;
    debug!(
        "Configured general registers (RIP=0x{:x}, RSP=0x{:x})",
        regs.rip, regs.rsp
    );

    let mut serial_decoder = SerialDecoder::new();
    let mut serial_transmitter = SerialTransmitter::new();
    let mut debug_buffer = DebugBuffer::new();

    // Queue config with input chain devices + output device
    let config = vmm_config_chain_with_output(
        exec.sector_size,
        output_sector_size,
        input_device_count,
        exec.progress_percent,
    );
    serial_transmitter.queue_config(&config);
    debug!(
        "Queued configuration message ({} bytes) for guest",
        serial_transmitter.buffer.len()
    );

    // Track VM errors and guest-reported convert success
    let mut vm_error: Option<String> = None;
    let mut convert_completion: Option<bool> = None;

    // Run the vCPU loop
    debug!("Starting guest execution");

    loop {
        match run_guest(&mut vcpu, &io_thread)? {
            VcpuExit::Hlt => {
                vmm_stats.lock().expect("lock poisoned").record_hlt();
                info!("Guest executed HLT");
                debug!("Convert operation completed!");
                break;
            }
            VcpuExit::IoOut(port, data) => {
                vmm_stats.lock().expect("lock poisoned").record_io_out();
                if port == SERIAL_PORT {
                    for &byte in data {
                        if let Some(msg) = serial_decoder.add_byte(byte) {
                            // Track convert operation success from
                            // the completion message
                            if let Some(guest_::GuestMessage_::Payload::Complete(comp)) =
                                &msg.payload
                            {
                                if comp.operation == "convert" {
                                    convert_completion = Some(comp.success);
                                }
                            }
                            debug!("{}", format_message(&msg));
                        }
                    }
                } else if port == DEBUG_PORT {
                    for &byte in data {
                        if let Some(line) = debug_buffer.add_byte(byte) {
                            debug!("[GUEST] {line}");
                        }
                    }
                } else {
                    debug!("IO OUT: port=0x{port:x}, data={data:?}");
                }
            }
            VcpuExit::IoIn(port, data) => {
                vmm_stats.lock().expect("lock poisoned").record_io_in();
                if port == SERIAL_PORT {
                    for byte in data.iter_mut() {
                        *byte = serial_transmitter.next_byte().unwrap_or(0);
                    }
                } else if port == SERIAL_PORT + 5 {
                    let mut lsr = 0x60u8;
                    if serial_transmitter.has_data() {
                        lsr |= 0x01;
                    }
                    data[0] = lsr;
                } else {
                    for byte in data {
                        *byte = 0;
                    }
                }
            }
            VcpuExit::MmioRead(addr, data) => {
                vmm_stats.lock().expect("lock poisoned").record_mmio_read();
                let value = device_set.mmio_read(addr);
                write_mmio_data(data, value);
            }
            VcpuExit::MmioWrite(addr, data) => {
                vmm_stats.lock().expect("lock poisoned").record_mmio_write();
                let value = read_mmio_data(data);
                if let Some((device_index, should_process)) = device_set.mmio_write(addr, value) {
                    if io_thread.is_none() && should_process {
                        device_set.process_queue_for_device(
                            device_index,
                            &guest_mem,
                            &vmm_stats,
                        )?;
                    }
                }
            }
            VcpuExit::Shutdown => {
                vmm_stats.lock().expect("lock poisoned").record_shutdown();
                eprintln!("\n--- VM Shutdown (triple fault?) ---");
                vm_error = Some("VM shutdown (triple fault)".to_string());
                break;
            }
            VcpuExit::FailEntry(reason, cpu) => {
                vmm_stats.lock().expect("lock poisoned").record_fail_entry();
                eprintln!("VM Entry Failed! reason=0x{reason:x}, cpu={cpu}");
                vm_error = Some(format!("VM entry failed: reason=0x{reason:x}, cpu={cpu}"));
                break;
            }
            exit => {
                vmm_stats.lock().expect("lock poisoned").record_unknown();
                eprintln!("Unexpected VM exit: {exit:?}");
                vm_error = Some(format!("unexpected VM exit: {exit:?}"));
                break;
            }
        }
    }

    if let Some(mut thread) = io_thread {
        thread.stop();
    }

    if log::log_enabled!(log::Level::Debug) {
        vmm_stats.lock().expect("lock poisoned").display();
    }

    if let Some(error) = vm_error {
        return Err(error.into());
    }

    // No completion at all is a failed run too: a guest that cannot find
    // its devices halts before the operation starts, so the only
    // completion it sends is the core's own, and reaching HLT says
    // nothing about the output (issue #1230).
    if convert_completion != Some(true) {
        // A differencing source is refused inside `init_chain_states`,
        // before a single output sector is written, and `convert` has no
        // result struct to carry the reason -- so it travels on
        // `send_error` and is rendered here in place of the generic
        // "convert operation failed", which is what issue #547 was
        // filed over.
        if serial_decoder.last_differencing_refusal.is_some()
            || serial_decoder.luks_structured_target.is_some()
        {
            // Remove the output path even though it is not always
            // empty. Nothing was written to it, but a pre-allocated raw
            // output or a fixed VHDX was sized before the guest ran, so
            // `output_cleanup`'s empty-only rule would keep a
            // zero-filled stub -- exactly the "success-shaped wrong
            // answer" this refusal exists to prevent: a caller that
            // tests for the file's existence would conclude the convert
            // ran. The same `--no-create` rule applies as for
            // `output_cleanup`.
            if !exec.no_create {
                remove_output_file(Path::new(&exec.output));
                if let Some((ref flat_path, _)) = flat_extent_path {
                    remove_output_file(flat_path);
                }
                // Only the extents this run created: one it found was
                // already on disk and is kept, as on the open-failure path.
                split_opened.remove_created();
            }
            let op = if exec.window.is_some() {
                "dd"
            } else {
                "convert"
            };
            if let Some(refusal) =
                luks_structured_target_error(&serial_decoder, op, &exec.input, &exec.output)
            {
                return Err(refusal.into());
            }
            return Err(serial_decoder
                .differencing_refusal_error(op, DifferencingComposition::Supported)
                .into());
        }
        // A corrupt qcow2 L2 entry is refused inside the chain reader,
        // part-way through the output. The output is left as it stands,
        // as qemu-img convert leaves its own after "Invalid cluster
        // entry found"; only the reason is rendered by name.
        if serial_decoder.l2_entry_refused() {
            let op = if exec.window.is_some() {
                "dd"
            } else {
                "convert"
            };
            return Err(serial_decoder.l2_entry_refusal_error(op).into());
        }
        // Likewise a VHD block whose BAT entry places it on the image's
        // own structure. Without this the refusal arrived as a read
        // failure at an offset with nothing said about the rule, while
        // `map` and `measure` named it for the same image (issue #909).
        if serial_decoder.vhd_block_placement_refused() {
            let op = if exec.window.is_some() {
                "dd"
            } else {
                "convert"
            };
            return Err(serial_decoder.vhd_block_placement_refusal_error(op).into());
        }
        // Last: a request against one of the devices failed. The chain
        // reader raises this for a failed request and for a structural
        // refusal alike, so it comes after the two branches above,
        // which name a refusal the guest could identify. With nothing
        // captured at all this renders the generic text, which is what
        // every convert failure said before any of them could say more.
        let op = if exec.window.is_some() {
            "dd"
        } else {
            "convert"
        };
        return Err(serial_decoder
            .io_failure_error(
                op,
                &IoFailureContext {
                    input: IoFailureSide {
                        path: &exec.input,
                        sector_size: exec.sector_size,
                        reason: device_set.io_error_for(true),
                    },
                    output: IoFailureSide {
                        path: &exec.output,
                        sector_size: output_sector_size,
                        reason: device_set.io_error_for(false),
                    },
                },
            )
            .into());
    }

    // For a split output, finish the extents and write the descriptor
    // that names them -- in that order, and only in that order. Every
    // extent is trimmed to the length the image needs and synced first;
    // the descriptor is the only part of a split image that says what
    // the other parts are, so a conversion that failed leaves files
    // rather than an image that reads.
    //
    // The guest has stopped by here: the I/O thread is joined and the
    // vCPU loop is over, so this is the only hand on the store the
    // extents were written through -- which is the store that knows
    // whether any of those writes failed, and, for a sparse output, how
    // far into each extent its grains reached.
    if let Some(split) = &split_output {
        let length = {
            let mut device = output_device.lock().expect("lock poisoned");
            split.finish(device.backing_mut())?
        };
        debug!(
            "Wrote split vmdk descriptor: {} ({} bytes)",
            exec.output, length
        );
    }

    // For monolithicFlat output, write the descriptor file on the
    // host. The guest already wrote raw sectors to the flat extent
    // file; now we create the small text descriptor that points at
    // the flat file.
    if let Some((ref _flat_path, ref flat_name)) = flat_extent_path {
        // convert writes no backing file for flat output, so out_vsize == virtual_size.
        let text = vmdk_flat_descriptor(out_vsize / 512, flat_name);
        std::fs::write(&exec.output, &text)?;
        debug!(
            "Wrote monolithicFlat descriptor: {} ({} bytes)",
            exec.output,
            text.len()
        );
    }

    // Truncate raw output to its final size.
    //
    // For sparse convert output, that is the output virtual size, so the
    // apparent file size matches the image's virtual size (same as qemu-img
    // convert). For convert out_vsize == virtual_size.
    //
    // For a windowed dd copy the contract differs: qemu-img dd rounds the
    // output file size UP to a 512-byte (sector) boundary and zero-pads the
    // final partial block, so a 1000-byte window yields a 1024-byte file. The
    // guest already writes that padded final sector; the device capacity was
    // rounded up so the write was accepted. Truncate to the rounded size
    // (not the exact out_vsize) so the result is byte- and size-identical to
    // qemu-img dd. An empty window (out_vsize == 0) rounds to 0 -> 0-byte file.
    //
    // Never under `--no-create`: the target's length is the user's, not
    // this run's, and qemu-img leaves it alone too -- measured on
    // 10.0.13, a 1 MiB source converted into a 2 MiB target with `-n`
    // leaves a 2 MiB file. Truncating here would shrink the target to
    // the source's virtual size, which is the same class of damage as
    // the truncate-on-open this path used to do (issue #951).
    if !is_structured_output && flat_extent_path.is_none() && !exec.no_create {
        if exec.window.is_some() {
            let rounded = sector_rounded(out_vsize, exec.sector_size)
                .ok_or_else(|| unroundable("virtual size", out_vsize, exec.sector_size.into()))?;
            let f = std::fs::OpenOptions::new().write(true).open(&exec.output)?;
            f.set_len(rounded)?;
        } else if skip_zeros {
            let f = std::fs::OpenOptions::new().write(true).open(&exec.output)?;
            f.set_len(out_vsize)?;
        }
    }

    // Give a `--no-create` target back its own length and its own bytes
    // under the guest's zero-padded final sector. Both were measured
    // before the guest ran; which bytes those are, and why a length on
    // its own does not put them back, are `padding_window`'s and
    // `NoCreateFinish`'s documentation.
    //
    // `no_create_finish` is `None` for every target with no end of its
    // own -- a structured target grows by design, `/dev/null` has no
    // capacity -- so the decision this call site makes is already in the
    // option.
    //
    // The reopen goes through `open_finished_output` to make the
    // decision again on the descriptor it opened, because the path can
    // have been replaced while the guest was writing; `apply` then
    // compares `st_dev`/`st_ino` with the file it measured. The type is
    // what keeps the pass off a FIFO or a device, and the identity is
    // what keeps it from writing one file's trailing bytes into another.
    //
    // There is no flat-VMDK case to exclude here: a flat target is the
    // one output whose device file is not the path the user named, and
    // `--no-create` into one is refused at the top of this function.
    if let Some(ref finish) = no_create_finish {
        finish
            .apply(&open_finished_output(&output_file_path)?)
            .map_err(|e| {
                format!(
                    "convert: giving '{}' back the length and the trailing bytes it \
                     was given failed: {e}",
                    output_file_path.display()
                )
            })?;
    }

    // A fixed VHDX's device was rounded up to a whole output sector so the
    // guest's padded final write would be taken; cut the file back to the
    // length its layout declares. The length is the one that open rounded,
    // so the pair cannot disagree about the layout. `None` is anything that
    // did not open a fixed VHDX here, every `--no-create` run included --
    // there the target's length is the user's.
    //
    // Cut through the descriptor the image was written through, not a
    // reopen of the path: the guest has stopped, so this is the only hand
    // on that store, and a reopen would shorten whatever the path names
    // now, which is what `NoCreateFinish`'s identity check exists to stop
    // one line above.
    if let Some(file_length) = vhdx_fixed_file_length {
        output_device
            .lock()
            .expect("lock poisoned")
            .backing_mut()
            .set_len(file_length)
            .map_err(|e| {
                format!(
                    "convert: cutting '{}' back to the {file_length} bytes its layout \
                     declares failed: {e}",
                    output_file_path.display()
                )
            })?;
    }

    // For monolithicFlat output, truncate the flat extent file to
    // the virtual size (matching qemu-img behavior).
    if let Some((ref flat_path, _)) = flat_extent_path {
        let f = std::fs::OpenOptions::new().write(true).open(flat_path)?;
        f.set_len(out_vsize)?;
    }

    // A dynamic VHDX's file must cover the regions its own region table
    // declares. instar's dynamic writers pack payload from the end of
    // the metadata region (`VhdxLayout::data_start`), so a conversion
    // that allocates no payload block at all -- an all-zero or fully
    // sparse source -- stopped after the metadata it had written and
    // left the file ending 917,504 bytes inside the metadata extent it
    // declared. A reader that reads the region the image declares,
    // rather than inferring it, gets a short read; `create -f vhdx` has
    // always ended at `data_start` and was already correct
    // (issue #883).
    //
    // Extending, never truncating: a conversion that did allocate
    // payload is already past `data_start` and must keep every byte.
    //
    // A fixed VHDX is excluded because its file is opened at its final
    // length before the guest runs, so it cannot be short. The
    // remaining difference from qemu-img -- which truncates a dynamic
    // file to `fixed_data_start`, 4 MiB further on -- is instar's own
    // layout choice and is shared with `create`, so it is not corrected
    // here; it is recorded in docs/format-internals.md.
    //
    // A target that is not a regular file is skipped. Its length is the
    // device's, not this run's: `set_len` on a device node or a FIFO
    // fails with `EINVAL` rather than extending it, and a device's
    // `st_size` is 0, so the length test below would always ask for the
    // extension that cannot be done. docs/convert.md promises such a
    // target is "written into, not measured as a file", and the
    // failed-conversion table already treats a node as the user's to
    // leave alone. `open_finished_output` answers the question from the
    // descriptor it opened, so the reading describes the file this pass
    // is about to extend, and it follows symlinks as the pass's own open
    // does rather than refusing a symlink to a file on the strength of
    // the link's own `st_size`.
    if is_vhdx_output && !is_vhdx_fixed {
        // The layout error is propagated rather than swallowed, as the
        // fixed branch above propagates its own. Swallowing it exits 0
        // having written exactly the short file #883 was filed over,
        // with no diagnostic -- the one outcome this code exists to
        // prevent. `check_vhdx_virtual_size` has already refused a size
        // the layout would refuse, so the arm should be unreachable;
        // "should be unreachable" is the reason to name it, not the
        // reason to skip it.
        let geometry =
            vhdx::layout(capacity_vsize, exec.output_block_size, false).map_err(|e| {
                format!("convert: cannot lay out a dynamic VHDX of {capacity_vsize} bytes: {e:?}")
            })?;
        let opened = open_finished_output(&output_file_path).map_err(|e| {
            flush_error(
                "convert",
                &exec.output,
                "reopening",
                "to extend it",
                &output_file_path,
                &e,
            )
        })?;
        if let FinishedOutput::File(f) = opened {
            // The stat is propagated for the same reason the layout error
            // above is: `unwrap_or(0)` would turn "cannot tell how long
            // this file is" into "it is empty", and the only use of the
            // answer is to decide whether to extend the file -- so the one
            // reading that cannot be acted on is the one it would act on
            // hardest. This is an output this process has just written and
            // holds open, so a failure here is a host problem worth naming.
            let written_len = f
                .metadata()
                .map_err(|e| {
                    format!(
                        "convert: measuring the output image, {}, before extending it \
                         to the end of its metadata region failed: {}",
                        exec.output, e
                    )
                })?
                .len();
            if written_len < geometry.data_start {
                f.set_len(geometry.data_start).map_err(|e| {
                    format!(
                        "convert: extending the output image, {}, to the end of its \
                         metadata region ({} bytes) failed: {}",
                        exec.output, geometry.data_start, e
                    )
                })?;
            }
        }
    }

    // Make a structured output durable before reporting success, which
    // is what qemu-img does and what this path did not do at all
    // (issue #946). A raw target is left alone, because qemu-img does
    // not flush one either: see `output_paths_to_flush` for the
    // measurements the rule rests on.
    for path in output_paths_to_flush(
        is_structured_output,
        &output_file_path,
        Path::new(&exec.output),
        &flat_extent_path,
    ) {
        flush_one_output("convert", &exec.output, &path)?;
    }

    output_cleanup.succeeded();
    Ok(())
}

/// Parsed values for the size-relevant subset of `-o key=value,...`.
/// Each field is `Some(v)` if the user explicitly supplied that key,
/// `None` otherwise. Applied last in run_measure (after individual
/// clap flags) so `-o` wins on conflict.
#[derive(Default, Debug)]
struct MeasureOptionOverrides {
    cluster_size: Option<u32>,
    refcount_bits: Option<u8>,
    extended_l2: Option<bool>,
    lazy_refcounts: Option<bool>,
    compat_v3: Option<bool>,
    compression_used: Option<bool>,
    preallocation: Option<&'static str>,
    vmdk_subformat: Option<u8>,
    grain_size: Option<u32>,
    vhd_subformat: Option<u8>,
    vhdx_fixed: Option<bool>,
    block_size: Option<u32>,
}

/// Parse a boolean value in qemu-img -o syntax. Accepts (case-insensitive):
/// on / off / true / false / yes / no. Other inputs return an error.
fn parse_o_bool(key: &str, value: &str) -> Result<bool, Box<dyn std::error::Error>> {
    match value.to_ascii_lowercase().as_str() {
        "on" | "true" | "yes" => Ok(true),
        "off" | "false" | "no" => Ok(false),
        _ => Err(format!(
            "measure: bad value '{}' for -o key '{}' (expected on/off)",
            value, key
        )
        .into()),
    }
}

/// Parse a size value (K/M/G/T suffixes) and bounds-check to u32.
fn parse_o_size_u32(key: &str, value: &str) -> Result<u32, Box<dyn std::error::Error>> {
    let n = parse_memory_size(value)
        .map_err(|e| format!("measure: bad size '{}' for -o key '{}' ({})", value, key, e))?;
    if n > u32::MAX as u64 {
        return Err(format!("measure: size {} for -o key '{}' exceeds u32::MAX", n, key).into());
    }
    Ok(n as u32)
}

/// Parse a decimal numeric value (u8).
fn parse_o_u8(key: &str, value: &str) -> Result<u8, Box<dyn std::error::Error>> {
    value
        .parse::<u8>()
        .map_err(|_| -> Box<dyn std::error::Error> {
            format!("measure: bad number '{}' for -o key '{}'", value, key).into()
        })
}

/// Parse a vector of `-o key=value,...` strings into a
/// MeasureOptionOverrides for the given target format.
///
/// Returns an error on unknown keys, invalid values, or unsupported
/// features. Last-wins for repeated keys across all `-o` invocations.
fn parse_o_options(
    target: &str,
    raw: &[String],
) -> Result<MeasureOptionOverrides, Box<dyn std::error::Error>> {
    let mut out = MeasureOptionOverrides::default();

    // Raw target rejects any -o.
    if target == "raw" && !raw.is_empty() {
        return Err("measure: raw output does not support -o options".into());
    }

    for input in raw {
        for piece in input.split(',') {
            let piece = piece.trim();
            if piece.is_empty() {
                continue;
            }
            let (key, value) = match piece.split_once('=') {
                Some((k, v)) => (k.trim(), v),
                None => {
                    return Err(format!(
                        "measure: -o option '{}' is missing a value (expected KEY=VALUE)",
                        piece
                    )
                    .into())
                }
            };

            // Per-target whitelist with explicit key handling.
            match (target, key) {
                // -------- qcow2 --------
                ("qcow2", "cluster_size") => {
                    out.cluster_size = Some(parse_o_size_u32(key, value)?);
                }
                ("qcow2", "compat") => match value {
                    "0.10" => out.compat_v3 = Some(false),
                    "1.1" => out.compat_v3 = Some(true),
                    _ => {
                        return Err(format!(
                            "measure: bad value '{}' for -o key 'compat' \
                            (expected 0.10 or 1.1)",
                            value
                        )
                        .into())
                    }
                },
                ("qcow2", "refcount_bits") => {
                    out.refcount_bits = Some(parse_o_u8(key, value)?);
                }
                ("qcow2", "extended_l2") => {
                    out.extended_l2 = Some(parse_o_bool(key, value)?);
                }
                ("qcow2", "lazy_refcounts") => {
                    out.lazy_refcounts = Some(parse_o_bool(key, value)?);
                }
                ("qcow2", "compression_type") => match value {
                    "zlib" | "zstd" => out.compression_used = Some(false),
                    _ => {
                        return Err(format!(
                            "measure: bad value '{}' for -o key 'compression_type'",
                            value
                        )
                        .into())
                    }
                },
                ("qcow2", "preallocation") => match value {
                    "off" => out.preallocation = Some("off"),
                    "metadata" => out.preallocation = Some("metadata"),
                    "falloc" => out.preallocation = Some("falloc"),
                    "full" => out.preallocation = Some("full"),
                    _ => {
                        return Err(format!(
                            "measure: bad value '{}' for -o key 'preallocation'",
                            value
                        )
                        .into())
                    }
                },

                // qcow2 reject list
                ("qcow2", "backing_file")
                | ("qcow2", "backing_fmt")
                | ("qcow2", "data_file")
                | ("qcow2", "data_file_raw") => {
                    return Err(format!(
                        "measure: -o key '{}' is not supported \
                        (chain/external-data measurement not implemented)",
                        key
                    )
                    .into());
                }
                ("qcow2", k) if k.starts_with("encrypt.") => {
                    return Err(format!(
                        "measure: -o key '{}' is not yet supported \
                        (LUKS-aware measurement is future work)",
                        k
                    )
                    .into());
                }

                // -------- vmdk --------
                // The numbers are the `vmdk_subformat` config byte the
                // guest decodes, and they are the ones create's own `-o`
                // parser assigns: a name must mean the same subformat
                // whichever command parsed it.
                ("vmdk", "subformat") => match value {
                    "monolithicSparse" => out.vmdk_subformat = Some(0),
                    "streamOptimized" => out.vmdk_subformat = Some(1),
                    "monolithicFlat" => out.vmdk_subformat = Some(2),
                    "twoGbMaxExtentSparse" => out.vmdk_subformat = Some(3),
                    "twoGbMaxExtentFlat" => out.vmdk_subformat = Some(4),
                    _ => {
                        return Err(format!(
                            "measure: bad value '{}' for -o key 'subformat' \
                            (expected monolithicSparse / streamOptimized / monolithicFlat / \
                            twoGbMaxExtentSparse / twoGbMaxExtentFlat)",
                            value
                        )
                        .into())
                    }
                },
                ("vmdk", "grain_size") => {
                    out.grain_size = Some(parse_o_size_u32(key, value)?);
                }
                ("vmdk" | "vpc" | "vhdx", "preallocation") => match value {
                    "off" => out.preallocation = Some("off"),
                    "falloc" => out.preallocation = Some("falloc"),
                    "full" => out.preallocation = Some("full"),
                    // Refused in run_measure, once -o and --preallocation
                    // have been merged, so both spellings get one answer.
                    "metadata" => out.preallocation = Some("metadata"),
                    _ => {
                        return Err(format!(
                            "measure: bad value '{}' for -o key 'preallocation'",
                            value
                        )
                        .into())
                    }
                },
                ("vmdk", "adapter_type")
                | ("vmdk", "hwversion")
                | ("vmdk", "toolsversion")
                | ("vmdk", "zeroed_grain") => {
                    // accept-ignore — no size effect
                }

                // -------- vpc (VHD) --------
                ("vpc", "subformat") => match value {
                    "dynamic" => out.vhd_subformat = Some(0),
                    "fixed" => out.vhd_subformat = Some(1),
                    _ => {
                        return Err(format!(
                            "measure: bad value '{}' for -o key 'subformat' \
                            (expected dynamic or fixed)",
                            value
                        )
                        .into())
                    }
                },
                ("vpc", "force_size") | ("vpc", "force_size_calc") => {
                    // accept-ignore
                }

                // -------- vhdx --------
                ("vhdx", "subformat") => match value {
                    "dynamic" => out.vhdx_fixed = Some(false),
                    "fixed" => out.vhdx_fixed = Some(true),
                    _ => {
                        return Err(format!(
                            "measure: bad value '{}' for -o key 'subformat' \
                            (expected dynamic or fixed)",
                            value
                        )
                        .into())
                    }
                },
                ("vhdx", "block_size") => {
                    out.block_size = Some(parse_o_size_u32(key, value)?);
                }
                ("vhdx", "log_size") | ("vhdx", "block_state_zero") => {
                    // accept-ignore
                }

                // -------- catch-all: unknown key for this target --------
                _ => {
                    return Err(format!(
                        "measure: unrecognised -o key '{}' for target {}",
                        key, target
                    )
                    .into())
                }
            }
        }
    }

    Ok(out)
}

// ============================================================================
// Create -o key=value parsing
// ============================================================================

/// Overrides parsed from `-o` for the create operation.
///
/// Mirrors `MeasureOptionOverrides` in shape: every field is
/// `Option<T>` so "user didn't set this key" is distinguishable
/// from "user set it to the default value". Overrides win over
/// the matching individual flag (last-wins, matches measure and
/// qemu-img).
#[derive(Default, Debug)]
struct CreateOptionOverrides {
    cluster_size: Option<u32>,
    refcount_bits: Option<u8>,
    extended_l2: Option<bool>,
    lazy_refcounts: Option<bool>,
    compat_v3: Option<bool>,
    vmdk_subformat: Option<u8>,
    grain_size: Option<u32>,
    zeroed_grain: Option<bool>,
    vhd_subformat: Option<u8>,
    block_size: Option<u32>,
    block_state_zero: Option<bool>,
    preallocation: Option<&'static str>,

    // Create-specific keys with no individual-flag analogue.
    size: Option<u64>,
    backing_file: Option<String>,
    backing_fmt: Option<&'static str>,
}

/// Boolean parser for `-o key=value` (create variant of measure's helper).
/// Accepts on/off/true/false/yes/no, case-insensitive.
fn parse_create_o_bool(key: &str, value: &str) -> Result<bool, Box<dyn std::error::Error>> {
    match value.to_ascii_lowercase().as_str() {
        "on" | "true" | "yes" => Ok(true),
        "off" | "false" | "no" => Ok(false),
        _ => Err(format!(
            "create: bad value '{}' for -o key '{}' (expected on/off)",
            value, key
        )
        .into()),
    }
}

/// Parse a size value (K/M/G/T) and bounds-check to u32. Used for
/// cluster_size, grain_size, block_size, refcount-related fields.
fn parse_create_o_size_u32(key: &str, value: &str) -> Result<u32, Box<dyn std::error::Error>> {
    let n = parse_memory_size(value)
        .map_err(|e| format!("create: bad size '{}' for -o key '{}' ({})", value, key, e))?;
    if n > u32::MAX as u64 {
        return Err(format!("create: size {} for -o key '{}' exceeds u32::MAX", n, key).into());
    }
    Ok(n as u32)
}

/// Parse a size value (K/M/G/T) as a u64 — used for `-o size=N`
/// where virtual disk sizes can comfortably exceed u32.
fn parse_create_o_size_u64(key: &str, value: &str) -> Result<u64, Box<dyn std::error::Error>> {
    parse_memory_size(value)
        .map_err(|e| format!("create: bad size '{}' for -o key '{}' ({})", value, key, e).into())
}

/// Parse a decimal u8 — used for refcount_bits.
fn parse_create_o_u8(key: &str, value: &str) -> Result<u8, Box<dyn std::error::Error>> {
    value
        .parse::<u8>()
        .map_err(|_| -> Box<dyn std::error::Error> {
            format!("create: bad number '{}' for -o key '{}'", value, key).into()
        })
}

/// Parse one or more qemu-img-style `-o KEY=VAL,KEY=VAL,...`
/// strings into a [`CreateOptionOverrides`] for the given target
/// format.
///
/// Returns an error on unknown keys, invalid values, or
/// not-yet-supported features. Repeated keys across all `-o`
/// invocations are last-wins.
fn parse_create_o_options(
    target: &str,
    raw: &[String],
) -> Result<CreateOptionOverrides, Box<dyn std::error::Error>> {
    let mut out = CreateOptionOverrides::default();

    for input in raw {
        for piece in input.split(',') {
            let piece = piece.trim();
            if piece.is_empty() {
                continue;
            }
            let (key, value) = match piece.split_once('=') {
                Some((k, v)) => (k.trim(), v),
                None => {
                    return Err(format!(
                        "create: -o option '{}' is missing a value (expected KEY=VALUE)",
                        piece
                    )
                    .into())
                }
            };

            match (target, key) {
                // -------- common keys (every non-raw target) --------
                (_, "size") => {
                    out.size = Some(parse_create_o_size_u64(key, value)?);
                }
                ("qcow2" | "vmdk" | "vpc" | "vhdx", "backing_file") => {
                    out.backing_file = Some(value.to_string());
                }
                ("qcow2" | "vmdk" | "vpc" | "vhdx", "backing_fmt") => {
                    out.backing_fmt = Some(match value {
                        "raw" => "raw",
                        "qcow2" => "qcow2",
                        "vmdk" => "vmdk",
                        "vpc" | "vhd" => "vpc",
                        "vhdx" => "vhdx",
                        _ => {
                            return Err(format!(
                                "create: bad value '{}' for -o key 'backing_fmt' \
                                 (expected raw, qcow2, vmdk, vpc, or vhdx)",
                                value
                            )
                            .into())
                        }
                    });
                }

                // -------- raw --------
                ("raw", "preallocation") => match value {
                    "off" => out.preallocation = Some("off"),
                    "falloc" => out.preallocation = Some("falloc"),
                    "full" => out.preallocation = Some("full"),
                    "metadata" => {
                        return Err("create: -o preallocation=metadata is not valid for raw \
                             (raw has no metadata to preallocate)"
                            .into())
                    }
                    _ => {
                        return Err(format!(
                            "create: bad value '{}' for -o key 'preallocation' \
                             (expected off, falloc, or full)",
                            value
                        )
                        .into())
                    }
                },

                // -------- qcow2 --------
                ("qcow2", "cluster_size") => {
                    out.cluster_size = Some(parse_create_o_size_u32(key, value)?);
                }
                ("qcow2", "compat") => match value {
                    "0.10" => out.compat_v3 = Some(false),
                    "1.1" => out.compat_v3 = Some(true),
                    _ => {
                        return Err(format!(
                            "create: bad value '{}' for -o key 'compat' \
                             (expected 0.10 or 1.1)",
                            value
                        )
                        .into())
                    }
                },
                ("qcow2", "refcount_bits") => {
                    out.refcount_bits = Some(parse_create_o_u8(key, value)?);
                }
                ("qcow2", "extended_l2") => {
                    out.extended_l2 = Some(parse_create_o_bool(key, value)?);
                }
                ("qcow2", "lazy_refcounts") => {
                    out.lazy_refcounts = Some(parse_create_o_bool(key, value)?);
                }
                ("qcow2", "compression_type") => match value {
                    // No CreateConfig flag bit carries this yet, so the image
                    // gets the default (zlib) — accept-ignore so qemu-img
                    // command lines copy-paste.
                    "zlib" | "zstd" => {}
                    _ => {
                        return Err(format!(
                            "create: bad value '{}' for -o key 'compression_type' \
                             (expected zlib or zstd)",
                            value
                        )
                        .into())
                    }
                },
                ("qcow2", "preallocation") => match value {
                    "off" => out.preallocation = Some("off"),
                    "metadata" => out.preallocation = Some("metadata"),
                    "falloc" => out.preallocation = Some("falloc"),
                    "full" => out.preallocation = Some("full"),
                    _ => {
                        return Err(format!(
                            "create: bad value '{}' for -o key 'preallocation' \
                             (expected off, metadata, falloc, or full)",
                            value
                        )
                        .into())
                    }
                },

                // qcow2 reject list (data files / encryption deferred).
                ("qcow2", "data_file") | ("qcow2", "data_file_raw") => {
                    return Err(format!(
                        "create: -o key '{}' is not yet supported \
                         (external data files are not implemented)",
                        key
                    )
                    .into());
                }
                ("qcow2", k) if k.starts_with("encrypt.") => {
                    return Err(format!(
                        "create: -o key '{}' is not yet supported \
                         (encrypted qcow2 creation is not implemented)",
                        k
                    )
                    .into());
                }

                // -------- vmdk --------
                ("vmdk", "subformat") => match value {
                    "monolithicSparse" => out.vmdk_subformat = Some(0),
                    "streamOptimized" => out.vmdk_subformat = Some(1),
                    "monolithicFlat" => out.vmdk_subformat = Some(2),
                    "twoGbMaxExtentSparse" => out.vmdk_subformat = Some(3),
                    "twoGbMaxExtentFlat" => out.vmdk_subformat = Some(4),
                    _ => {
                        return Err(format!(
                            "create: bad value '{}' for -o key 'subformat' \
                             (expected monolithicSparse / streamOptimized / monolithicFlat / \
                             twoGbMaxExtentSparse / twoGbMaxExtentFlat)",
                            value
                        )
                        .into())
                    }
                },
                ("vmdk", "grain_size") => {
                    out.grain_size = Some(parse_create_o_size_u32(key, value)?);
                }
                ("vmdk", "zeroed_grain") => {
                    // Stored so that monolithicFlat can refuse `on`, as
                    // qemu does; sparse vmdk ignores it.
                    out.zeroed_grain = Some(parse_create_o_bool(key, value)?);
                }
                ("vmdk", "adapter_type") | ("vmdk", "hwversion") | ("vmdk", "toolsversion") => {
                    // accept-ignore — no effect on the empty-image bytes
                    // we emit
                }

                // -------- vpc (VHD) --------
                ("vpc", "subformat") => match value {
                    "dynamic" => out.vhd_subformat = Some(0),
                    "fixed" => out.vhd_subformat = Some(1),
                    _ => {
                        return Err(format!(
                            "create: bad value '{}' for -o key 'subformat' \
                             (expected dynamic or fixed)",
                            value
                        )
                        .into())
                    }
                },
                ("vpc", "block_size") => {
                    out.block_size = Some(parse_create_o_size_u32(key, value)?);
                }
                ("vpc", "force_size") | ("vpc", "force_size_calc") => {
                    // accept-ignore
                }

                // -------- vhdx --------
                ("vhdx", "subformat") => match value {
                    "dynamic" => out.vhd_subformat = Some(0),
                    "fixed" => out.vhd_subformat = Some(1),
                    _ => {
                        return Err(format!(
                            "create: bad value '{}' for -o key 'subformat' \
                             (expected dynamic or fixed)",
                            value
                        )
                        .into())
                    }
                },
                ("vhdx", "block_size") => {
                    out.block_size = Some(parse_create_o_size_u32(key, value)?);
                }
                ("vhdx", "block_state_zero") => {
                    // Parsed for both subformats, because qemu-img refuses
                    // a value that is not a boolean for both ("Parameter
                    // 'block_state_zero' expects 'on' or 'off'", measured
                    // with qemu-img 10.0.13). Only a fixed image reads it.
                    out.block_state_zero = Some(parse_create_o_bool(key, value)?);
                }
                ("vhdx", "log_size") => {
                    // accept-ignore
                }

                // -------- vmdk, vpc and vhdx preallocation --------
                // qemu accepts off, falloc and full and writes the same
                // image for all three; only metadata is refused.
                ("vmdk" | "vpc" | "vhdx", "preallocation") => match value {
                    "off" => out.preallocation = Some("off"),
                    "falloc" => out.preallocation = Some("falloc"),
                    "full" => out.preallocation = Some("full"),
                    "metadata" => {
                        return Err(preallocation_metadata_refusal("create", target).into())
                    }
                    _ => {
                        return Err(format!(
                            "create: bad value '{}' for -o key 'preallocation' \
                             (expected off, metadata, falloc, or full)",
                            value
                        )
                        .into())
                    }
                },

                // -------- catch-all --------
                _ => {
                    return Err(format!(
                        "create: unrecognised -o key '{}' for target {} \
                         (run with --help for the accepted flag set; \
                         qemu-img -o keys map 1:1 to the --flag form)",
                        key, target
                    )
                    .into())
                }
            }
        }
    }

    Ok(out)
}

/// Parsed and validated `dd` operands (upstream qemu-img dd parity).
#[derive(Debug)]
struct DdParsed {
    /// `if=` input image path (mandatory).
    input: String,
    /// `of=` output image path (mandatory).
    output: String,
    /// `bs=` block size in bytes. Range 1..=INT_MAX; default 512.
    bs: u64,
    /// `count=` number of blocks to copy. `None` ⇒ whole image.
    count: Option<u64>,
    /// `skip=` number of blocks to skip on input. Default 0.
    skip: u64,
    /// Input format override from `-f` (auto-detection is still
    /// authoritative; see `run_dd`).
    input_format: Option<String>,
    /// Output format override from `-O`. `None` ⇒ default raw.
    output_format: Option<String>,
}

/// Parse `dd` `name=value` operands into a validated `DdParsed`.
///
/// Rules (upstream qemu-img dd parity):
/// - Each operand is split on the FIRST `=`. A token without `=`, or with
///   a key not in {if,of,bs,count,skip}, is an error. Last value wins on a
///   repeated key.
/// - `bs`/`count`/`skip` parse via `parse_qemu_img_size` (1024-based
///   suffixes). `count`/`skip` are block counts; `bs` is bytes.
/// - `bs` range 1..=2147483647 (INT_MAX); `bs=0` is an error; absent ⇒ 512.
/// - `skip` absent ⇒ 0; `count` absent ⇒ None.
/// - `if=` and `of=` are both mandatory.
fn parse_dd_operands(
    operands: &[String],
    input_format: Option<String>,
    output_format: Option<String>,
) -> Result<DdParsed, String> {
    let mut input: Option<String> = None;
    let mut output: Option<String> = None;
    let mut bs: Option<u64> = None;
    let mut count: Option<u64> = None;
    let mut skip: Option<u64> = None;

    for tok in operands {
        let (key, value) = match tok.split_once('=') {
            Some(kv) => kv,
            None => return Err(format!("dd: unrecognized operand '{tok}'")),
        };
        match key {
            "if" => input = Some(value.to_string()),
            "of" => output = Some(value.to_string()),
            "bs" => {
                bs = Some(parse_qemu_img_size(value).map_err(|e| format!("dd: invalid bs: {e}"))?);
            }
            "count" => {
                count = Some(
                    parse_qemu_img_size(value).map_err(|e| format!("dd: invalid count: {e}"))?,
                );
            }
            "skip" => {
                skip =
                    Some(parse_qemu_img_size(value).map_err(|e| format!("dd: invalid skip: {e}"))?);
            }
            _ => return Err(format!("dd: unrecognized operand '{tok}'")),
        }
    }

    // bs range 1..=INT_MAX; bs=0 is an error; absent ⇒ 512.
    let bs = match bs {
        Some(v) => {
            if !(1..=2147483647).contains(&v) {
                return Err(format!("dd: invalid bs: {v} (must be 1..=2147483647)"));
            }
            v
        }
        None => 512,
    };

    let input = input.ok_or_else(|| "dd: 'if=' is required".to_string())?;
    let output = output.ok_or_else(|| "dd: 'of=' is required".to_string())?;

    Ok(DdParsed {
        input,
        output,
        bs,
        count,
        skip: skip.unwrap_or(0),
        input_format,
        output_format,
    })
}

/// Run the `dd` operation: parse operands, compute the input window from
/// the input's virtual size, size the output accordingly, and launch the
/// convert guest via `execute_convert` with the window set.
///
/// The guest honours the window for every output format. For raw output,
/// windowed `skip`/`count`/`bs` copies are byte- and size-identical to
/// `qemu-img dd`, including sub-sector-aligned windows and short final blocks;
/// the structured writers copy the same window and round the declared virtual
/// size up per format as `qemu-img dd` does.
fn run_dd(args: DdArgs, verbose: bool) -> Result<(), Box<dyn std::error::Error>> {
    let parsed = parse_dd_operands(&args.operands, args.input_format, args.output_format)?;

    // Output format: dd defaults to raw (1) when `-O` is absent — NOT the
    // input format.
    let target_format = match parsed.output_format {
        Some(ref s) => parse_output_format(s)?,
        None => 1u32,
    };
    let is_qcow2_output = target_format == 2;
    let is_structured_output = matches!(target_format, 2 | 3 | 5 | 6);

    // Device sector size for the conversion.
    //
    // RAW output uses a 512-byte device sector size, which is also the output
    // sector size. qemu-img dd rounds its raw output file size up to a 512-byte
    // boundary (zero-padding the final block), so the guest must address output
    // in 512-byte sectors for the file size to match; a larger sector size
    // would over-round the output (e.g. a 1000-byte window would become a
    // 64 KiB file instead of 1024 bytes).
    //
    // STRUCTURED output (qcow2/vmdk/vpc/vhdx) uses the same 64KB sector size as
    // `convert`: the structured writers assemble whole MAX_SECTOR_SIZE output
    // sectors (the VHD/VHDX block path in particular assumes oss ==
    // MAX_SECTOR_SIZE), and the declared virtual size / data is sized from the
    // byte-granular window, not the device sector size, so the windowing is
    // unaffected. The chain readers are byte-accurate regardless of sector
    // size, so an unaligned sub-sector window_start is still read at the exact
    // byte.
    let sector_size: u32 = if is_structured_output {
        MAX_SECTOR_SIZE
    } else {
        512
    };
    let progress_percent: u32 = 10;

    // Discover the input backing chain and read its virtual size.
    //
    // `-f` (parsed.input_format) is accepted and validated by clap but its
    // forcing is DEFERRED: `discover_backing_chain` auto-detects the input
    // format and exposes no format-hint parameter, so auto-detection remains
    // authoritative here. Forcing the input format is a small follow-up.
    // Warn when a hint is supplied so the deferral is visible at runtime
    // rather than only in the docs (a deliberate `-f qcow2` is a silent
    // no-op otherwise).
    if let Some(fmt) = &parsed.input_format {
        eprintln!(
            "dd: -f {} is accepted but ignored; the input format is \
             auto-detected",
            fmt
        );
    }

    // What the `if=` operand is -- a path or a URL -- decides how its bytes
    // are read, and it is settled before anything is opened. The resolved
    // input is handed to `execute_convert` rather than discovered again
    // there: `dd` needs the virtual size here to compute its window, and a
    // second resolve would walk the chain twice and, for a URL, open it
    // twice over.
    let input_source = fetch::classify_input(&parsed.input)?;
    let input_name = fetch::input_display(&input_source);
    let images = resolve_image_input(
        &input_source,
        &input_name,
        sector_size,
        verbose,
        args.spool.directory(),
        |e| match e {
            ChainError::UnsupportedInputFormat(_) => format!("dd: {e}"),
            _ => format!("error discovering backing chain for {input_name}: {e}"),
        },
    )?;
    let virtual_size = images.top_virtual_size();

    let win = compute_dd_window(virtual_size, parsed.bs, parsed.count, parsed.skip);

    // dd is DENSE: no SKIP_ZEROS, no compress, no encrypt, no extended-l2.
    // execute_convert ORs in DD_WINDOW (and VERBOSE) itself; we pass none.
    let flags: u32 = 0;

    // Per-format defaults mirror convert's clap defaults: 64KB qcow2 cluster
    // (cluster_bits 16), 64KB VMDK grain, VHD/VHDX block_size 0 (format
    // default chosen downstream).
    let output_cluster_bits: u32 = if is_qcow2_output {
        65536u32.trailing_zeros()
    } else {
        0
    };

    let exec = ConvertExecution {
        images,
        input: input_name,
        output: parsed.output,
        target_format,
        flags,
        output_cluster_bits,
        output_grain_size: 65536,
        output_block_size: 0,
        sector_size,
        progress_percent,
        is_vmdk_flat_output: false,
        is_vmdk_split_flat_output: false,
        is_vmdk_split_sparse_output: false,
        no_create: false,
        decrypt_passphrase: None,
        luks_encrypt: None,
        snapshot: None,
        max_guest_memory: None,
        window: Some((win.start, win.end)),
        output_vsize_override: Some(win.out_vsize),
    };

    execute_convert(exec, verbose)
}

/// User-facing message for each `MeasureResult::ERROR_*` code.
fn measure_error_detail(code: u32) -> String {
    match code {
        MEASURE_RESULT_ERROR_OK => "ok".into(),
        MEASURE_RESULT_ERROR_OVERFLOW => "overflow computing target size".into(),
        MEASURE_RESULT_ERROR_INVALID_OPTION => "invalid option for target format".into(),
        MEASURE_RESULT_ERROR_INVALID_SIZE => "source image is unsupported format".into(),
        // Not "unsupported format": the format was recognised and the
        // allocation scan walked the block table far enough to find it
        // naming a block the reader refuses to read. The image is
        // malformed, not foreign.
        MEASURE_RESULT_ERROR_MALFORMED_BLOCK_TABLE => {
            "source block table names a block inside the image's own \
             structure (at file offset zero, or overlapping a region the \
             image declares); the format is recognised, the image is \
             malformed"
                .into()
        }
        // Not "unsupported format" either: the source was read, and its
        // size is more than the target format can be created at. The
        // host refuses an explicit --size before the guest runs; this is
        // the size of a measured source, which only the guest learns.
        // VHDX is the only target with such a limit.
        MEASURE_RESULT_ERROR_TOO_LARGE => format!(
            "source virtual size exceeds the VHDX maximum of {} TiB ({} bytes)",
            vhdx::MAX_VIRTUAL_SIZE >> 40,
            vhdx::MAX_VIRTUAL_SIZE
        ),
        _ => "unknown error".into(),
    }
}

/// What `measure` says when its source is a VMDK descriptor. Like every
/// refusal, it says what will not be done and where to go instead, and
/// never when that might change.
const MEASURE_VMDK_DESCRIPTOR_REFUSAL: &str =
    "measure: VMDK descriptor source images are not supported (use convert -f / qemu-img instead)";

/// What `measure` says when its source is a DMG.
///
/// `measure` has no DMG allocation scanner, and answering the wrong
/// number is worse than refusing, because the number is what a caller
/// sizes a conversion from. The container length it used to answer is
/// recorded in docs/quirks/detection.md.
const MEASURE_DMG_REFUSAL: &str =
    "measure: DMG source images are not supported (use qemu-img measure instead)";

/// Run the measure operation (predict output size for a target format).
#[expect(
    clippy::too_many_lines,
    reason = "argument validation and -o overrides for every measurable target format"
)]
fn run_measure(args: MeasureArgs, verbose: bool) -> Result<(), Box<dyn std::error::Error>> {
    // Touch the result magic constant so its presence is preserved for
    // future host-side validation; the magic is also checked by the guest.
    let _ = MEASURE_RESULT_MAGIC;

    // --- Validate args ---------------------------------------------------
    if args.input.is_none() && args.size.is_none() {
        return Err("measure: either --size or FILENAME must be provided".into());
    }

    if !(512..=MAX_SECTOR_SIZE).contains(&args.sector_size) || !args.sector_size.is_power_of_two() {
        return Err(format!(
            "sector size must be a power of 2, 512 to {} (got {})",
            MAX_SECTOR_SIZE, args.sector_size
        )
        .into());
    }

    // Light host-side sanity checks for obvious bogus options. The guest
    // performs full validation against the target format; here we just
    // catch trivial mistakes early.
    if args.cluster_size != 0 && (args.cluster_size < 512 || !args.cluster_size.is_power_of_two()) {
        return Err(format!(
            "measure: --cluster-size must be a power of 2 >= 512 (got {})",
            args.cluster_size
        )
        .into());
    }
    if args.refcount_bits != 0 && !matches!(args.refcount_bits, 1 | 2 | 4 | 8 | 16 | 32 | 64) {
        return Err(format!(
            "measure: --refcount-bits must be one of 1,2,4,8,16,32,64 (got {})",
            args.refcount_bits
        )
        .into());
    }
    if args.grain_size != 0 && (args.grain_size < 512 || !args.grain_size.is_power_of_two()) {
        return Err(format!(
            "measure: --grain-size must be a power of 2 >= 512 (got {})",
            args.grain_size
        )
        .into());
    }
    if args.block_size != 0 && (args.block_size < 512 || !args.block_size.is_power_of_two()) {
        return Err(format!(
            "measure: --block-size must be a power of 2 >= 512 (got {})",
            args.block_size
        )
        .into());
    }

    // Map the target format string to the numeric ImageFormat. Clap
    // already restricts the accepted set; this is defence-in-depth.
    let target_format: u32 = match args.target_format.as_str() {
        "raw" => IMAGE_FORMAT_RAW,
        "qcow2" => IMAGE_FORMAT_QCOW2,
        "vmdk" => IMAGE_FORMAT_VMDK4,
        "vpc" => IMAGE_FORMAT_VHD,
        "vhdx" => IMAGE_FORMAT_VHDX,
        other => {
            return Err(format!("measure: unsupported target format '{}'", other).into());
        }
    };

    // Parse -o key=value options; last-wins and overrides individual flags.
    let overrides = parse_o_options(&args.target_format, &args.option)?;

    // Local mutable copies of per-format scalars so -o can override them.
    let mut cluster_size: u32 = args.cluster_size;
    let mut refcount_bits: u8 = args.refcount_bits;
    let mut extended_l2: bool = args.extended_l2;
    let mut lazy_refcounts: bool = args.lazy_refcounts;
    let mut compat_v3: bool = args.compat == "1.1";
    let mut compress: bool = args.compress;
    let mut preallocation_str: String = args.preallocation.clone();
    let mut grain_size: u32 = args.grain_size;
    let mut block_size: u32 = args.block_size;

    // Apply -o overrides (last-wins over individual flags).
    if let Some(v) = overrides.cluster_size {
        cluster_size = v;
    }
    if let Some(v) = overrides.refcount_bits {
        refcount_bits = v;
    }
    if let Some(v) = overrides.extended_l2 {
        extended_l2 = v;
    }
    if let Some(v) = overrides.lazy_refcounts {
        lazy_refcounts = v;
    }
    if let Some(v) = overrides.compat_v3 {
        compat_v3 = v;
    }
    if let Some(v) = overrides.compression_used {
        compress = v;
    }
    if let Some(prealloc) = overrides.preallocation {
        preallocation_str = prealloc.to_string();
    }
    if let Some(v) = overrides.grain_size {
        grain_size = v;
    }
    if let Some(v) = overrides.block_size {
        block_size = v;
    }

    // qemu-img refuses metadata preallocation for these formats. Checked
    // here, after -o is applied, so --preallocation and -o agree.
    if preallocation_is_noop_format(&args.target_format) && preallocation_str == "metadata" {
        return Err(preallocation_metadata_refusal("measure", &args.target_format).into());
    }

    // Resolve flags + per-format byte fields from local (possibly overridden) values.
    let mut measure_flags: u32 = 0;
    if extended_l2 {
        measure_flags |= MEASURE_CONFIG_FLAG_EXTENDED_L2;
    }
    if lazy_refcounts {
        measure_flags |= MEASURE_CONFIG_FLAG_LAZY_REFCOUNTS;
    }
    // qcow2 compat: default is v3 (1.1). v2 (0.10) clears the bit.
    if compat_v3 {
        measure_flags |= MEASURE_CONFIG_FLAG_COMPAT_V3;
    }
    if compress {
        measure_flags |= MEASURE_CONFIG_FLAG_COMPRESS;
    }
    let prealloc_bits: u32 = match preallocation_str.as_str() {
        "" | "off" => MEASURE_CONFIG_PREALLOC_OFF,
        "metadata" => MEASURE_CONFIG_PREALLOC_METADATA,
        "falloc" => MEASURE_CONFIG_PREALLOC_FALLOC,
        "full" => MEASURE_CONFIG_PREALLOC_FULL,
        other => {
            return Err(format!("measure: unsupported preallocation mode '{}'", other).into());
        }
    };
    // vmdk, vpc and vhdx measure the same under every accepted mode, as
    // create writes the same image, so the guest is always told "off".
    if !preallocation_is_noop_format(&args.target_format) {
        measure_flags |= prealloc_bits;
    }

    let mut vmdk_subformat: u8 = match args.subformat.as_str() {
        "" | "monolithicSparse" => 0,
        "streamOptimized" => 1,
        "monolithicFlat" => 2,
        "twoGbMaxExtentSparse" => 3,
        "twoGbMaxExtentFlat" => 4,
        other => {
            return Err(format!("measure: unsupported vmdk subformat '{}'", other).into());
        }
    };
    if let Some(v) = overrides.vmdk_subformat {
        vmdk_subformat = v;
    }
    let mut vhd_subformat: u8 = 0; // Dynamic unless `-o subformat` overrides.
    if let Some(v) = overrides.vhd_subformat {
        vhd_subformat = v;
    }

    // Fixed VHDX travels as a flag bit; dynamic is the absence of it. Only
    // a VHDX target reads it (`-o subformat` is per-format), so gate on the
    // target format as well as the parsed override.
    if args.target_format == "vhdx" && overrides.vhdx_fixed == Some(true) {
        measure_flags |= MEASURE_CONFIG_FLAG_VHDX_FIXED;
    }

    // Resolve --size into a u64 virtual size override; 0 means "scan source".
    let virtual_size_override: u64 = if let Some(ref s) = args.size {
        let size = parse_memory_size(s)?;
        // qemu-img bounds a hypothetical size at `i64::MAX` and refuses
        // anything above it outright, the same ceiling `create` applies:
        //
        //   qemu-img measure -O raw --size 9223372036854775807
        //     -> required size: 9223372036854775808
        //   qemu-img measure -O raw --size 9223372036854775808
        //     -> Invalid image size specified. Must be between 0 and
        //        9223372036854775807.
        //
        // measured against qemu-img 10.0.13. The bound is checked here
        // rather than left to the guest because everything above it is
        // refused for one reason -- it is not a size qemu-img would
        // take -- and saying so names the limit, where the guest can
        // only answer a generic overflow result code. The wording is
        // instar's, matching `create`'s ceiling message rather than
        // qemu's, so measure's validation reads in one voice.
        //
        // This does not make every accepted size answerable: `-O raw`
        // rounds up to a sector, so the 511 sizes from `2^63 - 511` to
        // `i64::MAX` round to `2^63`, which `MeasureOutput::try_new`
        // refuses because `required + fully_allocated` would be `2^64`.
        // Those still surface as an overflow; the divergence is
        // recorded in docs/measure.md and pinned by
        // `raw_measure_near_the_i64_ceiling_chooses_its_failure_mode`.
        if size > i64::MAX as u64 {
            return Err(format!(
                "measure: --size {size} exceeds the maximum representable size ({})",
                i64::MAX
            )
            .into());
        }
        size
    } else {
        0
    };
    // A measured source's size is only known in the guest, which refuses
    // it there with its own result code.
    if target_format == IMAGE_FORMAT_VHDX {
        check_vhdx_virtual_size("measure", virtual_size_override)?;
    }

    // What the argument is -- a path or a URL -- decides how the device's
    // bytes are read, and it is settled before anything is opened, as
    // `run_info` does it. `None` is `--size` mode, which names no source at
    // all and attaches a stub device instead.
    let input_source = match args.input {
        Some(ref input_str) => Some(fetch::classify_input(input_str)?),
        None => None,
    };
    // The name a refusal reports the source under: the path for a source
    // that has one, the URL for one that has not, and the empty string in
    // `--size` mode, where there is no source.
    let input_display = input_source
        .as_ref()
        .map(fetch::input_display)
        .unwrap_or_default();

    // --- VMDK descriptor source rejection (FILENAME mode only) ----------
    // Every descriptor-driven source is refused, monolithicFlat and both
    // twoGbMaxExtent subformats, so the message names the descriptor
    // rather than one of the subformats it may be.
    //
    // For a source with a path the question is put to the path, before
    // anything is opened. A source with no path is asked the same question
    // of its bytes, once the fetcher serving them is running: that is the
    // only way to read a byte of it.
    if let Some(input_path) = input_source.as_ref().and_then(|s| s.local_path().ok()) {
        if peek_is_vmdk_descriptor(input_path).unwrap_or(false) {
            return Err(MEASURE_VMDK_DESCRIPTOR_REFUSAL.into());
        }
        // A DMG is identified by a trailer, which the guest's header
        // probe cannot see, so the question is put here where the file's
        // real length is known. See `chain::peek_is_dmg`. Unlike the
        // descriptor refusal above, a source with no path has no DMG
        // counterpart and is still read as raw: see
        // docs/quirks/detection.md, tracked on #1002.
        if chain::peek_is_dmg(input_path).unwrap_or(false) {
            return Err(MEASURE_DMG_REFUSAL.into());
        }
    }

    // --- Load guest binaries --------------------------------------------
    let core_path = get_binary_path("core.bin");
    let operation_path = get_binary_path("measure.bin");

    let core_code = load_guest_binary(
        core_path
            .to_str()
            .ok_or("core binary path is not valid UTF-8")?,
    )?;
    debug!(
        "Loaded core binary: {} bytes from {}",
        core_code.len(),
        core_path.display()
    );

    let operation_code = load_guest_binary(
        operation_path
            .to_str()
            .ok_or("operation binary path is not valid UTF-8")?,
    )?;
    debug!(
        "Loaded operation binary: {} bytes from {}",
        operation_code.len(),
        operation_path.display()
    );

    // --- Open the source, or stand a stub in for it ---------------------
    // Before `/dev/kvm` is opened, because a URL is served by a fetcher
    // started here: a child cannot inherit a descriptor its parent has not
    // opened yet, so none of the VM's descriptors can cross the `exec`. The
    // store is moved into the device further down, and a remote one owns
    // the fetcher, so the child is waited for when the device is dropped.
    //
    // Keep the stub file (if any) alive for the duration of the run so the
    // backing path remains valid until the VM exits. SizeModeStub deletes
    // its backing path on drop.
    struct SizeModeStub(std::path::PathBuf);
    impl Drop for SizeModeStub {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }
    let _size_mode_stub: Option<SizeModeStub>;

    // The source's own length in bytes, for the raw arm's virtual size
    // (#907): a raw image has no header stating one, and the virtio
    // capacity the guest would otherwise use is counted in input
    // sectors. Zero in `--size` mode, which has no input file and
    // never reads the device.
    let source_length: u64;
    // Whether the source is a qcow2 v3 image, which decides whether
    // `measure -O qcow2` emits the `bitmaps` field: qemu-img emits it only
    // for a v3 source, persistent bitmaps being a v3 feature. Answered here
    // rather than at the point the field is rendered, because by then the
    // store has moved into the device and a source with no path can only be
    // read through it.
    let source_is_qcow2_v3: bool;
    let input_backing: BackingStore;
    let input_size: u64;

    if let Some(ref source) = input_source {
        // One open, one measurement: the length the config states and the
        // capacity the device advertises cannot disagree. A device node
        // carries no length in its stat, and a source with no path has only
        // the capacity the fetcher's probe measured; `device_size` is both.
        let mut opened = fetch::open_info_input(source, verbose, args.spool.directory())?;
        source_length = opened.device_size;
        // The descriptor question put to the bytes, for a source with no
        // path to put it to; the path-based peek above has already answered
        // it for every other source.
        if source.local_path().is_err() && fetch::reads_as_vmdk_descriptor(&mut opened.backing) {
            return Err(MEASURE_VMDK_DESCRIPTOR_REFUSAL.into());
        }
        source_is_qcow2_v3 = match source.local_path() {
            Ok(path) => path.to_str().is_some_and(peek_is_qcow2_v3),
            // The same eight bytes the path-based peek reads, read through
            // the fetcher because that is the only way to reach them.
            Err(_) => {
                let mut head = [0u8; 8];
                opened.backing.read_at(0, &mut head).is_ok() && chain::head_is_qcow2_v3(&head)
            }
        };
        _size_mode_stub = None;
        input_size = source_length;
        input_backing = opened.backing;
    } else {
        // --size mode: create a 1-sector stub file as device 0. The guest's
        // measure binary short-circuits the scan path on
        // virtual_size_override != 0, so the device is never read; core's
        // boot path only needs the device to exist with a valid capacity.
        let pid = std::process::id();
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let p = std::env::temp_dir().join(format!("instar-measure-stub-{}-{}", pid, nanos));
        let f = std::fs::OpenOptions::new()
            .create_new(true)
            .read(true)
            .write(true)
            .open(&p)?;
        f.set_len(args.sector_size as u64)?;
        drop(f);
        source_length = 0;
        source_is_qcow2_v3 = false;
        input_size = args.sector_size as u64;
        input_backing = BackingStore::open(&p, true, None, false)?;
        _size_mode_stub = Some(SizeModeStub(p));
    }

    // --- KVM / VM / guest memory setup ----------------------------------
    let kvm = Kvm::new()?;
    debug!("KVM API version: {}", kvm.get_api_version());

    let kvm_stats_checker = kvm_stats::KvmStatsChecker::new(&kvm);
    kvm_stats_checker.display_status();

    let vm = kvm.create_vm()?;
    debug!("Created VM");

    let guest_mem = create_guest_memory(GUEST_MEM_SIZE)?;
    debug!("Allocated {GUEST_MEM_SIZE} bytes of guest memory");

    let region = guest_mem
        .find_region(GuestAddress(0))
        .expect("guest memory has a region at address 0");
    let host_addr = region.as_ptr() as u64;

    let mem_region = kvm_userspace_memory_region {
        slot: 0,
        guest_phys_addr: 0,
        memory_size: GUEST_MEM_SIZE,
        userspace_addr: host_addr,
        flags: 0,
    };
    // SAFETY: mem_region.userspace_addr points to a valid GuestMemoryMmap
    // allocation that outlives the VM. The slot/guest_phys_addr are unique
    // per operation entry point.
    unsafe {
        vm.set_user_memory_region(mem_region)?;
    }
    debug!("Configured memory region");

    setup_gdt(&guest_mem)?;
    debug!("Set up GDT at 0x{GDT_BASE:x}");

    setup_page_tables(&guest_mem, GUEST_MEM_SIZE)?;
    debug!("Set up page tables at 0x{PAGE_TABLE_BASE:x}");

    guest_mem.write_slice(&core_code, GuestAddress(GUEST_CODE_BASE))?;
    debug!("Loaded core binary at 0x{GUEST_CODE_BASE:x}");

    guest_mem.write_slice(&operation_code, GuestAddress(OPERATION_LOAD_ADDR))?;
    debug!("Loaded operation binary at 0x{OPERATION_LOAD_ADDR:x}");

    // --- Write MeasureConfig (per-field at known offsets) ---------------
    // Layout (must match shared::MeasureConfig exactly, 64 bytes total):
    //   0:  magic               u32
    //   4:  target_format       u32
    //   8:  flags               u32
    //  12:  sector_size         u32
    //  16:  virtual_size_override u64
    //  24:  qcow2_cluster_size  u32
    //  28:  qcow2_refcount_bits u8
    //  29:  vmdk_subformat      u8
    //  30:  _pad2               u16
    //  32:  vmdk_grain_size     u32
    //  36:  vhd_subformat       u8
    //  37:  _pad3               [u8; 3]
    //  40:  block_size          u32
    //  44:  _pad4               u32
    //  48:  luks_header_overhead u64
    //  56:  input_byte_length   u64
    guest_mem.write_obj(MEASURE_CONFIG_MAGIC, GuestAddress(OPERATION_CONFIG_ADDR))?;
    guest_mem.write_obj(target_format, GuestAddress(OPERATION_CONFIG_ADDR + 4))?;
    guest_mem.write_obj(measure_flags, GuestAddress(OPERATION_CONFIG_ADDR + 8))?;
    guest_mem.write_obj(args.sector_size, GuestAddress(OPERATION_CONFIG_ADDR + 12))?;
    guest_mem.write_obj(
        virtual_size_override,
        GuestAddress(OPERATION_CONFIG_ADDR + 16),
    )?;
    guest_mem.write_obj(cluster_size, GuestAddress(OPERATION_CONFIG_ADDR + 24))?;
    guest_mem.write_obj(refcount_bits, GuestAddress(OPERATION_CONFIG_ADDR + 28))?;
    guest_mem.write_obj(vmdk_subformat, GuestAddress(OPERATION_CONFIG_ADDR + 29))?;
    // _pad2 (offset 30, u16) intentionally left zero from page-zeroed memory.
    guest_mem.write_obj(grain_size, GuestAddress(OPERATION_CONFIG_ADDR + 32))?;
    guest_mem.write_obj(vhd_subformat, GuestAddress(OPERATION_CONFIG_ADDR + 36))?;
    // _pad3 (offsets 37..40) left zero.
    guest_mem.write_obj(block_size, GuestAddress(OPERATION_CONFIG_ADDR + 40))?;
    // _pad4 (offset 44, u32) left zero.
    // luks_header_overhead (offset 48): the CLI does not expose LUKS measure
    // yet; leave at zero (no LUKS overhead added).
    // The source's own length, so the raw arm does not have to infer one
    // from the device geometry (#907). Zero in `--size` mode, which has
    // no input file and never reads the device.
    guest_mem.write_obj(source_length, GuestAddress(OPERATION_CONFIG_ADDR + 56))?;
    debug!(
        "Wrote measure config at 0x{:x} (target={}, flags=0x{:x}, sector_size={}, \
         virtual_size_override={}, cluster_size={}, refcount_bits={}, \
         vmdk_subformat={}, grain_size={}, vhd_subformat={}, block_size={})",
        OPERATION_CONFIG_ADDR,
        target_format,
        measure_flags,
        args.sector_size,
        virtual_size_override,
        cluster_size,
        refcount_bits,
        vmdk_subformat,
        grain_size,
        vhd_subformat,
        block_size,
    );

    // --- Set up source device 0 -----------------------------------------
    // For FILENAME mode the source is the user's image, opened above. For
    // --size mode the guest short-circuits the scan path on
    // virtual_size_override != 0 and never reads the device, but core's
    // boot path still expects device 0 to be present, so the stub opened
    // above stands in for it.
    let mut device_set = DeviceSet::new(&guest_mem);
    let mut io_events: Vec<IoEvent> = Vec::new();

    let input_mmio = device_set.device_mmio_base(0);
    let input_vq = device_vq_base(0);
    let input_device = VirtioBlockDevice::new(
        input_backing,
        input_size,
        args.sector_size as u64,
        true, // read-only
        input_mmio,
        input_vq,
    );
    debug!(
        "Created source virtio-block device at MMIO 0x{input_mmio:x}, VQ 0x{input_vq:x} ({} bytes)",
        input_size
    );
    let input_device = Arc::new(Mutex::new(input_device));
    device_set.add_device(Arc::clone(&input_device), true);
    io_events.push(IoEvent::new(input_mmio)?);

    // Wrap guest memory in Arc for sharing with the I/O thread.
    let guest_mem = Arc::new(guest_mem);

    // Shared statistics tracker.
    let vmm_stats = Arc::new(Mutex::new(VmmStats::new()));

    // Try to register ioeventfds; fall back to VM exits on failure.
    let mut io_thread: Option<io_thread::IoThread> = None;
    let mut registered_count = 0usize;
    let mut registration_failed = false;
    for evt in io_events.iter_mut() {
        if let Err(e) = evt.register(&vm) {
            debug!("ioeventfd: failed to register ({e:?}), falling back to VM exits");
            registration_failed = true;
            break;
        }
        registered_count += 1;
    }
    if registration_failed {
        for evt in io_events.iter_mut().take(registered_count) {
            if let Err(e) = evt.unregister(&vm) {
                warn!("ioeventfd: failed to unregister during rollback: {e:?}");
            }
        }
    }
    let all_registered = !registration_failed;

    if all_registered && !io_events.is_empty() {
        debug!(
            "ioeventfd: enabled for {} device(s) (with I/O thread)",
            io_events.len()
        );
        let io_devices = device_set.create_io_devices(io_events);
        io_thread = Some(io_thread::IoThread::new(
            io_devices,
            Arc::clone(&guest_mem),
            Arc::clone(&vmm_stats),
        ));
    }

    // --- vCPU setup ------------------------------------------------------
    let mut vcpu = vm.create_vcpu(0)?;
    setup_cpuid(&kvm, &vcpu)?;
    debug!("Created vCPU");

    let mut sregs = vcpu.get_sregs()?;
    setup_sregs(&mut sregs);
    vcpu.set_sregs(&sregs)?;
    debug!("Configured special registers for long mode");

    let mut regs = vcpu.get_regs()?;
    setup_regs(&mut regs);
    vcpu.set_regs(&regs)?;
    debug!(
        "Configured general registers (RIP=0x{:x}, RSP=0x{:x})",
        regs.rip, regs.rsp
    );

    // --- Serial decoders / transmitter / debug buffer -------------------
    let mut serial_decoder = SerialDecoder::new();
    let mut serial_transmitter = SerialTransmitter::new();
    let mut debug_buffer = DebugBuffer::new();

    let config = vmm_config_input_only(args.sector_size);
    serial_transmitter.queue_config(&config);
    debug!(
        "Queued configuration message ({} bytes) for guest",
        serial_transmitter.buffer.len()
    );

    // --- Run the vCPU loop ----------------------------------------------
    let mut measure_error: u32 = MEASURE_RESULT_ERROR_OK;
    let mut measure_result_seen = false;
    let mut vm_error: Option<String> = None;

    debug!("Starting guest execution");

    loop {
        match run_guest(&mut vcpu, &io_thread)? {
            VcpuExit::Hlt => {
                vmm_stats.lock().expect("lock poisoned").record_hlt();
                info!("Guest executed HLT");
                debug!("Measure operation completed");
                break;
            }
            VcpuExit::IoOut(port, data) => {
                vmm_stats.lock().expect("lock poisoned").record_io_out();
                if port == SERIAL_PORT {
                    for &byte in data {
                        if let Some(msg) = serial_decoder.add_byte(byte) {
                            let is_measure_result = matches!(
                                &msg.payload,
                                Some(guest_::GuestMessage_::Payload::MeasureResult(_))
                            );
                            if is_measure_result {
                                if let Some(guest_::GuestMessage_::Payload::MeasureResult(m)) =
                                    &msg.payload
                                {
                                    measure_error = m.error;
                                    measure_result_seen = true;
                                }
                                // qemu-img emits "bitmaps" only when the source
                                // is qcow2 v3 (persistent bitmaps are a v3
                                // feature; qcow2 v2 sources do not emit the
                                // field even though they share the magic).
                                let target_qcow2_with_qcow2v3_source =
                                    args.target_format == "qcow2" && source_is_qcow2_v3;
                                // A refused differencing source reports
                                // ERROR_INVALID_SIZE, which renders as
                                // "source image is unsupported format" --
                                // true but not the reason. The tail prints
                                // the captured reason instead.
                                // Likewise a corrupt qcow2 L2 entry refused
                                // by the allocation scan, and a VHD whose
                                // footer copy fails its checksum, refused
                                // before the scan.
                                if serial_decoder.last_differencing_refusal.is_none()
                                    && !serial_decoder.l2_entry_refused()
                                    && !serial_decoder.vhd_footer_checksum_refused
                                {
                                    print_measure_result(
                                        &msg,
                                        &args.output,
                                        target_qcow2_with_qcow2v3_source,
                                    );
                                }
                            } else if verbose {
                                debug!("{}", format_message(&msg));
                            }
                        }
                    }
                } else if port == DEBUG_PORT {
                    for &byte in data {
                        if let Some(line) = debug_buffer.add_byte(byte) {
                            debug!("[GUEST] {line}");
                        }
                    }
                } else {
                    debug!("IO OUT: port=0x{port:x}, data={data:?}");
                }
            }
            VcpuExit::IoIn(port, data) => {
                vmm_stats.lock().expect("lock poisoned").record_io_in();
                if port == SERIAL_PORT {
                    for byte in data.iter_mut() {
                        *byte = serial_transmitter.next_byte().unwrap_or(0);
                    }
                } else if port == SERIAL_PORT + 5 {
                    let mut lsr = 0x60u8;
                    if serial_transmitter.has_data() {
                        lsr |= 0x01;
                    }
                    data[0] = lsr;
                } else {
                    for byte in data {
                        *byte = 0;
                    }
                }
            }
            VcpuExit::MmioRead(addr, data) => {
                vmm_stats.lock().expect("lock poisoned").record_mmio_read();
                let value = device_set.mmio_read(addr);
                write_mmio_data(data, value);
            }
            VcpuExit::MmioWrite(addr, data) => {
                vmm_stats.lock().expect("lock poisoned").record_mmio_write();
                let value = read_mmio_data(data);
                if let Some((device_index, should_process)) = device_set.mmio_write(addr, value) {
                    if io_thread.is_none() && should_process {
                        device_set.process_queue_for_device(
                            device_index,
                            &guest_mem,
                            &vmm_stats,
                        )?;
                    }
                }
            }
            VcpuExit::Shutdown => {
                vmm_stats.lock().expect("lock poisoned").record_shutdown();
                eprintln!("\n--- VM Shutdown (triple fault?) ---");
                vm_error = Some("VM shutdown (triple fault)".to_string());
                break;
            }
            VcpuExit::FailEntry(reason, cpu) => {
                vmm_stats.lock().expect("lock poisoned").record_fail_entry();
                eprintln!("VM Entry Failed! reason=0x{reason:x}, cpu={cpu}");
                vm_error = Some(format!("VM entry failed: reason=0x{reason:x}, cpu={cpu}"));
                break;
            }
            exit => {
                vmm_stats.lock().expect("lock poisoned").record_unknown();
                eprintln!("Unexpected VM exit: {exit:?}");
                vm_error = Some(format!("unexpected VM exit: {exit:?}"));
                break;
            }
        }
    }

    if let Some(mut thread) = io_thread {
        thread.stop();
    }

    if log::log_enabled!(log::Level::Debug) {
        vmm_stats.lock().expect("lock poisoned").display();
    }

    if let Some(error) = vm_error {
        return Err(error.into());
    }

    // A differencing source is refused before the allocation scan, which
    // otherwise reports the generic "unsupported format". `measure` walks
    // no chain, so the refusal is unconditional rather than a missing
    // parent.
    if serial_decoder.last_differencing_refusal.is_some() {
        return Err(serial_decoder
            .differencing_refusal_error("measure", DifferencingComposition::Unsupported)
            .into());
    }

    // A corrupt qcow2 L2 entry is refused inside the allocation scan,
    // which then reports the generic "unsupported format". Prefer the
    // captured reason, which is qemu's.
    if serial_decoder.l2_entry_refused() {
        return Err(serial_decoder.l2_entry_refusal_error("measure").into());
    }

    if !measure_result_seen {
        return Err(serial_decoder.no_result_error("measure").into());
    }

    if measure_error != MEASURE_RESULT_ERROR_OK {
        // A VHD refused for its footer checksum reports no usable code
        // -- the scan never ran -- so the generic detail would say the
        // format is unsupported. Prefer what qemu says about the image.
        if let Some(refusal) = vhd_footer_checksum_error(&serial_decoder, &input_display) {
            return Err(refusal.into());
        }
        return Err(format!("measure failed: {}", measure_error_detail(measure_error)).into());
    }

    Ok(())
}

/// `map`'s counterpart of [`MEASURE_VMDK_DESCRIPTOR_REFUSAL`].
const MAP_VMDK_DESCRIPTOR_REFUSAL: &str =
    "map: VMDK descriptor source images are not supported (use qemu-img map instead)";

/// `map`'s counterpart of [`MEASURE_DMG_REFUSAL`]. `qemu-img map` also
/// declines a DMG, naming its compressed clusters; what `map` must not
/// do is succeed while describing the container.
const MAP_DMG_REFUSAL: &str = "map: DMG source images are not supported (use qemu-img map instead)";

/// Entry point for the `map` subcommand.
///
/// Streams the source image's allocation map by launching the
/// `map.bin` guest binary with a populated `MapConfig` and
/// consuming `MapExtentMessage` records followed by a
/// terminating `MapResultMessage`, which [`MapRenderer`] renders
/// with byte-for-byte qemu-img parity.
fn run_map(args: MapArgs, verbose: bool) -> Result<(), Box<dyn std::error::Error>> {
    // Determine output profile (from --qemu-version flag or by detection).
    // Resolved before any image work so an invalid version fails fast.
    let profile = resolve_output_profile(args.qemu_version.as_deref())?;

    // --- Validate args ---------------------------------------------------
    if args.image_opts {
        return Err(
            "map: --image-opts is not supported (instar accepts FILENAME directly; \
             see docs/map.md)"
                .into(),
        );
    }

    if !(512..=MAX_SECTOR_SIZE).contains(&args.sector_size) || !args.sector_size.is_power_of_two() {
        return Err(format!(
            "sector size must be a power of 2, 512 to {} (got {})",
            MAX_SECTOR_SIZE, args.sector_size
        )
        .into());
    }

    // What the argument is -- a path or a URL -- decides how the device's
    // bytes are read, and it is settled before anything is opened, as
    // `run_info` does it.
    let input_source = fetch::classify_input(&args.input)?;
    // The name a refusal is reported under: the path for an input that has
    // one, and for an input that has not, the URL without its query.
    let input_display = fetch::input_display(&input_source);
    // The name the *result* is reported under, which is the whole URL: every
    // row of `map`'s human output ends in the input's name, as `qemu-img
    // map` prints it, and that is an answer rather than a diagnostic.
    let result_name = fetch::input_display_unredacted(&input_source);

    // --- VMDK descriptor source rejection --------------------------------
    // A policy refusal, and the only thing standing between `map` and a
    // descriptor it would otherwise read: the guest learned to read one
    // through the chain config's extent table, so `VmdkState::init` no
    // longer fails the VMDK4 header parse for these layouts. `map` has
    // its own walk of the image's allocation, which has not been taught
    // the extent table, so the source is refused here with qemu-img
    // named as the escape hatch. Every descriptor-driven source is
    // refused, monolithicFlat and both twoGbMaxExtent subformats, so the
    // message names the descriptor rather than one of the subformats.
    //
    // For an input with a path the question is put to the path, before
    // anything is opened. An input with no path is asked the same question
    // of its bytes, below, once the fetcher serving them is running: that is
    // the only way to read a byte of it, and refusing on what the request
    // target looks like would be a guess about somebody else's naming.
    if let Ok(input_path) = input_source.local_path() {
        if peek_is_vmdk_descriptor(input_path).unwrap_or(false) {
            return Err(MAP_VMDK_DESCRIPTOR_REFUSAL.into());
        }
        // As in `measure`: a trailer-identified format is asked about
        // here, not in the guest, and an input with no path keeps the
        // raw answer. See `chain::peek_is_dmg`.
        if chain::peek_is_dmg(input_path).unwrap_or(false) {
            return Err(MAP_DMG_REFUSAL.into());
        }
    }

    // --- Resolve window bytes --------------------------------------------
    let start_offset: u64 = if let Some(ref s) = args.start_offset {
        parse_memory_size(s)?
    } else {
        0
    };
    let max_length: u64 = if let Some(ref s) = args.max_length {
        parse_memory_size(s)?
    } else {
        0
    };

    // --- Load guest binaries --------------------------------------------
    let core_path = get_binary_path("core.bin");
    let operation_path = get_binary_path("map.bin");

    let core_code = load_guest_binary(
        core_path
            .to_str()
            .ok_or("core binary path is not valid UTF-8")?,
    )?;
    debug!(
        "Loaded core binary: {} bytes from {}",
        core_code.len(),
        core_path.display()
    );

    let operation_code = load_guest_binary(
        operation_path
            .to_str()
            .ok_or("operation binary path is not valid UTF-8")?,
    )?;
    debug!(
        "Loaded operation binary: {} bytes from {}",
        operation_code.len(),
        operation_path.display()
    );

    // Open the source. This sizes the virtio device, but deliberately does
    // NOT pre-check start_offset against the length: for a sparse qcow2 the
    // on-disk size is smaller than the virtual size start_offset is measured
    // against. The guest's clip_to_window silently emits nothing if
    // start_offset >= virtual_size, and the renderer then writes the one
    // zero-length entry at start_offset that qemu-img map prints for an
    // empty window (verified against qemu-img 10.0.13: past-EOF
    // start-offset returns rc=0 with just the header in human mode, and
    // that single entry in JSON).
    //
    // Not the stat's own length: a device node carries none, which is what
    // `input_byte_length` is for, and an input with no path at all has only
    // the capacity the fetcher's probe measured. `device_size` is both.
    //
    // Before `/dev/kvm` is opened, because a URL is served by a fetcher
    // started here and a child cannot inherit a descriptor its parent has
    // not opened yet.
    let mut input = fetch::open_info_input(&input_source, verbose, args.spool.directory())?;
    let input_size = input.device_size;

    // The descriptor question put to the bytes, for an input that has no
    // path to put it to. After the open for the reason `run_info`'s
    // preflight is: telling a descriptor from any other image means reading
    // its first bytes, and for a remote input the only way to read a byte is
    // through the fetcher.
    if input_source.local_path().is_err() && fetch::reads_as_vmdk_descriptor(&mut input.backing) {
        return Err(MAP_VMDK_DESCRIPTOR_REFUSAL.into());
    }

    // --- KVM / VM / guest memory setup ----------------------------------
    let kvm = Kvm::new()?;
    debug!("KVM API version: {}", kvm.get_api_version());

    let kvm_stats_checker = kvm_stats::KvmStatsChecker::new(&kvm);
    kvm_stats_checker.display_status();

    let vm = kvm.create_vm()?;
    debug!("Created VM");

    let guest_mem = create_guest_memory(GUEST_MEM_SIZE)?;
    debug!("Allocated {GUEST_MEM_SIZE} bytes of guest memory");

    let region = guest_mem
        .find_region(GuestAddress(0))
        .expect("guest memory has a region at address 0");
    let host_addr = region.as_ptr() as u64;

    let mem_region = kvm_userspace_memory_region {
        slot: 0,
        guest_phys_addr: 0,
        memory_size: GUEST_MEM_SIZE,
        userspace_addr: host_addr,
        flags: 0,
    };
    // SAFETY: mem_region.userspace_addr points to a valid GuestMemoryMmap
    // allocation that outlives the VM. The slot/guest_phys_addr are unique
    // per operation entry point.
    unsafe {
        vm.set_user_memory_region(mem_region)?;
    }
    debug!("Configured memory region");

    setup_gdt(&guest_mem)?;
    setup_page_tables(&guest_mem, GUEST_MEM_SIZE)?;
    guest_mem.write_slice(&core_code, GuestAddress(GUEST_CODE_BASE))?;
    guest_mem.write_slice(&operation_code, GuestAddress(OPERATION_LOAD_ADDR))?;

    // --- Write MapConfig (per-field at known offsets) --------------------
    // Layout must match shared::MapConfig exactly (64 bytes total):
    //   0:  magic                 u32
    //   4:  flags                 u32
    //   8:  sector_size           u32
    //  12:  input_device_count    u32  (always 1 in v1)
    //  16:  start_offset          u64
    //  24:  max_length            u64
    //  32:  input_byte_length     u64
    //  40..64: _reserved          [u8; 24]  (left zero from page-zeroed memory)
    let map_flags: u32 = if verbose { MAP_CONFIG_FLAG_VERBOSE } else { 0 };
    guest_mem.write_obj(MAP_CONFIG_MAGIC, GuestAddress(OPERATION_CONFIG_ADDR))?;
    guest_mem.write_obj(map_flags, GuestAddress(OPERATION_CONFIG_ADDR + 4))?;
    guest_mem.write_obj(args.sector_size, GuestAddress(OPERATION_CONFIG_ADDR + 8))?;
    guest_mem.write_obj(1u32, GuestAddress(OPERATION_CONFIG_ADDR + 12))?;
    guest_mem.write_obj(start_offset, GuestAddress(OPERATION_CONFIG_ADDR + 16))?;
    guest_mem.write_obj(max_length, GuestAddress(OPERATION_CONFIG_ADDR + 24))?;
    // The source's own length, so the raw arm does not have to infer
    // one from the device geometry (#907).
    guest_mem.write_obj(input_size, GuestAddress(OPERATION_CONFIG_ADDR + 32))?;
    debug!(
        "Wrote map config at 0x{:x} (sector_size={}, start_offset={}, max_length={}, \
         input_byte_length={})",
        OPERATION_CONFIG_ADDR, args.sector_size, start_offset, max_length, input_size
    );

    // --- Set up source device 0 (read-only) -----------------------------
    let mut device_set = DeviceSet::new(&guest_mem);
    let mut io_events: Vec<IoEvent> = Vec::new();

    // Moved by value into the device, as `run_info` does: a remote store
    // owns the fetcher, so the child is waited for when the device is
    // dropped, whichever way this function returns.
    let input_mmio = device_set.device_mmio_base(0);
    let input_vq = device_vq_base(0);
    let input_device = VirtioBlockDevice::new(
        input.backing,
        input_size,
        args.sector_size as u64,
        true, // read-only
        input_mmio,
        input_vq,
    );
    debug!(
        "Created source virtio-block device at MMIO 0x{input_mmio:x}, VQ 0x{input_vq:x} ({} bytes)",
        input_size
    );
    let input_device = Arc::new(Mutex::new(input_device));
    device_set.add_device(Arc::clone(&input_device), true);
    io_events.push(IoEvent::new(input_mmio)?);

    let guest_mem = Arc::new(guest_mem);
    let vmm_stats = Arc::new(Mutex::new(VmmStats::new()));

    // Register ioeventfds; fall back to VM exits on failure.
    let mut io_thread: Option<io_thread::IoThread> = None;
    let mut registered_count = 0usize;
    let mut registration_failed = false;
    for evt in io_events.iter_mut() {
        if let Err(e) = evt.register(&vm) {
            debug!("ioeventfd: failed to register ({e:?}), falling back to VM exits");
            registration_failed = true;
            break;
        }
        registered_count += 1;
    }
    if registration_failed {
        for evt in io_events.iter_mut().take(registered_count) {
            if let Err(e) = evt.unregister(&vm) {
                warn!("ioeventfd: failed to unregister during rollback: {e:?}");
            }
        }
    }
    let all_registered = !registration_failed;

    if all_registered && !io_events.is_empty() {
        debug!(
            "ioeventfd: enabled for {} device(s) (with I/O thread)",
            io_events.len()
        );
        let io_devices = device_set.create_io_devices(io_events);
        io_thread = Some(io_thread::IoThread::new(
            io_devices,
            Arc::clone(&guest_mem),
            Arc::clone(&vmm_stats),
        ));
    }

    // --- vCPU setup ------------------------------------------------------
    let mut vcpu = vm.create_vcpu(0)?;
    setup_cpuid(&kvm, &vcpu)?;
    let mut sregs = vcpu.get_sregs()?;
    setup_sregs(&mut sregs);
    vcpu.set_sregs(&sregs)?;
    let mut regs = vcpu.get_regs()?;
    setup_regs(&mut regs);
    vcpu.set_regs(&regs)?;

    // --- Serial decoders / transmitter / debug buffer -------------------
    let mut serial_decoder = SerialDecoder::new();
    let mut serial_transmitter = SerialTransmitter::new();
    let mut debug_buffer = DebugBuffer::new();

    let config = vmm_config_input_only(args.sector_size);
    serial_transmitter.queue_config(&config);
    debug!(
        "Queued configuration message ({} bytes) for guest",
        serial_transmitter.buffer.len()
    );

    // --- Run the vCPU loop ----------------------------------------------
    // Stream each extent to stdout via MapRenderer as the guest
    // sends it, so host memory stays O(1) regardless of how
    // fragmented the source is. The renderer's `begin()` writes the
    // header / opening "[" before the first extent arrives, so a
    // partial table on guest failure is the trade-off for keeping
    // the streaming path clean (documented in docs/map.md).
    let stdout = std::io::stdout();
    let mut writer = std::io::BufWriter::new(stdout.lock());
    let mut renderer = MapRenderer::new(&mut writer, &args.output, result_name, &profile);
    renderer.begin()?;

    let mut map_result: Option<guest_::MapResultMessage> = None;
    let mut vm_error: Option<String> = None;
    // Set to `true` once stdout has closed (e.g. user piped into
    // `head`). Subsequent extent emits become no-ops so we exit
    // cleanly without spamming BrokenPipe errors.
    let mut broken_pipe = false;

    loop {
        match run_guest(&mut vcpu, &io_thread)? {
            VcpuExit::Hlt => {
                vmm_stats.lock().expect("lock poisoned").record_hlt();
                debug!("Map operation completed");
                break;
            }
            VcpuExit::IoOut(port, data) => {
                vmm_stats.lock().expect("lock poisoned").record_io_out();
                if port == SERIAL_PORT {
                    for &byte in data {
                        if let Some(msg) = serial_decoder.add_byte(byte) {
                            match &msg.payload {
                                Some(guest_::GuestMessage_::Payload::MapExtent(e)) => {
                                    if !broken_pipe {
                                        match renderer.emit_extent(e) {
                                            Ok(()) => {}
                                            Err(err)
                                                if err.kind() == std::io::ErrorKind::BrokenPipe =>
                                            {
                                                // Downstream consumer closed
                                                // (head, less etc.). Stop
                                                // emitting; exit cleanly.
                                                broken_pipe = true;
                                            }
                                            Err(err) => return Err(map_extent_error(err)),
                                        }
                                    }
                                }
                                Some(guest_::GuestMessage_::Payload::MapResult(r)) => {
                                    map_result = Some(r.clone());
                                }
                                _ => {
                                    if verbose {
                                        debug!("{}", format_message(&msg));
                                    }
                                }
                            }
                        }
                    }
                } else if port == DEBUG_PORT {
                    for &byte in data {
                        if let Some(line) = debug_buffer.add_byte(byte) {
                            debug!("[GUEST] {line}");
                        }
                    }
                } else {
                    debug!("IO OUT: port=0x{port:x}, data={data:?}");
                }
            }
            VcpuExit::IoIn(port, data) => {
                vmm_stats.lock().expect("lock poisoned").record_io_in();
                if port == SERIAL_PORT {
                    for byte in data.iter_mut() {
                        *byte = serial_transmitter.next_byte().unwrap_or(0);
                    }
                } else if port == SERIAL_PORT + 5 {
                    let mut lsr = 0x60u8;
                    if serial_transmitter.has_data() {
                        lsr |= 0x01;
                    }
                    data[0] = lsr;
                } else {
                    for byte in data {
                        *byte = 0;
                    }
                }
            }
            VcpuExit::MmioRead(addr, data) => {
                vmm_stats.lock().expect("lock poisoned").record_mmio_read();
                let value = device_set.mmio_read(addr);
                write_mmio_data(data, value);
            }
            VcpuExit::MmioWrite(addr, data) => {
                vmm_stats.lock().expect("lock poisoned").record_mmio_write();
                let value = read_mmio_data(data);
                if let Some((device_index, should_process)) = device_set.mmio_write(addr, value) {
                    if io_thread.is_none() && should_process {
                        device_set.process_queue_for_device(
                            device_index,
                            &guest_mem,
                            &vmm_stats,
                        )?;
                    }
                }
            }
            VcpuExit::Shutdown => {
                vmm_stats.lock().expect("lock poisoned").record_shutdown();
                eprintln!("\n--- VM Shutdown (triple fault?) ---");
                vm_error = Some("VM shutdown (triple fault)".to_string());
                break;
            }
            VcpuExit::FailEntry(reason, cpu) => {
                vmm_stats.lock().expect("lock poisoned").record_fail_entry();
                eprintln!("VM Entry Failed! reason=0x{reason:x}, cpu={cpu}");
                vm_error = Some(format!("VM entry failed: reason=0x{reason:x}, cpu={cpu}"));
                break;
            }
            exit => {
                vmm_stats.lock().expect("lock poisoned").record_unknown();
                eprintln!("Unexpected VM exit: {exit:?}");
                vm_error = Some(format!("unexpected VM exit: {exit:?}"));
                break;
            }
        }
    }

    if let Some(mut thread) = io_thread {
        thread.stop();
    }

    if log::log_enabled!(log::Level::Debug) {
        vmm_stats.lock().expect("lock poisoned").display();
    }

    if let Some(error) = vm_error {
        return Err(error.into());
    }

    // BrokenPipe short-circuit: the downstream consumer closed
    // before the guest finished. Skip the renderer's finish() (the
    // closing "]" would just fail again) and exit Ok so the
    // process status mirrors coreutils' behaviour for piped output.
    if broken_pipe {
        return Ok(());
    }

    // A corrupt qcow2 L2 entry is refused inside the map walk, which
    // then reports the generic I/O failure. Prefer the captured reason,
    // which is qemu's; as on any other failure, the extents before it
    // stay on stdout.
    if serial_decoder.l2_entry_refused() {
        return Err(serial_decoder.l2_entry_refusal_error("map").into());
    }

    // A VHD whose footer copy at offset 0 fails its checksum is refused
    // before the walk starts, so the result carries only
    // `ERROR_INVALID_SOURCE` -- "source format unrecognised", when the
    // format was recognised and then refused. Prefer what qemu says.
    if let Some(refusal) = vhd_footer_checksum_error(&serial_decoder, &input_display) {
        return Err(refusal.into());
    }

    let result = map_result.ok_or_else(|| "map: guest returned no MapResult".to_string())?;

    // Render: success path closes the streaming output via
    // renderer.finish(); error path writes a clear stderr message
    // and leaves any partial output in place.
    if let Some(msg) = map_error_message(result.error) {
        eprintln!("{}", msg);
        return Err(format!("map: guest reported error code {}", result.error).into());
    }
    // A window with no bytes in it -- a source with no bytes, or a
    // `--start-offset` at or past the end -- has no extent to
    // describe, and qemu-img still prints one zero-length entry for
    // it in JSON mode, at the offset the window starts. The guest's
    // own count has to agree the window was empty: a guest that
    // reported extents the host never rendered is a protocol fault,
    // and `[]` shows it where a seeded entry would hide it.
    if result.extents_emitted == 0 {
        renderer.emit_empty_window_extent(start_offset)?;
    }
    renderer.finish()?;
    // Drop the BufWriter so its destructor flushes to stdout.
    drop(renderer);
    drop(writer);

    Ok(())
}

/// The error `run_map` returns when [`MapRenderer::emit_extent`] fails
/// for any reason other than a closed stdout.
///
/// `main` prints an error with `Debug`, and an `io::Error`'s `Debug` is
/// `Custom { kind: InvalidData, error: "..." }`. Carrying the message as
/// a `String` error instead makes the `Error: "..."` line on stderr read
/// the same as every other error's, and as docs/map.md shows it.
fn map_extent_error(err: std::io::Error) -> Box<dyn std::error::Error> {
    err.to_string().into()
}

/// Translate a guest-side state code (the string sent in
/// `MapExtentMessage::state`) to the (present, zero, data,
/// emit_offset) tuple used by qemu-img map's JSON output.
///
/// "hole" → unallocated, reads as zero, no backing data.
/// "zero" → explicit zero record in metadata, no backing data.
/// "data" → present, contains data, emit `offset` in JSON.
/// "zero-at" / "hole-at" → as "zero" / "hole", but the metadata names
/// a host cluster, so emit `offset` as qemu-img does for qcow2
/// ZERO_ALLOC and UNALLOCATED_ALLOC (`block/qcow2.c:2171-2177` at
/// qemu v10.0.0).
///
/// Any other string is `None`. That includes the guest's own
/// `"unknown"`, which `send_map_extent` sends for a record state it
/// cannot name, so it marks a guest bug rather than a property of the
/// image. The caller refuses it: rendering it as anything would print
/// a plausible extent the guest never described (issue #816).
fn map_state_triple(state: &str) -> Option<(bool, bool, bool, bool)> {
    match state {
        "hole" => Some((false, true, false, false)),
        "zero" => Some((true, true, false, false)),
        "data" => Some((true, false, true, true)),
        "zero-at" => Some((true, true, false, true)),
        "hole-at" => Some((false, true, false, true)),
        _ => None,
    }
}

/// Resolve a `MapResult::error` code to a stderr-friendly message.
/// Returns `None` for `ERROR_OK` (the caller renders the success
/// path instead).
fn map_error_message(error: u32) -> Option<&'static str> {
    match error {
        MAP_RESULT_ERROR_OK => None,
        MAP_RESULT_ERROR_INVALID_SOURCE => Some("map: source format unrecognised"),
        MAP_RESULT_ERROR_INVALID_OPTION => Some("map: invalid config"),
        MAP_RESULT_ERROR_HAS_BACKING => Some(
            "map: source has a backing/parent reference; map reads an \
             image on its own rather than composing a parent into it",
        ),
        MAP_RESULT_ERROR_IO => Some("map: I/O failure walking the source"),
        // Deliberately says neither "unrecognised" nor "I/O": the
        // format was recognised and the headers parsed, which is the
        // only reason the walk got far enough to find the
        // contradiction, and nothing failed to read -- what was read
        // disagrees with itself. Either of the other two messages
        // would send the user hunting a problem that is not there.
        //
        // One code covers both grounds the walk refuses on, so the
        // message names both rather than asserting the one that
        // happens to be more common: a block at offset zero does not
        // overlap any declared region, and claiming it did would be a
        // false statement about the user's image.
        MAP_RESULT_ERROR_MALFORMED_BLOCK_TABLE => Some(
            "map: source block table names a block inside the image's own \
             structure (at file offset zero, or overlapping a region the \
             image declares); the format is recognised, the image is \
             malformed",
        ),
        _ => Some("map: unknown error"),
    }
}

/// Output format selector for [`MapRenderer`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum MapOutputFormat {
    Human,
    Json,
}

/// Streaming renderer for `instar map` output.
///
/// A streaming writer that emits one extent at a time as the guest
/// sends it, rather than buffering the map in a `Vec`. Host memory
/// stays O(1) regardless of how fragmented the source is.
/// Byte-for-byte output matches `qemu-img map` modulo the
/// documented divergences (see `docs/map.md`).
///
/// Lifecycle:
/// - [`MapRenderer::begin`] is called once before the first
///   `emit_extent` to write the format-specific header / opening
///   bracket.
/// - [`MapRenderer::emit_extent`] is called once per
///   `MapExtentMessage` arriving from the guest. Human mode emits
///   a row only for `data: true` extents; JSON mode emits every
///   extent.
/// - [`MapRenderer::finish`] is called once after the guest's
///   `MapResultMessage` arrives (and signals success) to write
///   the closing bracket.
///
/// The renderer's `extents_written` counter tracks rows actually
/// emitted (human mode skips holes / zero-allocated; the guest's
/// `MapResultMessage::extents_emitted` is a different number used
/// for the streaming-protocol audit).
struct MapRenderer<'a, W: std::io::Write> {
    writer: &'a mut W,
    output_format: MapOutputFormat,
    /// The argv string the user passed for the source. Used
    /// verbatim in the human-mode "File" column; qemu-img echoes
    /// whatever was on the command line (relative paths stay
    /// relative, etc.).
    filename: String,
    /// True until the first JSON object is emitted. Drives the
    /// `,\n` inter-object separator.
    first_extent_json: bool,
    /// Count of rows / objects this renderer has actually written
    /// (lower than the guest's `extents_emitted` in human mode
    /// because holes are skipped).
    extents_written: u64,
    /// The qemu-img output profile being emulated. Drives the
    /// JSON `compressed` field, which qemu-img added in 8.2.
    profile: version::OutputProfile,
}

impl<'a, W: std::io::Write> MapRenderer<'a, W> {
    fn new(
        writer: &'a mut W,
        output_format: &str,
        filename: String,
        profile: &version::OutputProfile,
    ) -> Self {
        let fmt = match output_format {
            "json" => MapOutputFormat::Json,
            _ => MapOutputFormat::Human,
        };
        Self {
            writer,
            output_format: fmt,
            filename,
            first_extent_json: true,
            extents_written: 0,
            profile: profile.clone(),
        }
    }

    /// Write the format-specific header / opening bracket. Called
    /// once before any `emit_extent`.
    fn begin(&mut self) -> std::io::Result<()> {
        match self.output_format {
            MapOutputFormat::Human => writeln!(
                self.writer,
                "Offset          Length          Mapped to       File"
            ),
            MapOutputFormat::Json => write!(self.writer, "["),
        }
    }

    /// Write one extent's representation. Human mode emits a row
    /// only when `data: true`; JSON mode emits every extent with
    /// the qemu-img-compatible field set.
    ///
    /// An extent in a state [`map_state_triple`] does not recognise is
    /// an `InvalidData` error, which the caller propagates as a map
    /// failure, and nothing is written for it.
    fn emit_extent(&mut self, ext: &guest_::MapExtentMessage) -> std::io::Result<()> {
        let Some((present, zero, data, has_offset)) = map_state_triple(&ext.state) else {
            // The state string came from the guest, so it is escaped
            // before it reaches the terminal.
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!(
                    "map: the guest reported an extent at offset {} in an unrecognised \
                     state '{}'; refusing to render it as data",
                    ext.start,
                    terminal_safe(&ext.state)
                ),
            ));
        };
        match self.output_format {
            MapOutputFormat::Human => {
                if !data {
                    // Holes and zero-allocated extents do not
                    // produce visible rows (matches qemu-img).
                    return Ok(());
                }
                let start_str = format_hex_or_zero(ext.start);
                let length_str = format_hex_or_zero(ext.length);
                let mapped_str = format_hex_or_zero(ext.file_offset);
                writeln!(
                    self.writer,
                    "{:<16}{:<16}{:<16}{}",
                    start_str, length_str, mapped_str, self.filename
                )?;
                self.extents_written += 1;
                Ok(())
            }
            MapOutputFormat::Json => {
                if !self.first_extent_json {
                    writeln!(self.writer, ",")?;
                }
                self.first_extent_json = false;
                // Two keys arrived after the original extent shape and
                // are omitted entirely — not emitted false — by the
                // versions that predate them: "present" in 6.1 (with
                // the dirty flag) and "compressed" in 8.2. Both are
                // built as complete fragments so the surrounding
                // separators and field order never move.
                let present_field = if self.profile.include_map_present {
                    format!(" \"present\": {},", present)
                } else {
                    String::new()
                };
                let compressed_field = if self.profile.include_map_compressed {
                    ", \"compressed\": false"
                } else {
                    ""
                };
                if has_offset {
                    write!(
                        self.writer,
                        "{{ \"start\": {}, \"length\": {}, \"depth\": 0,\
                         {} \"zero\": {}, \"data\": {}{}, \"offset\": {}}}",
                        ext.start,
                        ext.length,
                        present_field,
                        zero,
                        data,
                        compressed_field,
                        ext.file_offset
                    )?;
                } else {
                    write!(
                        self.writer,
                        "{{ \"start\": {}, \"length\": {}, \"depth\": 0,\
                         {} \"zero\": {}, \"data\": {}{}}}",
                        ext.start, ext.length, present_field, zero, data, compressed_field
                    )?;
                }
                self.extents_written += 1;
                Ok(())
            }
        }
    }

    /// Emit the one extent qemu-img reports for a window with no
    /// bytes in it, in JSON mode.
    ///
    /// `qemu-img map --output=json` seeds its walk with a zero-length
    /// entry at `--start-offset` and prints whatever entry it holds
    /// when the walk ends. When the window is empty -- a source with
    /// no bytes, or a start offset at or past the virtual size -- the
    /// walk never runs and that seed is what it prints:
    ///
    /// ```text
    /// [{ "start": 1048576, "length": 0, "depth": 0, "present": false,
    ///    "zero": false, "data": false, "compressed": false}]
    /// ```
    ///
    /// measured for `--start-offset 1M` on an empty raw file, `2M` on a
    /// 1 MiB qcow2, and at `"start": 0` with no offset given, on
    /// qemu-img 6.2.0, 7.2.22, 10.0.13 and 10.1.0 -- the oldest and
    /// newest of the distro matrix among them. Every version prints the
    /// seed, so it is not gated on the output profile; only its fields
    /// are, as every extent's are. The guest emits no extent for an empty window --
    /// there is no byte to describe -- and in JSON mode it emits one
    /// for every byte of a window that has any, hole or not, so "no
    /// extent written" is exactly "the window was empty". Deciding
    /// from the count rather than the source length is what makes the
    /// two empty-window cases one answer: the host cannot tell a
    /// past-the-end offset from the file size, because a sparse qcow2's
    /// virtual size is not its length.
    ///
    /// A no-op once any extent has been written, so it can never add a
    /// second object to a populated array. Human mode prints only the
    /// header, which qemu-img does too -- it prints a row only for
    /// data -- so there is nothing to add there.
    fn emit_empty_window_extent(&mut self, start: u64) -> std::io::Result<()> {
        if !matches!(self.output_format, MapOutputFormat::Json) || self.extents_written != 0 {
            return Ok(());
        }
        self.first_extent_json = false;
        let present_field = if self.profile.include_map_present {
            " \"present\": false,"
        } else {
            ""
        };
        let compressed_field = if self.profile.include_map_compressed {
            ", \"compressed\": false"
        } else {
            ""
        };
        write!(
            self.writer,
            "{{ \"start\": {}, \"length\": 0, \"depth\": 0,\
             {} \"zero\": false, \"data\": false{}}}",
            start, present_field, compressed_field
        )?;
        self.extents_written += 1;
        Ok(())
    }

    /// Write the format-specific closing bracket. Called once
    /// after the last `emit_extent` and only on the success path
    /// (on error, the caller writes a stderr message instead and
    /// leaves the partial output in place).
    ///
    /// JSON mode emits `]\n` (closing bracket followed by a
    /// trailing newline) to match qemu-img map exactly. Human mode
    /// is a no-op — the last data row's `writeln!` already
    /// produced its own trailing newline.
    fn finish(&mut self) -> std::io::Result<()> {
        match self.output_format {
            MapOutputFormat::Human => Ok(()),
            MapOutputFormat::Json => writeln!(self.writer, "]"),
        }
    }
}

/// Format a `u64` as the literal string `"0"` for zero values,
/// otherwise as lowercase `0x...` hex. Matches qemu-img map's
/// human-mode column formatting: the first row of a freshly-
/// allocated qcow2 emits `0` (not `0x0`) for the offset, and
/// subsequent rows use `0x...`.
fn format_hex_or_zero(n: u64) -> String {
    if n == 0 {
        "0".to_string()
    } else {
        format!("{:#x}", n)
    }
}

// ================================================================
// Snapshot subcommand.
//
// List mode (`instar snapshot -l`) plus the mutating modes
// (-c/-d/-a). Two CLI behaviours match qemu-img snapshot:
//   `-U` with a mutating mode is refused before any file access.
//   Bare `instar snapshot FILE` defaults to list.
// ================================================================

/// Entry point for the `snapshot` subcommand.
fn run_snapshot(args: SnapshotArgs, verbose: bool) -> Result<(), Box<dyn std::error::Error>> {
    if args.image_opts {
        return Err(
            "snapshot: --image-opts is not supported (instar accepts FILENAME directly; \
             see docs/snapshot.md)"
                .into(),
        );
    }

    if !(512..=MAX_SECTOR_SIZE).contains(&args.sector_size) || !args.sector_size.is_power_of_two() {
        return Err(format!(
            "sector size must be a power of 2, 512 to {} (got {})",
            MAX_SECTOR_SIZE, args.sector_size
        )
        .into());
    }

    // Format override (qemu-img -f). Snapshots only exist in qcow2;
    // anything else is refused with the qemu-equivalent message.
    if let Some(ref f) = args.format {
        if f != "qcow2" {
            return Err(format!(
                "snapshot: format driver '{}' does not support image snapshots \
                 (qcow2 only)",
                f
            )
            .into());
        }
    }

    // `-U` (--force-share) is only safe with read-only operations.
    // qemu refuses `-U` combined with any mutating mode with exit 1
    // ("force-share=on can only be used with read-only images");
    // instar matches that substance here, before any file access,
    // image untouched. `-U -l` (and the bare-filename
    // default, which resolves to list) is accepted — instar takes no
    // image locks, so the flag is a no-op for the read path.
    if args.force_share && (args.create.is_some() || args.delete.is_some() || args.apply.is_some())
    {
        return Err(
            "snapshot: --force-share (-U) can only be used with read-only \
             operations; -l is the only sharing-safe mode"
                .into(),
        );
    }

    // Determine output profile (from --qemu-version flag or by
    // detection). Only list mode's output is version-dependent, but
    // resolving here means an invalid version is refused in every mode
    // rather than being silently ignored by the mutating ones.
    let profile = resolve_output_profile(args.qemu_version.as_deref())?;

    // Mode selection. Bare `instar snapshot FILE` (no mode flag)
    // defaults to list, matching `qemu-img snapshot` which
    // documents `-l` as "the default".
    // The clap ArgGroup is `required = false` so this path is
    // reachable; an absent mode resolves to list here, dispatching
    // to the real list path (not a reimplementation).
    if let Some(name) = args.create.clone() {
        return run_snapshot_create(&args, &name, verbose);
    }
    if let Some(needle) = args.delete.clone() {
        return run_snapshot_delete(&args, &needle, verbose);
    }
    if let Some(needle) = args.apply.clone() {
        return run_snapshot_apply(&args, &needle, verbose);
    }
    // Explicit `-l` or bare filename (no mode flag): both resolve to list.
    run_snapshot_list(&args, &profile, verbose)
}

/// Drive `MODE_LIST` end-to-end: launch the guest, consume
/// `SnapshotEntryMessage` records as they stream in, capture the
/// terminating `SnapshotResultMessage`, and render to stdout via
/// [`SnapshotRenderer`]. Modelled on `run_map`.
fn run_snapshot_list(
    args: &SnapshotArgs,
    profile: &version::OutputProfile,
    verbose: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    // What the argument is -- a path or a URL -- decides how the device's
    // bytes are read, and it is settled before anything is opened, as
    // `run_info` does it. Only the listing mode arrives here with a URL: the
    // scope policy refuses one for every mutating mode before the dispatch,
    // and `run_snapshot_mutating_guest` is a function of its own.
    let input_source = fetch::classify_input(&args.filename)?;

    // --- Load guest binaries --------------------------------------------
    let core_path = get_binary_path("core.bin");
    let operation_path = get_binary_path("snapshot.bin");

    let core_code = load_guest_binary(
        core_path
            .to_str()
            .ok_or("core binary path is not valid UTF-8")?,
    )?;
    debug!(
        "Loaded core binary: {} bytes from {}",
        core_code.len(),
        core_path.display()
    );

    let operation_code = load_guest_binary(
        operation_path
            .to_str()
            .ok_or("operation binary path is not valid UTF-8")?,
    )?;
    debug!(
        "Loaded operation binary: {} bytes from {}",
        operation_code.len(),
        operation_path.display()
    );

    // Opened before `/dev/kvm` is, because a URL is served by a fetcher
    // started here: a child cannot inherit a descriptor its parent has not
    // opened yet, so none of the VM's descriptors can cross the `exec`. The
    // size is the one the protocol reports for every input a fetcher serves,
    // which for a local file is its own length.
    let input = fetch::open_info_input(&input_source, verbose, args.spool.directory())?;
    let input_size = input.device_size;

    // --- KVM / VM / guest memory setup ----------------------------------
    let kvm = Kvm::new()?;
    debug!("KVM API version: {}", kvm.get_api_version());

    let kvm_stats_checker = kvm_stats::KvmStatsChecker::new(&kvm);
    kvm_stats_checker.display_status();

    let vm = kvm.create_vm()?;
    debug!("Created VM");

    let guest_mem = create_guest_memory(GUEST_MEM_SIZE)?;
    debug!("Allocated {GUEST_MEM_SIZE} bytes of guest memory");

    let region = guest_mem
        .find_region(GuestAddress(0))
        .expect("guest memory has a region at address 0");
    let host_addr = region.as_ptr() as u64;

    let mem_region = kvm_userspace_memory_region {
        slot: 0,
        guest_phys_addr: 0,
        memory_size: GUEST_MEM_SIZE,
        userspace_addr: host_addr,
        flags: 0,
    };
    // SAFETY: mem_region.userspace_addr points to a valid
    // GuestMemoryMmap allocation that outlives the VM. The slot /
    // guest_phys_addr are unique per operation entry point.
    unsafe {
        vm.set_user_memory_region(mem_region)?;
    }
    debug!("Configured memory region");

    setup_gdt(&guest_mem)?;
    setup_page_tables(&guest_mem, GUEST_MEM_SIZE)?;
    guest_mem.write_slice(&core_code, GuestAddress(GUEST_CODE_BASE))?;
    guest_mem.write_slice(&operation_code, GuestAddress(OPERATION_LOAD_ADDR))?;

    // --- Write SnapshotConfig (per-field at known offsets) --------------
    // Layout must match shared::SnapshotConfig exactly (312 bytes total):
    //   0:   magic        u32
    //   4:   mode         u32
    //   8:   flags        u32
    //   12:  sector_size  u32
    //   16:  arg_len      u32
    //   20:  _pad         u32
    //   24..280:  arg       [u8; 256]
    //   280: date_sec     u32   (MODE_CREATE only; zero for list)
    //   284: date_nsec    u32   (MODE_CREATE only; zero for list)
    //   288..312: _reserved [u8; 24]
    // For MODE_LIST, arg_len = 0 and arg / date_* are left
    // page-zeroed (guest memory is zero-initialised).
    let mut snapshot_flags: u32 = 0;
    if verbose {
        snapshot_flags |= SNAPSHOT_CONFIG_FLAG_VERBOSE;
    }
    if args.quiet {
        snapshot_flags |= SNAPSHOT_CONFIG_FLAG_QUIET;
    }
    if args.force_share {
        snapshot_flags |= SNAPSHOT_CONFIG_FLAG_FORCE_SHARE;
    }
    guest_mem.write_obj(SNAPSHOT_CONFIG_MAGIC, GuestAddress(OPERATION_CONFIG_ADDR))?;
    guest_mem.write_obj(
        SNAPSHOT_CONFIG_MODE_LIST,
        GuestAddress(OPERATION_CONFIG_ADDR + 4),
    )?;
    guest_mem.write_obj(snapshot_flags, GuestAddress(OPERATION_CONFIG_ADDR + 8))?;
    guest_mem.write_obj(args.sector_size, GuestAddress(OPERATION_CONFIG_ADDR + 12))?;
    guest_mem.write_obj(0u32, GuestAddress(OPERATION_CONFIG_ADDR + 16))?;
    guest_mem.write_obj(0u32, GuestAddress(OPERATION_CONFIG_ADDR + 20))?;
    debug!(
        "Wrote snapshot config at 0x{:x} (mode=LIST, sector_size={}, flags=0x{:x})",
        OPERATION_CONFIG_ADDR, args.sector_size, snapshot_flags
    );

    // --- Set up source device 0 (read-only) -----------------------------
    let mut device_set = DeviceSet::new(&guest_mem);
    let mut io_events: Vec<IoEvent> = Vec::new();

    // Moved by value into the device, as `run_info` does: a remote store
    // owns the fetcher, so the child is waited for when the device is
    // dropped, whichever way this function returns.
    let input_mmio = device_set.device_mmio_base(0);
    let input_vq = device_vq_base(0);
    let input_device = VirtioBlockDevice::new(
        input.backing,
        input_size,
        args.sector_size as u64,
        true, // read-only
        input_mmio,
        input_vq,
    );
    debug!(
        "Created source virtio-block device at MMIO 0x{input_mmio:x}, \
         VQ 0x{input_vq:x} ({} bytes)",
        input_size
    );
    let input_device = Arc::new(Mutex::new(input_device));
    device_set.add_device(Arc::clone(&input_device), true);
    io_events.push(IoEvent::new(input_mmio)?);

    let guest_mem = Arc::new(guest_mem);
    let vmm_stats = Arc::new(Mutex::new(VmmStats::new()));

    let mut io_thread: Option<io_thread::IoThread> = None;
    let mut registered_count = 0usize;
    let mut registration_failed = false;
    for evt in io_events.iter_mut() {
        if let Err(e) = evt.register(&vm) {
            debug!("ioeventfd: failed to register ({e:?}), falling back to VM exits");
            registration_failed = true;
            break;
        }
        registered_count += 1;
    }
    if registration_failed {
        for evt in io_events.iter_mut().take(registered_count) {
            if let Err(e) = evt.unregister(&vm) {
                warn!("ioeventfd: failed to unregister during rollback: {e:?}");
            }
        }
    }
    let all_registered = !registration_failed;

    if all_registered && !io_events.is_empty() {
        debug!(
            "ioeventfd: enabled for {} device(s) (with I/O thread)",
            io_events.len()
        );
        let io_devices = device_set.create_io_devices(io_events);
        io_thread = Some(io_thread::IoThread::new(
            io_devices,
            Arc::clone(&guest_mem),
            Arc::clone(&vmm_stats),
        ));
    }

    // --- vCPU setup ------------------------------------------------------
    let mut vcpu = vm.create_vcpu(0)?;
    setup_cpuid(&kvm, &vcpu)?;
    let mut sregs = vcpu.get_sregs()?;
    setup_sregs(&mut sregs);
    vcpu.set_sregs(&sregs)?;
    let mut regs = vcpu.get_regs()?;
    setup_regs(&mut regs);
    vcpu.set_regs(&regs)?;

    // --- Serial decoders / transmitter / debug buffer -------------------
    let mut serial_decoder = SerialDecoder::new();
    let mut serial_transmitter = SerialTransmitter::new();
    let mut debug_buffer = DebugBuffer::new();

    let config = vmm_config_input_only(args.sector_size);
    serial_transmitter.queue_config(&config);
    debug!(
        "Queued configuration message ({} bytes) for guest",
        serial_transmitter.buffer.len()
    );

    // --- Streaming renderer ---------------------------------------------
    let stdout = std::io::stdout();
    let mut writer = std::io::BufWriter::new(stdout.lock());
    // The renderer holds a &mut to writer and must be scoped so
    // the borrow ends before we drop writer for the final flush.
    let mut renderer = SnapshotRenderer::new(&mut writer, &args.output, profile);
    renderer.begin()?;

    let mut snapshot_result: Option<guest_::SnapshotResultMessage> = None;
    let mut vm_error: Option<String> = None;
    let mut broken_pipe = false;

    loop {
        match run_guest(&mut vcpu, &io_thread)? {
            VcpuExit::Hlt => {
                vmm_stats.lock().expect("lock poisoned").record_hlt();
                debug!("Snapshot operation completed");
                break;
            }
            VcpuExit::IoOut(port, data) => {
                vmm_stats.lock().expect("lock poisoned").record_io_out();
                if port == SERIAL_PORT {
                    for &byte in data {
                        if let Some(msg) = serial_decoder.add_byte(byte) {
                            match &msg.payload {
                                Some(guest_::GuestMessage_::Payload::SnapshotEntry(e)) => {
                                    if !broken_pipe {
                                        match renderer.emit_snapshot(e) {
                                            Ok(()) => {}
                                            Err(err)
                                                if err.kind() == std::io::ErrorKind::BrokenPipe =>
                                            {
                                                broken_pipe = true;
                                            }
                                            Err(err) => return Err(err.into()),
                                        }
                                    }
                                }
                                Some(guest_::GuestMessage_::Payload::SnapshotResult(r)) => {
                                    snapshot_result = Some(r.clone());
                                }
                                _ => {
                                    if verbose {
                                        debug!("{}", format_message(&msg));
                                    }
                                }
                            }
                        }
                    }
                } else if port == DEBUG_PORT {
                    for &byte in data {
                        if let Some(line) = debug_buffer.add_byte(byte) {
                            debug!("[GUEST] {line}");
                        }
                    }
                } else {
                    debug!("IO OUT: port=0x{port:x}, data={data:?}");
                }
            }
            VcpuExit::IoIn(port, data) => {
                vmm_stats.lock().expect("lock poisoned").record_io_in();
                if port == SERIAL_PORT {
                    for byte in data.iter_mut() {
                        *byte = serial_transmitter.next_byte().unwrap_or(0);
                    }
                } else if port == SERIAL_PORT + 5 {
                    let mut lsr = 0x60u8;
                    if serial_transmitter.has_data() {
                        lsr |= 0x01;
                    }
                    data[0] = lsr;
                } else {
                    for byte in data {
                        *byte = 0;
                    }
                }
            }
            VcpuExit::MmioRead(addr, data) => {
                vmm_stats.lock().expect("lock poisoned").record_mmio_read();
                let value = device_set.mmio_read(addr);
                write_mmio_data(data, value);
            }
            VcpuExit::MmioWrite(addr, data) => {
                vmm_stats.lock().expect("lock poisoned").record_mmio_write();
                let value = read_mmio_data(data);
                if let Some((device_index, should_process)) = device_set.mmio_write(addr, value) {
                    if io_thread.is_none() && should_process {
                        device_set.process_queue_for_device(
                            device_index,
                            &guest_mem,
                            &vmm_stats,
                        )?;
                    }
                }
            }
            VcpuExit::Shutdown => {
                vmm_stats.lock().expect("lock poisoned").record_shutdown();
                eprintln!("\n--- VM Shutdown (triple fault?) ---");
                vm_error = Some("VM shutdown (triple fault)".to_string());
                break;
            }
            VcpuExit::FailEntry(reason, cpu) => {
                vmm_stats.lock().expect("lock poisoned").record_fail_entry();
                eprintln!("VM Entry Failed! reason=0x{reason:x}, cpu={cpu}");
                vm_error = Some(format!("VM entry failed: reason=0x{reason:x}, cpu={cpu}"));
                break;
            }
            exit => {
                vmm_stats.lock().expect("lock poisoned").record_unknown();
                eprintln!("Unexpected VM exit: {exit:?}");
                vm_error = Some(format!("unexpected VM exit: {exit:?}"));
                break;
            }
        }
    }

    if let Some(mut thread) = io_thread {
        thread.stop();
    }

    if log::log_enabled!(log::Level::Debug) {
        vmm_stats.lock().expect("lock poisoned").display();
    }

    if let Some(error) = vm_error {
        return Err(error.into());
    }

    if broken_pipe {
        return Ok(());
    }

    let result =
        snapshot_result.ok_or_else(|| "snapshot: guest returned no SnapshotResult".to_string())?;

    if let Some(msg) = snapshot_error_message(SNAPSHOT_CONFIG_MODE_LIST, result.error) {
        eprintln!("{}", msg);
        return Err(format!("snapshot: guest reported error code {}", result.error).into());
    }
    renderer.finish()?;
    // Drop the BufWriter so its destructor flushes to stdout. The
    // renderer borrows the writer mutably and goes out of scope
    // naturally before this line (clippy refuses an explicit
    // drop() on it since SnapshotRenderer is not Drop).
    drop(writer);

    Ok(())
}

/// Drive `MODE_CREATE` end-to-end: validate the snapshot name,
/// compute the host wall-clock date fields, and delegate the
/// guest launch to [`run_snapshot_mutating_guest`].
///
/// Success is silent (matching `qemu-img snapshot -c`), so `-q`
/// has no visible effect.
fn run_snapshot_create(
    args: &SnapshotArgs,
    name: &str,
    verbose: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    // --- Validate the snapshot name -------------------------------------
    // qemu-img silently truncates names to 255 bytes; instar refuses
    // loudly instead (divergence noted in docs/snapshot.md). An empty
    // name is also refused, even though qemu-img accepts one (also a
    // documented divergence).
    let name_bytes = name.as_bytes();
    if name_bytes.is_empty() {
        return Err("snapshot: -c requires a non-empty snapshot name".into());
    }
    if name_bytes.len() > 255 {
        return Err(format!(
            "snapshot: snapshot name is {} bytes; the qcow2 on-disk limit is 255 \
             (qemu-img truncates silently; instar refuses; see docs/snapshot.md)",
            name_bytes.len()
        )
        .into());
    }

    // --- Host wall-clock for the snapshot's date fields -----------------
    // Truncate nanoseconds to microsecond precision (usec * 1000) to
    // match qemu-img's `tv_usec * 1000` byte-for-byte.
    let (date_sec, date_nsec) =
        match std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH) {
            Ok(dur) => {
                let secs = dur.as_secs() as u32;
                let usec = dur.subsec_micros();
                (secs, usec.saturating_mul(1000))
            }
            Err(_) => (0u32, 0u32),
        };

    run_snapshot_mutating_guest(
        args,
        SNAPSHOT_CONFIG_MODE_CREATE,
        name_bytes,
        date_sec,
        date_nsec,
        verbose,
    )
}

/// Drive `MODE_DELETE` end-to-end via
/// [`run_snapshot_mutating_guest`].
///
/// The argument is passed through verbatim — no emptiness or
/// length validation. qemu 10's delete matches snapshots by NAME
/// only (first match in table order; `bdrv_snapshot_find` has no
/// ID path), and qemu happily matches an empty name if a
/// qemu-created image carries one, so instar must too (instar
/// refuses *creating* empty names but still deletes them — see
/// docs/snapshot.md). The date fields are zero: delete writes no
/// timestamps, which is what makes post-delete images
/// byte-comparable against qemu's. An argument longer than the
/// 256-byte wire buffer cannot name any matchable snapshot
/// (qemu-img truncates names to 255 bytes at creation), so it is
/// resolved as not-found without launching the guest.
fn run_snapshot_delete(
    args: &SnapshotArgs,
    needle: &str,
    verbose: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let needle_bytes = needle.as_bytes();
    if needle_bytes.len() > 256 {
        // Matches the guest's ERROR_NOT_FOUND surface (message +
        // non-zero exit), with the image untouched.
        if let Some(msg) =
            snapshot_error_message(SNAPSHOT_CONFIG_MODE_DELETE, SNAPSHOT_RESULT_ERROR_NOT_FOUND)
        {
            eprintln!("{}", msg);
        }
        return Err(format!(
            "snapshot: guest reported error code {}",
            SNAPSHOT_RESULT_ERROR_NOT_FOUND
        )
        .into());
    }
    run_snapshot_mutating_guest(
        args,
        SNAPSHOT_CONFIG_MODE_DELETE,
        needle_bytes,
        0,
        0,
        verbose,
    )
}

/// Drive `MODE_APPLY` end-to-end via
/// [`run_snapshot_mutating_guest`].
///
/// The argument is passed through verbatim. qemu's apply resolves
/// it via `find_snapshot_by_id_or_name`: a full pass comparing
/// IDs, then — only if no ID matched — a full pass comparing
/// names (the opposite asymmetry from delete's name-only matcher;
/// see docs/snapshot.md). The date fields are zero: apply writes no
/// timestamps, no snapshot-table bytes, and no header bytes,
/// which is what makes post-apply images byte-comparable against
/// qemu's. An argument longer than the 256-byte wire buffer
/// cannot name any matchable snapshot, so it is resolved as
/// not-found without launching the guest. Success is silent
/// (matching `qemu-img snapshot -a`).
fn run_snapshot_apply(
    args: &SnapshotArgs,
    needle: &str,
    verbose: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let needle_bytes = needle.as_bytes();
    if needle_bytes.len() > 256 {
        if let Some(msg) =
            snapshot_error_message(SNAPSHOT_CONFIG_MODE_APPLY, SNAPSHOT_RESULT_ERROR_NOT_FOUND)
        {
            eprintln!("{}", msg);
        }
        return Err(format!(
            "snapshot: guest reported error code {}",
            SNAPSHOT_RESULT_ERROR_NOT_FOUND
        )
        .into());
    }
    run_snapshot_mutating_guest(
        args,
        SNAPSHOT_CONFIG_MODE_APPLY,
        needle_bytes,
        0,
        0,
        verbose,
    )
}

/// The shared mutating-mode guest launch: open the image RW with a
/// capacity hint (so the guest can allocate clusters past EOF and
/// grow the file), write a `SnapshotConfig` with the given mode /
/// argument bytes / date fields, launch the guest, and capture the
/// terminating `SnapshotResultMessage`. Success is silent for
/// every mutating mode (matching qemu-img).
///
/// Shared by `-c`, `-d` and `-a` so they don't each copy the
/// launch body; modelled on `run_snapshot_list` with the RW-open
/// / config / quiet-success deltas. The VM-setup boilerplate is
/// still duplicated with `run_snapshot_list`: list's streaming
/// `SnapshotRenderer` borrows a `BufWriter` mutably throughout
/// the vCPU loop while the mutating modes are silent, and a
/// shared helper ran into the borrow checker.
fn run_snapshot_mutating_guest(
    args: &SnapshotArgs,
    mode: u32,
    arg_bytes: &[u8],
    date_sec: u32,
    date_nsec: u32,
    verbose: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let input_path = Path::new(&args.filename);
    let input_meta = std::fs::metadata(input_path)?;
    let input_size = input_meta.len();

    // --- Load guest binaries --------------------------------------------
    let core_path = get_binary_path("core.bin");
    let operation_path = get_binary_path("snapshot.bin");
    let core_code = load_guest_binary(
        core_path
            .to_str()
            .ok_or("core binary path is not valid UTF-8")?,
    )?;
    let operation_code = load_guest_binary(
        operation_path
            .to_str()
            .ok_or("operation binary path is not valid UTF-8")?,
    )?;

    // --- KVM / VM / guest memory setup ----------------------------------
    let kvm = Kvm::new()?;
    let vm = kvm.create_vm()?;
    let guest_mem = create_guest_memory(GUEST_MEM_SIZE)?;
    let region = guest_mem
        .find_region(GuestAddress(0))
        .expect("guest memory has a region at address 0");
    let host_addr = region.as_ptr() as u64;
    let mem_region = kvm_userspace_memory_region {
        slot: 0,
        guest_phys_addr: 0,
        memory_size: GUEST_MEM_SIZE,
        userspace_addr: host_addr,
        flags: 0,
    };
    // SAFETY: mem_region.userspace_addr points to a valid
    // GuestMemoryMmap allocation that outlives the VM.
    unsafe {
        vm.set_user_memory_region(mem_region)?;
    }
    setup_gdt(&guest_mem)?;
    setup_page_tables(&guest_mem, GUEST_MEM_SIZE)?;
    guest_mem.write_slice(&core_code, GuestAddress(GUEST_CODE_BASE))?;
    guest_mem.write_slice(&operation_code, GuestAddress(OPERATION_LOAD_ADDR))?;

    // --- Write SnapshotConfig (per-field at known offsets) --------------
    // Layout matches shared::SnapshotConfig (312 bytes; see the list
    // path for the full offset map). Mutating modes populate
    // arg_len / arg; create also populates date_sec (offset 280) /
    // date_nsec (offset 284) — delete passes them as zero (it
    // writes no timestamps).
    let mut snapshot_flags: u32 = 0;
    if verbose {
        snapshot_flags |= SNAPSHOT_CONFIG_FLAG_VERBOSE;
    }
    if args.quiet {
        snapshot_flags |= SNAPSHOT_CONFIG_FLAG_QUIET;
    }
    if args.force_share {
        snapshot_flags |= SNAPSHOT_CONFIG_FLAG_FORCE_SHARE;
    }
    guest_mem.write_obj(SNAPSHOT_CONFIG_MAGIC, GuestAddress(OPERATION_CONFIG_ADDR))?;
    guest_mem.write_obj(mode, GuestAddress(OPERATION_CONFIG_ADDR + 4))?;
    guest_mem.write_obj(snapshot_flags, GuestAddress(OPERATION_CONFIG_ADDR + 8))?;
    guest_mem.write_obj(args.sector_size, GuestAddress(OPERATION_CONFIG_ADDR + 12))?;
    guest_mem.write_obj(
        arg_bytes.len() as u32,
        GuestAddress(OPERATION_CONFIG_ADDR + 16),
    )?;
    guest_mem.write_obj(0u32, GuestAddress(OPERATION_CONFIG_ADDR + 20))?;
    // arg bytes at offset 24.
    guest_mem.write_slice(arg_bytes, GuestAddress(OPERATION_CONFIG_ADDR + 24))?;
    // date_sec at 280, date_nsec at 284.
    guest_mem.write_obj(date_sec, GuestAddress(OPERATION_CONFIG_ADDR + 280))?;
    guest_mem.write_obj(date_nsec, GuestAddress(OPERATION_CONFIG_ADDR + 284))?;
    debug!(
        "Wrote snapshot config at 0x{:x} (mode={}, arg_len={}, sector_size={}, \
         date_sec={}, date_nsec={})",
        OPERATION_CONFIG_ADDR,
        mode,
        arg_bytes.len(),
        args.sector_size,
        date_sec,
        date_nsec
    );

    // --- Set up source device 0 (read-write, growable) ------------------
    // Generous capacity hint (file_size * 2, min 1 GiB) so the guest
    // can write past EOF to grow the file — same pattern as rebase /
    // commit (see src/vmm/src/main.rs rebase open path).
    let capacity_hint = input_size.saturating_mul(2).max(1 << 30);
    let mut device_set = DeviceSet::new(&guest_mem);
    let mut io_events: Vec<IoEvent> = Vec::new();

    let input_backing = BackingStore::open_rw_existing(input_path, Some(capacity_hint))?;
    let input_mmio = device_set.device_mmio_base(0);
    let input_vq = device_vq_base(0);
    // Expose the capacity hint (not the current file size) as the
    // device capacity so the guest can write past EOF to grow the
    // file, exactly as the rebase / commit output device does.
    let input_device = VirtioBlockDevice::new(
        input_backing,
        capacity_hint,
        args.sector_size as u64,
        false, // read-write
        input_mmio,
        input_vq,
    );
    let input_device = Arc::new(Mutex::new(input_device));
    device_set.add_device(Arc::clone(&input_device), true);
    io_events.push(IoEvent::new(input_mmio)?);

    let guest_mem = Arc::new(guest_mem);
    let vmm_stats = Arc::new(Mutex::new(VmmStats::new()));

    let mut io_thread: Option<io_thread::IoThread> = None;
    let mut registered_count = 0usize;
    let mut registration_failed = false;
    for evt in io_events.iter_mut() {
        if let Err(e) = evt.register(&vm) {
            debug!("ioeventfd: failed to register ({e:?}), falling back to VM exits");
            registration_failed = true;
            break;
        }
        registered_count += 1;
    }
    if registration_failed {
        for evt in io_events.iter_mut().take(registered_count) {
            if let Err(e) = evt.unregister(&vm) {
                warn!("ioeventfd: failed to unregister during rollback: {e:?}");
            }
        }
    }
    let all_registered = !registration_failed;
    if all_registered && !io_events.is_empty() {
        let io_devices = device_set.create_io_devices(io_events);
        io_thread = Some(io_thread::IoThread::new(
            io_devices,
            Arc::clone(&guest_mem),
            Arc::clone(&vmm_stats),
        ));
    }

    // --- vCPU setup ------------------------------------------------------
    let mut vcpu = vm.create_vcpu(0)?;
    setup_cpuid(&kvm, &vcpu)?;
    let mut sregs = vcpu.get_sregs()?;
    setup_sregs(&mut sregs);
    vcpu.set_sregs(&sregs)?;
    let mut regs = vcpu.get_regs()?;
    setup_regs(&mut regs);
    vcpu.set_regs(&regs)?;

    // --- Serial decoders / transmitter / debug buffer -------------------
    let mut serial_decoder = SerialDecoder::new();
    let mut serial_transmitter = SerialTransmitter::new();
    let mut debug_buffer = DebugBuffer::new();
    let config = vmm_config_input_only(args.sector_size);
    serial_transmitter.queue_config(&config);

    let mut snapshot_result: Option<guest_::SnapshotResultMessage> = None;
    let mut vm_error: Option<String> = None;

    loop {
        match run_guest(&mut vcpu, &io_thread)? {
            VcpuExit::Hlt => {
                vmm_stats.lock().expect("lock poisoned").record_hlt();
                break;
            }
            VcpuExit::IoOut(port, data) => {
                vmm_stats.lock().expect("lock poisoned").record_io_out();
                if port == SERIAL_PORT {
                    for &byte in data {
                        if let Some(msg) = serial_decoder.add_byte(byte) {
                            match &msg.payload {
                                Some(guest_::GuestMessage_::Payload::SnapshotResult(r)) => {
                                    snapshot_result = Some(r.clone());
                                }
                                _ => {
                                    if verbose {
                                        debug!("{}", format_message(&msg));
                                    }
                                }
                            }
                        }
                    }
                } else if port == DEBUG_PORT {
                    for &byte in data {
                        if let Some(line) = debug_buffer.add_byte(byte) {
                            debug!("[GUEST] {line}");
                        }
                    }
                } else {
                    debug!("IO OUT: port=0x{port:x}, data={data:?}");
                }
            }
            VcpuExit::IoIn(port, data) => {
                vmm_stats.lock().expect("lock poisoned").record_io_in();
                if port == SERIAL_PORT {
                    for byte in data.iter_mut() {
                        *byte = serial_transmitter.next_byte().unwrap_or(0);
                    }
                } else if port == SERIAL_PORT + 5 {
                    let mut lsr = 0x60u8;
                    if serial_transmitter.has_data() {
                        lsr |= 0x01;
                    }
                    data[0] = lsr;
                } else {
                    for byte in data {
                        *byte = 0;
                    }
                }
            }
            VcpuExit::MmioRead(addr, data) => {
                vmm_stats.lock().expect("lock poisoned").record_mmio_read();
                let value = device_set.mmio_read(addr);
                write_mmio_data(data, value);
            }
            VcpuExit::MmioWrite(addr, data) => {
                vmm_stats.lock().expect("lock poisoned").record_mmio_write();
                let value = read_mmio_data(data);
                if let Some((device_index, should_process)) = device_set.mmio_write(addr, value) {
                    if io_thread.is_none() && should_process {
                        device_set.process_queue_for_device(
                            device_index,
                            &guest_mem,
                            &vmm_stats,
                        )?;
                    }
                }
            }
            VcpuExit::Shutdown => {
                vmm_stats.lock().expect("lock poisoned").record_shutdown();
                vm_error = Some("VM shutdown (triple fault)".to_string());
                break;
            }
            VcpuExit::FailEntry(reason, cpu) => {
                vmm_stats.lock().expect("lock poisoned").record_fail_entry();
                vm_error = Some(format!("VM entry failed: reason=0x{reason:x}, cpu={cpu}"));
                break;
            }
            exit => {
                vmm_stats.lock().expect("lock poisoned").record_unknown();
                vm_error = Some(format!("unexpected VM exit: {exit:?}"));
                break;
            }
        }
    }

    if let Some(mut thread) = io_thread {
        thread.stop();
    }
    if log::log_enabled!(log::Level::Debug) {
        vmm_stats.lock().expect("lock poisoned").display();
    }
    if let Some(error) = vm_error {
        return Err(error.into());
    }

    let result =
        snapshot_result.ok_or_else(|| "snapshot: guest returned no SnapshotResult".to_string())?;
    if let Some(msg) = snapshot_error_message(mode, result.error) {
        eprintln!("{}", msg);
        return Err(format!("snapshot: guest reported error code {}", result.error).into());
    }

    // Success is silent for every mutating mode, matching qemu-img
    // (so `-q` has no visible effect). For create, the assigned ID
    // is available in `result.assigned_id` for callers that want
    // it; we do not print it (qemu-img prints nothing).
    Ok(())
}

/// Resolve a `SnapshotResult::error` code to a stderr-friendly
/// message. Returns `None` for `ERROR_OK` (success path closes
/// the renderer instead).
///
/// `mode` (a `SNAPSHOT_CONFIG_MODE_*` value) selects per-mode
/// wording where the modes genuinely differ:
/// `ERROR_NOT_FOUND` — delete matches by name only, apply by ID
/// then name — and `ERROR_L1_SIZE_MISMATCH` — apply's
/// disk-size / L1-geometry refusal where qemu-img would truncate.
fn snapshot_error_message(mode: u32, error: u32) -> Option<&'static str> {
    match error {
        SNAPSHOT_RESULT_ERROR_OK => None,
        SNAPSHOT_RESULT_ERROR_UNSUPPORTED_FORMAT => {
            Some("snapshot: source is not qcow2 (qemu-img refuses non-qcow2 sources too)")
        }
        SNAPSHOT_RESULT_ERROR_UNSUPPORTED_FEATURE => Some(
            "snapshot: this qcow2 image uses a feature instar cannot snapshot \
             (compressed clusters, encryption, an external data file, dirty \
             bitmaps, a dirty/corrupt header, or a refcount width other than \
             16 bits). List mode works regardless; the mutating modes refuse. \
             See docs/snapshot.md.",
        ),
        SNAPSHOT_RESULT_ERROR_NOT_FOUND => {
            if mode == SNAPSHOT_CONFIG_MODE_APPLY {
                Some(
                    "snapshot: no snapshot with that ID or name (qemu-img 10 \
                     matches -a arguments by ID first, then by name; see \
                     docs/snapshot.md)",
                )
            } else {
                Some(
                    "snapshot: no snapshot with that name (qemu-img 10 matches -d \
                     arguments by name only, not ID; see docs/snapshot.md)",
                )
            }
        }
        SNAPSHOT_RESULT_ERROR_DUPLICATE_NAME => {
            Some("snapshot: a snapshot with that name already exists")
        }
        SNAPSHOT_RESULT_ERROR_REFCOUNT_OVERFLOW => Some(
            "snapshot: a cluster's refcount would exceed the 16-bit refcount cap \
             (65535); the image is too heavily shared to snapshot",
        ),
        SNAPSHOT_RESULT_ERROR_ALLOCATION_FAILED => Some(
            "snapshot: no free clusters available — the refcount table is full and \
             instar v1 does not grow it",
        ),
        SNAPSHOT_RESULT_ERROR_SNAPSHOT_TABLE_FULL => Some(
            "snapshot: the image already has 16 snapshots, the instar v1 cap \
             (qemu allows up to 65536); delete one first. See docs/snapshot.md.",
        ),
        SNAPSHOT_RESULT_ERROR_IO => Some("snapshot: I/O failure reading the source"),
        SNAPSHOT_RESULT_ERROR_L1_SIZE_MISMATCH => {
            if mode == SNAPSHOT_CONFIG_MODE_APPLY {
                Some(
                    "snapshot: the snapshot's disk size or L1 geometry differs \
                     from the image's current state — the image was resized \
                     after the snapshot was taken. qemu-img truncates the image \
                     on apply; instar refuses. Resize the image back to the \
                     snapshot's size first. See docs/snapshot.md.",
                )
            } else {
                Some("snapshot: target L1 size exceeds the active L1 allocation cap")
            }
        }
        SNAPSHOT_RESULT_ERROR_INVALID_UTF8 => Some("snapshot: argument is not valid UTF-8"),
        SNAPSHOT_RESULT_ERROR_INVALID_CONFIG => {
            Some("snapshot: invalid config (host-side bug; please report)")
        }
        SNAPSHOT_RESULT_ERROR_PARSE_FAILED => {
            Some("snapshot: qcow2 header / snapshot-table parse failed")
        }
        _ => Some("snapshot: unknown error"),
    }
}

/// Output format selector for [`SnapshotRenderer`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SnapshotOutputFormat {
    Human,
    Json,
}

/// Streaming renderer for `instar snapshot -l` output.
///
/// Human mode is byte-exact against `qemu-img snapshot -l` as
/// produced by qemu-img 10.0.8 (the v10 `dump_one_snapshot`
/// layout: column titles `VM_SIZE` / `VM_CLOCK` with underscores;
/// widths 7/16/8/19/15/10; uniform single-space separators;
/// 4-digit hours in the clock; `"--"` literal for absent
/// `icount`). The `Snapshot list:` prefix and the header row are
/// emitted lazily on the first `emit_snapshot` so an empty list
/// produces no output (also matching qemu-img).
///
/// JSON mode is an instar extension; field names mirror qemu's
/// QMP `SnapshotInfo` (kebab-case `vm-state-size`, `vm-clock`).
struct SnapshotRenderer<'a, W: std::io::Write> {
    writer: &'a mut W,
    output_format: SnapshotOutputFormat,
    /// True until the first entry is emitted in human mode. Drives
    /// lazy header emission.
    first_entry_emitted: bool,
    /// True until the first JSON object is emitted. Drives the
    /// `,\n` inter-object separator.
    first_entry_json: bool,
    /// The qemu-img output profile being emulated. Drives the
    /// human-mode column layout, which qemu-img changed in 9.0.
    profile: version::OutputProfile,
}

impl<'a, W: std::io::Write> SnapshotRenderer<'a, W> {
    fn new(writer: &'a mut W, output_format: &str, profile: &version::OutputProfile) -> Self {
        let fmt = match output_format {
            "json" => SnapshotOutputFormat::Json,
            _ => SnapshotOutputFormat::Human,
        };
        Self {
            writer,
            output_format: fmt,
            first_entry_emitted: false,
            first_entry_json: true,
            profile: profile.clone(),
        }
    }

    /// Write the format-specific opening (JSON only). Human mode
    /// holds the `Snapshot list:` prefix until the first emit so
    /// an empty list produces no output, matching qemu-img.
    fn begin(&mut self) -> std::io::Result<()> {
        match self.output_format {
            SnapshotOutputFormat::Human => Ok(()),
            SnapshotOutputFormat::Json => write!(self.writer, "["),
        }
    }

    /// Write one snapshot record. Human mode lazily writes the
    /// `Snapshot list:` prefix and the header row on the first
    /// call. JSON mode writes one comma-separated object per
    /// snapshot.
    fn emit_snapshot(&mut self, entry: &guest_::SnapshotEntryMessage) -> std::io::Result<()> {
        match self.output_format {
            SnapshotOutputFormat::Human => {
                let modern = self.profile.snapshot_underscored_columns;

                if !self.first_entry_emitted {
                    writeln!(self.writer, "Snapshot list:")?;
                    if modern {
                        writeln!(
                            self.writer,
                            "{:<7} {:<16} {:>8} {:>19} {:>15} {:>10}",
                            "ID", "TAG", "VM_SIZE", "DATE", "VM_CLOCK", "ICOUNT"
                        )?;
                    } else {
                        // Pre-9.0 qemu concatenates the fields with no
                        // separators at different widths, so this is a
                        // whole second layout rather than a title swap.
                        //
                        // The widths were derived by growing a tag past
                        // the field boundary against real qemu 8.2.2,
                        // not read off a sample row: 16/9 and 18/7
                        // render identically for every tag short enough
                        // to fit, and only diverge once the TAG column
                        // overflows and its padding disappears.
                        writeln!(
                            self.writer,
                            "{:<10}{:<16}{:>9}{:>20}{:>13}{:>11}",
                            "ID", "TAG", "VM SIZE", "DATE", "VM CLOCK", "ICOUNT"
                        )?;
                    }
                    self.first_entry_emitted = true;
                }

                let date_sec: u64 = ((entry.date_sec_hi as u64) << 32) | (entry.date_sec_lo as u64);
                let date_str = format_qemu_snapshot_date_local(date_sec);
                let vm_size_str = format_size_human(entry.vm_state_size, true);
                let clock_str = if modern {
                    format_qemu_snapshot_clock(entry.vm_clock_nsec)
                } else {
                    format_qemu_snapshot_clock_legacy(entry.vm_clock_nsec)
                };
                let icount_str = if entry.icount == u64::MAX {
                    "--".to_string()
                } else {
                    entry.icount.to_string()
                };

                // ID and TAG are left-justified to a minimum field
                // width measured in BYTES, matching qemu's C
                // printf("%-7s"/"%-16s"). Rust's `{:<7}` counts
                // chars, which diverges for multibyte UTF-8 names.
                // The right-aligned columns carry ASCII-only
                // generated strings, so `{:>N}` is safe there. The
                // reasoning is width-independent, so both layouts pad
                // the same way — only the widths differ.
                let (id_width, tag_width) = if modern {
                    (7usize, 16usize)
                } else {
                    (10usize, 16usize)
                };
                // Both columns are read from the image's snapshot table,
                // so they are escaped first and padded by the byte
                // length of what is actually printed, as above.
                let id = terminal_safe(&entry.id);
                let name = terminal_safe(&entry.name);
                let id_pad = " ".repeat(id_width.saturating_sub(id.len()));
                let tag_pad = " ".repeat(tag_width.saturating_sub(name.len()));

                if modern {
                    writeln!(
                        self.writer,
                        "{}{} {}{} {:>8} {:>19} {:>15} {:>10}",
                        id, id_pad, name, tag_pad, vm_size_str, date_str, clock_str, icount_str
                    )
                } else {
                    writeln!(
                        self.writer,
                        "{}{}{}{}{:>9}{:>20}{:>13}{:>11}",
                        id, id_pad, name, tag_pad, vm_size_str, date_str, clock_str, icount_str
                    )
                }
            }
            SnapshotOutputFormat::Json => {
                if !self.first_entry_json {
                    writeln!(self.writer, ",")?;
                } else {
                    writeln!(self.writer)?;
                }
                self.first_entry_json = false;

                let date_sec: u64 = ((entry.date_sec_hi as u64) << 32) | (entry.date_sec_lo as u64);
                let clock_sec: u64 = entry.vm_clock_nsec / 1_000_000_000;
                let clock_nsec: u64 = entry.vm_clock_nsec % 1_000_000_000;
                let icount_field = if entry.icount == u64::MAX {
                    "null".to_string()
                } else {
                    entry.icount.to_string()
                };

                write!(
                    self.writer,
                    "{{ \"id\": \"{}\", \"name\": \"{}\", \
                     \"vm-state-size\": {}, \
                     \"date\": {{ \"seconds\": {}, \"nanoseconds\": {} }}, \
                     \"vm-clock\": {{ \"seconds\": {}, \"nanoseconds\": {} }}, \
                     \"icount\": {} }}",
                    json_escape(&entry.id),
                    json_escape(&entry.name),
                    entry.vm_state_size,
                    date_sec,
                    entry.date_nsec,
                    clock_sec,
                    clock_nsec,
                    icount_field
                )
            }
        }
    }

    /// Write the format-specific closing. JSON mode emits `]\n`
    /// (closing bracket + newline) matching the empty-list shape
    /// `[]\n`. Human mode is a no-op — the last row's `writeln!`
    /// already produced its trailing newline.
    fn finish(&mut self) -> std::io::Result<()> {
        match self.output_format {
            SnapshotOutputFormat::Human => Ok(()),
            SnapshotOutputFormat::Json => {
                if !self.first_entry_json {
                    writeln!(self.writer)?;
                }
                writeln!(self.writer, "]")
            }
        }
    }
}

/// Format the snapshot VM clock as `HHHH:MM:SS.mmm`.
///
/// qemu-img 10.0.8 emits 4-digit hours (zero-padded), 2-digit
/// minutes and seconds, and 3-digit milliseconds. The minutes
/// and seconds fields wrap inside the hour / minute (a 90-second
/// clock prints as `0000:01:30.000`, not `0000:00:90.000`).
fn format_qemu_snapshot_clock(vm_clock_nsec: u64) -> String {
    let total_ms: u64 = vm_clock_nsec / 1_000_000;
    let ms: u64 = total_ms % 1000;
    let total_s: u64 = total_ms / 1000;
    let s: u64 = total_s % 60;
    let total_m: u64 = total_s / 60;
    let m: u64 = total_m % 60;
    let h: u64 = total_m / 60;
    format!("{:04}:{:02}:{:02}.{:03}", h, m, s, ms)
}

/// Format the snapshot VM clock as `HH:MM:SS.mmm` for qemu-img
/// before 9.0.
///
/// Identical to [`format_qemu_snapshot_clock`] except that the hour
/// field is 2-digit rather than 4-digit — qemu widened it in 9.0
/// alongside the column-layout change. Hours are not wrapped at 100:
/// qemu's `%02d` is a minimum width, so a clock past 99 hours simply
/// prints wider, and this mirrors that.
fn format_qemu_snapshot_clock_legacy(vm_clock_nsec: u64) -> String {
    let total_ms: u64 = vm_clock_nsec / 1_000_000;
    let ms: u64 = total_ms % 1000;
    let total_s: u64 = total_ms / 1000;
    let s: u64 = total_s % 60;
    let total_m: u64 = total_s / 60;
    let m: u64 = total_m % 60;
    let h: u64 = total_m / 60;
    format!("{:02}:{:02}:{:02}.{:03}", h, m, s, ms)
}

/// Format a snapshot creation timestamp as
/// `YYYY-MM-DD HH:MM:SS` in local time, matching qemu-img's
/// `strftime("%Y-%m-%d %H:%M:%S", localtime(&date_sec))`.
///
/// A zero `date_sec` is fed through `localtime_r` like any other
/// value and renders the Unix epoch in local time, exactly as
/// qemu does. (An earlier early-return rendered a blank DATE
/// column for this hand-crafted-only input; it was removed for
/// byte-parity — see docs/snapshot.md.)
fn format_qemu_snapshot_date_local(date_sec: u64) -> String {
    // SAFETY: `localtime_r` writes a fully-initialised `tm` into
    // the stack-allocated buffer when given a valid time_t; we
    // pass a stack reference and the kernel-provided tzdata is
    // process-wide TLS, so no locking is required. `strftime`
    // reads the same `tm` and writes at most `buf.len()` bytes
    // into our stack buffer. Both calls are guaranteed not to
    // touch memory outside the values we pass.
    let t: libc::time_t = date_sec as libc::time_t;
    let mut tm: libc::tm = unsafe { std::mem::zeroed() };
    let mut buf = [0u8; 32];
    let written = unsafe {
        if libc::localtime_r(&t, &mut tm).is_null() {
            return String::new();
        }
        let fmt = b"%Y-%m-%d %H:%M:%S\0";
        libc::strftime(
            buf.as_mut_ptr() as *mut libc::c_char,
            buf.len(),
            fmt.as_ptr() as *const libc::c_char,
            &tm,
        )
    };
    if written == 0 {
        return String::new();
    }
    // `strftime`'s return value excludes the trailing nul.
    String::from_utf8_lossy(&buf[..written]).into_owned()
}

/// Entry point for the `create` subcommand.
///
/// `-o KEY=VAL,...` parsing sits on top of the individual
/// flags: parse `-o` first, then apply the overrides
/// to a mutable copy of the args (last-wins, matches qemu-img
/// and measure), then run the full validator. Raw and flat VMDK output
/// bypass the guest entirely, a split sparse VMDK has a host side of
/// its own around the guest, and everything else dispatches into
/// `run_create_nonraw`.
fn run_create(args: CreateArgs, verbose: bool) -> Result<(), Box<dyn std::error::Error>> {
    let args = resolve_create_args(args)?;

    // Raw output bypasses the guest entirely — there is no metadata
    // to emit. Open + ftruncate (+ optional posix_fallocate for the
    // falloc preallocation mode) is the whole job.
    if args.target_format == "raw" {
        return run_create_raw(&args);
    }

    // A monolithicFlat VMDK is a sparse raw extent plus a text
    // descriptor, both written here.
    if is_vmdk_flat_create(&args) {
        return run_create_vmdk_flat(&args);
    }

    // A twoGbMaxExtentFlat VMDK is the same, with one extent per 2 GiB.
    if is_vmdk_split_flat_create(&args) {
        return run_create_vmdk_split_flat(&args);
    }

    // A twoGbMaxExtentSparse VMDK is one sparse image per 2 GiB, so the
    // extents and the descriptor are the host's and the guest writes
    // each extent's own metadata through a device those files sit
    // behind.
    if is_vmdk_split_sparse_create(&args) {
        return run_create_vmdk_split_sparse(&args, verbose);
    }

    run_create_nonraw(&args, verbose)
}

/// Apply `-o` on top of the individual flags and validate the result:
/// the arguments every create path then works from.
fn resolve_create_args(mut args: CreateArgs) -> Result<CreateArgs, Box<dyn std::error::Error>> {
    let overrides = parse_create_o_options(&args.target_format, &args.option)?;
    apply_create_overrides(&mut args, overrides);
    validate_create_args(&args)?;
    Ok(args)
}

/// Apply parsed `-o` overrides on top of the individual `--flag`
/// values. Overrides always win (last-wins on the command line,
/// matching qemu-img). Mutating `CreateArgs` in place keeps the
/// rest of `run_create_raw` / `run_create_nonraw` unchanged —
/// they read the same field set as before.
fn apply_create_overrides(args: &mut CreateArgs, overrides: CreateOptionOverrides) {
    if let Some(v) = overrides.cluster_size {
        args.cluster_size = v;
    }
    if let Some(v) = overrides.refcount_bits {
        args.refcount_bits = v;
    }
    if let Some(v) = overrides.extended_l2 {
        args.extended_l2 = v;
    }
    if let Some(v) = overrides.lazy_refcounts {
        args.lazy_refcounts = v;
    }
    if let Some(v) = overrides.compat_v3 {
        args.compat = if v { "1.1" } else { "0.10" }.to_string();
    }
    if let Some(v) = overrides.vmdk_subformat {
        args.subformat = match v {
            0 => "monolithicSparse",
            1 => "streamOptimized",
            2 => "monolithicFlat",
            3 => "twoGbMaxExtentSparse",
            4 => "twoGbMaxExtentFlat",
            // The parser only produces the numbers above; a new one must
            // be added here rather than become some other subformat.
            other => unreachable!("create: unmapped vmdk subformat number {other}"),
        }
        .to_string();
    }
    if let Some(v) = overrides.grain_size {
        args.grain_size = v;
    }
    if let Some(v) = overrides.zeroed_grain {
        args.zeroed_grain = v;
    }
    if let Some(v) = overrides.vhd_subformat {
        args.subformat = match v {
            0 => "dynamic",
            1 => "fixed",
            // As above: the parser produces only the two numbers, and a
            // third must be named here rather than become `dynamic`.
            other => unreachable!("create: unmapped vhd subformat number {other}"),
        }
        .to_string();
    }
    if let Some(v) = overrides.block_size {
        args.block_size = v;
    }
    if let Some(v) = overrides.block_state_zero {
        args.block_state_zero = Some(v);
    }
    if let Some(v) = overrides.preallocation {
        args.preallocation = v.to_string();
    }
    if let Some(v) = overrides.size {
        // Encode the override as a decimal-bytes string so the
        // existing parse_memory_size call site picks it up
        // unchanged. -o size wins over the positional SIZE.
        args.size = Some(v.to_string());
    }
    if let Some(v) = overrides.backing_file {
        args.backing = Some(v);
    }
    if let Some(v) = overrides.backing_fmt {
        args.backing_format = Some(v.to_string());
    }
}

/// Map a backing-format string (the `-F` argument) to its numeric
/// ImageFormat code. Returns 0 ("Unknown") for an empty hint so the
/// guest sees "no format hint" rather than a bogus enum value.
fn create_backing_format_code(s: &str) -> Result<u32, Box<dyn std::error::Error>> {
    Ok(match s {
        "" => IMAGE_FORMAT_UNKNOWN,
        "raw" => IMAGE_FORMAT_RAW,
        "qcow2" => IMAGE_FORMAT_QCOW2,
        "vmdk" => IMAGE_FORMAT_VMDK4,
        "vpc" | "vhd" => IMAGE_FORMAT_VHD,
        "vhdx" => IMAGE_FORMAT_VHDX,
        other => {
            return Err(format!(
                "create: -F {} is not a recognised backing format \
                 (expected raw, qcow2, vmdk, vpc, or vhdx)",
                other
            )
            .into());
        }
    })
}

/// The `CreateConfig::flags` word for `args`, for every create that
/// runs a guest.
///
/// One home for it so that a create whose host side is written
/// separately -- a split VMDK, whose extents and descriptor are the
/// host's -- still sends the guest the flags word every other create
/// sends for the same command line, rather than a word assembled
/// beside it.
fn create_config_flags(args: &CreateArgs) -> u32 {
    let mut flags: u32 = 0;
    if args.extended_l2 {
        flags |= CREATE_CONFIG_FLAG_EXTENDED_L2;
    }
    if args.lazy_refcounts {
        flags |= CREATE_CONFIG_FLAG_LAZY_REFCOUNTS;
    }
    if args.compat == "1.1" {
        flags |= CREATE_CONFIG_FLAG_COMPAT_V3;
    }
    if args.backing_unsafe {
        flags |= CREATE_CONFIG_FLAG_BACKING_UNSAFE;
    }
    // vmdk, vpc and vhdx write the same image under every accepted mode, so
    // the guest is always told "off". The guest ignores the bits for these
    // formats today; sending off keeps the parity from depending on that.
    let prealloc_mode = if preallocation_is_noop_format(&args.target_format) {
        "off"
    } else {
        args.preallocation.as_str()
    };
    flags |= match prealloc_mode {
        "metadata" => CREATE_CONFIG_PREALLOC_METADATA,
        "falloc" => CREATE_CONFIG_PREALLOC_FALLOC,
        "full" => CREATE_CONFIG_PREALLOC_FULL,
        _ => CREATE_CONFIG_PREALLOC_OFF,
    };
    // Set only for the one case that reads it, so that every other image
    // sends the flags word it always has.
    if is_vhdx_fixed_create(args) && args.block_state_zero == Some(false) {
        flags |= CREATE_CONFIG_FLAG_VHDX_FULLY_PRESENT;
    }
    flags
}

/// The tempfile standing in for input device 0 on a create with no
/// backing file, removed when it goes out of scope.
///
/// core unconditionally initialises input device 0, so every create
/// attaches something there; a create with no `-b` attaches this, and
/// the guest never reads it.
struct CreateStubInput(std::path::PathBuf);

impl Drop for CreateStubInput {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

/// Make the stub input and open it read-only. The file is one sector
/// long, which is the smallest device virtio can advertise, and it is
/// named for the process and the moment so that two creates running at
/// once cannot collide on it.
fn open_create_stub_input(
    sector_size: u32,
) -> Result<(CreateStubInput, BackingStore), Box<dyn std::error::Error>> {
    let pid = std::process::id();
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let stub_path = std::env::temp_dir().join(format!("instar-create-stub-{}-{}", pid, nanos));
    let stub_file = std::fs::OpenOptions::new()
        .create_new(true)
        .read(true)
        .write(true)
        .open(&stub_path)?;
    stub_file.set_len(sector_size as u64)?;
    drop(stub_file);
    // Recorded before the open, so a failure to open it still removes
    // the file this call made.
    let stub = CreateStubInput(stub_path.clone());
    let stub_backing = BackingStore::open(&stub_path, true, None, false)?;
    Ok((stub, stub_backing))
}

/// The `CreateConfig::vmdk_subformat` number for `args`.
///
/// Only a vmdk target has one: a vpc or vhdx create carries its own
/// subformat in the same `--subformat` field, and the number sent here
/// is read by the guest only for a vmdk target. Deciding it from the
/// target as well as the name is what lets the names be matched
/// exhaustively, which is the point of this function.
///
/// Every name the parsers accept has an arm. A `_` arm would be the one
/// failure a create cannot report: an unrouted subformat becoming
/// `monolithicSparse`, writing that image, and exiting 0 -- the wrong
/// bytes reported as success. The three subformats whose files the host
/// writes itself never arrive, because `run_create` routes them before
/// any guest is loaded, and a routing mistake that let one through is
/// an internal error rather than a different image.
fn create_vmdk_subformat(args: &CreateArgs) -> Result<u8, Box<dyn std::error::Error>> {
    if args.target_format != "vmdk" {
        return Ok(0);
    }
    match args.subformat.as_str() {
        "" | "monolithicSparse" => Ok(0),
        "streamOptimized" => Ok(1),
        host_written @ ("monolithicFlat" | "twoGbMaxExtentFlat" | "twoGbMaxExtentSparse") => {
            Err(format!(
                "internal error: create: vmdk {host_written} is written on the host and \
                 must not have reached the guest dispatch"
            )
            .into())
        }
        other => Err(format!(
            "internal error: create: unrouted vmdk subformat '{other}'; refusing to write \
             some other subformat's image"
        )
        .into()),
    }
}

/// The `CreateConfig::vhd_subformat` number for `args`, under the same
/// rule as the vmdk one: only a vpc or vhdx target has one, and every
/// name those targets accept has an arm of its own.
///
/// The hazard is the vmdk field's in miniature. `dynamic` and `fixed`
/// describe quite different files -- one a BAT over a sparse payload,
/// the other a payload as long as the disk -- so a name arriving here
/// and becoming `dynamic` by default is the same wrong image reported
/// as success, and the default is the arm a new subformat would fall
/// into first.
fn create_vhd_subformat(args: &CreateArgs) -> Result<u8, Box<dyn std::error::Error>> {
    if !matches!(args.target_format.as_str(), "vpc" | "vhdx") {
        return Ok(0);
    }
    match args.subformat.as_str() {
        "" | "dynamic" => Ok(0),
        "fixed" => Ok(1),
        other => Err(format!(
            "internal error: create: unrouted {} subformat '{other}'; refusing to write \
             some other subformat's image",
            args.target_format
        )
        .into()),
    }
}

/// The core and the create operation's guest binaries, for a create
/// that runs a guest at all.
fn load_create_guest_code() -> Result<(Vec<u8>, Vec<u8>), Box<dyn std::error::Error>> {
    let core_path = get_binary_path("core.bin");
    let operation_path = get_binary_path("create.bin");
    let core_code = load_guest_binary(
        core_path
            .to_str()
            .ok_or("core binary path is not valid UTF-8")?,
    )?;
    debug!(
        "Loaded core binary: {} bytes from {}",
        core_code.len(),
        core_path.display()
    );
    let operation_code = load_guest_binary(
        operation_path
            .to_str()
            .ok_or("operation binary path is not valid UTF-8")?,
    )?;
    debug!(
        "Loaded operation binary: {} bytes from {}",
        operation_code.len(),
        operation_path.display()
    );
    Ok((core_code, operation_code))
}

/// Non-raw create dispatch: open the output, attach as a virtio
/// device, populate `CreateConfig`, launch the create guest binary,
/// and wait for the result.
///
/// With `-b`, the backing image is attached read-only as input
/// device 0 (the guest reads it to recover the virtual size when
/// `--size` is omitted); without it, a 1-sector tempfile stub fills
/// that slot. Guest errors map through `create_error_detail` (and
/// remove the partial output); success renders through
/// `render_create_success` (human / json / quiet).
fn run_create_nonraw(args: &CreateArgs, verbose: bool) -> Result<(), Box<dyn std::error::Error>> {
    // --- Resolve fields from args ---------------------------------------
    let target_format = create_target_format(&args.target_format)?;
    let virtual_size = args
        .size
        .as_ref()
        .map(|s| create_recorded_size(s))
        .transpose()?
        .unwrap_or(0);

    let flags = create_config_flags(args);

    let vmdk_subformat = create_vmdk_subformat(args)?;
    let vhd_subformat = create_vhd_subformat(args)?;

    let cluster_size = args.cluster_size;
    let refcount_bits = args.refcount_bits;
    let grain_size = args.grain_size;
    let block_size = args.block_size;

    // --- Load guest binaries --------------------------------------------
    let (core_code, operation_code) = load_create_guest_code()?;

    // --- Open and attach output device ----------------------------------
    let output_path = Path::new(&args.filename);
    // The output is sparse — the on-disk size is just the metadata
    // footprint (kilobytes typically), but virtio needs a capacity to
    // expose. Pass a generous upper bound (virtual_size + 64 MiB)
    // and let the file stay sparse. For the inferred-from-backing
    // path (virtual_size == 0, size taken from `-b`) we fall back to
    // 64 MiB — the BAT/L1/refcount metadata is far smaller than that.
    //
    // A fixed VHDX is the exception: its file is as long as qemu-img's
    // from the start, so the device is exactly that long and the file is
    // extended to it before the guest runs (see `fixed_vhdx_geometry`).
    let fixed_vhdx = fixed_vhdx_geometry(args, virtual_size, block_size);
    // Every create path cleans up through `CreatedOutputFiles`, so a
    // failed `create -f qcow2` over a file the user already had keeps
    // that file rather than deleting it -- the guarantee docs/create.md
    // states and the raw and flat writers already made. The output here
    // becomes a virtio device the guest writes through, so the open
    // cannot move into `CreatedOutputFiles`; `record_open` takes the
    // same stat immediately before it instead.
    let mut cleanup = CreatedOutputCleanup::new();
    let (output_backing, output_capacity_hint) = match fixed_vhdx {
        Some(geometry) => (
            open_fixed_vhdx_output(
                "create",
                output_path,
                &args.filename,
                &geometry,
                geometry.fixed_file_length,
                cleanup.files(),
            )?,
            geometry.fixed_file_length,
        ),
        None => {
            let hint = virtual_size
                .saturating_add(64 * 1024 * 1024)
                .max(64 * 1024 * 1024);
            cleanup.files().record_open(output_path);
            let backing =
                BackingStore::open(output_path, false, Some(hint), true).map_err(|e| {
                    image_lock::open_failure(
                        || format!("create: open '{}' for write failed", args.filename),
                        &e,
                    )
                })?;
            (backing, hint)
        }
    };

    // core unconditionally initialises input device 0 and places the
    // output device at MMIO index = active_input_count. The input
    // device 0 is either the real backing file (when -b is given) or
    // a 1-sector tempfile stub the guest ignores.
    let mut backing_file_bytes: Vec<u8> = Vec::new();
    let mut backing_format_code: u32 = IMAGE_FORMAT_UNKNOWN;
    let _stub_input: Option<CreateStubInput>;

    let (input_backing, input_capacity) = if let Some(ref typed_backing) = args.backing {
        // Resolve the backing path relative to the output's parent
        // directory, matching qemu-img. The path the user typed is
        // embedded verbatim into the new image's metadata so the
        // backing reference stays portable across moves.
        let resolved = if Path::new(typed_backing).is_absolute() {
            Path::new(typed_backing).to_path_buf()
        } else {
            output_path
                .parent()
                .unwrap_or_else(|| Path::new("."))
                .join(typed_backing)
        };

        // Single metadata() call serves both the is_file check (when
        // -u is absent) and the backing-size capture.
        //
        // The reference is operator-typed, so it is opened as spelled and
        // the window between this stat and `BackingStore::open` stays:
        // whoever can write the path the operator named chooses whether
        // the file opened is the file checked. That open does test its own
        // descriptor for a type that holds no image, so a swap for a FIFO
        // or a socket is refused there; what it cannot tell apart is one
        // regular file from another. Issue #660's other variant -- a path
        // read out of an image, where the walk's proof is what the open
        // must keep -- is closed by `PathOrigin`.
        let backing_md_opt = std::fs::metadata(&resolved).ok();
        if !args.backing_unsafe {
            let md = backing_md_opt.as_ref().ok_or_else(|| {
                format!(
                    "create: backing file '{}' (resolved to '{}') not accessible \
                     (pass -u to skip this check)",
                    typed_backing,
                    resolved.display(),
                )
            })?;
            if !md.is_file() {
                return Err(format!(
                    "create: backing path '{}' is not a regular file",
                    resolved.display()
                )
                .into());
            }
        }
        let backing_md_size = backing_md_opt.as_ref().map(|m| m.len()).unwrap_or(0);
        let real_backing = BackingStore::open(&resolved, true, None, false).map_err(|e| {
            format!(
                "create: open backing '{}' failed: {}",
                resolved.display(),
                e
            )
        })?;

        // Embed the user-typed bytes verbatim. The host-resolved
        // path is *not* what ends up in the metadata.
        let typed_bytes = typed_backing.as_bytes();
        if typed_bytes.len() > CREATE_CONFIG_MAX_BACKING_FILE {
            return Err(format!(
                "create: backing path too long ({} bytes; max {})",
                typed_bytes.len(),
                CREATE_CONFIG_MAX_BACKING_FILE
            )
            .into());
        }
        backing_file_bytes = typed_bytes.to_vec();

        if let Some(ref fmt) = args.backing_format {
            backing_format_code = create_backing_format_code(fmt)?;
        }
        _stub_input = None;
        (real_backing, backing_md_size)
    } else {
        let (stub, stub_backing) = open_create_stub_input(args.sector_size)?;
        _stub_input = Some(stub);
        (stub_backing, args.sector_size as u64)
    };

    // Build the device-attach + guest-launch closure so any failure
    // along the way can hit the partial-output cleanup path.
    let result = run_create_guest(
        &core_code,
        &operation_code,
        args,
        target_format,
        flags,
        virtual_size,
        cluster_size,
        refcount_bits,
        vmdk_subformat,
        vhd_subformat,
        grain_size,
        block_size,
        input_backing,
        input_capacity,
        &backing_file_bytes,
        backing_format_code,
        output_backing,
        CreateOutputDevice::Single(output_capacity_hint),
        verbose,
    );

    match result {
        // This output is one file, so there are no extent files to
        // finish and the device is dropped with the rest of the run.
        Ok((create_result, _output_device)) => {
            if create_result.error != CREATE_RESULT_ERROR_OK {
                return Err(format!(
                    "create failed: {}",
                    create_error_message(create_result.error, target_format)
                )
                .into());
            }

            // For qcow2 + falloc/full, apply the host-side post-pass
            // on the data region the guest just framed with metadata.
            // The guest laid out the file as
            //     header | L1 | refcount | L2 | data
            // so the data region runs from
            //     data_offset = file_size_after - data_len
            // where data_len is the virtual size rounded up to the
            // cluster boundary.
            //
            // Defence-in-depth: the size inputs come from the guest
            // (CreateResultMessage) and the host has its own
            // authoritative knowledge of virtual_size (when set via
            // --size) and the on-disk file length (via stat). We
            // clamp `data_len` against the host-known virtual_size
            // when available, fall back to the guest report bounded
            // by a sanity ceiling otherwise, and refuse to apply
            // preallocation past the observed end-of-file.
            if args.target_format == "qcow2"
                && matches!(args.preallocation.as_str(), "falloc" | "full")
            {
                // Use the host's own knowledge of virtual_size where
                // we have it; for backing-defaulted sizes (host saw
                // virtual_size=0 and the guest filled it in) fall
                // back to the guest report bounded by a sanity
                // ceiling (2^57 bytes = 128 PiB; comfortably above
                // any plausible image but below i64::MAX).
                const VIRTUAL_SIZE_SANITY_CEILING: u64 = 1u64 << 57;
                let trusted_virtual_size = if virtual_size != 0 {
                    virtual_size
                } else {
                    let reported = create_result.resolved_virtual_size;
                    if reported > VIRTUAL_SIZE_SANITY_CEILING {
                        return Err(format!(
                            "create: guest reported resolved_virtual_size={} \
                             exceeding the sanity ceiling ({} bytes); \
                             refusing preallocation",
                            reported, VIRTUAL_SIZE_SANITY_CEILING
                        )
                        .into());
                    }
                    reported
                };
                let cluster = cluster_size.max(1) as u64;
                let data_len = trusted_virtual_size
                    .div_ceil(cluster)
                    .saturating_mul(cluster);
                // The closure keeps the `?` exits of the post-pass
                // together; `cleanup` removes an output this run made
                // whichever of them is taken.
                (|| -> Result<(), Box<dyn std::error::Error>> {
                    let postpass_file = std::fs::OpenOptions::new()
                        .write(true)
                        .open(output_path)
                        .map_err(|e| {
                        format!("create: reopen for preallocation failed: {}", e)
                    })?;
                    // Anchor the preallocation range to the file's
                    // actual length on disk, not the guest's report.
                    let observed_file_size = postpass_file
                        .metadata()
                        .map_err(|e| {
                            format!("create: stat for preallocation bounds failed: {}", e)
                        })?
                        .len();
                    let data_offset = observed_file_size.saturating_sub(data_len);
                    let range_end = data_offset
                        .checked_add(data_len)
                        .ok_or("create: preallocation range overflows u64")?;
                    if range_end > observed_file_size {
                        return Err(format!(
                            "create: preallocation range [{}, {}) exceeds \
                             observed file size {}; refusing",
                            data_offset, range_end, observed_file_size
                        )
                        .into());
                    }
                    // Defence-in-depth (PR #298 review item #11): a
                    // qcow2 image always has at least one cluster of
                    // metadata at offset 0 (the header). If the guest
                    // emitted a short file the saturating_sub above
                    // could land data_offset at 0, and the post-pass
                    // would clobber the header. Require at least one
                    // cluster of headroom before the data region.
                    if data_offset < cluster {
                        return Err(format!(
                            "create: preallocation data_offset ({}) below \
                             minimum metadata footprint ({}); the guest may have \
                             emitted a short file. Refusing to preallocate.",
                            data_offset, cluster
                        )
                        .into());
                    }
                    apply_preallocation(
                        &postpass_file,
                        "create",
                        &args.preallocation,
                        data_offset,
                        data_len,
                    )?;
                    postpass_file
                        .sync_all()
                        .map_err(|e| format!("create: sync after preallocation failed: {}", e))?;
                    Ok(())
                })()?;
            }

            // Make the created image durable before reporting success.
            // Every format this function writes has metadata in it, and
            // qemu-img flushes all of them (4 calls for qcow2, 1 for
            // vmdk and vpc, 3 for vhdx) where instar flushed none
            // (issue #946). The one `sync_all` this path had sits inside
            // the preallocation post-pass above, so until now a created
            // qcow2 was durable only when it was preallocated -- which
            // is the default-off case, so never by default.
            //
            // A target that is not a regular file takes the same rule
            // as convert's: a node that cannot be flushed is not a
            // failed create. `flush_one_output` carries it for both.
            flush_one_output("create", &args.filename, output_path)?;

            if !args.quiet {
                render_create_success(
                    args,
                    create_result.resolved_virtual_size,
                    create_result.metadata_bytes_written,
                    create_result.file_size_after,
                    create_result.resolved_unit_size,
                );
            }
            // Every output is the user's now, created here or found
            // here; `cleanup` is disarmed last, after the one failure
            // that can still happen above it.
            cleanup.succeeded();
            Ok(())
        }
        Err(e) => Err(e),
    }
}

/// The layout of the fixed VHDX `args` asks for, or `None` for any other
/// image.
///
/// A fixed VHDX's file is `fixed_file_length` long, qemu-img's data start
/// plus the virtual size, because qemu-img truncates it to that length
/// before it writes the BAT (`vhdx_create_bat`, `block/vhdx.c`, qemu
/// 7.0.0). The host extends the file rather than the guest, for three
/// reasons. A filesystem that cannot hold a file that long (ext4 cannot
/// hold one of 16 TiB or more) then fails here, before a guest boots, with
/// an error the host can name; a guest writing a tail sector would fail
/// after streaming the whole BAT, as an output write error the host cannot
/// tell from a real I/O failure. The device is exactly that long, so the
/// guest cannot leave the file the wrong length: a write past the end is
/// refused, and nothing the guest writes can make the file shorter. And it
/// is what qemu-img does, and what instar's raw create already does.
///
/// The guest plans the image from the same `vhdx::layout` call, with the
/// same virtual size and the same block size, so the two cannot disagree
/// about the length. A size or block size the layout refuses gives `None`:
/// the output is then opened as for a dynamic image, and the guest refuses
/// the layout with the message it gives for a dynamic one, so that refusal
/// is worded in one place.
fn fixed_vhdx_geometry(
    args: &CreateArgs,
    virtual_size: u64,
    block_size: u32,
) -> Option<vhdx::VhdxLayout> {
    if !is_vhdx_fixed_create(args) {
        return None;
    }
    vhdx::layout(virtual_size, block_size, false).ok()
}

/// The refusal for a `--no-create` target too short for the conversion.
///
/// `qemu-img convert -n` refuses the same case with "output file is
/// smaller than input file", measured on 10.0.13 against both a raw and
/// a qcow2 target. This names the file and both sizes instead, because
/// the number the user needs is how much larger the target has to be.
///
/// Growing the target is the alternative, and it is the wrong one:
/// `--no-create` is the promise not to make a new target, and extending
/// the one it was given past the size the user set is the same class of
/// surprise as truncating it, which is what this path used to do.
fn no_create_short_target_error(output: &str, have: u64, needed: u64) -> String {
    format!(
        "convert: the output image, {output}, is {have} bytes, smaller than the \
         {needed} bytes this conversion needs; --no-create will not grow it"
    )
}

/// Decode a target-format string into its numeric `ImageFormat`.
/// Errors on unsupported values; clap's value_parser already rules
/// out completely unknown strings.
fn create_target_format(s: &str) -> Result<u32, Box<dyn std::error::Error>> {
    match s {
        "raw" => Ok(IMAGE_FORMAT_RAW),
        "qcow2" => Ok(IMAGE_FORMAT_QCOW2),
        "vmdk" => Ok(IMAGE_FORMAT_VMDK4),
        "vpc" => Ok(IMAGE_FORMAT_VHD),
        "vhdx" => Ok(IMAGE_FORMAT_VHDX),
        other => Err(format!("create: unsupported target format '{}'", other).into()),
    }
}

/// Numeric host-side mirror of `CreateResult` populated by the guest
/// dispatch. We only need the fields the host renders.
struct CreateRunResult {
    resolved_virtual_size: u64,
    metadata_bytes_written: u64,
    file_size_after: u64,
    resolved_unit_size: u32,
    error: u32,
}

/// What one run of the create guest produced: the result the guest
/// reported, and the output device it wrote the image through.
///
/// The device travels with the result rather than being dropped at the
/// end of the run because an output made of several files is not
/// finished when the guest stops -- see [`run_create_guest`].
type CreateRunOutcome = (CreateRunResult, Arc<Mutex<VirtioBlockDevice>>);

/// What the new image's bytes are written through: one file, or
/// several extent files laid end to end behind one device.
///
/// The variants are how the output device gets its capacity and its
/// sector size, and they are deliberately not interchangeable with a
/// pair of numbers. A single-file output has no table and takes a
/// capacity *hint*, which is an upper bound on a sparse file's length
/// and nothing the guest depends on. A multi-extent output's capacity
/// is a fact: the device has to be exactly as long as the runs the
/// extent table publishes, because the guest resolves every write
/// against those runs and the store refuses one that leaves its run.
/// Passing the table rather than figures taken off it is what stops a
/// caller computing either twice -- the last way left for a caller to
/// disagree with the table it published.
enum CreateOutputDevice<'a> {
    /// A single output file, with the capacity to advertise for it.
    Single(u64),
    /// An output made of extent files, as laid out. The device is built
    /// from the table and the table is published to the guest, so the
    /// boundaries the guest resolves against are the boundaries the
    /// store enforces.
    Extents(&'a OutputExtentTable),
}

/// Build CreateConfig, set up KVM + virtio, launch the create guest
/// binary, and harvest the resulting `CreateResultMessage`.
///
/// Pulled out of `run_create_nonraw` so the partial-output cleanup
/// in the caller is a single match arm.
///
/// The output device comes back with the result. An output whose
/// extent files have to be finished -- trimmed to their true lengths
/// and synced before anything names them -- is finished through the
/// very store the guest wrote through, because the proof that those
/// writes succeeded is kept in that store and nowhere else; a store
/// reopened from the same paths would attest nothing. By then the I/O
/// thread has been stopped and the vCPU loop is over, so the device
/// handed back is one nothing else is writing to.
#[allow(clippy::too_many_arguments)]
fn run_create_guest(
    core_code: &[u8],
    operation_code: &[u8],
    args: &CreateArgs,
    target_format: u32,
    flags: u32,
    virtual_size: u64,
    cluster_size: u32,
    refcount_bits: u8,
    vmdk_subformat: u8,
    vhd_subformat: u8,
    grain_size: u32,
    block_size: u32,
    input_backing: BackingStore,
    input_capacity: u64,
    backing_file_bytes: &[u8],
    backing_format_code: u32,
    output_backing: BackingStore,
    output_device_shape: CreateOutputDevice<'_>,
    verbose: bool,
) -> Result<CreateRunOutcome, Box<dyn std::error::Error>> {
    // --- KVM / VM / guest memory setup ----------------------------------
    let kvm = Kvm::new()?;
    debug!("KVM API version: {}", kvm.get_api_version());

    let kvm_stats_checker = kvm_stats::KvmStatsChecker::new(&kvm);
    kvm_stats_checker.display_status();

    let vm = kvm.create_vm()?;
    debug!("Created VM");

    let guest_mem = create_guest_memory(GUEST_MEM_SIZE)?;
    debug!("Allocated {GUEST_MEM_SIZE} bytes of guest memory");

    let region = guest_mem
        .find_region(GuestAddress(0))
        .expect("guest memory has a region at address 0");
    let host_addr = region.as_ptr() as u64;

    let mem_region = kvm_userspace_memory_region {
        slot: 0,
        guest_phys_addr: 0,
        memory_size: GUEST_MEM_SIZE,
        userspace_addr: host_addr,
        flags: 0,
    };
    // SAFETY: mem_region.userspace_addr points to a valid
    // GuestMemoryMmap allocation that outlives the VM.
    unsafe {
        vm.set_user_memory_region(mem_region)?;
    }
    debug!("Configured memory region");

    setup_gdt(&guest_mem)?;
    setup_page_tables(&guest_mem, GUEST_MEM_SIZE)?;

    guest_mem.write_slice(core_code, GuestAddress(GUEST_CODE_BASE))?;
    guest_mem.write_slice(operation_code, GuestAddress(OPERATION_LOAD_ADDR))?;

    // --- Write CreateConfig at OPERATION_CONFIG_ADDR --------------------
    // Layout (must match shared::CreateConfig exactly):
    //    0: magic                u32
    //    4: target_format        u32
    //    8: flags                u32
    //   12: sector_size          u32
    //   16: virtual_size         u64
    //   24: qcow2_cluster_size   u32
    //   28: qcow2_refcount_bits  u8
    //   29: vmdk_subformat       u8
    //   30: vhd_subformat        u8
    //   31: _pad                 u8
    //   32: vmdk_grain_size      u32
    //   36: block_size           u32
    //   40: backing_file_len     u32
    //   44: backing_file         [u8; 1024]
    // 1068: backing_format       u32
    // 1072: _reserved            [u8; 64]
    guest_mem.write_obj(CREATE_CONFIG_MAGIC, GuestAddress(OPERATION_CONFIG_ADDR))?;
    guest_mem.write_obj(target_format, GuestAddress(OPERATION_CONFIG_ADDR + 4))?;
    guest_mem.write_obj(flags, GuestAddress(OPERATION_CONFIG_ADDR + 8))?;
    guest_mem.write_obj(args.sector_size, GuestAddress(OPERATION_CONFIG_ADDR + 12))?;
    guest_mem.write_obj(virtual_size, GuestAddress(OPERATION_CONFIG_ADDR + 16))?;
    guest_mem.write_obj(cluster_size, GuestAddress(OPERATION_CONFIG_ADDR + 24))?;
    guest_mem.write_obj(refcount_bits, GuestAddress(OPERATION_CONFIG_ADDR + 28))?;
    guest_mem.write_obj(vmdk_subformat, GuestAddress(OPERATION_CONFIG_ADDR + 29))?;
    guest_mem.write_obj(vhd_subformat, GuestAddress(OPERATION_CONFIG_ADDR + 30))?;
    // _pad (offset 31) left zero from page-zeroed memory.
    guest_mem.write_obj(grain_size, GuestAddress(OPERATION_CONFIG_ADDR + 32))?;
    guest_mem.write_obj(block_size, GuestAddress(OPERATION_CONFIG_ADDR + 36))?;
    // Backing-file fields. backing_file_bytes is empty when no -b
    // was given (the stub-input path); otherwise it holds the
    // user-typed path bytes and the guest reads input device 0 to
    // recover the backing's virtual size when CreateConfig.virtual_size
    // is zero.
    let backing_len = backing_file_bytes.len() as u32;
    guest_mem.write_obj(backing_len, GuestAddress(OPERATION_CONFIG_ADDR + 40))?;
    let mut backing_buf = [0u8; CREATE_CONFIG_MAX_BACKING_FILE];
    backing_buf[..backing_file_bytes.len()].copy_from_slice(backing_file_bytes);
    guest_mem.write_slice(&backing_buf, GuestAddress(OPERATION_CONFIG_ADDR + 44))?;
    guest_mem.write_obj(
        backing_format_code,
        GuestAddress(OPERATION_CONFIG_ADDR + 1068),
    )?;

    debug!(
        "Wrote create config at 0x{:x} (target={}, flags=0x{:x}, sector_size={}, \
         virtual_size={}, cluster_size={}, refcount_bits={}, vmdk_subformat={}, \
         vhd_subformat={}, grain_size={}, block_size={})",
        OPERATION_CONFIG_ADDR,
        target_format,
        flags,
        args.sector_size,
        virtual_size,
        cluster_size,
        refcount_bits,
        vmdk_subformat,
        vhd_subformat,
        grain_size,
        block_size,
    );

    // --- Write the output extent table, for an output of several files ---
    // Without it the guest has nothing that says where one extent's file
    // ends and the next begins, and would lay every extent's metadata at
    // the start of the device -- which is the first extent's file.
    if let CreateOutputDevice::Extents(table) = output_device_shape {
        write_output_config(&guest_mem, table)?;
    }

    // --- Set up devices --------------------------------------------------
    // core unconditionally initialises input device 0 (see core/src/
    // main.rs::_start), so input device 0 is always attached — the
    // real backing image when -b is given, otherwise a tiny stub the
    // guest never reads — and the output sits at index 1.
    let mut device_set = DeviceSet::new(&guest_mem);
    let mut io_events: Vec<IoEvent> = Vec::new();

    let input_mmio = device_set.device_mmio_base(0);
    let input_vq = device_vq_base(0);
    let input_device = VirtioBlockDevice::new(
        input_backing,
        input_capacity,
        args.sector_size as u64,
        true, // read-only
        input_mmio,
        input_vq,
    );
    let input_device = Arc::new(Mutex::new(input_device));
    device_set.add_device(Arc::clone(&input_device), true);
    io_events.push(IoEvent::new(input_mmio)?);

    let output_mmio = device_set.device_mmio_base(1);
    let output_vq = device_vq_base(1);
    // The capacity and the sector size of a multi-extent output are the
    // table's own, read off the value that was published to the guest,
    // so the device the guest writes through is the device the table
    // describes. A single-file output keeps the hint and the sector
    // size every other create uses.
    let (output_capacity, output_sector_size) = match output_device_shape {
        CreateOutputDevice::Single(hint) => (hint, args.sector_size as u64),
        CreateOutputDevice::Extents(table) => (table.device_capacity(), table.sector_size()),
    };
    let output_device = VirtioBlockDevice::new(
        output_backing,
        output_capacity,
        output_sector_size,
        false, // writable
        output_mmio,
        output_vq,
    );
    debug!(
        "Created output virtio-block device at MMIO 0x{output_mmio:x}, VQ 0x{output_vq:x} \
         ({output_capacity} bytes of {output_sector_size}-byte sectors)"
    );
    let output_device = Arc::new(Mutex::new(output_device));
    device_set.add_device(Arc::clone(&output_device), false);
    io_events.push(IoEvent::new(output_mmio)?);

    let guest_mem = Arc::new(guest_mem);
    let vmm_stats = Arc::new(Mutex::new(VmmStats::new()));

    // Try to register ioeventfds; fall back to VM exits on failure.
    let mut io_thread: Option<io_thread::IoThread> = None;
    let mut registered_count = 0usize;
    let mut registration_failed = false;
    for evt in io_events.iter_mut() {
        if let Err(e) = evt.register(&vm) {
            debug!("ioeventfd: failed to register ({e:?}), falling back to VM exits");
            registration_failed = true;
            break;
        }
        registered_count += 1;
    }
    if registration_failed {
        for evt in io_events.iter_mut().take(registered_count) {
            let _ = evt.unregister(&vm);
        }
    }
    let all_registered = !registration_failed;

    if all_registered && !io_events.is_empty() {
        debug!(
            "ioeventfd: enabled for {} device(s) (with I/O thread)",
            io_events.len()
        );
        let io_devices = device_set.create_io_devices(io_events);
        io_thread = Some(io_thread::IoThread::new(
            io_devices,
            Arc::clone(&guest_mem),
            Arc::clone(&vmm_stats),
        ));
    }

    // --- vCPU setup ------------------------------------------------------
    let mut vcpu = vm.create_vcpu(0)?;
    setup_cpuid(&kvm, &vcpu)?;
    let mut sregs = vcpu.get_sregs()?;
    setup_sregs(&mut sregs);
    vcpu.set_sregs(&sregs)?;
    let mut regs = vcpu.get_regs()?;
    setup_regs(&mut regs);
    vcpu.set_regs(&regs)?;

    // --- Serial decoders / transmitter / debug buffer -------------------
    let mut serial_decoder = SerialDecoder::new();
    let mut serial_transmitter = SerialTransmitter::new();
    let mut debug_buffer = DebugBuffer::new();

    // 1 input (the backing image, or the stub when no -b was given)
    // + 1 output, no progress events (the metadata write is tiny and
    // instant).
    let config = vmm_config(args.sector_size, args.sector_size, 100);
    serial_transmitter.queue_config(&config);
    debug!(
        "Queued configuration message ({} bytes) for guest",
        serial_transmitter.buffer.len()
    );

    // --- Run the vCPU loop ----------------------------------------------
    let mut create_result_seen = false;
    let mut harvested = CreateRunResult {
        resolved_virtual_size: 0,
        metadata_bytes_written: 0,
        file_size_after: 0,
        resolved_unit_size: 0,
        error: CREATE_RESULT_ERROR_OK,
    };
    let mut vm_error: Option<String> = None;

    debug!("Starting guest execution");

    loop {
        match run_guest(&mut vcpu, &io_thread)? {
            VcpuExit::Hlt => {
                vmm_stats.lock().expect("lock poisoned").record_hlt();
                debug!("Create operation completed (HLT)");
                break;
            }
            VcpuExit::IoOut(port, data) => {
                vmm_stats.lock().expect("lock poisoned").record_io_out();
                if port == SERIAL_PORT {
                    for &byte in data {
                        if let Some(msg) = serial_decoder.add_byte(byte) {
                            if let Some(guest_::GuestMessage_::Payload::CreateResult(c)) =
                                &msg.payload
                            {
                                harvested.resolved_virtual_size = c.resolved_virtual_size;
                                harvested.metadata_bytes_written = c.metadata_bytes_written;
                                harvested.file_size_after = c.file_size_after;
                                harvested.resolved_unit_size = c.resolved_unit_size;
                                harvested.error = c.error;
                                create_result_seen = true;
                            } else if verbose {
                                debug!("{}", format_message(&msg));
                            }
                        }
                    }
                } else if port == DEBUG_PORT {
                    for &byte in data {
                        if let Some(line) = debug_buffer.add_byte(byte) {
                            debug!("[GUEST] {line}");
                        }
                    }
                } else {
                    debug!("IO OUT: port=0x{port:x}, data={data:?}");
                }
            }
            VcpuExit::IoIn(port, data) => {
                vmm_stats.lock().expect("lock poisoned").record_io_in();
                if port == SERIAL_PORT {
                    for byte in data.iter_mut() {
                        *byte = serial_transmitter.next_byte().unwrap_or(0);
                    }
                } else if port == SERIAL_PORT + 5 {
                    let mut lsr = 0x60u8;
                    if serial_transmitter.has_data() {
                        lsr |= 0x01;
                    }
                    data[0] = lsr;
                } else {
                    for byte in data {
                        *byte = 0;
                    }
                }
            }
            VcpuExit::MmioRead(addr, data) => {
                vmm_stats.lock().expect("lock poisoned").record_mmio_read();
                let value = device_set.mmio_read(addr);
                write_mmio_data(data, value);
            }
            VcpuExit::MmioWrite(addr, data) => {
                vmm_stats.lock().expect("lock poisoned").record_mmio_write();
                let value = read_mmio_data(data);
                if let Some((device_index, should_process)) = device_set.mmio_write(addr, value) {
                    if io_thread.is_none() && should_process {
                        device_set.process_queue_for_device(
                            device_index,
                            &guest_mem,
                            &vmm_stats,
                        )?;
                    }
                }
            }
            VcpuExit::Shutdown => {
                vmm_stats.lock().expect("lock poisoned").record_shutdown();
                vm_error = Some("VM shutdown (triple fault)".to_string());
                break;
            }
            VcpuExit::FailEntry(reason, cpu) => {
                vmm_stats.lock().expect("lock poisoned").record_fail_entry();
                vm_error = Some(format!("VM entry failed: reason=0x{reason:x}, cpu={cpu}"));
                break;
            }
            exit => {
                vmm_stats.lock().expect("lock poisoned").record_unknown();
                vm_error = Some(format!("unexpected VM exit: {exit:?}"));
                break;
            }
        }
    }

    if let Some(mut thread) = io_thread {
        thread.stop();
    }

    if log::log_enabled!(log::Level::Debug) {
        vmm_stats.lock().expect("lock poisoned").display();
    }

    if let Some(error) = vm_error {
        return Err(error.into());
    }
    if !create_result_seen {
        return Err(serial_decoder.no_result_error("create").into());
    }

    // The I/O thread is stopped and the vCPU loop is over, so the guest
    // can issue no further write: the device goes back to the caller
    // with nothing else holding it open for writing.
    Ok((harvested, output_device))
}

/// User-facing message for a `CreateResult::ERROR_*` code from a create
/// of `target_format`.
///
/// For a VHDX target, a backing file too large means a size taken from
/// the backing file is above the VHDX maximum: that is the only size the
/// guest's check refuses for VHDX, and no option changes it, so the
/// generic advice to try a larger cluster size would send the user the
/// wrong way.
fn create_error_message(code: u32, target_format: u32) -> String {
    if code == CREATE_RESULT_ERROR_BACKING_SIZE_TOO_LARGE && target_format == IMAGE_FORMAT_VHDX {
        return format!(
            "backing file's virtual size exceeds the VHDX maximum of {} TiB ({} bytes)",
            vhdx::MAX_VIRTUAL_SIZE >> 40,
            vhdx::MAX_VIRTUAL_SIZE
        );
    }
    create_error_detail(code).to_string()
}

/// User-facing message for each `CreateResult::ERROR_*` code.
fn create_error_detail(code: u32) -> &'static str {
    match code {
        CREATE_RESULT_ERROR_INVALID_OPTION => "invalid option for target format",
        CREATE_RESULT_ERROR_INVALID_SIZE => "virtual size out of range for format",
        CREATE_RESULT_ERROR_SCRATCH_TOO_SMALL => {
            "option combination exceeds guest scratch (try a larger cluster size)"
        }
        CREATE_RESULT_ERROR_BACKING_READ_FAILED => "failed to read backing file header",
        CREATE_RESULT_ERROR_BACKING_PARSE_FAILED => {
            // Not "header": this code also covers a parent whose header
            // parsed perfectly and whose deeper structures did not -- a
            // VHD missing its trailing footer, a VHDX with an
            // unreadable region table -- which is the case the
            // identity guard in the create op reports through here.
            "backing file could not be parsed (its header, footer or \
             metadata region may be truncated, corrupted, or an \
             unrecognised format)"
        }
        CREATE_RESULT_ERROR_BACKING_TOO_LONG => "backing file path too long (max 1024 bytes)",
        CREATE_RESULT_ERROR_WRITE_FAILED => "write to output device failed",
        CREATE_RESULT_ERROR_UNSUPPORTED_FORMAT => "target format not supported",
        CREATE_RESULT_ERROR_BACKING_FORMAT_UNSUPPORTED => {
            "backing file format is recognised but virtual_size \
             extraction is not yet implemented for it"
        }
        CREATE_RESULT_ERROR_BACKING_SIZE_TOO_LARGE => {
            "backing file is too large for the target format with the \
             requested options (try a larger cluster size, switch to \
             a target format with greater virtual-size headroom, or \
             pass an explicit SIZE that fits)"
        }
        CREATE_RESULT_ERROR_BACKING_DIFFERENCING => {
            "backing file is a differencing VHD or VHDX; create does \
             not support stacking a backing file on one"
        }
        CREATE_RESULT_ERROR_PARENT_NAME_TOO_LONG => {
            // A relative path caps two code units shorter than an
            // absolute one, because the `.\` a relative parent locator
            // carries comes out of the same budget. Saying only the
            // absolute figure gets the common case wrong by exactly
            // two, and the old "or a relative one" advice pointed at
            // the tighter limit.
            "backing file path does not fit the target format's parent \
             name field (VHD allows 255 UTF-16 code units for an \
             absolute path and 254 for a relative one, VHDX 260 and \
             258; the `.\\` prefix a relative parent locator carries \
             costs two, and a character outside the Basic Multilingual \
             Plane costs two); use a shorter path, or an absolute one \
             for the two extra code units"
        }
        CREATE_RESULT_ERROR_PARENT_FORMAT_MISMATCH => {
            "backing file's detected format does not match the target \
             format's required parent (a vpc child needs a VHD parent, \
             a vhdx child needs a VHDX parent); instar detects the \
             parent's real format from its header, not the -F hint"
        }
        CREATE_RESULT_ERROR_PARENT_PATH_NOT_REPRESENTABLE => {
            "a relative backing path containing a literal backslash \
             cannot be recorded in a VHD or VHDX parent locator: those \
             keys hold Windows paths, so instar writes '/' as '\\', \
             and a backslash already in the name would be read back as \
             a directory separator; rename the file or pass an \
             absolute path"
        }
        CREATE_RESULT_ERROR_PARENT_SIZE_MISMATCH => {
            "a differencing child must be the same virtual size as its \
             parent, and the SIZE given is not; omit SIZE and the child \
             inherits the parent's size. (qemu-img rounds a VHD's size \
             up to CHS geometry while instar does not, so a parent \
             qemu-img created as 64M may not declare exactly 64M.)"
        }
        CREATE_RESULT_ERROR_OUTPUT_CONFIG_UNSOUND => {
            // The user asked for an image split across extent files
            // and instar then disagreed with itself about how they are
            // laid out, so nothing about their command line or their
            // image explains it. Every other detail in this function
            // tells the user what to change; this one has to tell them
            // there is nothing to change, or they will spend the
            // afternoon on the size and the options instead. The
            // verbose line the guest prints names which rule failed,
            // and is the only extra information there is: the codes
            // carry no payload (#580).
            "a multi-extent image is written as a set of extent files, \
             and the table instar computed to say which bytes of the \
             image belong to which file was refused by the sandboxed \
             writer. instar computes that table itself, so it is a \
             fault in instar and no size or option you passed can \
             cause it; re-run with --verbose for the line naming the \
             rule that was refused, and please report it"
        }
        _ => "unknown error",
    }
}

/// Host-side raw image creation: `open(O_CREAT|O_TRUNC|O_RDWR)` +
/// `ftruncate(SIZE)`, plus `posix_fallocate` when the user asked
/// for preallocation=falloc. On any failure the output file is removed
/// before propagating the error -- but only if this run created it, and
/// only if it is a regular file, which is what
/// [`created_files::CreatedOutputFiles`] and [`crate::output_file::remove_output_file`]
/// between them decide. A file the user already had is left where it
/// was, truncated, which is what the flat VMDK writers do and what
/// qemu-img leaves behind too.
fn run_create_raw(args: &CreateArgs) -> Result<(), Box<dyn std::error::Error>> {
    let size_str = args.size.as_ref().ok_or("create: -f raw requires SIZE")?;
    let virtual_size = create_recorded_size(size_str)?;

    let path = Path::new(&args.filename);
    // Opened through the shared bookkeeping, which records whether this
    // run is what brought the file into existence, so the cleanup below
    // removes only a file this run made. The error message names the
    // output as the user spelled it, which is what it has always said.
    let mut opened = created_files::CreatedOutputFiles::default();
    let file = opened.open_read_write(path, |_| args.filename.clone())?;

    if let Err(e) = create_raw_finalize(&file, virtual_size, &args.preallocation) {
        drop(file);
        opened.remove_created();
        return Err(e);
    }
    drop(file);

    if !args.quiet {
        render_create_success(args, virtual_size, 0, virtual_size, 0);
    }
    Ok(())
}

/// Apply ftruncate + optional preallocation pass + fsync. Split out
/// so `run_create_raw` can handle cleanup uniformly on any failure.
///
/// `preallocation` may be "off", "falloc", or "full". "metadata" is
/// rejected for raw at the validator (raw has no metadata to
/// preallocate); any other value is a no-op fallthrough handled the
/// same as "off".
fn create_raw_finalize(
    file: &std::fs::File,
    virtual_size: u64,
    preallocation: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    use std::os::fd::AsRawFd;

    file.set_len(virtual_size)
        .map_err(|e| format!("create: ftruncate failed: {}", e))?;

    let fd = file.as_raw_fd();
    match preallocation {
        "falloc" => {
            // posix_fallocate returns 0 on success, errno on failure
            // (does not set errno; the return value IS the errno).
            // SAFETY: fd is the raw fd of `file`, which the caller
            // owns for the duration of this block. virtual_size has
            // been bounded to <= i64::MAX by validate_create_args, so
            // the cast to off_t (i64) is in-range.
            let rc = unsafe { libc::posix_fallocate(fd, 0, virtual_size as libc::off_t) };
            if rc != 0 {
                return Err(format!(
                    "create: posix_fallocate failed: {}",
                    std::io::Error::from_raw_os_error(rc)
                )
                .into());
            }
        }
        "full" => {
            fill_zeros(fd, 0, virtual_size)
                .map_err(|e| format!("create: zero-fill failed: {}", e))?;
        }
        _ => {}
    }

    file.sync_all()
        .map_err(|e| format!("create: sync failed: {}", e))?;
    Ok(())
}

/// Render a successful create to stdout in the user's chosen
/// format.
///
/// `human` (default) emits a qemu-img-style one-liner:
///     Created: foo.qcow2 (format=qcow2, virtual_size=1073741824, cluster_size=65536)
/// `json` emits a 4-space-indented object with a fixed key order.
/// `-q` (args.quiet) suppresses the human line; JSON output is
/// always emitted regardless of -q so scripts can rely on it.
fn render_create_success(
    args: &CreateArgs,
    virtual_size: u64,
    metadata_bytes_written: u64,
    file_size_after: u64,
    resolved_unit_size: u32,
) {
    if args.output == "json" {
        render_create_success_json(
            args,
            virtual_size,
            metadata_bytes_written,
            file_size_after,
            resolved_unit_size,
        );
        return;
    }
    if args.quiet {
        return;
    }
    if resolved_unit_size == 0 {
        println!(
            "Created: {} (format={}, virtual_size={})",
            args.filename, args.target_format, virtual_size
        );
    } else {
        println!(
            "Created: {} (format={}, virtual_size={}, unit_size={})",
            args.filename, args.target_format, virtual_size, resolved_unit_size
        );
    }
}

/// JSON object companion to the human-readable success line.
///
/// 4-space indent, key order: filename, format, virtual_size,
/// metadata_bytes_written, file_size_after, resolved_unit_size.
/// The escape pass on `filename` matches measure's JSON output for
/// strings containing backslashes or quotes.
fn render_create_success_json(
    args: &CreateArgs,
    virtual_size: u64,
    metadata_bytes_written: u64,
    file_size_after: u64,
    resolved_unit_size: u32,
) {
    let escaped = json_escape(&args.filename);
    println!("{{");
    println!("    \"filename\": \"{}\",", escaped);
    println!("    \"format\": \"{}\",", args.target_format);
    println!("    \"virtual_size\": {},", virtual_size);
    println!(
        "    \"metadata_bytes_written\": {},",
        metadata_bytes_written
    );
    println!("    \"file_size_after\": {},", file_size_after);
    println!("    \"resolved_unit_size\": {}", resolved_unit_size);
    println!("}}");
}

/// Whether `args` (with `-o` applied) asks for a fixed VHDX.
fn is_vhdx_fixed_create(args: &CreateArgs) -> bool {
    args.target_format == "vhdx" && args.subformat == "fixed"
}

/// The options a fixed VHDX cannot take.
///
/// qemu-img creates no differencing VHDX at all: the vhdx driver's create
/// options have no `backing_file` (`vhdx_create_opts`, `block/vhdx.c`,
/// qemu 7.0.0), so the generic create path refuses one with "Backing file
/// not supported for file format 'vhdx'" (`bdrv_img_create`, `block.c`,
/// qemu 7.0.0). instar does write a dynamic differencing VHDX, but a
/// fixed image has every block present from the start, so a parent could
/// never be read through it. The guest's planner refuses the combination
/// too, with a message that does not say why; this names it before any
/// file is opened. `preallocation=metadata` is refused by the common
/// preallocation check.
fn validate_vhdx_fixed_create_args(args: &CreateArgs) -> Result<(), Box<dyn std::error::Error>> {
    if args.backing.is_some() {
        return Err("create: vhdx subformat=fixed cannot have a backing file".into());
    }
    Ok(())
}

/// Host-side defensive validation of `CreateArgs`. The guest
/// re-checks every critical field, but failing early at the host
/// gives a clearer user-facing error before any I/O or KVM setup.
fn validate_create_args(args: &CreateArgs) -> Result<(), Box<dyn std::error::Error>> {
    // Filename + (size or backing).
    if args.filename.is_empty() {
        return Err("create: FILENAME is required".into());
    }
    // Before the size check, because a flat image cannot take its size
    // from a backing file.
    if is_vmdk_flat_create(args) || is_vmdk_split_flat_create(args) {
        validate_vmdk_flat_create_args(args)?;
    }
    // Before it for the same reason: a split sparse image takes no
    // backing file either, so there is no size to take from one.
    if is_vmdk_split_sparse_create(args) {
        validate_vmdk_split_sparse_create_args(args)?;
    }
    // Before the size check too, so that `-b` without a size is told
    // that a fixed VHDX takes no backing file, not that it needs a size.
    if is_vhdx_fixed_create(args) {
        validate_vhdx_fixed_create_args(args)?;
    }
    if args.size.is_none() && args.backing.is_none() {
        return Err("create: either SIZE or -b BACKING must be provided".into());
    }
    if let Some(ref backing) = args.backing {
        refuse_windows_backing_argument("create", backing)?;
    }

    // Sector size: only 512 is supported. Larger sector sizes
    // are valid per the call-table ABI but the create metadata
    // layouts in `crates/create` were sized for 512-byte alignment
    // (per-format header / descriptor / footer offsets), and the
    // guest's sector-by-sector write loop would conflate multiple
    // metadata regions into a single big sector if asked. Lifting
    // this needs the planner to emit coalesced sector-sized writes.
    if args.sector_size != 512 {
        return Err(format!(
            "create: --sector-size must be 512 \
             (larger sector sizes are not yet implemented; got {})",
            args.sector_size
        )
        .into());
    }

    // Per-format option validation. Each ignores the default 0
    // sentinel (filled in by the per-format handler later).
    if args.cluster_size != 0
        && (args.cluster_size < 512
            || args.cluster_size > (2 << 20)
            || !args.cluster_size.is_power_of_two())
    {
        return Err(format!(
            "create: --cluster-size must be a power of 2 in 512..=2 MiB (got {})",
            args.cluster_size
        )
        .into());
    }
    if args.refcount_bits != 0 && !matches!(args.refcount_bits, 1 | 2 | 4 | 8 | 16 | 32 | 64) {
        return Err(format!(
            "create: --refcount-bits must be one of 1,2,4,8,16,32,64 (got {})",
            args.refcount_bits
        )
        .into());
    }
    if args.grain_size != 0
        && (args.grain_size < 4096 || args.grain_size > 65536 || !args.grain_size.is_power_of_two())
    {
        return Err(format!(
            "create: --grain-size must be a power of 2 in [4 KiB, 64 KiB] (got {})",
            args.grain_size
        )
        .into());
    }
    if args.block_size != 0 && !args.block_size.is_power_of_two() {
        return Err(format!(
            "create: --block-size must be a power of 2 (got {})",
            args.block_size
        )
        .into());
    }

    // Subformat must be valid for the chosen target.
    match args.target_format.as_str() {
        "vmdk" => {
            if !matches!(
                args.subformat.as_str(),
                "" | "monolithicSparse"
                    | "streamOptimized"
                    | "monolithicFlat"
                    | "twoGbMaxExtentSparse"
                    | "twoGbMaxExtentFlat"
            ) {
                return Err(format!(
                    "create: --subformat '{}' is not valid for vmdk (expected monolithicSparse, \
                     streamOptimized, monolithicFlat, twoGbMaxExtentSparse, or \
                     twoGbMaxExtentFlat)",
                    args.subformat
                )
                .into());
            }
        }
        "vpc" => {
            if !matches!(args.subformat.as_str(), "" | "dynamic" | "fixed") {
                return Err(format!(
                    "create: --subformat '{}' is not valid for vpc (expected dynamic or fixed)",
                    args.subformat
                )
                .into());
            }
        }
        "vhdx" => {
            if !matches!(args.subformat.as_str(), "" | "dynamic" | "fixed") {
                return Err(format!(
                    "create: --subformat '{}' is not valid for vhdx (expected dynamic or fixed)",
                    args.subformat
                )
                .into());
            }
        }
        _ => {
            if !args.subformat.is_empty() {
                return Err(format!(
                    "create: --subformat is only valid with -f vmdk, -f vpc or -f vhdx (got -f {})",
                    args.target_format
                )
                .into());
            }
        }
    }

    // Preallocation accept set:
    //   off       — any format (default)
    //   metadata  — qcow2 only (raw has no metadata to preallocate, and
    //               qemu refuses it for vmdk, vpc and vhdx)
    //   falloc    — raw, qcow2, and vmdk/vpc/vhdx as a no-op
    //   full      — raw, qcow2, and vmdk/vpc/vhdx as a no-op
    // The no-op formats write the image off would, as qemu does.
    match (args.target_format.as_str(), args.preallocation.as_str()) {
        (_, "off") => {}
        ("raw", "metadata") => {
            return Err("create: --preallocation=metadata is not valid for raw \
                 (raw has no metadata to preallocate)"
                .into());
        }
        ("qcow2", "metadata") | ("raw" | "qcow2", "falloc") | ("raw" | "qcow2", "full") => {}
        ("vmdk" | "vpc" | "vhdx", "falloc" | "full") => {}
        ("vmdk" | "vpc" | "vhdx", "metadata") => {
            return Err(preallocation_metadata_refusal("create", &args.target_format).into());
        }
        (_, other) => {
            return Err(format!("create: unknown --preallocation '{}'", other).into());
        }
    }

    // Raw doesn't support backing. Reject explicitly.
    if args.target_format == "raw" && args.backing.is_some() {
        return Err("create: -f raw does not support -b BACKING (raw images \
                    have no backing-file concept)"
            .into());
    }

    // Backing without -F and without -u: match modern qemu-img and refuse.
    if args.backing.is_some() && args.backing_format.is_none() && !args.backing_unsafe {
        return Err("create: -b BACKING requires either -F BACKING_FORMAT or \
                    -u (backing-unsafe). Refusing to guess the backing format \
                    matches modern qemu-img."
            .into());
    }

    // Size, when provided, must parse to a non-zero value and stay
    // within the host's off_t range — the preallocation path casts
    // virtual_size to libc::off_t (i64), and values above i64::MAX
    // wrap to negative offsets, which would fail with EINVAL but
    // shouldn't reach the syscall in the first place.
    if let Some(ref s) = args.size {
        // Two sizes, because two checks want different ones. The
        // recorded size is the rounded one -- it is what gets written
        // into the header and passed to the preallocation syscall, so
        // it is the value that has to fit in an `off_t`.
        let requested = parse_memory_size(s)?;
        let recorded = create_recorded_size(s)?;
        if recorded == 0 {
            return Err("create: SIZE must be greater than zero".into());
        }
        if recorded > i64::MAX as u64 {
            // The check is on the recorded size, because that is what
            // reaches the preallocation syscall, but the message names
            // the size the user typed -- and says what it rounded to
            // when the two differ, so a number below the stated
            // maximum does not look like a contradiction, which is
            // how it read when this named `recorded`.
            //
            // Rounding moved this boundary down by up to 511 bytes,
            // and nothing usable is on the far side of it. Measured
            // against qemu-img 10.0.13 at 9223372036854775300: raw,
            // qcow2, vpc and vhdx all refuse it outright, and vmdk
            // writes a descriptor it then cannot reopen ("Could not
            // refresh total sector count: File too large"). So the
            // only parity instar gives up here is the right to
            // produce an image no tool can read.
            if recorded == requested {
                return Err(format!(
                    "create: SIZE {requested} exceeds the maximum representable \
                     size ({})",
                    i64::MAX
                )
                .into());
            }
            return Err(format!(
                "create: SIZE {requested} rounds up to {recorded}, which exceeds \
                 the maximum representable size ({})",
                i64::MAX
            )
            .into());
        }
        // The VHDX ceiling is checked against the size as asked for, so
        // the message names the number the user typed. The outcome is
        // the same either way: the maximum is itself a multiple of 512,
        // so no size rounds across it.
        //
        // A size taken from `-b` instead is only known in the guest,
        // whose layout refuses it there.
        if args.target_format == "vhdx" {
            check_vhdx_virtual_size("create", requested)?;
        }
    }

    Ok(())
}

/// The error for a compare result the guest flagged as a failure
/// rather than a verdict (issue #807).
///
/// A failed read names the image and the virtual offset, and is a
/// [`CompareReadError`] so it exits with qemu-img's read-error code.
/// A setup failure has no offset and the guest does not say which
/// image it was, so the message says only that nothing was compared;
/// the guest's own reason is in its `--verbose` output.
///
/// The two names are the ones the inputs are reported under rather than the
/// argument strings, so an input with no path is named by its URL and a
/// `file://` URL by the path it reduces to.
fn compare_failure_error(
    name1: &str,
    name2: &str,
    flags: u32,
    offset: u64,
) -> Box<dyn std::error::Error> {
    if flags & shared::CompareResult::FLAG_READ_FAILED != 0 {
        let (which, path) = if flags & shared::CompareResult::FLAG_FAILED_IMAGE2 != 0 {
            ("second", name2)
        } else {
            ("first", name1)
        };
        Box::new(CompareReadError(format!(
            "compare: reading the {which} image, {}, failed at virtual offset {offset} \
             ({offset:#x}); the images were not compared",
            terminal_safe_path(Path::new(path))
        )))
    } else {
        "compare: the guest could not set up a comparison of the two images, so nothing \
         was compared (--verbose shows the guest's reason)"
            .into()
    }
}

/// Print compare result in human-readable or JSON format.
///
/// Human output matches qemu-img compare (all output to stdout):
/// - Identical: "Images are identical.\n"
/// - Different: "Content mismatch at offset {offset}!\n"
/// - Size warning (non-strict): "Warning: Image size mismatch!\n"
/// - Size strict: "Strict mode: Image size mismatch!\n"
///
/// A result with a failure flag set is not a verdict and must not
/// reach this function; [`compare_failure_error`] renders it.
fn print_compare_result(msg: &guest_::GuestMessage, output_format: &str, strict: bool) {
    if let Some(guest_::GuestMessage_::Payload::CompareResult(result)) = &msg.payload {
        debug_assert!(
            !shared::CompareResult::flags_report_failure(result.flags),
            "a failure is not a verdict (#807)"
        );
        if output_format == "json" {
            print_compare_result_json(result);
            return;
        }

        // Human-readable output (matches qemu-img compare exactly)
        // All output goes to stdout to match qemu-img behavior
        let size_mismatch = (result.flags & 1) != 0; // FLAG_SIZE_MISMATCH

        if size_mismatch {
            if strict {
                println!("Strict mode: Image size mismatch!");
            } else {
                println!("Warning: Image size mismatch!");
            }
        }

        if !strict || !size_mismatch {
            if result.identical {
                println!("Images are identical.");
            } else {
                println!(
                    "Content mismatch at offset {}!",
                    result.first_mismatch_offset
                );
            }
        }
    }
}

/// Print compare result in JSON format
fn print_compare_result_json(result: &guest_protocol::guest_::CompareResultMessage) {
    let size_mismatch = (result.flags & 1) != 0;

    println!("{{");
    println!("    \"identical\": {},", result.identical);
    println!(
        "    \"first-mismatch-offset\": {},",
        result.first_mismatch_offset
    );
    println!(
        "    \"total-bytes-compared\": {},",
        result.total_bytes_compared
    );
    println!("    \"size-mismatch\": {size_mismatch}");
    println!("}}");
}

#[cfg(test)]
mod create_option_tests {
    //! Unit tests for `parse_create_o_options` and its helpers.
    //!
    //! Tests live next to the parser rather than in tests/ so they
    //! don't require the integration-test harness (no KVM, no
    //! testdata). Integration coverage of the wired path lives in
    //! tests/test_create.py.
    use super::*;

    fn s(v: &str) -> Vec<String> {
        vec![v.to_string()]
    }

    #[test]
    fn empty_overrides_parse_cleanly() {
        let o = parse_create_o_options("qcow2", &[]).unwrap();
        assert!(o.cluster_size.is_none());
        assert!(o.size.is_none());
        assert!(o.backing_file.is_none());
    }

    #[test]
    fn qcow2_all_keys_parse() {
        let o = parse_create_o_options(
            "qcow2",
            &s(
                "cluster_size=4k,refcount_bits=8,extended_l2=on,lazy_refcounts=yes,\
                compat=0.10,preallocation=off,size=64M,backing_file=p.qcow2,\
                backing_fmt=qcow2,compression_type=zlib",
            ),
        )
        .unwrap();
        assert_eq!(o.cluster_size, Some(4096));
        assert_eq!(o.refcount_bits, Some(8));
        assert_eq!(o.extended_l2, Some(true));
        assert_eq!(o.lazy_refcounts, Some(true));
        assert_eq!(o.compat_v3, Some(false));
        assert_eq!(o.preallocation, Some("off"));
        assert_eq!(o.size, Some(64 * 1024 * 1024));
        assert_eq!(o.backing_file.as_deref(), Some("p.qcow2"));
        assert_eq!(o.backing_fmt, Some("qcow2"));
    }

    #[test]
    fn vmdk_subformat_and_grain() {
        let o =
            parse_create_o_options("vmdk", &s("subformat=streamOptimized,grain_size=16k")).unwrap();
        assert_eq!(o.vmdk_subformat, Some(1));
        assert_eq!(o.grain_size, Some(16 * 1024));
    }

    #[test]
    fn vmdk_monolithic_flat_parses() {
        let o = parse_create_o_options("vmdk", &s("subformat=monolithicFlat")).unwrap();
        assert_eq!(o.vmdk_subformat, Some(2));
    }

    #[test]
    fn vmdk_zeroed_grain_is_stored() {
        let o = parse_create_o_options("vmdk", &s("zeroed_grain=on")).unwrap();
        assert_eq!(o.zeroed_grain, Some(true));
        let o = parse_create_o_options("vmdk", &s("zeroed_grain=off")).unwrap();
        assert_eq!(o.zeroed_grain, Some(false));
        let err = parse_create_o_options("vmdk", &s("zeroed_grain=maybe"))
            .unwrap_err()
            .to_string();
        assert!(err.contains("zeroed_grain"), "{}", err);
    }

    #[test]
    fn vpc_subformat_fixed() {
        let o = parse_create_o_options("vpc", &s("subformat=fixed")).unwrap();
        assert_eq!(o.vhd_subformat, Some(1));
    }

    #[test]
    fn vhdx_block_size() {
        let o = parse_create_o_options("vhdx", &s("block_size=8M")).unwrap();
        assert_eq!(o.block_size, Some(8 * 1024 * 1024));
    }

    #[test]
    fn raw_size_and_preallocation() {
        let o = parse_create_o_options("raw", &s("size=4M,preallocation=falloc")).unwrap();
        assert_eq!(o.size, Some(4 * 1024 * 1024));
        assert_eq!(o.preallocation, Some("falloc"));
    }

    #[test]
    fn unknown_key_errors_with_target_name() {
        let err = parse_create_o_options("qcow2", &s("nonsense=1"))
            .unwrap_err()
            .to_string();
        assert!(err.contains("nonsense"), "error did not mention key: {err}");
        assert!(err.contains("qcow2"), "error did not mention target: {err}");
    }

    #[test]
    fn bad_cluster_size_value_errors() {
        let err = parse_create_o_options("qcow2", &s("cluster_size=zzz"))
            .unwrap_err()
            .to_string();
        assert!(err.contains("cluster_size"), "error mentions key: {err}");
    }

    #[test]
    fn bad_compat_value_errors() {
        let err = parse_create_o_options("qcow2", &s("compat=2.0"))
            .unwrap_err()
            .to_string();
        assert!(err.contains("compat"));
    }

    #[test]
    fn last_wins_across_multiple_o_invocations() {
        let raw = vec![
            "cluster_size=512".to_string(),
            "cluster_size=4k".to_string(),
        ];
        let o = parse_create_o_options("qcow2", &raw).unwrap();
        assert_eq!(o.cluster_size, Some(4096));
    }

    #[test]
    fn last_wins_within_single_o_invocation() {
        let o = parse_create_o_options("qcow2", &s("cluster_size=512,cluster_size=4k")).unwrap();
        assert_eq!(o.cluster_size, Some(4096));
    }

    #[test]
    fn encrypt_keys_return_not_implemented_error() {
        let err = parse_create_o_options("qcow2", &s("encrypt.cipher=aes"))
            .unwrap_err()
            .to_string();
        assert!(err.contains("encrypt"));
        assert!(err.contains("not implemented"));
    }

    #[test]
    fn data_file_returns_not_implemented_error() {
        let err = parse_create_o_options("qcow2", &s("data_file=ext.bin"))
            .unwrap_err()
            .to_string();
        assert!(err.contains("data_file"));
        assert!(err.contains("not implemented"));
    }

    #[test]
    fn qcow2_preallocation_metadata_accepted() {
        let o = parse_create_o_options("qcow2", &s("preallocation=metadata")).unwrap();
        assert_eq!(o.preallocation, Some("metadata"));
    }

    #[test]
    fn qcow2_preallocation_falloc_accepted() {
        let o = parse_create_o_options("qcow2", &s("preallocation=falloc")).unwrap();
        assert_eq!(o.preallocation, Some("falloc"));
    }

    #[test]
    fn qcow2_preallocation_full_accepted() {
        let o = parse_create_o_options("qcow2", &s("preallocation=full")).unwrap();
        assert_eq!(o.preallocation, Some("full"));
    }

    #[test]
    fn raw_preallocation_metadata_rejected() {
        let err = parse_create_o_options("raw", &s("preallocation=metadata"))
            .unwrap_err()
            .to_string();
        assert!(err.contains("raw has no metadata"));
    }

    #[test]
    fn raw_preallocation_full_accepted() {
        let o = parse_create_o_options("raw", &s("preallocation=full")).unwrap();
        assert_eq!(o.preallocation, Some("full"));
    }

    #[test]
    fn noop_preallocation_formats_accept_off_falloc_and_full() {
        for fmt in ["vmdk", "vpc", "vhdx"] {
            for mode in ["off", "falloc", "full"] {
                let o =
                    parse_create_o_options(fmt, &s(&format!("preallocation={}", mode))).unwrap();
                assert_eq!(o.preallocation, Some(mode), "{} {}", fmt, mode);
            }
        }
    }

    #[test]
    fn noop_preallocation_formats_refuse_metadata() {
        for fmt in ["vmdk", "vpc", "vhdx"] {
            let err = parse_create_o_options(fmt, &s("preallocation=metadata"))
                .unwrap_err()
                .to_string();
            assert_eq!(
                err,
                format!(
                    "create: preallocation=metadata is not supported for {}",
                    fmt
                )
            );
        }
    }

    #[test]
    fn noop_preallocation_formats_refuse_unknown_mode() {
        for fmt in ["vmdk", "vpc", "vhdx"] {
            let err = parse_create_o_options(fmt, &s("preallocation=bogus"))
                .unwrap_err()
                .to_string();
            assert!(err.contains("bad value 'bogus'"), "{}: {}", fmt, err);
        }
    }

    #[test]
    fn measure_o_preallocation_noop_formats() {
        for fmt in ["vmdk", "vpc", "vhdx"] {
            for mode in ["off", "falloc", "full", "metadata"] {
                let o = parse_o_options(fmt, &s(&format!("preallocation={}", mode))).unwrap();
                assert_eq!(o.preallocation, Some(mode), "{} {}", fmt, mode);
            }
            let err = parse_o_options(fmt, &s("preallocation=bogus"))
                .unwrap_err()
                .to_string();
            assert!(err.contains("bad value 'bogus'"), "{}: {}", fmt, err);
        }
    }

    #[test]
    fn measure_o_vhdx_subformat_parses() {
        let fixed = parse_o_options("vhdx", &s("subformat=fixed")).unwrap();
        assert_eq!(fixed.vhdx_fixed, Some(true));
        let dynamic = parse_o_options("vhdx", &s("subformat=dynamic")).unwrap();
        assert_eq!(dynamic.vhdx_fixed, Some(false));
        let err = parse_o_options("vhdx", &s("subformat=bogus"))
            .unwrap_err()
            .to_string();
        assert!(err.contains("bad value 'bogus'"), "{}", err);
    }

    /// measure's `-o subformat` and create's are separate parsers over
    /// one config byte the guest decodes, so a name that means a
    /// different number on each side would have measure predicting one
    /// layout and create writing another.
    #[test]
    fn measure_o_vmdk_subformat_agrees_with_create() {
        for name in [
            "monolithicSparse",
            "streamOptimized",
            "monolithicFlat",
            "twoGbMaxExtentSparse",
            "twoGbMaxExtentFlat",
        ] {
            let o = parse_o_options("vmdk", &s(&format!("subformat={}", name))).unwrap();
            let c = parse_create_o_options("vmdk", &s(&format!("subformat={}", name))).unwrap();
            assert!(o.vmdk_subformat.is_some(), "{}", name);
            assert_eq!(o.vmdk_subformat, c.vmdk_subformat, "{}", name);
        }
        let err = parse_o_options("vmdk", &s("subformat=bogus"))
            .unwrap_err()
            .to_string();
        assert!(err.contains("bad value 'bogus'"), "{}", err);
        assert!(err.contains("twoGbMaxExtentSparse"), "{}", err);
    }

    /// clap's accepted list and the `-o` parser's are separate gates on
    /// the same option, and `-o` is applied after `--subformat`, so a
    /// name one accepts and the other does not is a spelling that works
    /// only one way round.
    #[test]
    fn measure_subformat_flag_accepts_the_split_subformats() {
        for name in [
            "monolithicSparse",
            "streamOptimized",
            "monolithicFlat",
            "twoGbMaxExtentSparse",
            "twoGbMaxExtentFlat",
        ] {
            let args = parse_measure_cli(&["-O", "vmdk", "--size", "1G", "--subformat", name]);
            assert_eq!(args.subformat, name);
            assert!(
                parse_o_options("vmdk", &s(&format!("subformat={}", name))).is_ok(),
                "{}",
                name
            );
        }
        let full = ["instar", "measure", "-O", "vmdk", "--subformat", "bogus"];
        assert!(Cli::try_parse_from(full).is_err());
    }

    /// `instar measure ARGV...` as clap parses it, before `-o` is applied.
    fn parse_measure_cli(argv: &[&str]) -> MeasureArgs {
        use clap::Parser;
        let full = ["instar", "measure"].iter().chain(argv.iter());
        let cli = Cli::try_parse_from(full).expect("clap parse");
        match cli.command {
            Commands::Measure(args) => args,
            _ => panic!("not a measure command"),
        }
    }

    fn create_args(fmt: &str, mode: &str) -> CreateArgs {
        parse_create_cli(&["-f", fmt, "--preallocation", mode, "image.img", "1M"])
    }

    /// `instar create ARGV...` as clap parses it, before `-o` is applied.
    fn parse_create_cli(argv: &[&str]) -> CreateArgs {
        use clap::Parser;
        let full = ["instar", "create"].iter().chain(argv.iter());
        let cli = Cli::try_parse_from(full).expect("clap parse");
        match cli.command {
            Commands::Create(args) => args,
            other => panic!("expected Create, got {other:?}"),
        }
    }

    /// The error `instar create ARGV...` stops with before any file is
    /// opened, or the resolved arguments.
    fn resolve(argv: &[&str]) -> Result<CreateArgs, String> {
        resolve_create_args(parse_create_cli(argv)).map_err(|e| e.to_string())
    }

    const FLAT_O: &str = "subformat=monolithicFlat";

    #[test]
    fn create_refuses_the_top_sector_and_names_the_size_that_was_typed() {
        // Rounding every create size up to a sector moved this
        // boundary: a size in the last 511 bytes below 2^63 rounds up
        // to 2^63, which no longer fits an `off_t`, so it is refused
        // where it previously reached the preallocation syscall.
        // Measured against qemu-img 10.0.13, nothing usable is lost:
        // raw, qcow2, vpc and vhdx refuse those sizes too, and vmdk
        // writes a descriptor it cannot reopen.
        //
        // What the message says is the point of the test: it names the
        // number the user typed, not the rounded one, which would read
        // as a contradiction for any size below the stated maximum.
        let max = i64::MAX as u64; // 9223372036854775807, not a sector multiple
        let err = resolve(&["-f", "qcow2", "t.qcow2", &max.to_string()]).unwrap_err();
        assert_eq!(
            err,
            format!(
                "create: SIZE {max} rounds up to {}, which exceeds the maximum \
                 representable size ({max})",
                1u64 << 63,
            )
        );
        // Every size in that 511-byte window rounds, so the arm that
        // names one number needs a size that is a sector multiple
        // already and still above the ceiling: 2^63 exactly, the
        // first one there.
        let exact = 1u64 << 63;
        let err = resolve(&["-f", "qcow2", "t.qcow2", &exact.to_string()]).unwrap_err();
        assert_eq!(
            err,
            format!("create: SIZE {exact} exceeds the maximum representable size ({max})")
        );
        // The last sector multiple below the ceiling is accepted here:
        // the host check is about `off_t`, and the per-format limits
        // are the guest's to apply.
        let top_sector = (1u64 << 63) - 512;
        assert!(resolve(&["-f", "qcow2", "t.qcow2", &top_sector.to_string()]).is_ok());
    }

    #[test]
    fn vhdx_size_above_the_ceiling_is_refused_before_any_file_is_opened() {
        let max = vhdx::MAX_VIRTUAL_SIZE.to_string();
        assert!(resolve(&["-f", "vhdx", "t.vhdx", &max]).is_ok());
        for size in [vhdx::MAX_VIRTUAL_SIZE + 1, vhdx::MAX_VIRTUAL_SIZE + 512] {
            let size = size.to_string();
            let err = resolve(&["-f", "vhdx", "t.vhdx", &size]).unwrap_err();
            assert_eq!(
                err,
                format!(
                    "create: virtual size {size} exceeds the VHDX maximum of 64 TiB \
                     (70368744177664 bytes)"
                )
            );
            // `-o size=` is applied before validation, so it is refused too.
            let o = format!("size={size}");
            assert!(resolve(&["-f", "vhdx", "-o", &o, "t.vhdx"]).is_err());
        }
        // The limit is VHDX's own.
        let above = (vhdx::MAX_VIRTUAL_SIZE + 512).to_string();
        assert!(resolve(&["-f", "qcow2", "t.qcow2", &above]).is_ok());
    }

    #[test]
    fn flat_subformat_spellings_resolve_alike() {
        for argv in [
            &["-f", "vmdk", "-o", FLAT_O, "f.vmdk", "1M"][..],
            &[
                "-f",
                "vmdk",
                "--subformat",
                "monolithicFlat",
                "f.vmdk",
                "1M",
            ][..],
        ] {
            let args = resolve(argv).unwrap();
            assert!(is_vmdk_flat_create(&args), "{:?}", argv);
        }
        let sparse = resolve(&["-f", "vmdk", "f.vmdk", "1M"]).unwrap();
        assert!(!is_vmdk_flat_create(&sparse));
    }

    #[test]
    fn flat_refuses_a_backing_file() {
        let want = "create: vmdk monolithicFlat cannot have a backing file";
        for argv in [
            &[
                "-f", "vmdk", "-o", FLAT_O, "-b", "b.vmdk", "-F", "vmdk", "f.vmdk", "1M",
            ][..],
            &[
                "-f",
                "vmdk",
                "--subformat",
                "monolithicFlat",
                "-b",
                "b.vmdk",
                "-u",
                "f.vmdk",
            ][..],
            &[
                "-f",
                "vmdk",
                "-o",
                "subformat=monolithicFlat,backing_file=b.vmdk",
                "f.vmdk",
                "1M",
            ][..],
        ] {
            assert_eq!(resolve(argv).unwrap_err(), want, "{:?}", argv);
        }
    }

    #[test]
    fn flat_requires_a_size() {
        let err = resolve(&["-f", "vmdk", "-o", FLAT_O, "f.vmdk"]).unwrap_err();
        assert_eq!(err, "create: vmdk monolithicFlat requires SIZE");
        resolve(&[
            "-f",
            "vmdk",
            "-o",
            "subformat=monolithicFlat,size=1M",
            "f.vmdk",
        ])
        .unwrap();
    }

    #[test]
    fn flat_refuses_zeroed_grain_on() {
        let err = resolve(&[
            "-f",
            "vmdk",
            "-o",
            "subformat=monolithicFlat,zeroed_grain=on",
            "f.vmdk",
            "1M",
        ])
        .unwrap_err();
        assert_eq!(
            err,
            "create: vmdk monolithicFlat cannot enable zeroed_grain"
        );
        resolve(&[
            "-f",
            "vmdk",
            "-o",
            "subformat=monolithicFlat,zeroed_grain=off",
            "f.vmdk",
            "1M",
        ])
        .unwrap();
        // Sparse vmdk still accepts and ignores it.
        resolve(&["-f", "vmdk", "-o", "zeroed_grain=on", "f.vmdk", "1M"]).unwrap();
    }

    /// Run `instar create ARGV...` through resolution and routing, as
    /// `main` does.
    fn run_create_cli(argv: &[&str]) -> Result<(), String> {
        let args = resolve_create_args(parse_create_cli(argv)).map_err(|e| e.to_string())?;
        run_create(args, false).map_err(|e| e.to_string())
    }

    /// Both spellings reach the split writer: three extents for 5 GiB,
    /// at the lengths the layout gives them, and a descriptor of the
    /// split type. The `-o` spelling goes through a number and back, so
    /// this also catches it being mapped to some other subformat.
    #[test]
    fn split_flat_subformat_is_created_by_both_spellings() {
        for (name, spelling) in [
            ("o", &["-o", "subformat=twoGbMaxExtentFlat"][..]),
            ("flag", &["--subformat", "twoGbMaxExtentFlat"][..]),
        ] {
            let dir = tempfile::tempdir().unwrap();
            let out = dir.path().join(format!("{name}.vmdk"));
            let mut argv = vec!["-q", "-f", "vmdk"];
            argv.extend_from_slice(spelling);
            argv.extend_from_slice(&[out.to_str().unwrap(), "5G"]);
            run_create_cli(&argv).unwrap();

            let text = std::fs::read_to_string(&out).unwrap();
            assert!(
                text.contains("createType=\"twoGbMaxExtentFlat\""),
                "{name}: {text}"
            );
            let gib = 1024u64 * 1024 * 1024;
            for (i, want) in [(1, 2 * gib), (2, 2 * gib), (3, gib)] {
                let extent = dir.path().join(format!("{name}-f{i:03}.vmdk"));
                let len = std::fs::metadata(&extent)
                    .unwrap_or_else(|e| panic!("{name}: extent {i}: {e}"))
                    .len();
                assert_eq!(len, want, "{name}: extent {i}");
            }
            assert!(!dir.path().join(format!("{name}-f004.vmdk")).exists());
            assert!(!dir.path().join(format!("{name}-flat.vmdk")).exists());
        }
    }

    #[test]
    fn split_flat_resolves_to_the_split_route_only() {
        for argv in [
            &[
                "-f",
                "vmdk",
                "-o",
                "subformat=twoGbMaxExtentFlat",
                "s.vmdk",
                "5G",
            ][..],
            &[
                "-f",
                "vmdk",
                "--subformat",
                "twoGbMaxExtentFlat",
                "s.vmdk",
                "5G",
            ][..],
        ] {
            let args = resolve(argv).unwrap();
            assert!(is_vmdk_split_flat_create(&args), "{:?}", argv);
            assert!(!is_vmdk_flat_create(&args), "{:?}", argv);
        }
        let single = resolve(&["-f", "vmdk", "-o", FLAT_O, "f.vmdk", "1M"]).unwrap();
        assert!(!is_vmdk_split_flat_create(&single));
        let sparse = resolve(&["-f", "vmdk", "f.vmdk", "1M"]).unwrap();
        assert!(!is_vmdk_split_flat_create(&sparse));
        assert_eq!(sparse.subformat, "");
    }

    /// Both spellings reach the split sparse writer, and neither is
    /// mistaken for the subformat next to it: the `-o` route and the
    /// `--subformat` route resolve to the same arguments, and clap
    /// lists the name.
    #[test]
    fn split_sparse_subformat_spellings_resolve_alike() {
        for argv in [
            &[
                "-f",
                "vmdk",
                "-o",
                "subformat=twoGbMaxExtentSparse",
                "s.vmdk",
                "5G",
            ][..],
            &[
                "-f",
                "vmdk",
                "--subformat",
                "twoGbMaxExtentSparse",
                "s.vmdk",
                "5G",
            ][..],
        ] {
            let args = resolve(argv).unwrap();
            assert!(is_vmdk_split_sparse_create(&args), "{:?}", argv);
            assert!(!is_vmdk_split_flat_create(&args), "{:?}", argv);
            assert!(!is_vmdk_flat_create(&args), "{:?}", argv);
        }
        let flat = resolve(&[
            "-f",
            "vmdk",
            "-o",
            "subformat=twoGbMaxExtentFlat",
            "s.vmdk",
            "5G",
        ])
        .unwrap();
        assert!(!is_vmdk_split_sparse_create(&flat));
        let single = resolve(&["-f", "vmdk", "f.vmdk", "1M"]).unwrap();
        assert!(!is_vmdk_split_sparse_create(&single));
    }

    /// A split sparse image takes the options a split flat one cannot,
    /// and refuses the one no split image can carry.
    #[test]
    fn split_sparse_takes_a_grain_and_refuses_a_parent() {
        let sub = "subformat=twoGbMaxExtentSparse";
        let err = resolve(&["-f", "vmdk", "-o", sub, "-b", "p.vmdk", "s.vmdk"]).unwrap_err();
        assert_eq!(
            err,
            "create: vmdk twoGbMaxExtentSparse cannot have a backing file"
        );
        let err = resolve(&["-f", "vmdk", "-o", sub, "s.vmdk"]).unwrap_err();
        assert_eq!(err, "create: vmdk twoGbMaxExtentSparse requires SIZE");

        // A grain and a zeroed_grain are what this subformat takes and
        // the flat one refuses: it has grains to size, and a grain the
        // whole 4 KiB..64 KiB range is accepted for, as monolithicSparse
        // accepts one.
        for grain in ["4096", "8192", "65536"] {
            let o = format!("{sub},grain_size={grain}");
            let args = resolve(&["-f", "vmdk", "-o", &o, "s.vmdk", "5G"]).unwrap();
            assert_eq!(args.grain_size, grain.parse::<u32>().unwrap());
        }
        let o = format!("{sub},zeroed_grain=on");
        resolve(&["-f", "vmdk", "-o", &o, "s.vmdk", "5G"]).expect("ignored, as for every sparse");
        // And the grain is still held to the range every sparse vmdk is.
        let o = format!("{sub},grain_size=2048");
        let err = resolve(&["-f", "vmdk", "-o", &o, "s.vmdk", "5G"]).unwrap_err();
        assert!(err.contains("--grain-size must be a power of 2"), "{err}");
    }

    #[test]
    fn existing_vmdk_subformats_still_resolve_to_themselves() {
        for sub in [
            "monolithicSparse",
            "streamOptimized",
            "monolithicFlat",
            "twoGbMaxExtentSparse",
            "twoGbMaxExtentFlat",
        ] {
            let o = format!("subformat={sub}");
            let args = resolve(&["-f", "vmdk", "-o", &o, "f.vmdk", "1M"]).unwrap();
            assert_eq!(args.subformat, sub);
        }
        let err = resolve(&["-f", "vmdk", "-o", "subformat=bogus", "f.vmdk", "1M"]).unwrap_err();
        assert!(err.starts_with("create: bad value 'bogus'"), "{err}");
        // Every subformat the parser numbers is named again on the way
        // back out, so a number cannot arrive as a different subformat.
        assert!(err.contains("twoGbMaxExtentSparse"), "{err}");
    }

    /// The guest dispatch is reached only by the two subformats whose
    /// bytes the guest writes whole. The three the host writes itself
    /// are routed away before any guest loads, and one arriving here
    /// would be a routing mistake -- reported as one, rather than
    /// becoming a monolithicSparse image that exits 0.
    #[test]
    fn only_the_guest_written_vmdk_subformats_reach_the_guest_dispatch() {
        let numbered = |sub: &str| {
            let args = if sub.is_empty() {
                resolve(&["-f", "vmdk", "f.vmdk", "1M"]).unwrap()
            } else {
                let o = format!("subformat={sub}");
                resolve(&["-f", "vmdk", "-o", &o, "f.vmdk", "1M"]).unwrap()
            };
            create_vmdk_subformat(&args)
        };
        assert_eq!(numbered("").unwrap(), 0);
        assert_eq!(numbered("monolithicSparse").unwrap(), 0);
        assert_eq!(numbered("streamOptimized").unwrap(), 1);
        for host_written in [
            "monolithicFlat",
            "twoGbMaxExtentSparse",
            "twoGbMaxExtentFlat",
        ] {
            let err = numbered(host_written).unwrap_err().to_string();
            assert!(err.starts_with("internal error: create: "), "{err}");
            assert!(err.contains(host_written), "{err}");
        }
        // A vpc or vhdx create carries its own subformat in the same
        // field and sends no vmdk number at all.
        // A vpc or vhdx create carries its own subformat in the same
        // field and sends no vmdk number at all, and the same holds the
        // other way about: a vmdk name produces no vhd number.
        let fixed = resolve(&["-f", "vhdx", "--subformat", "fixed", "f.vhdx", "1M"]).unwrap();
        assert_eq!(create_vmdk_subformat(&fixed).unwrap(), 0);
        assert_eq!(create_vhd_subformat(&fixed).unwrap(), 1);
        let dynamic = resolve(&["-f", "vpc", "f.vhd", "1M"]).unwrap();
        assert_eq!(create_vhd_subformat(&dynamic).unwrap(), 0);
        let stream = resolve(&[
            "-f",
            "vmdk",
            "-o",
            "subformat=streamOptimized",
            "f.vmdk",
            "1M",
        ])
        .unwrap();
        assert_eq!(create_vhd_subformat(&stream).unwrap(), 0);
    }

    /// A split flat image takes the options a monolithicFlat one cannot,
    /// refused under its own name.
    #[test]
    fn split_flat_refuses_what_flat_refuses() {
        let sub = "subformat=twoGbMaxExtentFlat";
        let err = resolve(&["-f", "vmdk", "-o", sub, "-b", "p.vmdk", "s.vmdk"]).unwrap_err();
        assert_eq!(
            err,
            "create: vmdk twoGbMaxExtentFlat cannot have a backing file"
        );
        let err = resolve(&["-f", "vmdk", "-o", sub, "s.vmdk"]).unwrap_err();
        assert_eq!(err, "create: vmdk twoGbMaxExtentFlat requires SIZE");
        let o = format!("{sub},zeroed_grain=on");
        let err = resolve(&["-f", "vmdk", "-o", &o, "s.vmdk", "5G"]).unwrap_err();
        assert_eq!(
            err,
            "create: vmdk twoGbMaxExtentFlat cannot enable zeroed_grain"
        );
        let err = resolve(&[
            "-f",
            "vmdk",
            "-o",
            sub,
            "--grain-size",
            "4096",
            "s.vmdk",
            "5G",
        ])
        .unwrap_err();
        assert!(
            err.starts_with("create: vmdk twoGbMaxExtentFlat has no grains"),
            "{err}"
        );
        let o = format!("{sub},preallocation=metadata");
        assert!(resolve(&["-f", "vmdk", "-o", &o, "s.vmdk", "5G"]).is_err());
    }

    #[test]
    fn flat_refuses_a_grain_size() {
        let want =
            "create: vmdk monolithicFlat has no grains, so it takes no grain size (got 4096)";
        for argv in [
            &[
                "-f",
                "vmdk",
                "-o",
                "subformat=monolithicFlat,grain_size=4k",
                "f.vmdk",
                "1M",
            ][..],
            &[
                "-f",
                "vmdk",
                "-o",
                FLAT_O,
                "--grain-size",
                "4096",
                "f.vmdk",
                "1M",
            ][..],
        ] {
            assert_eq!(resolve(argv).unwrap_err(), want, "{:?}", argv);
        }
    }

    #[test]
    fn flat_preallocation_modes() {
        for mode in ["off", "falloc", "full"] {
            let o = format!("subformat=monolithicFlat,preallocation={}", mode);
            resolve(&["-f", "vmdk", "-o", &o, "f.vmdk", "1M"]).unwrap();
        }
        let err = resolve(&[
            "-f",
            "vmdk",
            "-o",
            FLAT_O,
            "--preallocation",
            "metadata",
            "f.vmdk",
            "1M",
        ])
        .unwrap_err();
        assert_eq!(
            err,
            "create: preallocation=metadata is not supported for vmdk"
        );
    }

    /// Run the flat writer for `name` in `dir` with SIZE `size`.
    fn create_flat(dir: &Path, name: &str, size: &str, extra: &[&str]) -> Result<(), String> {
        let out = dir.join(name);
        let mut argv = vec!["-q", "-f", "vmdk", "-o", FLAT_O];
        argv.extend_from_slice(extra);
        argv.push(out.to_str().unwrap());
        argv.push(size);
        let args = resolve(&argv)?;
        run_create_vmdk_flat(&args).map_err(|e| e.to_string())
    }

    #[test]
    fn flat_extent_is_rounded_up_and_full_allocates_what_off_does() {
        use std::os::unix::fs::MetadataExt;
        let dir = tempfile::tempdir().unwrap();
        let mut blocks = Vec::new();
        for mode in ["off", "full"] {
            let sub = dir.path().join(mode);
            std::fs::create_dir(&sub).unwrap();
            let pre = format!("preallocation={}", mode);
            create_flat(&sub, "out", "1000", &["-o", &pre]).unwrap();
            let extent = std::fs::metadata(sub.join("out-flat")).unwrap();
            assert_eq!(extent.len(), 1024, "{}", mode);
            blocks.push(extent.blocks());
            let text = std::fs::read_to_string(sub.join("out")).unwrap();
            assert!(text.contains("RW 2 FLAT \"out-flat\" 0\n"), "{}", text);
            assert!(text.contains("createType=\"monolithicFlat\""), "{}", text);
        }
        // Compared with off rather than zero, as a filesystem may count
        // metadata blocks against an empty sparse file.
        assert_eq!(blocks[0], blocks[1], "full should allocate what off does");
    }

    #[test]
    fn flat_truncates_existing_files() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("c.vmdk"), vec![0xAAu8; 8192]).unwrap();
        std::fs::write(dir.path().join("c-flat.vmdk"), vec![0xAAu8; 8192]).unwrap();
        create_flat(dir.path(), "c.vmdk", "4096", &[]).unwrap();
        let extent = std::fs::read(dir.path().join("c-flat.vmdk")).unwrap();
        assert_eq!(extent, vec![0u8; 4096]);
        let text = std::fs::read(dir.path().join("c.vmdk")).unwrap();
        assert!(text.starts_with(b"# Disk DescriptorFile\n"));
        assert!(!text.contains(&0xAA));
    }

    /// Half one of the create-only cleanup guarantee: a failed create
    /// does not delete a file that was there before it ran. The
    /// extent's name is taken by a directory, so opening it fails after
    /// the descriptor has been opened and truncated.
    #[test]
    fn flat_failure_keeps_the_descriptor_it_did_not_create() {
        let dir = tempfile::tempdir().unwrap();
        let descriptor = dir.path().join("c.vmdk");
        std::fs::write(&descriptor, b"old").unwrap();
        std::fs::create_dir(dir.path().join("c-flat.vmdk")).unwrap();
        let err = create_flat(dir.path(), "c.vmdk", "1M", &[]).unwrap_err();
        assert!(err.contains("c-flat.vmdk"), "{}", err);
        assert!(
            descriptor.exists(),
            "a failed create deleted a descriptor it did not create"
        );
        // Empty, because the open truncated it before the failure. The
        // guarantee is that create does not delete what it did not
        // make, not that it keeps what it overwrote; qemu-img leaves a
        // truncated file behind too.
        assert_eq!(std::fs::metadata(&descriptor).unwrap().len(), 0);
        assert!(dir.path().join("c-flat.vmdk").is_dir());
    }

    /// Half two of the same guarantee: what the run did create is still
    /// removed, so a failed create leaves no litter. Same injected
    /// failure, with no descriptor in place beforehand.
    #[test]
    fn flat_failure_removes_the_descriptor_it_created() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join("c-flat.vmdk")).unwrap();
        let err = create_flat(dir.path(), "c.vmdk", "1M", &[]).unwrap_err();
        assert!(err.contains("c-flat.vmdk"), "{}", err);
        assert!(
            !dir.path().join("c.vmdk").exists(),
            "a failed create left the descriptor it had made"
        );
        assert!(dir.path().join("c-flat.vmdk").is_dir());
    }

    /// Run the split flat writer for `name` in `dir` with SIZE `size`.
    /// The arguments are the ones clap parses rather than resolved ones;
    /// the writer reads only the filename and the size.
    fn create_split_flat(dir: &Path, name: &str, size: &str) -> Result<(), String> {
        let out = dir.join(name);
        let args = parse_create_cli(&[
            "-q",
            "-f",
            "vmdk",
            "-o",
            "subformat=twoGbMaxExtentFlat",
            out.to_str().unwrap(),
            size,
        ]);
        run_create_vmdk_split_flat(&args).map_err(|e| e.to_string())
    }

    /// A directory counts as a derived extent's path being taken, so
    /// the plan refuses before anything is opened. The descriptor the
    /// user named keeps its bytes, because the open that would have
    /// truncated it never runs.
    #[test]
    fn split_create_refuses_a_directory_at_an_extent_path() {
        let dir = tempfile::tempdir().unwrap();
        let descriptor = dir.path().join("s.vmdk");
        std::fs::write(&descriptor, b"old").unwrap();
        std::fs::create_dir(dir.path().join("s-f002.vmdk")).unwrap();
        let err = create_split_flat(dir.path(), "s.vmdk", "2049M").unwrap_err();
        assert!(err.contains("s-f002.vmdk"), "{}", err);
        assert!(err.contains("instar derived that path"), "{}", err);
        assert_eq!(std::fs::read(&descriptor).unwrap(), b"old");
        assert!(
            !dir.path().join("s-f001.vmdk").exists(),
            "a refused create opened an extent"
        );
    }

    /// The cleanup guarantee at the split entry point: the extents this
    /// run made are removed when the write fails. The failure is a
    /// directory at the descriptor's own path, which is the only one a
    /// split create can be made to take -- the plan refuses every other
    /// file it could find in place -- and because the descriptor is
    /// opened last, it fires with both extents already on disk. The
    /// assertion on where the error comes from is what keeps that true:
    /// a failure moved into the plan would leave nothing to clean up.
    ///
    /// The other half of the guarantee, that a file this run did not
    /// create is kept once truncated, cannot be reached from here at
    /// all: after the first file is opened, nothing this writer opens
    /// can be a file the user already had. It is tested in
    /// `vmdk_created_files_tests`, where the bookkeeping is.
    #[test]
    fn split_failure_removes_the_extents_it_created() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join("s.vmdk")).unwrap();
        let err = create_split_flat(dir.path(), "s.vmdk", "2049M").unwrap_err();
        assert!(err.starts_with("create: open "), "{}", err);
        assert!(err.contains("s.vmdk"), "{}", err);
        for extent in ["s-f001.vmdk", "s-f002.vmdk"] {
            assert!(
                !dir.path().join(extent).exists(),
                "a failed create left {} behind",
                extent
            );
        }
        assert!(dir.path().join("s.vmdk").is_dir());
    }

    #[test]
    fn flat_refusal_opens_nothing() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("c.vmdk"), b"old").unwrap();
        std::fs::write(dir.path().join("c-flat.vmdk"), b"old").unwrap();
        create_flat(dir.path(), "c.vmdk", "1M", &["-o", "zeroed_grain=on"]).unwrap_err();
        assert_eq!(std::fs::read(dir.path().join("c.vmdk")).unwrap(), b"old");
        assert_eq!(
            std::fs::read(dir.path().join("c-flat.vmdk")).unwrap(),
            b"old"
        );
    }

    const VHDX_FIXED_BACKING_REFUSAL: &str =
        "create: vhdx subformat=fixed cannot have a backing file";

    #[test]
    fn vhdx_subformat_parses() {
        let o = parse_create_o_options("vhdx", &s("subformat=fixed")).unwrap();
        assert_eq!(o.vhd_subformat, Some(1));
        let o = parse_create_o_options("vhdx", &s("subformat=dynamic")).unwrap();
        assert_eq!(o.vhd_subformat, Some(0));
        let err = parse_create_o_options("vhdx", &s("subformat=monolithicSparse"))
            .unwrap_err()
            .to_string();
        assert!(err.contains("expected dynamic or fixed"), "{}", err);
    }

    #[test]
    fn vhdx_block_state_zero_is_parsed_not_ignored() {
        let o = parse_create_o_options("vhdx", &s("block_state_zero=on")).unwrap();
        assert_eq!(o.block_state_zero, Some(true));
        let o = parse_create_o_options("vhdx", &s("block_state_zero=off")).unwrap();
        assert_eq!(o.block_state_zero, Some(false));
        assert_eq!(
            parse_create_o_options("vhdx", &[])
                .unwrap()
                .block_state_zero,
            None
        );
        // Refused for both subformats, as qemu-img refuses it.
        for o in [
            "block_state_zero=bogus",
            "subformat=fixed,block_state_zero=bogus",
        ] {
            let err = parse_create_o_options("vhdx", &s(o))
                .unwrap_err()
                .to_string();
            assert_eq!(
                err, "create: bad value 'bogus' for -o key 'block_state_zero' (expected on/off)",
                "{}",
                o
            );
        }
        // log_size stays accept-ignored.
        parse_create_o_options("vhdx", &s("log_size=1M")).unwrap();
    }

    #[test]
    fn vhdx_fixed_spellings_resolve_alike() {
        for argv in [
            &["-f", "vhdx", "-o", "subformat=fixed", "f.vhdx", "64M"][..],
            &["-f", "vhdx", "--subformat", "fixed", "f.vhdx", "64M"][..],
        ] {
            let args = resolve(argv).unwrap();
            assert!(is_vhdx_fixed_create(&args), "{:?}", argv);
            assert_eq!(args.block_state_zero, None, "{:?}", argv);
        }
        for argv in [
            &["-f", "vhdx", "f.vhdx", "64M"][..],
            &["-f", "vhdx", "--subformat", "dynamic", "f.vhdx", "64M"][..],
            &["-f", "vhdx", "-o", "subformat=dynamic", "f.vhdx", "64M"][..],
            // A fixed vpc is not a fixed vhdx.
            &["-f", "vpc", "--subformat", "fixed", "f.vhd", "64M"][..],
        ] {
            let args = resolve(argv).unwrap();
            assert!(!is_vhdx_fixed_create(&args), "{:?}", argv);
        }
        let args = resolve(&[
            "-f",
            "vhdx",
            "-o",
            "subformat=fixed,block_state_zero=off",
            "f.vhdx",
            "64M",
        ])
        .unwrap();
        assert_eq!(args.block_state_zero, Some(false));
    }

    #[test]
    fn vhdx_refuses_a_subformat_of_another_format() {
        let err = resolve(&[
            "-f",
            "vhdx",
            "--subformat",
            "monolithicSparse",
            "f.vhdx",
            "64M",
        ])
        .unwrap_err();
        assert_eq!(
            err,
            "create: --subformat 'monolithicSparse' is not valid for vhdx (expected dynamic or fixed)"
        );
        let err = resolve(&["-f", "qcow2", "--subformat", "fixed", "f.qcow2", "64M"]).unwrap_err();
        assert_eq!(
            err,
            "create: --subformat is only valid with -f vmdk, -f vpc or -f vhdx (got -f qcow2)"
        );
    }

    #[test]
    fn vhdx_fixed_refuses_a_backing_file() {
        for argv in [
            &[
                "-f",
                "vhdx",
                "-o",
                "subformat=fixed",
                "-b",
                "b.vhdx",
                "-F",
                "vhdx",
                "f.vhdx",
                "64M",
            ][..],
            // With no size, the backing refusal comes first.
            &[
                "-f",
                "vhdx",
                "--subformat",
                "fixed",
                "-b",
                "b.vhdx",
                "-u",
                "f.vhdx",
            ][..],
            &[
                "-f",
                "vhdx",
                "-o",
                "subformat=fixed,backing_file=b.vhdx,backing_fmt=vhdx",
                "f.vhdx",
                "64M",
            ][..],
        ] {
            assert_eq!(
                resolve(argv).unwrap_err(),
                VHDX_FIXED_BACKING_REFUSAL,
                "{:?}",
                argv
            );
        }
        // A dynamic differencing VHDX is still accepted.
        resolve(&["-f", "vhdx", "-b", "b.vhdx", "-F", "vhdx", "f.vhdx"]).unwrap();
    }

    #[test]
    fn vhdx_fixed_metadata_preallocation_is_refused() {
        for argv in [
            &[
                "-f",
                "vhdx",
                "-o",
                "subformat=fixed,preallocation=metadata",
                "f.vhdx",
                "64M",
            ][..],
            &[
                "-f",
                "vhdx",
                "--subformat",
                "fixed",
                "--preallocation",
                "metadata",
                "f.vhdx",
                "64M",
            ][..],
        ] {
            assert_eq!(
                resolve(argv).unwrap_err(),
                "create: preallocation=metadata is not supported for vhdx",
                "{:?}",
                argv
            );
        }
    }

    #[test]
    fn fixed_vhdx_geometry_is_the_layout_the_guest_plans_from() {
        let fixed = resolve(&[
            "-f",
            "vhdx",
            "-o",
            "subformat=fixed,block_size=1M",
            "f.vhdx",
            "64M",
        ])
        .unwrap();
        let mib = 1024 * 1024;
        let geometry = fixed_vhdx_geometry(&fixed, 64 * mib, mib as u32).unwrap();
        assert_eq!(geometry, vhdx::layout(64 * mib, mib as u32, false).unwrap());
        // A 1 MiB BAT region at 2 MiB, metadata at 3 MiB, data at 8 MiB.
        assert_eq!(geometry.fixed_file_length, 72 * mib);
        // The size is rounded to 512 bytes, as the image records it.
        let geometry = fixed_vhdx_geometry(&fixed, 64 * mib + 1, 0).unwrap();
        assert_eq!(geometry.virtual_size, 64 * mib + 512);
        assert_eq!(
            geometry.fixed_file_length,
            geometry.fixed_data_start + 64 * mib + 512
        );
        // A block size the layout refuses leaves the guest to refuse it.
        assert!(fixed_vhdx_geometry(&fixed, 64 * mib, 512 * 1024).is_none());
        let dynamic = resolve(&["-f", "vhdx", "f.vhdx", "64M"]).unwrap();
        assert!(fixed_vhdx_geometry(&dynamic, 64 * mib, 0).is_none());
    }

    #[test]
    fn validate_noop_preallocation_formats() {
        for fmt in ["vmdk", "vpc", "vhdx"] {
            for mode in ["off", "falloc", "full"] {
                validate_create_args(&create_args(fmt, mode))
                    .unwrap_or_else(|e| panic!("{} {} refused: {}", fmt, mode, e));
            }
            let err = validate_create_args(&create_args(fmt, "metadata"))
                .unwrap_err()
                .to_string();
            assert_eq!(
                err,
                format!(
                    "create: preallocation=metadata is not supported for {}",
                    fmt
                )
            );
        }
    }

    #[test]
    fn raw_rejects_qcow2_keys() {
        let err = parse_create_o_options("raw", &s("cluster_size=4k"))
            .unwrap_err()
            .to_string();
        // raw target doesn't accept cluster_size; the catch-all
        // produces an "unrecognised -o key" error mentioning raw.
        assert!(err.contains("cluster_size"));
        assert!(err.contains("raw"));
    }

    #[test]
    fn boolean_accepts_off_on_true_false_yes_no() {
        for v in ["on", "ON", "True", "yes"] {
            assert_eq!(parse_create_o_bool("k", v).unwrap(), true);
        }
        for v in ["off", "OFF", "False", "no"] {
            assert_eq!(parse_create_o_bool("k", v).unwrap(), false);
        }
        assert!(parse_create_o_bool("k", "maybe").is_err());
    }

    #[test]
    fn size_u64_accepts_t_suffix() {
        assert_eq!(parse_create_o_size_u64("size", "1T").unwrap(), 1u64 << 40);
    }

    #[test]
    fn missing_value_errors_with_helpful_message() {
        let err = parse_create_o_options("qcow2", &s("cluster_size"))
            .unwrap_err()
            .to_string();
        assert!(err.contains("missing a value"));
    }

    #[test]
    fn empty_pieces_are_skipped() {
        // Trailing or empty comma-separated pieces are ignored.
        let o = parse_create_o_options("qcow2", &s(",cluster_size=4k,,")).unwrap();
        assert_eq!(o.cluster_size, Some(4096));
    }

    #[test]
    fn backing_fmt_accepts_vhd_alias() {
        let o = parse_create_o_options("qcow2", &s("backing_fmt=vhd")).unwrap();
        // qemu-img uses "vpc" canonically for VHD; we accept "vhd"
        // as an alias and normalise to "vpc".
        assert_eq!(o.backing_fmt, Some("vpc"));
    }
}

#[cfg(test)]
mod resize_size_parser_tests {
    //! Unit tests for `parse_resize_size`, `map_resize_error` and the
    //! `resize` arguments clap parses, and for `create_recorded_size`.
    //! Integration coverage of the wired `resize` path lives in
    //! `tests/test_resize.py`.
    use super::*;

    #[test]
    fn create_rounds_a_recorded_size_up_to_a_sector() {
        // qemu-img rounds a create size up to a sector for every
        // format; measured against qemu-img 10.0.13, a 1025-byte ask
        // gives a 1536-byte raw file and a qcow2, VHDX and VMDK header
        // that all say 1536.
        assert_eq!(create_recorded_size("1025").unwrap(), 1536);
        assert_eq!(create_recorded_size("511").unwrap(), 512);
        assert_eq!(create_recorded_size("1").unwrap(), 512);
        assert_eq!(create_recorded_size("1537").unwrap(), 2048);
        // A sector-multiple size is recorded exactly, which is every
        // size any existing baseline uses.
        assert_eq!(create_recorded_size("512").unwrap(), 512);
        assert_eq!(create_recorded_size("1M").unwrap(), 1 << 20);
        assert_eq!(create_recorded_size("0").unwrap(), 0);
        // The hex grammar reaches the same rounding, so `0x10` is a
        // 512-byte image as it is under qemu-img.
        assert_eq!(create_recorded_size("0x10").unwrap(), 512);
        // Rounding up must not wrap: a size in the top sector is
        // refused rather than becoming a small one.
        assert!(create_recorded_size("18446744073709551615").is_err());
    }

    #[test]
    fn resize_size_absolute() {
        match parse_resize_size("1G").unwrap() {
            ParsedResizeSize::Absolute(v) => assert_eq!(v, 1 << 30),
            other => panic!("expected Absolute, got {other:?}"),
        }
    }

    #[test]
    fn resize_size_additive() {
        match parse_resize_size("+512M").unwrap() {
            ParsedResizeSize::Add(v) => assert_eq!(v, 512 << 20),
            other => panic!("expected Add, got {other:?}"),
        }
    }

    #[test]
    fn resize_size_subtractive() {
        match parse_resize_size("-256k").unwrap() {
            ParsedResizeSize::Subtract(v) => assert_eq!(v, 256 << 10),
            other => panic!("expected Subtract, got {other:?}"),
        }
    }

    #[test]
    fn resize_size_rejects_empty() {
        assert!(parse_resize_size("").is_err());
        assert!(parse_resize_size("+").is_err());
        assert!(parse_resize_size("-").is_err());
    }

    #[test]
    fn resize_error_codes_have_messages() {
        // Forward-compat tripwire: every numeric error code we
        // ship has a non-empty human message.  If a future
        // ResizeResult::ERROR_* lands without a matching arm in
        // map_resize_error, the fallback returns "unknown
        // resize error code N" — we want every known code to
        // hit a specific message instead.
        for code in 0..=RESIZE_RESULT_ERROR_ENCRYPTED_UNSUPPORTED {
            let msg = map_resize_error(code);
            assert!(!msg.is_empty(), "code {code} has empty message");
            assert!(
                !msg.starts_with("unknown"),
                "code {code} hit the unknown-fallback: {msg}"
            );
        }
    }

    #[test]
    fn resize_args_parse_via_clap() {
        // Smoke test: clap parses the documented flag set
        // without surprises.  Uses Cli::try_parse_from rather
        // than running main so we don't actually launch
        // anything.
        use clap::Parser;
        let argv = vec![
            "instar",
            "resize",
            "--shrink",
            "--preallocation",
            "off",
            "-q",
            "--output",
            "json",
            "foo.qcow2",
            "+1G",
        ];
        let cli = Cli::try_parse_from(argv).expect("clap parse");
        match cli.command {
            Commands::Resize(args) => {
                assert!(args.shrink);
                assert_eq!(args.preallocation, "off");
                assert!(args.quiet);
                assert_eq!(args.output, "json");
                assert_eq!(args.filename, "foo.qcow2");
                assert_eq!(args.size, "+1G");
            }
            other => panic!("expected Resize, got {other:?}"),
        }
    }

    #[test]
    fn resize_args_clap_accepts_every_preallocation_mode() {
        // Every documented preallocation mode has post-pass
        // handling.  Verify clap accepts each one; the post-pass
        // logic itself is exercised by the integration tests in
        // `tests/test_resize.py`.
        use clap::Parser;
        for mode in ["off", "metadata", "falloc", "full"] {
            let argv = vec![
                "instar",
                "resize",
                "--preallocation",
                mode,
                "foo.qcow2",
                "+1G",
            ];
            let cli = Cli::try_parse_from(&argv)
                .unwrap_or_else(|e| panic!("clap rejected --preallocation={mode}: {e}"));
            match cli.command {
                Commands::Resize(args) => {
                    assert_eq!(args.preallocation, mode);
                }
                other => panic!("expected Resize, got {other:?}"),
            }
        }
    }
}

#[cfg(test)]
mod amend_o_option_parser_tests {
    //! Unit tests for `parse_amend_o_options`. Integration
    //! coverage of the wired CLI path lives in
    //! `tests/test_amend.py`.
    use super::*;

    fn opts(args: &[&str]) -> Vec<String> {
        args.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn compat_v2() {
        let parsed = parse_amend_o_options(&opts(&["compat=0.10"])).unwrap();
        assert_eq!(parsed.compat_v3, Some(false));
        assert_eq!(parsed.lazy_on, None);
    }

    #[test]
    fn compat_v3() {
        let parsed = parse_amend_o_options(&opts(&["compat=1.1"])).unwrap();
        assert_eq!(parsed.compat_v3, Some(true));
        assert_eq!(parsed.lazy_on, None);
    }

    #[test]
    fn lazy_on() {
        let parsed = parse_amend_o_options(&opts(&["lazy_refcounts=on"])).unwrap();
        assert_eq!(parsed.compat_v3, None);
        assert_eq!(parsed.lazy_on, Some(true));
    }

    #[test]
    fn lazy_off() {
        let parsed = parse_amend_o_options(&opts(&["lazy_refcounts=off"])).unwrap();
        assert_eq!(parsed.compat_v3, None);
        assert_eq!(parsed.lazy_on, Some(false));
    }

    #[test]
    fn both_in_one_o() {
        let parsed = parse_amend_o_options(&opts(&["compat=1.1,lazy_refcounts=on"])).unwrap();
        assert_eq!(parsed.compat_v3, Some(true));
        assert_eq!(parsed.lazy_on, Some(true));
    }

    #[test]
    fn multiple_o_entries() {
        let parsed = parse_amend_o_options(&opts(&["compat=0.10", "lazy_refcounts=off"])).unwrap();
        assert_eq!(parsed.compat_v3, Some(false));
        assert_eq!(parsed.lazy_on, Some(false));
    }

    #[test]
    fn bad_compat_value() {
        let err = parse_amend_o_options(&opts(&["compat=2.0"])).unwrap_err();
        assert!(err.to_string().contains("expected 0.10 or 1.1"), "{err}");
    }

    #[test]
    fn bad_lazy_value() {
        let err = parse_amend_o_options(&opts(&["lazy_refcounts=maybe"])).unwrap_err();
        assert!(err.to_string().contains("expected on/off"), "{err}");
    }

    #[test]
    fn unsupported_key_cluster_size() {
        let err = parse_amend_o_options(&opts(&["cluster_size=64k"])).unwrap_err();
        assert!(err.to_string().contains("is not supported"), "{err}");
    }

    #[test]
    fn unsupported_key_refcount_bits() {
        let err = parse_amend_o_options(&opts(&["refcount_bits=8"])).unwrap_err();
        assert!(err.to_string().contains("is not supported"), "{err}");
    }

    #[test]
    fn empty_input_is_error() {
        let err = parse_amend_o_options(&[]).unwrap_err();
        assert!(
            err.to_string().contains("no supported -o options given"),
            "{err}"
        );
    }

    #[test]
    fn only_blank_pieces_is_error() {
        // Empty/blank comma pieces are skipped, leaving no
        // supported option set.
        let err = parse_amend_o_options(&opts(&[" , "])).unwrap_err();
        assert!(
            err.to_string().contains("no supported -o options given"),
            "{err}"
        );
    }

    #[test]
    fn missing_value_is_error() {
        let err = parse_amend_o_options(&opts(&["compat"])).unwrap_err();
        assert!(err.to_string().contains("missing a value"), "{err}");
    }
}

/// The text of the create operation's error details.
///
/// These strings are the whole of what a user gets: the codes carry no
/// payload (#580), so a message that states a wrong number or names the
/// wrong structure is the entire diagnosis being wrong. Two of them
/// said something this branch made false, and neither had a test --
/// which is why they survived three review rounds.
#[cfg(test)]
mod create_error_detail_tests {
    use super::*;

    #[test]
    fn the_name_too_long_message_states_both_caps() {
        let detail = create_error_detail(CREATE_RESULT_ERROR_PARENT_NAME_TOO_LONG);
        // A relative parent path caps two code units shorter than an
        // absolute one, because the `.\` prefix comes out of the same
        // budget. Quoting only 255/260 gets the *common* case -- a
        // relative path -- wrong by exactly two.
        for figure in ["255", "254", "260", "258"] {
            assert!(
                detail.contains(figure),
                "the name-too-long message does not state {figure}: {detail}"
            );
        }
        // The old advice pointed at the tighter limit.
        assert!(
            !detail.contains("use a shorter path or a relative one"),
            "the message still advises a relative path, which is the \
             tighter limit: {detail}"
        );
    }

    #[test]
    fn the_parse_failed_message_is_not_limited_to_the_header() {
        let detail = create_error_detail(CREATE_RESULT_ERROR_BACKING_PARSE_FAILED);
        // This code now also covers a parent whose header parsed
        // perfectly and whose footer or metadata region did not -- the
        // case the create op's identity guard reports through here.
        // Saying "header could not be parsed" for it is false in
        // exactly the way the format-mismatch message it replaced was.
        assert!(
            !detail.contains("header could not be parsed"),
            "the parse-failure message still blames the header alone: {detail}"
        );
        for structure in ["header", "footer", "metadata"] {
            assert!(
                detail.contains(structure),
                "the parse-failure message does not mention {structure}: {detail}"
            );
        }
    }

    #[test]
    fn a_vhdx_backing_file_too_large_names_the_ceiling() {
        let vhdx = create_error_message(
            CREATE_RESULT_ERROR_BACKING_SIZE_TOO_LARGE,
            IMAGE_FORMAT_VHDX,
        );
        assert!(vhdx.contains("VHDX maximum of 64 TiB"), "{vhdx}");
        assert!(!vhdx.contains("cluster size"), "{vhdx}");
        // Every other target keeps the generic advice.
        let qcow2 = create_error_message(
            CREATE_RESULT_ERROR_BACKING_SIZE_TOO_LARGE,
            IMAGE_FORMAT_QCOW2,
        );
        assert_eq!(
            qcow2,
            create_error_detail(CREATE_RESULT_ERROR_BACKING_SIZE_TOO_LARGE)
        );
    }

    #[test]
    fn the_output_config_message_does_not_send_the_user_looking_at_their_command() {
        let detail = create_error_detail(CREATE_RESULT_ERROR_OUTPUT_CONFIG_UNSOUND);
        // Someone reading this has run, say, `instar create -f vmdk -o
        // subformat=twoGbMaxExtentSparse out.vmdk 5G`, and the one
        // thing they must not do is start varying the size and the
        // options: instar computed the table that was refused, so
        // nothing on their command line is at fault. The message has
        // to say that in so many words.
        for phrase in ["fault in instar", "no size or option you passed"] {
            assert!(
                detail.contains(phrase),
                "the output-config message does not say the fault is instar's ({phrase}): {detail}"
            );
        }
        // And it has to say what was wrong with the image, in the
        // terms the user asked for it in -- extent files and the table
        // that assigns bytes to them -- rather than in the terms the
        // guest refused it in.
        for phrase in ["extent files", "table", "--verbose"] {
            assert!(
                detail.contains(phrase),
                "the output-config message does not mention {phrase}: {detail}"
            );
        }
        // The names of the structure, the page and the call-table entry
        // are what the verbose line is for. A user who has never heard
        // of an output config page cannot act on any of them.
        for jargon in ["OutputConfig", "output config", "call table", "ABI", "page"] {
            assert!(
                !detail.contains(jargon),
                "the output-config message leaks '{jargon}' into what the user reads: {detail}"
            );
        }
    }

    #[test]
    fn every_create_result_code_has_a_detail() {
        // A code added on one side and not the other would otherwise
        // surface as a generic fallback at runtime.
        for code in [
            CREATE_RESULT_ERROR_BACKING_PARSE_FAILED,
            CREATE_RESULT_ERROR_PARENT_NAME_TOO_LONG,
            CREATE_RESULT_ERROR_PARENT_FORMAT_MISMATCH,
            CREATE_RESULT_ERROR_PARENT_PATH_NOT_REPRESENTABLE,
            CREATE_RESULT_ERROR_PARENT_SIZE_MISMATCH,
            CREATE_RESULT_ERROR_OUTPUT_CONFIG_UNSOUND,
        ] {
            let detail = create_error_detail(code);
            assert!(!detail.is_empty(), "code {code} has an empty detail");
            // Against the fallback as well as against emptiness: a
            // code with no arm of its own is not empty, it is
            // "unknown error", which is the generic fallback this test
            // says it is here to catch.
            assert_ne!(
                detail, "unknown error",
                "code {code} falls through to the generic detail"
            );
        }
    }
}

#[cfg(test)]
mod measure_result_code_tests {
    //! The messages `measure` gives for each result code.

    use super::*;

    #[test]
    fn every_measure_result_code_has_a_detail() {
        for code in 0..=MEASURE_RESULT_ERROR_TOO_LARGE {
            let detail = measure_error_detail(code);
            assert!(!detail.is_empty(), "code {code} has an empty detail");
            assert!(
                !detail.starts_with("unknown"),
                "code {code} hit the unknown fallback: {detail}"
            );
        }
    }

    #[test]
    fn the_too_large_detail_does_not_blame_the_source_format() {
        let detail = measure_error_detail(MEASURE_RESULT_ERROR_TOO_LARGE);
        assert!(!detail.contains("unsupported format"), "{detail}");
        assert!(detail.contains("64 TiB"), "{detail}");
    }
}

#[cfg(test)]
mod map_renderer_tests {
    //! Tests for the map renderer: the state-triple table
    //! (`map_state_triple`), the error-message table
    //! (`map_error_message`), and byte-for-byte `MapRenderer`
    //! output against qemu-img.
    use super::*;

    /// Build a `MapExtentMessage` by routing through the
    /// public guest-protocol builder so the private `push_str`
    /// helper stays encapsulated.
    fn ext(start: u64, length: u64, state: &str, file_offset: u64) -> guest_::MapExtentMessage {
        let msg = guest_protocol::map_extent_message(start, length, state, file_offset);
        match msg.payload {
            Some(guest_::GuestMessage_::Payload::MapExtent(e)) => e,
            _ => panic!("map_extent_message must wrap a MapExtent payload"),
        }
    }

    // --- map_state_triple -----------------------------------------------

    #[test]
    fn state_triple_hole() {
        assert_eq!(map_state_triple("hole"), Some((false, true, false, false)));
    }

    #[test]
    fn state_triple_zero() {
        assert_eq!(map_state_triple("zero"), Some((true, true, false, false)));
    }

    #[test]
    fn state_triple_data() {
        assert_eq!(map_state_triple("data"), Some((true, false, true, true)));
    }

    #[test]
    fn state_triple_offset_bearing_zero_and_hole() {
        // qcow2 ZERO_ALLOC and UNALLOCATED_ALLOC: qemu-img map prints
        // an offset for both, which the offset-less states do not.
        assert_eq!(map_state_triple("zero-at"), Some((true, true, false, true)));
        assert_eq!(
            map_state_triple("hole-at"),
            Some((false, true, false, true))
        );
    }

    #[test]
    fn json_offset_bearing_zero_and_hole_byte_exact() {
        // qemu-img 10.0.13 map --output=json of a data-file image whose
        // cluster 0 holds 4 KiB of data in two 2 KiB subclusters, the
        // rest of that cluster unallocated-alloc, and one zero-alloc
        // cluster after it.
        let out = render_json(&[
            ext(0, 4096, "data", 0),
            ext(4096, 61440, "hole-at", 4096),
            ext(65536, 65536, "zero-at", 65536),
        ]);
        let expected = "\
[{ \"start\": 0, \"length\": 4096, \"depth\": 0, \"present\": true, \"zero\": false, \"data\": true, \"compressed\": false, \"offset\": 0},
{ \"start\": 4096, \"length\": 61440, \"depth\": 0, \"present\": false, \"zero\": true, \"data\": false, \"compressed\": false, \"offset\": 4096},
{ \"start\": 65536, \"length\": 65536, \"depth\": 0, \"present\": true, \"zero\": true, \"data\": false, \"compressed\": false, \"offset\": 65536}]
";
        assert_eq!(String::from_utf8(out).unwrap(), expected);
    }

    #[test]
    fn state_triple_unknown_is_not_a_state() {
        // An unrecognised state, including the guest's own "unknown"
        // fallback, has no triple: it must not read as data (#816).
        assert_eq!(map_state_triple("future-state"), None);
        assert_eq!(map_state_triple("unknown"), None);
    }

    #[test]
    fn renderer_refuses_an_unknown_state_and_writes_nothing_for_it() {
        // In both modes, an extent the guest could not name is an
        // InvalidData error and leaves no row or object behind.
        for mode in ["human", "json"] {
            let mut buf: Vec<u8> = Vec::new();
            let mut r = MapRenderer::new(
                &mut buf,
                mode,
                "img".to_string(),
                &version::OutputProfile::newest(),
            );
            r.begin().unwrap();
            let err = r
                .emit_extent(&ext(0x10000, 0x10000, "unknown", 0x50000))
                .unwrap_err();
            assert_eq!(err.kind(), std::io::ErrorKind::InvalidData, "{mode}");
            // What main prints after `Error: ` is the Debug of the
            // error run_map returns: the bare message, quoted.
            assert_eq!(
                format!("{:?}", map_extent_error(err)),
                "\"map: the guest reported an extent at offset 65536 in an unrecognised \
                 state 'unknown'; refusing to render it as data\"",
                "{mode}"
            );
            assert_eq!(r.extents_written, 0, "{mode}");
            let after_begin = match mode {
                "json" => "[",
                _ => "Offset          Length          Mapped to       File\n",
            };
            assert_eq!(String::from_utf8(buf).unwrap(), after_begin, "{mode}");
        }
    }

    // Byte-exact human / JSON output tests live in the
    // "MapRenderer byte-exact tests" section below.

    // --- map_error_message ----------------------------------------------

    #[test]
    fn error_ok_returns_none() {
        assert!(map_error_message(MAP_RESULT_ERROR_OK).is_none());
    }

    #[test]
    fn error_codes_have_distinct_messages() {
        let codes = [
            MAP_RESULT_ERROR_INVALID_SOURCE,
            MAP_RESULT_ERROR_INVALID_OPTION,
            MAP_RESULT_ERROR_HAS_BACKING,
            MAP_RESULT_ERROR_IO,
            MAP_RESULT_ERROR_MALFORMED_BLOCK_TABLE,
        ];
        let messages: Vec<&'static str> = codes
            .iter()
            .map(|c| map_error_message(*c).expect("known error must have message"))
            .collect();
        // Each message is non-empty and contains the "map: " prefix.
        for m in &messages {
            assert!(!m.is_empty());
            assert!(m.starts_with("map: "), "missing prefix: {}", m);
        }
        // Messages must be mutually distinct so the user can tell
        // which failure occurred.
        for i in 0..messages.len() {
            for j in (i + 1)..messages.len() {
                assert_ne!(
                    messages[i], messages[j],
                    "error codes {} and {} share a message",
                    codes[i], codes[j]
                );
            }
        }
    }

    #[test]
    fn error_unknown_returns_generic_message() {
        let msg = map_error_message(999).expect("unknown error returns Some");
        assert!(msg.contains("unknown"));
    }

    // A recognised image with a malformed block table must not be
    // described as an unrecognised format or as an I/O failure. Both
    // of those codes already existed and either would have been the
    // cheap thing to reuse, and both would have sent the user
    // looking in the wrong place: at their format tooling, or at
    // their disk.
    #[test]
    fn error_malformed_block_table_blames_the_image_not_the_format() {
        let msg = map_error_message(MAP_RESULT_ERROR_MALFORMED_BLOCK_TABLE)
            .expect("malformed-block-table error must have message");
        assert!(
            msg.contains("malformed"),
            "the message must say the image is malformed: {msg}"
        );
        assert!(
            msg.contains("recognised") && !msg.contains("unrecognised"),
            "the message must say the format IS recognised: {msg}"
        );
        assert!(
            !msg.contains("I/O"),
            "nothing failed to read; saying so points at the disk: {msg}"
        );
    }

    #[test]
    fn error_has_backing_explains_why_it_refuses() {
        let msg = map_error_message(MAP_RESULT_ERROR_HAS_BACKING)
            .expect("has-backing error must have message");
        assert!(msg.contains("composing a parent"));
        assert!(
            !msg.contains("PLAN-"),
            "no user-visible string may cite a plan file: {msg}"
        );
    }

    // ================================================================
    // MapRenderer byte-exact tests.
    //
    // Expected byte sequences were captured by running
    // `qemu-img map --output={human,json}` against synthetic
    // fixtures when the renderer was written. The renderer's job is
    // to match qemu-img byte-for-byte (modulo the documented
    // divergences in docs/map.md); these tests pin that
    // contract.
    // ================================================================

    fn render_human(extents: &[guest_::MapExtentMessage], filename: &str) -> Vec<u8> {
        let mut buf: Vec<u8> = Vec::new();
        {
            let mut r = MapRenderer::new(
                &mut buf,
                "human",
                filename.to_string(),
                &version::OutputProfile::newest(),
            );
            r.begin().unwrap();
            for e in extents {
                r.emit_extent(e).unwrap();
            }
            r.finish().unwrap();
        }
        buf
    }

    /// Render JSON as the given qemu-img version would. The
    /// `compressed` field arrived in 8.2, so every JSON expectation
    /// below is version-specific.
    fn render_json_as(extents: &[guest_::MapExtentMessage], major: u32, minor: u32) -> Vec<u8> {
        let mut buf: Vec<u8> = Vec::new();
        {
            let profile = version::OutputProfile::for_version(version::Version::new(major, minor));
            let mut r = MapRenderer::new(&mut buf, "json", "<unused>".to_string(), &profile);
            r.begin().unwrap();
            for e in extents {
                r.emit_extent(e).unwrap();
            }
            r.finish().unwrap();
        }
        buf
    }

    fn render_json(extents: &[guest_::MapExtentMessage]) -> Vec<u8> {
        let mut buf: Vec<u8> = Vec::new();
        {
            let mut r = MapRenderer::new(
                &mut buf,
                "json",
                "<unused>".to_string(),
                &version::OutputProfile::newest(),
            );
            r.begin().unwrap();
            for e in extents {
                r.emit_extent(e).unwrap();
            }
            r.finish().unwrap();
        }
        buf
    }

    // --- format_hex_or_zero ---------------------------------------

    #[test]
    fn hex_or_zero_zero_is_literal_zero() {
        assert_eq!(format_hex_or_zero(0), "0");
    }

    #[test]
    fn hex_or_zero_nonzero_is_lowercase_hex() {
        assert_eq!(format_hex_or_zero(0x10000), "0x10000");
        assert_eq!(format_hex_or_zero(0x50000), "0x50000");
        assert_eq!(format_hex_or_zero(u64::MAX), "0xffffffffffffffff");
    }

    // --- Human-mode tests -----------------------------------------

    #[test]
    fn renderer_human_empty_extents_emits_header_only() {
        let out = render_human(&[], "any.qcow2");
        // 53 bytes: 4 columns, last unpadded, plus '\n'.
        assert_eq!(
            out,
            b"Offset          Length          Mapped to       File\n"
        );
    }

    #[test]
    fn human_single_data_extent_byte_exact() {
        // Matches qemu-img map output for an image with one
        // 64 KiB data extent at virtual offset 0 mapped to file
        // offset 0x50000.
        let out = render_human(&[ext(0, 0x10000, "data", 0x50000)], "m4.qcow2");
        let expected = "\
Offset          Length          Mapped to       File
0               0x10000         0x50000         m4.qcow2
";
        assert_eq!(out, expected.as_bytes());
    }

    #[test]
    fn human_zero_offset_renders_as_literal_zero() {
        // The "0" rule applies to every column: start=0 → "0",
        // length=0 still emits "0x..." because length is never
        // zero for a real extent (the coalescer drops zero-length
        // pushes), but file_offset=0 must render as "0" not "0x0".
        let out = render_human(&[ext(0, 0x10000, "data", 0)], "raw5.img");
        let expected = "\
Offset          Length          Mapped to       File
0               0x10000         0               raw5.img
";
        assert_eq!(out, expected.as_bytes());
    }

    #[test]
    fn human_holes_are_elided() {
        // qemu-img human output does not emit rows for holes or
        // zero-allocated extents; only data: true extents produce
        // visible rows.
        let out = render_human(
            &[
                ext(0, 0x10000, "hole", 0),
                ext(0x10000, 0x10000, "zero", 0),
                ext(0x20000, 0x10000, "data", 0x50000),
            ],
            "mix.qcow2",
        );
        let expected = "\
Offset          Length          Mapped to       File
0x20000         0x10000         0x50000         mix.qcow2
";
        assert_eq!(out, expected.as_bytes());
    }

    #[test]
    fn human_multiple_data_extents_preserve_order() {
        let out = render_human(
            &[
                ext(0, 0x10000, "data", 0x50000),
                ext(0x80000, 0x10000, "data", 0x60000),
            ],
            "m3.qcow2",
        );
        let expected = "\
Offset          Length          Mapped to       File
0               0x10000         0x50000         m3.qcow2
0x80000         0x10000         0x60000         m3.qcow2
";
        assert_eq!(out, expected.as_bytes());
    }

    #[test]
    fn human_filename_preserved_verbatim() {
        // qemu-img echoes the argv string in the File column —
        // relative paths stay relative, embedded chars survive.
        let out = render_human(&[ext(0, 0x10000, "data", 0)], "/tmp/has spaces/img.qcow2");
        let expected = "\
Offset          Length          Mapped to       File
0               0x10000         0               /tmp/has spaces/img.qcow2
";
        assert_eq!(out, expected.as_bytes());
    }

    #[test]
    fn human_large_offset_overflows_column_gracefully() {
        // 0xffffffffffffffff is 18 chars (with 0x prefix) which
        // overflows the 16-char column. {:<16} leaves the value
        // intact and the next column starts immediately after —
        // matches qemu-img's behaviour (no truncation, no panic).
        let out = render_human(&[ext(u64::MAX - 0xffff, 0x10000, "data", 0)], "big.img");
        let lines: Vec<&[u8]> = out.split(|&b| b == b'\n').collect();
        assert_eq!(
            lines[0],
            b"Offset          Length          Mapped to       File"
        );
        // Data row starts with the hex value; we just check
        // the value appears and the filename arrives at the end.
        assert!(lines[1].starts_with(b"0xffffffffffff"));
        assert!(lines[1].ends_with(b"big.img"));
    }

    // --- JSON-mode tests ------------------------------------------

    #[test]
    fn renderer_json_empty_extents_is_empty_array() {
        let out = render_json(&[]);
        assert_eq!(out, b"[]\n");
    }

    /// Render `extents`, then close the walk the way `run_map` does:
    /// the empty-window seed at `start`, then the closing bracket.
    fn render_json_closing_window(
        extents: &[guest_::MapExtentMessage],
        output_format: &str,
        start: u64,
    ) -> Vec<u8> {
        let mut buf: Vec<u8> = Vec::new();
        {
            let mut r = MapRenderer::new(
                &mut buf,
                output_format,
                "<unused>".to_string(),
                &version::OutputProfile::newest(),
            );
            r.begin().unwrap();
            for e in extents {
                r.emit_extent(e).unwrap();
            }
            r.emit_empty_window_extent(start).unwrap();
            r.finish().unwrap();
        }
        buf
    }

    #[test]
    fn json_empty_window_prints_the_seed_at_its_start() {
        // qemu-img 10.0.13, `map --output json --start-offset 1M` on
        // an empty raw file and on a 1 MiB qcow2 alike.
        let out = render_json_closing_window(&[], "json", 0x100000);
        let expected = b"[{ \"start\": 1048576, \"length\": 0, \"depth\": 0, \
                          \"present\": false, \"zero\": false, \"data\": false, \
                          \"compressed\": false}]\n";
        assert_eq!(out, expected);
    }

    #[test]
    fn json_populated_window_gains_no_seed() {
        let populated = render_json_closing_window(&[ext(0, 0x10000, "hole", 0)], "json", 0);
        assert_eq!(populated, render_json(&[ext(0, 0x10000, "hole", 0)]));
    }

    #[test]
    fn human_empty_window_prints_only_the_header() {
        let out = render_json_closing_window(&[], "human", 0x100000);
        assert_eq!(
            out,
            b"Offset          Length          Mapped to       File\n"
        );
    }

    #[test]
    fn json_single_data_extent_byte_exact() {
        let out = render_json(&[ext(0, 0x10000, "data", 0x50000)]);
        // Field order: start, length, depth, present, zero, data,
        // compressed, offset. Single space after { and , — no
        // space before }. Trailing newline after `]` matches
        // qemu-img exactly.
        let expected = b"[{ \"start\": 0, \"length\": 65536, \"depth\": 0, \
                          \"present\": true, \"zero\": false, \"data\": true, \
                          \"compressed\": false, \"offset\": 327680}]\n";
        assert_eq!(out, expected);
    }

    #[test]
    fn json_hole_omits_offset_but_includes_compressed_false() {
        let out = render_json(&[ext(0, 0x100000, "hole", 0)]);
        // Hole: present=false, zero=true, data=false. No offset.
        // compressed: false always emitted.
        let expected = b"[{ \"start\": 0, \"length\": 1048576, \"depth\": 0, \
                          \"present\": false, \"zero\": true, \"data\": false, \
                          \"compressed\": false}]\n";
        assert_eq!(out, expected);
    }

    #[test]
    fn json_zero_state_is_present_no_offset() {
        // zero-allocated: present=true, zero=true, data=false.
        // No offset (data is false). compressed: false present.
        let out = render_json(&[ext(0, 0x10000, "zero", 0)]);
        let s = std::str::from_utf8(&out).unwrap();
        assert!(s.contains("\"present\": true"));
        assert!(s.contains("\"zero\": true"));
        assert!(s.contains("\"data\": false"));
        assert!(!s.contains("\"offset\""));
        assert!(s.contains("\"compressed\": false"));
    }

    #[test]
    fn json_inter_object_separator_is_comma_newline() {
        let out = render_json(&[
            ext(0, 0x10000, "data", 0x50000),
            ext(0x10000, 0x10000, "hole", 0),
        ]);
        let s = std::str::from_utf8(&out).unwrap();
        // The two objects are joined by },\n{
        assert!(s.contains("},\n{"));
        // No `},{` (without newline) — that would be wrong format.
        assert!(!s.contains("},{"));
    }

    #[test]
    fn json_multiple_extents_byte_exact() {
        // Matches qemu-img map output for the 3-extent qcow2
        // fixture (data + hole + data, 1 MiB total).
        let out = render_json(&[
            ext(0, 0x10000, "data", 0x50000),
            ext(0x10000, 0x10000, "hole", 0),
            ext(0x20000, 0x10000, "data", 0x70000),
        ]);
        let expected = b"[{ \"start\": 0, \"length\": 65536, \"depth\": 0, \
                          \"present\": true, \"zero\": false, \"data\": true, \
                          \"compressed\": false, \"offset\": 327680},\n\
                          { \"start\": 65536, \"length\": 65536, \"depth\": 0, \
                          \"present\": false, \"zero\": true, \"data\": false, \
                          \"compressed\": false},\n\
                          { \"start\": 131072, \"length\": 65536, \"depth\": 0, \
                          \"present\": true, \"zero\": false, \"data\": true, \
                          \"compressed\": false, \"offset\": 458752}]\n";
        assert_eq!(out, expected);
    }

    #[test]
    fn json_trailing_newline_after_closing_bracket() {
        // qemu-img map --output=json emits a trailing newline
        // after the closing `]`; the qemu-img map baselines
        // confirm this. Earlier plan-doc and quirks notes
        // mistakenly said "no trailing newline" — that was based
        // on misreading cat -A output (the $ marker appears
        // before each newline, not after).
        let out = render_json(&[ext(0, 0x10000, "data", 0)]);
        assert!(
            out.ends_with(b"]\n"),
            "JSON output must end with `]\\n` to match qemu-img"
        );
    }

    #[test]
    fn json_compressed_false_emitted_for_every_state() {
        for state in ["hole", "zero", "data"] {
            let out = render_json_as(&[ext(0, 0x10000, state, 0)], 8, 2);
            let s = std::str::from_utf8(&out).unwrap();
            assert!(
                s.contains("\"compressed\": false"),
                "state {} must emit compressed: false at 8.2; got: {}",
                state,
                s,
            );
        }
    }

    #[test]
    fn json_compressed_omitted_entirely_before_8_2() {
        // qemu-img < 8.2 has no "compressed" key at all — it does
        // not emit it as false. Anything containing the substring
        // would break byte-parity against a pre-8.2 baseline.
        for state in ["hole", "zero", "data"] {
            let out = render_json_as(&[ext(0, 0x10000, state, 0)], 8, 1);
            let s = std::str::from_utf8(&out).unwrap();
            assert!(
                !s.contains("compressed"),
                "state {} must omit compressed below 8.2; got: {}",
                state,
                s,
            );
        }
    }

    #[test]
    fn json_present_omitted_entirely_before_6_1() {
        // qemu-img 6.0 has no "present" key at all. Measured against
        // the 6.0.1 and 6.1.0 static builds; found by the cross-profile
        // baseline test, not by the distro matrix, because no matrix
        // distro ships anything older than 6.2.
        let out = render_json_as(&[ext(0, 0x100000, "hole", 0)], 6, 0);
        let expected = b"[{ \"start\": 0, \"length\": 1048576, \"depth\": 0, \
                          \"zero\": true, \"data\": false}]\n";
        assert_eq!(
            std::str::from_utf8(&out).unwrap(),
            std::str::from_utf8(expected).unwrap()
        );

        // 6.1 reinstates it, still without "compressed".
        let out = render_json_as(&[ext(0, 0x100000, "hole", 0)], 6, 1);
        let expected = b"[{ \"start\": 0, \"length\": 1048576, \"depth\": 0, \
                          \"present\": false, \"zero\": true, \"data\": false}]\n";
        assert_eq!(
            std::str::from_utf8(&out).unwrap(),
            std::str::from_utf8(expected).unwrap()
        );
    }

    #[test]
    fn json_pre_8_2_extents_are_byte_exact() {
        // The exact bytes qemu-img 8.1.5 emits for a data extent
        // (with offset) and a hole (without), captured from
        // instar-testdata's static per-version builds. Closing the
        // gap must not disturb the separators either side of it.
        let out = render_json_as(
            &[
                ext(0, 0x10000, "data", 0x90000),
                ext(0x10000, 0xf0000, "hole", 0),
            ],
            8,
            1,
        );
        let expected = b"[{ \"start\": 0, \"length\": 65536, \"depth\": 0, \
                          \"present\": true, \"zero\": false, \"data\": true, \
                          \"offset\": 589824},\n\
                          { \"start\": 65536, \"length\": 983040, \"depth\": 0, \
                          \"present\": false, \"zero\": true, \"data\": false}]\n";
        assert_eq!(
            std::str::from_utf8(&out).unwrap(),
            std::str::from_utf8(expected).unwrap()
        );
    }

    #[test]
    fn json_field_order_is_canonical() {
        // Required field order: start, length, depth, present,
        // zero, data, compressed, offset. Subsequent phases (e.g.
        // when compressed becomes a real value) must not reorder.
        let out = render_json(&[ext(0, 4096, "data", 65536)]);
        let s = std::str::from_utf8(&out).unwrap();
        let order = [
            "\"start\":",
            "\"length\":",
            "\"depth\":",
            "\"present\":",
            "\"zero\":",
            "\"data\":",
            "\"compressed\":",
            "\"offset\":",
        ];
        let mut last_pos = 0usize;
        for field in order {
            let pos = s
                .find(field)
                .unwrap_or_else(|| panic!("missing field {} in JSON: {}", field, s));
            assert!(
                pos >= last_pos,
                "field {} appears out of order at byte {}: {}",
                field,
                pos,
                s
            );
            last_pos = pos;
        }
    }

    #[test]
    fn json_large_u64_offset_is_decimal() {
        // u64 values near 1 TiB must serialise as decimal, not
        // hex or scientific notation.
        let big = 1u64 << 40; // 1 TiB
        let out = render_json(&[ext(0, 4096, "data", big)]);
        let s = std::str::from_utf8(&out).unwrap();
        assert!(s.contains(&format!("\"offset\": {}", big)));
        // No accidental hex / 0x prefix.
        assert!(!s.contains("0x"));
    }

    // --- Lifecycle / counter tests --------------------------------

    #[test]
    fn renderer_extents_written_counts_data_only_in_human() {
        let mut buf: Vec<u8> = Vec::new();
        let mut r = MapRenderer::new(
            &mut buf,
            "human",
            "img".to_string(),
            &version::OutputProfile::newest(),
        );
        r.begin().unwrap();
        r.emit_extent(&ext(0, 0x10000, "hole", 0)).unwrap();
        r.emit_extent(&ext(0x10000, 0x10000, "data", 0x50000))
            .unwrap();
        r.emit_extent(&ext(0x20000, 0x10000, "zero", 0)).unwrap();
        r.finish().unwrap();
        // Only the data extent counted.
        assert_eq!(r.extents_written, 1);
    }

    #[test]
    fn renderer_extents_written_counts_all_in_json() {
        let mut buf: Vec<u8> = Vec::new();
        let mut r = MapRenderer::new(
            &mut buf,
            "json",
            "img".to_string(),
            &version::OutputProfile::newest(),
        );
        r.begin().unwrap();
        r.emit_extent(&ext(0, 0x10000, "hole", 0)).unwrap();
        r.emit_extent(&ext(0x10000, 0x10000, "data", 0x50000))
            .unwrap();
        r.emit_extent(&ext(0x20000, 0x10000, "zero", 0)).unwrap();
        r.finish().unwrap();
        // JSON mode counts every extent.
        assert_eq!(r.extents_written, 3);
    }

    // ================================================================
    // SnapshotRenderer tests.
    //
    // Human-mode fixtures are byte-exact against qemu-img 10.0.8's
    // `dump_one_snapshot` output (column titles `VM_SIZE`/`VM_CLOCK`
    // with underscores; widths 7/16/8/19/15/10; uniform single
    // separators; 4-digit hours; `"--"` for absent icount).
    // ================================================================

    fn snap(
        id: &str,
        name: &str,
        date_sec_hi: u32,
        date_sec_lo: u32,
        date_nsec: u32,
        vm_clock_nsec: u64,
        vm_state_size: u64,
        icount: u64,
    ) -> guest_::SnapshotEntryMessage {
        let msg = guest_protocol::snapshot_entry_message(
            id,
            name,
            0, // l1_table_offset
            0, // l1_size
            date_sec_hi,
            date_sec_lo,
            date_nsec,
            vm_clock_nsec,
            vm_state_size,
            0, // disk_size
            icount,
            0, // extra_data_size
        );
        match msg.payload {
            Some(guest_::GuestMessage_::Payload::SnapshotEntry(e)) => e,
            _ => panic!("snapshot_entry_message must wrap a SnapshotEntry payload"),
        }
    }

    /// Render human mode as the given qemu-img version would. The
    /// column layout changed in 9.0, so every human expectation below
    /// is version-specific.
    fn render_snapshot_human_as(
        entries: &[guest_::SnapshotEntryMessage],
        major: u32,
        minor: u32,
    ) -> Vec<u8> {
        let mut buf: Vec<u8> = Vec::new();
        {
            let profile = version::OutputProfile::for_version(version::Version::new(major, minor));
            let mut r = SnapshotRenderer::new(&mut buf, "human", &profile);
            r.begin().unwrap();
            for e in entries {
                r.emit_snapshot(e).unwrap();
            }
            r.finish().unwrap();
        }
        buf
    }

    fn render_snapshot_human(entries: &[guest_::SnapshotEntryMessage]) -> Vec<u8> {
        let mut buf: Vec<u8> = Vec::new();
        {
            let mut r = SnapshotRenderer::new(&mut buf, "human", &version::OutputProfile::newest());
            r.begin().unwrap();
            for e in entries {
                r.emit_snapshot(e).unwrap();
            }
            r.finish().unwrap();
        }
        buf
    }

    fn render_snapshot_json(entries: &[guest_::SnapshotEntryMessage]) -> Vec<u8> {
        let mut buf: Vec<u8> = Vec::new();
        {
            let mut r = SnapshotRenderer::new(&mut buf, "json", &version::OutputProfile::newest());
            r.begin().unwrap();
            for e in entries {
                r.emit_snapshot(e).unwrap();
            }
            r.finish().unwrap();
        }
        buf
    }

    #[test]
    fn snapshot_human_empty_list_emits_no_output() {
        // qemu-img produces zero output when nb_snapshots == 0
        // (it returns before the `Snapshot list:` prefix). instar
        // matches.
        let out = render_snapshot_human(&[]);
        assert!(out.is_empty(), "expected empty output, got {:?}", out);
    }

    #[test]
    fn snapshot_json_empty_list_emits_brackets() {
        // Empty JSON list: opening `[`, no entries, then `]\n`.
        let out = render_snapshot_json(&[]);
        assert_eq!(out, b"[]\n");
    }

    #[test]
    fn snapshot_human_single_snapshot_byte_exact() {
        // Reference fixture captured from `TZ=UTC qemu-img snapshot
        // -l` against a freshly-created qcow2 with one snapshot
        // (captured by a list-mode smoke test):
        // qemu-img 10.0.8 columns: 7/16/8/19/15/10 with single
        // space separators, VM_SIZE/VM_CLOCK underscores, 4-digit
        // hours, `--` for absent icount.
        //
        // date_sec=0 renders the epoch in local time (19 bytes
        // under any TZ), so the row shape is deterministic even
        // though the DATE text is TZ-dependent; this test asserts
        // only the TZ-independent parts of the row. The
        // date_sec_zero test below pins the DATE column itself
        // under TZ=UTC.
        let e = snap("1", "snap1", 0, 0, 0, 0, 0, 0);
        let out = render_snapshot_human(&[e]);
        let text = String::from_utf8(out).unwrap();
        // Prefix and header are present.
        assert!(text.starts_with("Snapshot list:\n"), "got: {:?}", text);
        assert!(
            text.contains(
                "ID      TAG               VM_SIZE                DATE        VM_CLOCK     ICOUNT"
            ),
            "header column titles do not match qemu-img v10 layout: {:?}",
            text
        );
        // Data row uses uniform separators and renders `0` (not `--`) for
        // present icount.
        assert!(
            text.contains("1       snap1                 0 B"),
            "row: {:?}",
            text
        );
        assert!(text.contains("0000:00:00.000"), "clock: {:?}", text);
        assert!(text.ends_with("          0\n"), "icount tail: {:?}", text);
    }

    #[test]
    fn snapshot_human_escapes_hostile_tag() {
        // A snapshot tag is image data: ESC must not reach the
        // terminal, a newline must not start a forged row, and the
        // padding is measured on the escaped text so the columns
        // after the tag still line up.
        let e = snap("1\x1b", "a\x1b[2J\nb", 0, 0, 0, 0, 0, 0);
        let text = String::from_utf8(render_snapshot_human(&[e])).unwrap();
        assert!(!text.contains('\x1b'), "raw ESC in: {text:?}");
        assert_eq!(text.lines().count(), 3, "forged row in: {text:?}");
        assert!(
            text.contains("1\\u{1b} a\\u{1b}[2J\\nb         0 B"),
            "row: {text:?}"
        );
    }

    #[test]
    fn snapshot_json_escapes_hostile_tag() {
        let e = snap("1", "a\x1b\"\u{202e}b", 0, 0, 0, 0, 0, 0);
        let text = String::from_utf8(render_snapshot_json(&[e])).unwrap();
        assert!(
            text.contains("\"name\": \"a\\u001b\\\"\\u202eb\""),
            "json: {text:?}"
        );
    }

    #[test]
    fn snapshot_human_pre_9_0_header_byte_exact() {
        // Captured from instar-testdata's static qemu-img builds:
        // every version from 6.0.0 through 8.2.2 emits this header,
        // and 9.0.0 onwards emits the underscored one. The fields are
        // concatenated with NO separators at widths 10/16/9/20/13/11,
        // giving a 79-character line against the modern layout's 80.
        let e = snap("9999", "short", 0, 0, 0, 0, 0, 0);
        let out = render_snapshot_human_as(&[e], 8, 2);
        let text = String::from_utf8(out).unwrap();
        assert!(text.starts_with("Snapshot list:\n"), "got: {:?}", text);

        let header = text.lines().nth(1).unwrap();
        assert_eq!(
            header,
            "ID        TAG               VM SIZE                DATE     VM CLOCK     ICOUNT"
        );
        assert_eq!(header.len(), 79, "pre-9.0 header is 79 bytes");

        // ID padded to 10, TAG to 16, then VM SIZE right-aligned in
        // 9 — 11 + 6 = 17 spaces sit between "short" and "0 B".
        // (10/18/7 gives the same 17 here; only an overflowing tag
        // tells the two splits apart.)
        assert!(
            text.contains("9999      short                 0 B"),
            "row: {:?}",
            text
        );
        // 2-digit hours below 9.0, not the 4-digit `0000:00:00.000`.
        assert!(text.contains(" 00:00:00.000"), "clock: {:?}", text);
        assert!(!text.contains("0000:00:00.000"), "clock: {:?}", text);
        assert!(text.ends_with("          0\n"), "icount tail: {:?}", text);
    }

    #[test]
    fn snapshot_human_overflowing_tag_pins_the_column_widths() {
        // A tag longer than the TAG field is the ONLY input that
        // distinguishes the real pre-9.0 widths (10/16/9/...) from the
        // 18/7 split that renders identically for every tag that fits:
        // 16+9 == 18+7. Once the tag overflows, its padding vanishes
        // and only the VM SIZE width remains, so the gap collapses to
        // 6 characters ("      0 B") under either layout.
        //
        // Measured against real qemu 8.2.2 and 9.0.0 by growing a tag
        // from 1 to 40 characters; both saturate at a 6-character gap.
        for (major, minor) in [(8, 2), (9, 0)] {
            let long_tag = "a".repeat(40);
            let out =
                render_snapshot_human_as(&[snap("1", &long_tag, 0, 0, 0, 0, 0, 0)], major, minor);
            let text = String::from_utf8(out).unwrap();
            let row = text.lines().nth(2).unwrap();
            assert!(
                row.contains(&format!("{long_tag}      0 B")),
                "{major}.{minor}: an overflowing tag must be followed by \
                 exactly six spaces before the VM SIZE column; got {row:?}"
            );
        }
    }

    #[test]
    fn snapshot_human_layout_switches_at_9_0() {
        // The boundary itself: 8.2 is the last old-layout version and
        // 9.0 the first new one. Measured, not inferred.
        let old = String::from_utf8(render_snapshot_human_as(
            &[snap("1", "snap1", 0, 0, 0, 0, 0, 0)],
            8,
            2,
        ))
        .unwrap();
        assert!(old.contains("VM SIZE"), "8.2 uses spaces: {:?}", old);
        assert!(!old.contains("VM_SIZE"), "8.2 uses spaces: {:?}", old);

        let new = String::from_utf8(render_snapshot_human_as(
            &[snap("1", "snap1", 0, 0, 0, 0, 0, 0)],
            9,
            0,
        ))
        .unwrap();
        assert!(new.contains("VM_SIZE"), "9.0 uses underscores: {:?}", new);
        assert!(!new.contains("VM SIZE"), "9.0 uses underscores: {:?}", new);
    }

    #[test]
    fn snapshot_legacy_clock_is_two_digit_hours() {
        // 90 seconds wraps into the minute field in both layouts; the
        // only difference is the hour width.
        assert_eq!(
            format_qemu_snapshot_clock_legacy(90_000_000_000),
            "00:01:30.000"
        );
        assert_eq!(format_qemu_snapshot_clock(90_000_000_000), "0000:01:30.000");
        // Past 9 hours the legacy field is still 2-digit.
        assert_eq!(
            format_qemu_snapshot_clock_legacy(36_000_000_000_000),
            "10:00:00.000"
        );
    }

    #[test]
    fn snapshot_human_two_snapshots_byte_exact() {
        // Two entries, deterministic vm_state_size and clock to
        // pin the per-row format.
        let e1 = snap("1", "first", 0, 0, 0, 0, 0, 0);
        let e2 = snap("2", "second", 0, 0, 0, 0, 0, 0);
        let out = render_snapshot_human(&[e1, e2]);
        let text = String::from_utf8(out).unwrap();
        // Prefix + header + 2 data rows = 4 lines.
        assert_eq!(text.matches('\n').count(), 4, "got: {:?}", text);
        assert!(text.contains("1       first"), "row 1: {:?}", text);
        assert!(text.contains("2       second"), "row 2: {:?}", text);
    }

    #[test]
    fn snapshot_json_two_snapshots_comma_separated() {
        let e1 = snap("1", "first", 0, 0, 0, 0, 0, 0);
        let e2 = snap("2", "second", 0, 0, 0, 0, 0, 0);
        let out = render_snapshot_json(&[e1, e2]);
        let text = String::from_utf8(out).unwrap();
        // Opening `[`, newline before first object, comma+newline
        // separator, newline before `]\n`.
        assert!(text.starts_with("[\n{"), "head: {:?}", text);
        assert!(text.contains("},\n{"), "separator: {:?}", text);
        assert!(text.ends_with("\n]\n"), "tail: {:?}", text);
        // Both ids present.
        assert!(text.contains("\"id\": \"1\""));
        assert!(text.contains("\"id\": \"2\""));
    }

    #[test]
    fn snapshot_human_date_sec_zero_renders_epoch() {
        // qemu feeds a zero `date_sec` through `localtime` and
        // renders the Unix epoch in local time; instar matches.
        // Pin TZ=UTC (the integration tests' convention for the
        // local-time DATE column) so the rendered string is
        // deterministic, and call tzset() so libc re-reads the
        // variable. (The libc crate does not expose tzset on
        // unix targets, so declare it directly.)
        extern "C" {
            fn tzset();
        }
        std::env::set_var("TZ", "UTC");
        // SAFETY: tzset() takes no arguments, touches only libc's
        // process-global timezone state, and is called here after
        // TZ is pinned so the subsequent localtime_r reads the
        // test's timezone rather than the host's.
        unsafe { tzset() };
        let e = snap("1", "x", 0, 0, 0, 0, 0, 0);
        let out = render_snapshot_human(&[e]);
        let text = String::from_utf8(out).unwrap();
        // Locate the data row (line 2, 0-indexed).
        let row = text.lines().nth(2).expect("expected data row");
        assert_eq!(row.len(), 80, "row width: {:?}", row);
        // Check DATE column slot (cols 35..54, 1-indexed -> bytes
        // 34..53): the epoch, rendered like any other timestamp.
        let date_slot = &row[34..53];
        assert_eq!(
            date_slot, "1970-01-01 00:00:00",
            "date_sec == 0 must render the epoch like qemu: {:?}",
            date_slot
        );
    }

    #[test]
    fn snapshot_human_icount_absent_emits_double_dash() {
        // qemu-img 10.0.8 renders absent icount as the literal
        // string "--", not as a blank cell.
        let e = snap("1", "x", 0, 0, 0, 0, 0, u64::MAX);
        let out = render_snapshot_human(&[e]);
        let text = String::from_utf8(out).unwrap();
        // The ICOUNT slot is the last 10 columns of the data row.
        // With "--" right-aligned in width 10, the row ends with
        // 8 spaces then "--" then newline.
        assert!(text.ends_with("        --\n"), "tail: {:?}", text);
    }

    #[test]
    fn snapshot_json_icount_absent_emits_null() {
        let e = snap("1", "x", 0, 0, 0, 0, 0, u64::MAX);
        let out = render_snapshot_json(&[e]);
        let text = String::from_utf8(out).unwrap();
        assert!(
            text.contains("\"icount\": null"),
            "JSON icount should be null: {:?}",
            text
        );
    }

    #[test]
    fn snapshot_human_long_id_shifts_later_columns_right() {
        // qemu-img's `%-7s` / `{:<7}` semantics treat the width as
        // a minimum: a long ID expands the column and shifts the
        // rest of the row right. The output remains parseable
        // (and matches qemu's behaviour for hand-crafted images
        // with long IDs).
        let e = snap("very-long-id", "name", 0, 0, 0, 0, 0, 0);
        let out = render_snapshot_human(&[e]);
        let text = String::from_utf8(out).unwrap();
        let row = text.lines().nth(2).expect("expected data row");
        // The ID is longer than 7, so the row is longer than 80.
        assert!(row.len() > 80, "row should expand: len={}", row.len());
        assert!(row.starts_with("very-long-id "), "id at head: {:?}", row);
    }

    #[test]
    fn snapshot_human_multibyte_name_pads_by_bytes() {
        // qemu's C printf("%-16s") pads the TAG column to a minimum
        // field width measured in BYTES; Rust's `{:<16}` counts
        // chars, which over-pads multibyte UTF-8 names (7 chars vs
        // 12 bytes here). Found by the snapshot differential
        // fuzzer's first smoke run: `snäp-名前` drew 9 pad spaces
        // from instar but 4 from qemu-img.
        let e = snap("1", "snäp-名前", 0, 0, 0, 0, 0, 0);
        let out = render_snapshot_human(&[e]);
        let text = String::from_utf8(out).unwrap();
        let row = text.lines().nth(2).expect("expected data row");
        // 1-byte ID + 6 pad + separator; 12-byte name + 4 pad +
        // separator; "0 B" right-aligned in 8.
        let expected_prefix = format!("1{}snäp-名前{}0 B", " ".repeat(7), " ".repeat(10));
        assert!(
            row.starts_with(&expected_prefix),
            "byte-padded row: {:?}",
            row
        );
    }

    #[test]
    fn snapshot_human_clock_format_four_digit_hours() {
        // qemu-img 10.0.8 emits 4-digit hours. Verify the helper
        // produces the documented format directly.
        assert_eq!(format_qemu_snapshot_clock(0), "0000:00:00.000");
        // 1 hour 2 minutes 3 seconds 456 milliseconds:
        let nsec: u64 = (3600 + 2 * 60 + 3) * 1_000_000_000 + 456 * 1_000_000;
        assert_eq!(format_qemu_snapshot_clock(nsec), "0001:02:03.456");
        // Overflow past 9999 hours still formats with at least
        // 4-digit hours.
        let big_nsec: u64 = 12345u64 * 3_600_000_000_000;
        assert_eq!(format_qemu_snapshot_clock(big_nsec), "12345:00:00.000");
    }

    // --- snapshot_error_message -----------------------------------

    #[test]
    fn snapshot_error_ok_returns_none() {
        for mode in [
            SNAPSHOT_CONFIG_MODE_LIST,
            SNAPSHOT_CONFIG_MODE_APPLY,
            SNAPSHOT_CONFIG_MODE_CREATE,
            SNAPSHOT_CONFIG_MODE_DELETE,
        ] {
            assert!(snapshot_error_message(mode, SNAPSHOT_RESULT_ERROR_OK).is_none());
        }
    }

    #[test]
    fn snapshot_error_codes_have_distinct_messages() {
        let codes = [
            SNAPSHOT_RESULT_ERROR_UNSUPPORTED_FORMAT,
            SNAPSHOT_RESULT_ERROR_UNSUPPORTED_FEATURE,
            SNAPSHOT_RESULT_ERROR_NOT_FOUND,
            SNAPSHOT_RESULT_ERROR_DUPLICATE_NAME,
            SNAPSHOT_RESULT_ERROR_REFCOUNT_OVERFLOW,
            SNAPSHOT_RESULT_ERROR_ALLOCATION_FAILED,
            SNAPSHOT_RESULT_ERROR_SNAPSHOT_TABLE_FULL,
            SNAPSHOT_RESULT_ERROR_IO,
            SNAPSHOT_RESULT_ERROR_L1_SIZE_MISMATCH,
            SNAPSHOT_RESULT_ERROR_INVALID_UTF8,
            SNAPSHOT_RESULT_ERROR_INVALID_CONFIG,
            SNAPSHOT_RESULT_ERROR_PARSE_FAILED,
        ];
        for mode in [SNAPSHOT_CONFIG_MODE_APPLY, SNAPSHOT_CONFIG_MODE_DELETE] {
            let messages: Vec<&'static str> = codes
                .iter()
                .map(|c| snapshot_error_message(mode, *c).expect("known error must have message"))
                .collect();
            for m in &messages {
                assert!(!m.is_empty());
                assert!(m.starts_with("snapshot: "), "missing prefix: {}", m);
            }
            for i in 0..messages.len() {
                for j in (i + 1)..messages.len() {
                    assert_ne!(
                        messages[i], messages[j],
                        "mode {}: error codes {} and {} share a message",
                        mode, codes[i], codes[j]
                    );
                }
            }
        }
    }

    #[test]
    fn snapshot_error_unknown_returns_generic_message() {
        let msg = snapshot_error_message(SNAPSHOT_CONFIG_MODE_LIST, 999)
            .expect("unknown error returns Some");
        assert!(msg.contains("unknown"));
    }

    #[test]
    fn snapshot_not_found_message_is_name_only_for_delete() {
        // qemu 10's delete matches by name only — the old "matches
        // neither a snapshot ID nor a name" wording was wrong and
        // must not come back.
        let msg =
            snapshot_error_message(SNAPSHOT_CONFIG_MODE_DELETE, SNAPSHOT_RESULT_ERROR_NOT_FOUND)
                .expect("not-found has a message");
        assert!(msg.contains("name only"), "msg: {}", msg);
        assert!(!msg.contains("neither"), "msg: {}", msg);
    }

    #[test]
    fn snapshot_not_found_message_is_id_then_name_for_apply() {
        // qemu's apply resolves via find_snapshot_by_id_or_name —
        // ID first, then name.
        let msg =
            snapshot_error_message(SNAPSHOT_CONFIG_MODE_APPLY, SNAPSHOT_RESULT_ERROR_NOT_FOUND)
                .expect("not-found has a message");
        assert!(msg.contains("ID first, then by name"), "msg: {}", msg);
        assert!(!msg.contains("name only"), "msg: {}", msg);
    }

    #[test]
    fn snapshot_l1_mismatch_message_is_mode_aware() {
        // Apply's geometry refusal explains the qemu-truncates /
        // instar-refuses divergence and the resize-back workaround.
        let apply = snapshot_error_message(
            SNAPSHOT_CONFIG_MODE_APPLY,
            SNAPSHOT_RESULT_ERROR_L1_SIZE_MISMATCH,
        )
        .expect("apply mismatch has a message");
        assert!(apply.contains("resized"), "msg: {}", apply);
        assert!(apply.contains("truncates"), "msg: {}", apply);
        assert!(apply.contains("docs/snapshot.md"), "msg: {}", apply);
        let delete = snapshot_error_message(
            SNAPSHOT_CONFIG_MODE_DELETE,
            SNAPSHOT_RESULT_ERROR_L1_SIZE_MISMATCH,
        )
        .expect("delete mismatch has a message");
        assert_ne!(apply, delete);
    }

    // --- force-share refusal for mutating modes -------------------
    // qemu-img refuses `-U` with -c/-d/-a ("force-share=on can only be
    // used with read-only images", exit 1, image untouched); instar
    // matches by refusing host-side before any file access.

    /// Helper: build a minimal SnapshotArgs for refusal tests.
    /// The filename is intentionally bogus — the force-share check
    /// must fire before any file access.
    fn snapshot_args_for_d1(
        force_share: bool,
        create: Option<&str>,
        delete: Option<&str>,
        apply: Option<&str>,
        list: bool,
    ) -> SnapshotArgs {
        SnapshotArgs {
            filename: "/dev/null/no_such_image".to_string(),
            list,
            apply: apply.map(str::to_string),
            create: create.map(str::to_string),
            delete: delete.map(str::to_string),
            format: None,
            quiet: false,
            force_share,
            image_opts: false,
            output: "human".to_string(),
            sector_size: 65536,
            qemu_version: None,
            spool: fetch::SpoolArgs::default(),
        }
    }

    #[test]
    fn snapshot_force_share_with_create_is_refused_before_file() {
        // -U -c must be rejected before any file access.
        let args = snapshot_args_for_d1(true, Some("snap1"), None, None, false);
        let err = run_snapshot(args, false).unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("force-share") || msg.contains("-U"),
            "expected force-share refusal, got: {}",
            msg
        );
    }

    #[test]
    fn snapshot_force_share_with_delete_is_refused_before_file() {
        // -U -d must be rejected before any file access.
        let args = snapshot_args_for_d1(true, None, Some("snap1"), None, false);
        let err = run_snapshot(args, false).unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("force-share") || msg.contains("-U"),
            "expected force-share refusal, got: {}",
            msg
        );
    }

    #[test]
    fn snapshot_force_share_with_apply_is_refused_before_file() {
        // -U -a must be rejected before any file access.
        let args = snapshot_args_for_d1(true, None, None, Some("snap1"), false);
        let err = run_snapshot(args, false).unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("force-share") || msg.contains("-U"),
            "expected force-share refusal, got: {}",
            msg
        );
    }

    // --- Host-side name/needle validation --------------------------
    // These fire before any file access, so the bogus filename from
    // `snapshot_args_for_d1` proves the validation path (not
    // file-not-found) produced the error. Unit tests rather than only
    // harness coverage (tools/snapshot-create-refusals.sh), which a
    // silent regression of the host-side check would not necessarily
    // fail deterministically in CI's unit lane.

    #[test]
    fn snapshot_create_empty_name_refused_host_side() {
        let args = snapshot_args_for_d1(false, Some(""), None, None, false);
        let err = run_snapshot(args, false).unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("non-empty"),
            "expected empty-name refusal, got: {}",
            msg
        );
    }

    #[test]
    fn snapshot_create_over_255_byte_name_refused_host_side() {
        let long = "n".repeat(256);
        let args = snapshot_args_for_d1(false, Some(&long), None, None, false);
        let err = run_snapshot(args, false).unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("255"),
            "expected over-length refusal, got: {}",
            msg
        );
    }

    #[test]
    fn snapshot_delete_apply_oversized_needle_not_found_host_side() {
        // A needle longer than the 256-byte wire buffer cannot name
        // any matchable snapshot; both modes resolve to the guest's
        // not-found surface without touching the file.
        let long = "n".repeat(257);
        for (delete, apply) in [(Some(long.as_str()), None), (None, Some(long.as_str()))] {
            let args = snapshot_args_for_d1(false, None, delete, apply, false);
            let err = run_snapshot(args, false).unwrap_err();
            let msg = err.to_string();
            assert!(
                msg.contains(&format!("error code {}", SNAPSHOT_RESULT_ERROR_NOT_FOUND)),
                "expected not-found surface, got: {}",
                msg
            );
        }
    }

    #[test]
    fn snapshot_force_share_with_list_proceeds_past_d1_check() {
        // -U -l must NOT be refused at the force-share gate;
        // the error that follows is file-not-found (or similar),
        // NOT a force-share message.
        let args = snapshot_args_for_d1(true, None, None, None, true);
        let err = run_snapshot(args, false).unwrap_err();
        let msg = err.to_string();
        assert!(
            !msg.contains("force-share") && !msg.contains("sharing-safe"),
            "D1 gate must not fire for -U -l; got: {}",
            msg
        );
    }

    // --- bare filename (no mode flag) defaults to list, like qemu ---

    #[test]
    fn snapshot_bare_filename_dispatches_to_list() {
        // No mode flag → list path. The list path fails because
        // the file doesn't exist, but the error must not be a
        // force-share or "required mode" clap error.
        let args = snapshot_args_for_d1(false, None, None, None, false);
        let err = run_snapshot(args, false).unwrap_err();
        let msg = err.to_string();
        // Must NOT be a mode-required clap error:
        assert!(
            !msg.contains("required") && !msg.contains("force-share"),
            "bare filename must reach list path, not mode-required gate; got: {}",
            msg
        );
        // Must be a file-access-level error (the I/O path fires):
        assert!(
            msg.contains("No such file") || msg.contains("not found") || msg.contains("os error"),
            "expected file-not-found after D2 dispatch, got: {}",
            msg
        );
    }
}

#[cfg(test)]
mod dd_format_tests {
    //! Unit tests for `parse_output_format` and `compute_output_capacity`.
    //!
    //! Pure-function tests; no KVM or testdata required.
    use super::*;

    // --- parse_output_format -------------------------------------------------

    #[test]
    fn parse_output_format_raw() {
        assert_eq!(parse_output_format("raw").unwrap(), 1u32);
    }

    #[test]
    fn parse_output_format_qcow2() {
        assert_eq!(parse_output_format("qcow2").unwrap(), 2u32);
    }

    #[test]
    fn parse_output_format_vmdk() {
        assert_eq!(parse_output_format("vmdk").unwrap(), 3u32);
    }

    #[test]
    fn parse_output_format_vpc() {
        assert_eq!(parse_output_format("vpc").unwrap(), 5u32);
    }

    #[test]
    fn parse_output_format_vhdx() {
        assert_eq!(parse_output_format("vhdx").unwrap(), 6u32);
    }

    #[test]
    fn parse_output_format_unknown_is_error() {
        assert!(parse_output_format("bogus").is_err());
        assert!(parse_output_format("").is_err());
        assert!(parse_output_format("RAW").is_err()); // case-sensitive
    }

    // --- compute_output_capacity ---------------------------------------------

    const MIB: u64 = 1024 * 1024;

    #[test]
    fn capacity_raw_is_vsize_unchanged() {
        // Raw format: no headroom, capacity == vsize.
        assert_eq!(compute_output_capacity(1, 0, 0, false), 0);
        assert_eq!(compute_output_capacity(1, MIB, 0, false), MIB);
        assert_eq!(compute_output_capacity(1, u64::MAX, 0, false), u64::MAX);
    }

    #[test]
    fn capacity_qcow2_exceeds_vsize() {
        // QCOW2 (format 2) adds vsize/100 + 10 MiB headroom.
        let vsize = MIB;
        let expected = vsize + vsize / 100 + 10 * MIB;
        assert_eq!(compute_output_capacity(2, vsize, 0, false), expected);
        // Must be strictly greater than vsize for non-zero input.
        assert!(compute_output_capacity(2, vsize, 0, false) > vsize);
    }

    #[test]
    fn capacity_qcow2_zero_vsize() {
        // With vsize=0, headroom is still 10 MiB (only the +1% term is 0).
        assert_eq!(compute_output_capacity(2, 0, 0, false), 10 * MIB);
    }

    #[test]
    fn capacity_vmdk_exceeds_vsize() {
        // VMDK (format 3) uses the same formula as QCOW2.
        let vsize = MIB;
        let expected = vsize + vsize / 100 + 10 * MIB;
        assert_eq!(compute_output_capacity(3, vsize, 0, false), expected);
        assert!(compute_output_capacity(3, vsize, 0, false) > vsize);
    }

    #[test]
    fn capacity_vhd_includes_per_block_bitmap_overhead() {
        // VHD/VPC (format 5) sizes for a *dense* dynamic output: each 2MB
        // block's sector bitmap rounds the (bitmap + block) region up by
        // one 64KB output sector, so capacity is vsize + n_blocks*64KB +
        // 10 MiB — enough for dd's never-skip-zeros output.
        let vhd_block: u64 = 2 * MIB;
        let oss: u64 = MAX_SECTOR_SIZE as u64;

        // 1 MiB input → 1 block of overhead.
        let vsize = MIB;
        let expected = vsize + oss + 10 * MIB;
        assert_eq!(compute_output_capacity(5, vsize, 0, false), expected);
        assert!(compute_output_capacity(5, vsize, 0, false) > vsize);

        // 1 GiB input → 512 blocks of bitmap/alignment overhead.
        let vsize = 1024 * MIB;
        let n_blocks = vsize.div_ceil(vhd_block);
        let expected = vsize + n_blocks * oss + 10 * MIB;
        assert_eq!(compute_output_capacity(5, vsize, 0, false), expected);

        // One byte over a block boundary still rounds the block count up.
        let vsize = vhd_block + 1;
        let expected = vsize + 2 * oss + 10 * MIB;
        assert_eq!(compute_output_capacity(5, vsize, 0, false), expected);
    }

    #[test]
    fn capacity_vhdx_is_the_layout_plus_every_block() {
        // VHDX (format 6) with no block size: qemu's default for the
        // size, which the guest writes too, 8 MiB up to 1 GiB. The BAT
        // fits one 1 MiB region, so the payload starts at 4 MiB (1 MiB of
        // header structures, 1 MiB log, 1 MiB BAT, 1 MiB metadata) and
        // every block is a whole 8 MiB.
        let block: u64 = 8 * MIB;

        // 1 MiB input → one block.
        assert_eq!(compute_output_capacity(6, MIB, 0, false), 4 * MIB + block);

        // Exactly one block stays at one block.
        assert_eq!(compute_output_capacity(6, block, 0, false), 4 * MIB + block);

        // One byte over a block → two blocks.
        assert_eq!(
            compute_output_capacity(6, block + 1, 0, false),
            4 * MIB + 2 * block
        );

        // An explicit 8 MiB is the same as none at this size.
        assert_eq!(
            compute_output_capacity(6, block + 1, 8 * MIB as u32, false),
            4 * MIB + 2 * block
        );

        // An explicit 32 MiB block size sizes in 32 MiB blocks.
        assert_eq!(
            compute_output_capacity(6, block + 1, 32 * MIB as u32, false),
            4 * MIB + 32 * MIB
        );

        // An explicit 1 MiB block size sizes in 1 MiB blocks.
        assert_eq!(
            compute_output_capacity(6, block + 1, MIB as u32, false),
            4 * MIB + 9 * MIB
        );
    }

    #[test]
    fn capacity_vhdx_default_block_scales_with_the_size() {
        // Above 1 GiB qemu's default is 16 MiB (a strict `>`,
        // `vhdx_co_create`, qemu 7.0.0), so 1 GiB + 512 bytes is 65
        // blocks of 16 MiB, where 8 MiB blocks would need 129.
        let gib: u64 = 1024 * MIB;
        assert_eq!(
            compute_output_capacity(6, gib, 0, false),
            4 * MIB + 128 * 8 * MIB
        );
        assert_eq!(
            compute_output_capacity(6, gib + 512, 0, false),
            4 * MIB + 65 * 16 * MIB
        );
    }

    #[test]
    fn capacity_vhdx_counts_a_large_bat_at_small_blocks() {
        // 2 TiB at 1 MiB blocks: 2097152 payload entries and
        // 2097151 / 4096 = 511 sector bitmap entries, 2097663 entries of
        // 8 bytes, so a 17 MiB BAT region and a payload start of
        // 2 + 17 + 1 = 20 MiB. A fixed 10 MiB allowance is too small for
        // a fully allocated source that large.
        let vsize: u64 = 2 * 1024 * 1024 * MIB;
        let cap = compute_output_capacity(6, vsize, MIB as u32, false);
        assert_eq!(cap, vsize + 20 * MIB);
        assert!(cap > vsize + 10 * MIB);
    }

    #[test]
    fn capacity_vhdx_zero_vsize() {
        // vsize=0 → no blocks, but the 64 MiB BAT region qemu demands:
        // the file ends with the metadata region at 67 MiB.
        assert_eq!(compute_output_capacity(6, 0, 0, false), 67 * MIB);
    }

    #[test]
    fn capacity_vhdx_falls_back_where_the_layout_refuses() {
        // Above the 64 TiB ceiling, or with a block size the layout
        // refuses, the guest refuses too; the estimate is the size
        // rounded to qemu's default block for it, plus a fixed 10 MiB.
        let vsize: u64 = 65 * 1024 * 1024 * 1024 * MIB;
        let block: u64 = 64 * MIB;
        assert_eq!(
            compute_output_capacity(6, vsize, MIB as u32, false),
            vsize.div_ceil(block) * block + 10 * MIB
        );
        assert_eq!(
            compute_output_capacity(6, MIB, 3 * MIB as u32, false),
            8 * MIB + 10 * MIB
        );
    }

    #[test]
    fn capacity_vhdx_fixed_is_the_fixed_file_length() {
        // A fixed VHDX's capacity is the layout's file length, the fixed
        // data start plus the (512-rounded) virtual size, not the dynamic
        // "every block packed" estimate. At a 1 MiB virtual size and the
        // default 8 MiB block, the fixed data start is 8 MiB (2 MiB BAT
        // offset + 1 MiB BAT + 1 MiB metadata + the 4 MiB expansion gap)
        // and the file length is 8 MiB + 1 MiB = 9 MiB -- 3 MiB shy of the
        // dynamic estimate (12 MiB), which is why a fixed output opened
        // with the dynamic hint would be too short.
        assert_eq!(compute_output_capacity(6, MIB, 0, true), 9 * MIB);
        assert!(
            compute_output_capacity(6, MIB, 0, true) < compute_output_capacity(6, MIB, 0, false)
        );

        // 2 TiB at 1 MiB blocks: a 17 MiB BAT region puts the fixed data
        // start at 2 + 17 + 1 + 4 = 24 MiB, so the file is 24 MiB + 2 TiB.
        let vsize: u64 = 2 * 1024 * 1024 * MIB;
        assert_eq!(
            compute_output_capacity(6, vsize, MIB as u32, true),
            vsize + 24 * MIB
        );

        // The flag only changes VHDX output; a raw or qcow2 capacity is
        // unchanged by it.
        assert_eq!(
            compute_output_capacity(1, MIB, 0, true),
            compute_output_capacity(1, MIB, 0, false)
        );
    }

    #[test]
    fn capacity_structured_formats_all_exceed_vsize_for_nonzero_input() {
        // All structured formats must produce capacity > vsize when vsize > 0.
        for fmt in [2u32, 3, 5, 6] {
            let cap = compute_output_capacity(fmt, MIB, 0, false);
            assert!(
                cap > MIB,
                "format {fmt}: capacity {cap} should exceed vsize {MIB}"
            );
        }
    }
}

#[cfg(test)]
mod dd_operand_tests {
    //! Unit tests for `parse_dd_operands`.
    //!
    //! Tests live next to the parser (host-only, pure functions) rather
    //! than in tests/ so they don't require KVM or testdata. The
    //! whole-image end-to-end smoke test lives in tests/test_dd.py.
    //! (The `compute_dd_window` window-math tests live in the `dd` crate.)
    use super::*;

    fn ops(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    // --- parse_dd_operands ------------------------------------------------

    #[test]
    fn if_and_of_parse() {
        let p = parse_dd_operands(&ops(&["if=in.qcow2", "of=out.raw"]), None, None).unwrap();
        assert_eq!(p.input, "in.qcow2");
        assert_eq!(p.output, "out.raw");
        assert_eq!(p.bs, 512);
        assert_eq!(p.count, None);
        assert_eq!(p.skip, 0);
    }

    #[test]
    fn missing_if_is_error() {
        let e = parse_dd_operands(&ops(&["of=out.raw"]), None, None).unwrap_err();
        assert!(e.contains("'if='"), "unexpected error: {e}");
    }

    #[test]
    fn missing_of_is_error() {
        let e = parse_dd_operands(&ops(&["if=in.qcow2"]), None, None).unwrap_err();
        assert!(e.contains("'of='"), "unexpected error: {e}");
    }

    #[test]
    fn unknown_operand_is_error() {
        let e = parse_dd_operands(&ops(&["if=a", "of=b", "foo=1"]), None, None).unwrap_err();
        assert_eq!(e, "dd: unrecognized operand 'foo=1'");
    }

    #[test]
    fn token_without_equals_is_error() {
        let e = parse_dd_operands(&ops(&["if=a", "of=b", "bar"]), None, None).unwrap_err();
        assert_eq!(e, "dd: unrecognized operand 'bar'");
    }

    #[test]
    fn bs_zero_is_error() {
        let e = parse_dd_operands(&ops(&["if=a", "of=b", "bs=0"]), None, None).unwrap_err();
        assert!(e.contains("invalid bs"), "unexpected error: {e}");
    }

    #[test]
    fn bs_defaults_to_512() {
        let p = parse_dd_operands(&ops(&["if=a", "of=b"]), None, None).unwrap();
        assert_eq!(p.bs, 512);
    }

    #[test]
    fn bs_suffix_1m() {
        let p = parse_dd_operands(&ops(&["if=a", "of=b", "bs=1M"]), None, None).unwrap();
        assert_eq!(p.bs, 1048576);
    }

    #[test]
    fn count_parsed() {
        let p = parse_dd_operands(&ops(&["if=a", "of=b", "count=4"]), None, None).unwrap();
        assert_eq!(p.count, Some(4));
    }

    #[test]
    fn skip_parsed() {
        let p = parse_dd_operands(&ops(&["if=a", "of=b", "skip=2"]), None, None).unwrap();
        assert_eq!(p.skip, 2);
    }

    #[test]
    fn last_value_wins_on_repeat() {
        let p = parse_dd_operands(&ops(&["if=a", "if=c", "of=b"]), None, None).unwrap();
        assert_eq!(p.input, "c");
    }

    #[test]
    fn input_format_too_large_for_bs() {
        // bs above INT_MAX is rejected.
        let e =
            parse_dd_operands(&ops(&["if=a", "of=b", "bs=2147483648"]), None, None).unwrap_err();
        assert!(e.contains("invalid bs"), "unexpected error: {e}");
    }

    #[test]
    fn formats_stored() {
        let p = parse_dd_operands(
            &ops(&["if=a", "of=b"]),
            Some("qcow2".to_string()),
            Some("raw".to_string()),
        )
        .unwrap();
        assert_eq!(p.input_format.as_deref(), Some("qcow2"));
        assert_eq!(p.output_format.as_deref(), Some("raw"));
    }
}

#[cfg(test)]
mod clap_count_indices_tests {
    //! Behaviour-pinning tests for `ArgMatches::indices_of` on
    //! `ArgAction::Count` flags. These document WHY BUG #3 (interleaved
    //! repeated action flags, e.g. `--add --remove --add`) cannot be
    //! reconstructed via `indices_of` and is instead documented as a
    //! known divergence (see docs/bitmap.md "Known divergences").
    //!
    //! Empirically verified against clap 4.6.1:
    //!   * A `Count` flag passed N times yields a SINGLE collapsed index
    //!     from `indices_of` (not one per occurrence), so per-occurrence
    //!     CLI order relative to other flags is unrecoverable.
    //!   * An ABSENT `Count` flag still yields a phantom index from
    //!     `indices_of` (Some, not None), so `get_count() > 0` gating is
    //!     required.
    //!
    //! If a future clap version changes either behaviour these tests
    //! fail, prompting a revisit of the BUG #3 workaround.
    use super::*;
    use clap::CommandFactory;

    fn bitmap_matches(argv: &[&str]) -> clap::ArgMatches {
        let m = <Cli as CommandFactory>::command().get_matches_from(argv);
        m.subcommand_matches("bitmap").unwrap().clone()
    }

    #[test]
    fn count_flag_repeats_collapse_to_single_index() {
        // `--add` twice, interleaved around `--remove`.
        let m = bitmap_matches(&[
            "instar",
            "bitmap",
            "img.qcow2",
            "bm",
            "--add",
            "--remove",
            "--add",
        ]);
        assert_eq!(m.get_count("add"), 2, "two --add occurrences counted");
        let add_indices: Vec<usize> = m.indices_of("add").into_iter().flatten().collect();
        // The two occurrences collapse to ONE index -> cannot reconstruct
        // interleaved order. This is the root cause of BUG #3.
        assert_eq!(
            add_indices.len(),
            1,
            "Count collapses repeats to a single index; got {add_indices:?}"
        );
    }

    #[test]
    fn absent_count_flag_yields_phantom_index() {
        let m = bitmap_matches(&["instar", "bitmap", "img.qcow2", "bm", "--add"]);
        assert_eq!(m.get_count("clear"), 0, "--clear absent");
        // Phantom: indices_of is Some even though the flag was never given.
        assert!(
            m.indices_of("clear").is_some(),
            "absent Count flag still yields a phantom index; gate on get_count() > 0"
        );
    }
}

#[cfg(test)]
#[path = "in_place_probe_tests.rs"]
mod in_place_probe_open_tests;
