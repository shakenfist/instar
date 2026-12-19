//! Guest protocol crate for structured guest-to-VMM communication.
//!
//! This crate provides Protocol Buffers-based messaging for bare-metal guests
//! to communicate with the VMM over the serial port. It is designed to be
//! no_std and no_alloc compatible.
//!
//! # Framing
//!
//! Messages are framed with a 2-byte little-endian length prefix:
//! ```text
//! [len_lo][len_hi][protobuf_data...]
//! ```
//!
//! # Example (Guest Side)
//!
//! ```ignore
//! use guest_protocol::{guest_, encode_framed, progress_message};
//!
//! let msg = progress_message("copy", 512, 2048, 25);
//!
//! let mut buf = [0u8; 128];
//! let len = encode_framed(&msg, &mut buf).unwrap();
//! serial_write(&buf[..len]);
//! ```

#![no_std]
// Suppress warnings from micropb-generated code
#![allow(non_camel_case_types)]
#![allow(non_snake_case)]
#![allow(non_upper_case_globals)]
#![allow(unused_imports)]
#![allow(unused_labels)]
#![allow(unused_mut)]
#![allow(unused_parens)]
#![allow(unused_variables)]

// Include the generated protobuf code
include!(concat!(env!("OUT_DIR"), "/guest.rs"));

use micropb::{MessageEncode, PbEncoder};

/// Maximum message size (excluding 2-byte length prefix).
///
/// This is sized to accommodate InfoResultMessage with file paths up to 1024
/// characters each (QCOW2 spec allows 1023 bytes for backing file path).
/// This approach trades stack efficiency for simplicity.
///
/// TODO: Consider refactoring to caller-provided buffers if stack usage
/// becomes a concern in deeply nested call stacks.
pub const MAX_MESSAGE_SIZE: usize = 2200;

/// Frame header size (2-byte little-endian length)
pub const FRAME_HEADER_SIZE: usize = 2;

/// Encode a GuestMessage with length-prefix framing into a buffer.
///
/// Returns the total number of bytes written (header + message), or None if
/// the buffer is too small.
///
/// # Arguments
///
/// * `msg` - The GuestMessage to encode
/// * `buf` - Output buffer (must be at least FRAME_HEADER_SIZE + message size)
///
/// # Returns
///
/// The total number of bytes written, or None if encoding failed.
pub fn encode_framed(msg: &guest_::GuestMessage, buf: &mut [u8]) -> Option<usize> {
    if buf.len() < FRAME_HEADER_SIZE {
        return None;
    }

    // Encode message into a heapless Vec first
    let mut encode_buf: heapless::Vec<u8, MAX_MESSAGE_SIZE> = heapless::Vec::new();
    let mut encoder = PbEncoder::new(&mut encode_buf);

    msg.encode(&mut encoder).ok()?;

    let msg_len = encode_buf.len();
    if msg_len > u16::MAX as usize {
        return None;
    }

    let total_len = FRAME_HEADER_SIZE + msg_len;
    if buf.len() < total_len {
        return None;
    }

    // Write length prefix (little-endian)
    let len_bytes = (msg_len as u16).to_le_bytes();
    buf[0] = len_bytes[0];
    buf[1] = len_bytes[1];

    // Copy encoded message to output buffer
    buf[FRAME_HEADER_SIZE..total_len].copy_from_slice(&encode_buf);

    Some(total_len)
}

/// Helper to push a string's chars into a heapless String.
fn push_str(dest: &mut heapless::String<32>, src: &str) {
    dest.clear();
    for c in src.chars() {
        let _ = dest.push(c);
    }
}

/// Helper to push a string into a 48-char heapless String (for UUID: 36 chars).
fn push_str_48(dest: &mut heapless::String<48>, src: &str) {
    dest.clear();
    for c in src.chars() {
        if dest.push(c).is_err() {
            break;
        }
    }
}

/// Helper to create an info-level init message.
pub fn init_message(stage: &str, device: &str, address: u64) -> guest_::GuestMessage {
    let mut msg = guest_::GuestMessage::default();
    msg.level = guest_::Level::Info;

    let mut init = guest_::InitMessage::default();
    push_str(&mut init.stage, stage);
    push_str(&mut init.device, device);
    init.address = address;

    msg.payload = Some(guest_::GuestMessage_::Payload::Init(init));
    msg
}

/// Helper to create a capacity message.
pub fn capacity_message(device: &str, sectors: u64, bytes: u64) -> guest_::GuestMessage {
    let mut msg = guest_::GuestMessage::default();
    msg.level = guest_::Level::Info;

    let mut cap = guest_::CapacityMessage::default();
    push_str(&mut cap.device, device);
    cap.sectors = sectors;
    cap.bytes = bytes;

    msg.payload = Some(guest_::GuestMessage_::Payload::Capacity(cap));
    msg
}

/// Helper to create a progress message.
pub fn progress_message(
    operation: &str,
    current: u64,
    total: u64,
    percent: u32,
) -> guest_::GuestMessage {
    let mut msg = guest_::GuestMessage::default();
    msg.level = guest_::Level::Progress;

    let mut progress = guest_::ProgressMessage::default();
    push_str(&mut progress.operation, operation);
    progress.current = current;
    progress.total = total;
    progress.percent = percent;

    msg.payload = Some(guest_::GuestMessage_::Payload::Progress(progress));
    msg
}

/// Helper to create an error message.
pub fn error_message(
    operation: &str,
    device: &str,
    sector: u64,
    status: u32,
) -> guest_::GuestMessage {
    let mut msg = guest_::GuestMessage::default();
    msg.level = guest_::Level::Error;

    let mut error = guest_::ErrorMessage::default();
    push_str(&mut error.operation, operation);
    push_str(&mut error.device, device);
    error.sector = sector;
    error.status = status;

    msg.payload = Some(guest_::GuestMessage_::Payload::Error(error));
    msg
}

/// Helper to create a completion message.
pub fn complete_message(operation: &str, count: u64, success: bool) -> guest_::GuestMessage {
    let mut msg = guest_::GuestMessage::default();
    msg.level = guest_::Level::Complete;

    let mut complete = guest_::CompleteMessage::default();
    push_str(&mut complete.operation, operation);
    complete.count = count;
    complete.success = success;

    msg.payload = Some(guest_::GuestMessage_::Payload::Complete(complete));
    msg
}

/// Helper to push a string into a heapless String of larger capacity (1024).
/// QCOW2 spec allows backing file paths up to 1023 bytes.
fn push_str_1024(dest: &mut heapless::String<1024>, src: &str) {
    dest.clear();
    for c in src.chars() {
        if dest.push(c).is_err() {
            break; // String is full, truncate
        }
    }
}

/// Helper to create an info result message.
///
/// # Arguments
///
/// * `format` - Detected format name ("raw", "qcow2", "vmdk", etc.)
/// * `version` - Format version (e.g., 2 or 3 for QCOW2)
/// * `virtual_size` - Virtual disk size in bytes
/// * `actual_size` - Actual file size in bytes
/// * `cluster_size` - Cluster/grain size in bytes
/// * `flags` - Feature flags bitfield
/// * `backing_file` - Backing file path (empty string if none)
/// * `external_data_file` - External data file path (empty string if none)
#[allow(clippy::too_many_arguments)]
pub fn info_result_message(
    format: &str,
    version: u32,
    virtual_size: u64,
    actual_size: u64,
    cluster_size: u32,
    flags: u32,
    backing_file: &str,
    external_data_file: &str,
) -> guest_::GuestMessage {
    let mut msg = guest_::GuestMessage::default();
    msg.level = guest_::Level::Info;

    let mut info = guest_::InfoResultMessage::default();
    push_str(&mut info.format, format);
    info.version = version;
    info.virtual_size = virtual_size;
    info.actual_size = actual_size;
    info.cluster_size = cluster_size;
    info.flags = flags;
    push_str_1024(&mut info.backing_file, backing_file);
    push_str_1024(&mut info.external_data_file, external_data_file);

    msg.payload = Some(guest_::GuestMessage_::Payload::InfoResult(info));
    msg
}

/// QCOW2 format-specific information for info_result_message_with_qcow2.
pub struct Qcow2InfoData {
    /// Compatibility version ("0.10" or "1.1")
    pub compat: &'static str,
    /// Compression type ("zlib" or "zstd")
    pub compression_type: &'static str,
    /// Whether lazy refcounts are enabled
    pub lazy_refcounts: bool,
    /// Number of refcount bits (typically 16)
    pub refcount_bits: u32,
    /// Whether the image is marked dirty (not cleanly closed)
    pub dirty: bool,
    /// Whether the image is marked corrupt
    pub corrupt: bool,
    /// Whether extended L2 entries are used
    pub extended_l2: bool,
    /// Backing file format (from header extension, e.g., "qcow2", "raw")
    pub backing_format: &'static str,
    /// Number of snapshots in the snapshot table
    pub nb_snapshots: u32,
}

/// Helper to create an info result message with QCOW2-specific information.
#[allow(clippy::too_many_arguments)]
pub fn info_result_message_with_qcow2(
    format: &str,
    version: u32,
    virtual_size: u64,
    actual_size: u64,
    cluster_size: u32,
    flags: u32,
    backing_file: &str,
    external_data_file: &str,
    qcow2_info: &Qcow2InfoData,
) -> guest_::GuestMessage {
    let mut msg = guest_::GuestMessage::default();
    msg.level = guest_::Level::Info;

    let mut info = guest_::InfoResultMessage::default();
    push_str(&mut info.format, format);
    info.version = version;
    info.virtual_size = virtual_size;
    info.actual_size = actual_size;
    info.cluster_size = cluster_size;
    info.flags = flags;
    push_str_1024(&mut info.backing_file, backing_file);
    push_str_1024(&mut info.external_data_file, external_data_file);

    // Set QCOW2-specific information
    push_str(&mut info.qcow2_info.compat, qcow2_info.compat);
    push_str(
        &mut info.qcow2_info.compression_type,
        qcow2_info.compression_type,
    );
    info.qcow2_info.lazy_refcounts = qcow2_info.lazy_refcounts;
    info.qcow2_info.refcount_bits = qcow2_info.refcount_bits;
    info.qcow2_info.dirty = qcow2_info.dirty;
    info.qcow2_info.corrupt = qcow2_info.corrupt;
    info.qcow2_info.extended_l2 = qcow2_info.extended_l2;
    push_str(
        &mut info.qcow2_info.backing_format,
        qcow2_info.backing_format,
    );
    info.qcow2_info.nb_snapshots = qcow2_info.nb_snapshots;

    // Mark qcow2_info as present so the encoder includes it
    info._has.set_qcow2_info();

    msg.payload = Some(guest_::GuestMessage_::Payload::InfoResult(info));
    msg
}

/// VMDK format-specific information for info_result_message_with_vmdk.
pub struct VmdkInfoData<'a> {
    /// Content ID (CID)
    pub cid: u32,
    /// Parent Content ID (parentCID) - 0xFFFFFFFF if no parent
    pub parent_cid: u32,
    /// Create type (e.g., "monolithicSparse")
    pub create_type: &'a str,
}

/// Helper to create an info result message with VMDK-specific information.
#[allow(clippy::too_many_arguments)]
pub fn info_result_message_with_vmdk(
    format: &str,
    version: u32,
    virtual_size: u64,
    actual_size: u64,
    cluster_size: u32,
    flags: u32,
    backing_file: &str,
    external_data_file: &str,
    vmdk_info: &VmdkInfoData,
) -> guest_::GuestMessage {
    let mut msg = guest_::GuestMessage::default();
    msg.level = guest_::Level::Info;

    let mut info = guest_::InfoResultMessage::default();
    push_str(&mut info.format, format);
    info.version = version;
    info.virtual_size = virtual_size;
    info.actual_size = actual_size;
    info.cluster_size = cluster_size;
    info.flags = flags;
    push_str_1024(&mut info.backing_file, backing_file);
    push_str_1024(&mut info.external_data_file, external_data_file);

    // Set VMDK-specific information
    info.vmdk_info.cid = vmdk_info.cid;
    info.vmdk_info.parent_cid = vmdk_info.parent_cid;
    push_str(&mut info.vmdk_info.create_type, vmdk_info.create_type);

    // Mark vmdk_info as present so the encoder includes it
    info._has.set_vmdk_info();

    msg.payload = Some(guest_::GuestMessage_::Payload::InfoResult(info));
    msg
}

/// VDI format-specific information for info_result_message_with_vdi.
pub struct VdiInfoData<'a> {
    /// Image type (1=dynamic, 2=fixed)
    pub image_type: u32,
    /// Block size in bytes
    pub block_size: u32,
    /// Total number of blocks in the image
    pub blocks_in_image: u32,
    /// Number of blocks currently allocated
    pub blocks_allocated: u32,
    /// Image UUID as a formatted string
    pub uuid: &'a str,
}

/// Helper to create an info result message with VDI-specific information.
#[allow(clippy::too_many_arguments)]
pub fn info_result_message_with_vdi(
    format: &str,
    version: u32,
    virtual_size: u64,
    actual_size: u64,
    cluster_size: u32,
    flags: u32,
    backing_file: &str,
    external_data_file: &str,
    vdi_info: &VdiInfoData,
) -> guest_::GuestMessage {
    let mut msg = guest_::GuestMessage::default();
    msg.level = guest_::Level::Info;

    let mut info = guest_::InfoResultMessage::default();
    push_str(&mut info.format, format);
    info.version = version;
    info.virtual_size = virtual_size;
    info.actual_size = actual_size;
    info.cluster_size = cluster_size;
    info.flags = flags;
    push_str_1024(&mut info.backing_file, backing_file);
    push_str_1024(&mut info.external_data_file, external_data_file);

    // Set VDI-specific information
    info.vdi_info.image_type = vdi_info.image_type;
    info.vdi_info.block_size = vdi_info.block_size;
    info.vdi_info.blocks_in_image = vdi_info.blocks_in_image;
    info.vdi_info.blocks_allocated = vdi_info.blocks_allocated;
    push_str_48(&mut info.vdi_info.uuid, vdi_info.uuid);

    // Mark vdi_info as present so the encoder includes it
    info._has.set_vdi_info();

    msg.payload = Some(guest_::GuestMessage_::Payload::InfoResult(info));
    msg
}

/// LUKS format-specific information for info_result_message_with_luks.
pub struct LuksInfoData<'a> {
    /// Cipher name (e.g., "aes")
    pub cipher: &'a str,
    /// Cipher mode (e.g., "xts-plain64")
    pub cipher_mode: &'a str,
    /// Hash spec (e.g., "sha256")
    pub hash: &'a str,
    /// Volume UUID
    pub uuid: &'a str,
    /// Payload offset in 512-byte sectors (LUKS v1)
    pub payload_offset: u32,
    /// Master key length in bytes
    pub master_key_length: u32,
    /// Number of active key slots
    pub active_key_slots: u32,
    /// Detected inner format after decryption (empty if not decrypted)
    pub inner_format: &'a str,
    /// Virtual size of inner format (0 if not detected)
    pub inner_virtual_size: u64,
}

/// Helper to create an info result message with LUKS-specific information.
#[allow(clippy::too_many_arguments)]
pub fn info_result_message_with_luks(
    format: &str,
    version: u32,
    virtual_size: u64,
    actual_size: u64,
    cluster_size: u32,
    flags: u32,
    backing_file: &str,
    external_data_file: &str,
    luks_info: &LuksInfoData,
) -> guest_::GuestMessage {
    let mut msg = guest_::GuestMessage::default();
    msg.level = guest_::Level::Info;

    let mut info = guest_::InfoResultMessage::default();
    push_str(&mut info.format, format);
    info.version = version;
    info.virtual_size = virtual_size;
    info.actual_size = actual_size;
    info.cluster_size = cluster_size;
    info.flags = flags;
    push_str_1024(&mut info.backing_file, backing_file);
    push_str_1024(&mut info.external_data_file, external_data_file);

    // Set LUKS-specific information
    push_str(&mut info.luks_info.cipher, luks_info.cipher);
    push_str(&mut info.luks_info.cipher_mode, luks_info.cipher_mode);
    push_str(&mut info.luks_info.hash, luks_info.hash);
    push_str_48(&mut info.luks_info.uuid, luks_info.uuid);
    info.luks_info.payload_offset = luks_info.payload_offset;
    info.luks_info.master_key_length = luks_info.master_key_length;
    info.luks_info.active_key_slots = luks_info.active_key_slots;
    if !luks_info.inner_format.is_empty() {
        push_str(&mut info.luks_info.inner_format, luks_info.inner_format);
        info.luks_info.inner_virtual_size = luks_info.inner_virtual_size;
    }

    // Mark luks_info as present so the encoder includes it
    info._has.set_luks_info();

    msg.payload = Some(guest_::GuestMessage_::Payload::InfoResult(info));
    msg
}

/// Helper to create a check result message.
///
/// # Arguments
///
/// * `format` - Detected format name ("raw", "qcow2", "vmdk", etc.)
/// * `total_errors` - Total number of errors found
/// * `corruptions` - Number of corruptions
/// * `leaks` - Number of leaks
/// * `refcount_errors` - Number of refcount inconsistencies
/// * `image_end_offset` - Highest byte offset in use
/// * `clusters_checked` - Total clusters checked
/// * `clusters_allocated` - Total allocated clusters
/// * `clusters_fragmented` - Allocated clusters not contiguous with the previous one
/// * `clusters_compressed` - Allocated clusters that are compressed
/// * `flags` - Status flags bitfield
/// * `chain_errors` - Number of backing chain validation errors
/// * `subcluster_errors` - Number of subcluster bitmap validation errors
#[allow(clippy::too_many_arguments)]
pub fn check_result_message(
    format: &str,
    total_errors: u32,
    corruptions: u32,
    leaks: u32,
    refcount_errors: u32,
    image_end_offset: u64,
    clusters_checked: u64,
    clusters_allocated: u64,
    clusters_fragmented: u64,
    clusters_compressed: u64,
    flags: u32,
    chain_errors: u32,
    subcluster_errors: u32,
    repaired_leaks: u32,
    repaired_refcounts: u32,
    repaired_corruptions: u32,
) -> guest_::GuestMessage {
    let mut msg = guest_::GuestMessage::default();
    msg.level = guest_::Level::Info;

    let mut result = guest_::CheckResultMessage::default();
    push_str(&mut result.format, format);
    result.total_errors = total_errors;
    result.corruptions = corruptions;
    result.leaks = leaks;
    result.refcount_errors = refcount_errors;
    result.image_end_offset = image_end_offset;
    result.clusters_checked = clusters_checked;
    result.clusters_allocated = clusters_allocated;
    result.clusters_fragmented = clusters_fragmented;
    result.clusters_compressed = clusters_compressed;
    result.flags = flags;
    result.chain_errors = chain_errors;
    result.subcluster_errors = subcluster_errors;
    result.repaired_leaks = repaired_leaks;
    result.repaired_refcounts = repaired_refcounts;
    result.repaired_corruptions = repaired_corruptions;

    msg.payload = Some(guest_::GuestMessage_::Payload::CheckResult(result));
    msg
}

/// Helper to create a compare result message.
///
/// # Arguments
///
/// * `identical` - Whether images are logically identical
/// * `first_mismatch_offset` - Byte offset of first mismatch (0 if identical)
/// * `total_bytes_compared` - Total bytes compared
/// * `flags` - Status flags (bit 0: size_mismatch)
pub fn compare_result_message(
    identical: bool,
    first_mismatch_offset: u64,
    total_bytes_compared: u64,
    flags: u32,
) -> guest_::GuestMessage {
    let mut msg = guest_::GuestMessage::default();
    msg.level = guest_::Level::Info;

    let mut result = guest_::CompareResultMessage::default();
    result.identical = identical;
    result.first_mismatch_offset = first_mismatch_offset;
    result.total_bytes_compared = total_bytes_compared;
    result.flags = flags;

    msg.payload = Some(guest_::GuestMessage_::Payload::CompareResult(result));
    msg
}

/// Helper to create a measure result message.
///
/// # Arguments
///
/// * `target_format` - Target output format name (echoed back to host)
/// * `required` - Bytes required when only allocated extents are written
/// * `fully_allocated` - Bytes required when every cluster/grain/block
///   is allocated
/// * `resolved_unit_size` - Cluster / grain / block size used; 0 for raw
/// * `error` - 0 = ok, non-zero mirrors MeasureResult::ERROR_* in shared
pub fn measure_result_message(
    target_format: &str,
    required: u64,
    fully_allocated: u64,
    resolved_unit_size: u32,
    error: u32,
) -> guest_::GuestMessage {
    let mut msg = guest_::GuestMessage::default();
    msg.level = guest_::Level::Info;

    let mut result = guest_::MeasureResultMessage::default();
    push_str(&mut result.target_format, target_format);
    result.required = required;
    result.fully_allocated = fully_allocated;
    result.resolved_unit_size = resolved_unit_size;
    result.error = error;

    msg.payload = Some(guest_::GuestMessage_::Payload::MeasureResult(result));
    msg
}

/// Build a CreateResultMessage envelope from the create operation's
/// fields. Mirrors `measure_result_message` — the host treats both
/// the same way after framing.
pub fn create_result_message(
    target_format: &str,
    resolved_virtual_size: u64,
    metadata_bytes_written: u64,
    file_size_after: u64,
    resolved_unit_size: u32,
    error: u32,
) -> guest_::GuestMessage {
    let mut msg = guest_::GuestMessage::default();
    msg.level = guest_::Level::Info;

    let mut result = guest_::CreateResultMessage::default();
    push_str(&mut result.target_format, target_format);
    result.resolved_virtual_size = resolved_virtual_size;
    result.metadata_bytes_written = metadata_bytes_written;
    result.file_size_after = file_size_after;
    result.resolved_unit_size = resolved_unit_size;
    result.error = error;

    msg.payload = Some(guest_::GuestMessage_::Payload::CreateResult(result));
    msg
}

/// Build a `ResizeResultMessage` envelope from the resize
/// operation's fields. Mirrors `create_result_message` — the
/// host treats both the same way after framing.
///
/// `action` is one of `"noop"`, `"grow"`, `"shrink"`; the host
/// uses it to render the success line and to drive the post-
/// pass `set_len`.
pub fn resize_result_message(
    target_format: &str,
    resolved_new_virtual_size: u64,
    file_size_before: u64,
    file_size_after: u64,
    action: &str,
    error: u32,
) -> guest_::GuestMessage {
    let mut msg = guest_::GuestMessage::default();
    msg.level = guest_::Level::Info;

    let mut result = guest_::ResizeResultMessage::default();
    push_str(&mut result.target_format, target_format);
    result.resolved_new_virtual_size = resolved_new_virtual_size;
    result.file_size_before = file_size_before;
    result.file_size_after = file_size_after;
    push_str(&mut result.action, action);
    result.error = error;

    msg.payload = Some(guest_::GuestMessage_::Payload::ResizeResult(result));
    msg
}

/// Build a `RebaseResultMessage` envelope from the rebase
/// operation's fields. Mirrors `resize_result_message` — the
/// host treats both the same way after framing.
///
/// `mode` is one of `"safe"`, `"unsafe"`. The host uses it to
/// render the success line; `clusters_copied` and
/// `bytes_copied` are always zero in unsafe mode.
pub fn rebase_result_message(
    overlay_format: &str,
    mode: &str,
    clusters_copied: u64,
    bytes_copied: u64,
    error: u32,
) -> guest_::GuestMessage {
    let mut msg = guest_::GuestMessage::default();
    msg.level = guest_::Level::Info;

    let mut result = guest_::RebaseResultMessage::default();
    push_str(&mut result.overlay_format, overlay_format);
    push_str(&mut result.mode, mode);
    result.clusters_copied = clusters_copied;
    result.bytes_copied = bytes_copied;
    result.error = error;

    msg.payload = Some(guest_::GuestMessage_::Payload::RebaseResult(result));
    msg
}

/// Build a `CommitResultMessage` envelope from the commit
/// operation's fields. Mirrors `rebase_result_message` — the
/// host treats both the same way after framing.
pub fn commit_result_message(
    overlay_format: &str,
    backing_format: &str,
    clusters_committed: u64,
    bytes_committed: u64,
    overlay_clusters_cleared: u64,
    error: u32,
) -> guest_::GuestMessage {
    let mut msg = guest_::GuestMessage::default();
    msg.level = guest_::Level::Info;

    let mut result = guest_::CommitResultMessage::default();
    push_str(&mut result.overlay_format, overlay_format);
    push_str(&mut result.backing_format, backing_format);
    result.clusters_committed = clusters_committed;
    result.bytes_committed = bytes_committed;
    result.overlay_clusters_cleared = overlay_clusters_cleared;
    result.error = error;

    msg.payload = Some(guest_::GuestMessage_::Payload::CommitResult(result));
    msg
}

/// Build an `AmendResultMessage` envelope from the amend
/// operation's fields. Mirrors `commit_result_message` — the host
/// treats both the same way after framing.
///
/// `action` is one of `"noop"`, `"amended"`. `compat` is the
/// resulting `"0.10"` or `"1.1"`; `lazy_refcounts` is the
/// resulting state.
pub fn amend_result_message(
    target_format: &str,
    action: u32,
    resulting_version: u32,
    lazy_refcounts: bool,
    error: u32,
) -> guest_::GuestMessage {
    let mut msg = guest_::GuestMessage::default();
    msg.level = guest_::Level::Info;

    let mut result = guest_::AmendResultMessage::default();
    push_str(&mut result.target_format, target_format);
    result.action = action;
    result.resulting_version = resulting_version;
    result.lazy_refcounts = lazy_refcounts;
    result.error = error;

    msg.payload = Some(guest_::GuestMessage_::Payload::AmendResult(result));
    msg
}

/// Build a `BitmapResultMessage` envelope from the bitmap
/// operation's fields. Mirrors `amend_result_message` — the fields
/// are numeric-passthrough (the host renders any human-readable
/// summary), with `target_format` the only string, carried the same
/// way every other sender carries it via `ImageFormat::name()`.
pub fn bitmap_result_message(
    target_format: &str,
    error: u32,
    action: u32,
    actions_applied: u32,
    resulting_nb_bitmaps: u32,
) -> guest_::GuestMessage {
    let mut msg = guest_::GuestMessage::default();
    msg.level = guest_::Level::Info;

    let mut result = guest_::BitmapResultMessage::default();
    push_str(&mut result.target_format, target_format);
    result.error = error;
    result.action = action;
    result.actions_applied = actions_applied;
    result.resulting_nb_bitmaps = resulting_nb_bitmaps;

    msg.payload = Some(guest_::GuestMessage_::Payload::BitmapResult(result));
    msg
}

/// Build a `BenchStartMessage` envelope marking the start of the
/// bench timing bracket. Deliberately empty: the host timestamps
/// its arrival on receipt, so there are no fields to set. Mirrors
/// `progress_message`'s level — this is a mid-run marker, not a
/// terminal result.
pub fn bench_start_message() -> guest_::GuestMessage {
    let mut msg = guest_::GuestMessage::default();
    msg.level = guest_::Level::Progress;

    let start = guest_::BenchStartMessage::default();

    msg.payload = Some(guest_::GuestMessage_::Payload::BenchStart(start));
    msg
}

/// Build a `BenchResultMessage` envelope from the bench
/// operation's fields. Mirrors `bitmap_result_message` — the
/// fields are numeric-passthrough (the host renders any
/// human-readable summary).
pub fn bench_result_message(
    error: u32,
    requests_completed: u64,
    flushes_issued: u64,
    error_detail: u64,
) -> guest_::GuestMessage {
    let mut msg = guest_::GuestMessage::default();
    msg.level = guest_::Level::Info;

    let mut result = guest_::BenchResultMessage::default();
    result.error = error;
    result.requests_completed = requests_completed;
    result.flushes_issued = flushes_issued;
    result.error_detail = error_detail;

    msg.payload = Some(guest_::GuestMessage_::Payload::BenchResult(result));
    msg
}

/// Build a `MapExtentMessage` envelope for one coalesced map
/// extent. Streamed one-per-extent during the map operation;
/// the host accumulates them into the rendered output.
///
/// # Arguments
/// * `start` - Virtual offset of the extent's first byte
/// * `length` - Extent length in bytes (never zero)
/// * `state` - One of `"hole"`, `"zero"`, or `"data"`. Maps to
///   `MapExtentRecord::STATE_*` in shared.
/// * `file_offset` - Source file offset; only meaningful when
///   `state == "data"`.
pub fn map_extent_message(
    start: u64,
    length: u64,
    state: &str,
    file_offset: u64,
) -> guest_::GuestMessage {
    let mut msg = guest_::GuestMessage::default();
    msg.level = guest_::Level::Info;

    let mut ext = guest_::MapExtentMessage::default();
    ext.start = start;
    ext.length = length;
    push_str(&mut ext.state, state);
    ext.file_offset = file_offset;

    msg.payload = Some(guest_::GuestMessage_::Payload::MapExtent(ext));
    msg
}

/// Build a `MapResultMessage` envelope for the map operation's
/// terminator summary. Sent once at end-of-walk after every
/// `map_extent_message`.
///
/// # Arguments
/// * `source_format` - Source format echoed back (e.g. `"qcow2"`,
///   `"vmdk"`)
/// * `extents_emitted` - Count of `MapExtentMessage` records the
///   guest sent this invocation
/// * `virtual_size` - Source virtual size in bytes
/// * `error` - 0 = ok, non-zero mirrors `MapResult::ERROR_*` in
///   shared
pub fn map_result_message(
    source_format: &str,
    extents_emitted: u64,
    virtual_size: u64,
    error: u32,
) -> guest_::GuestMessage {
    let mut msg = guest_::GuestMessage::default();
    msg.level = guest_::Level::Info;

    let mut result = guest_::MapResultMessage::default();
    push_str(&mut result.source_format, source_format);
    result.extents_emitted = extents_emitted;
    result.virtual_size = virtual_size;
    result.error = error;

    msg.payload = Some(guest_::GuestMessage_::Payload::MapResult(result));
    msg
}

/// Helper to push a string into a 64-char heapless String (used
/// for the snapshot result's `assigned_id` field).
fn push_str_64(dest: &mut heapless::String<64>, src: &str) {
    dest.clear();
    for c in src.chars() {
        if dest.push(c).is_err() {
            break;
        }
    }
}

/// Helper to push a string into a 256-char heapless String (used
/// for the snapshot entry's `name` field; matches
/// `QCOW_MAX_SNAPSHOT_NAME`).
fn push_str_256(dest: &mut heapless::String<256>, src: &str) {
    dest.clear();
    for c in src.chars() {
        if dest.push(c).is_err() {
            break;
        }
    }
}

/// Build a `SnapshotEntryMessage` envelope for one snapshot
/// emitted during `MODE_LIST`. Sent once per snapshot, before the
/// terminating [`snapshot_result_message`].
///
/// # Arguments
/// * `id` - Snapshot ID (qemu uses small decimal strings)
/// * `name` - Snapshot tag/name (UTF-8)
/// * `l1_table_offset` - Host offset of the snapshot's L1 table
/// * `l1_size` - Snapshot L1 size, in entries
/// * `date_sec_hi` / `date_sec_lo` - High and low 32 bits of the
///   snapshot's `date_sec` (matches the qcow2 on-disk split)
/// * `date_nsec` - Subsecond component of the snapshot date
/// * `vm_clock_nsec` - VM clock at snapshot creation
/// * `vm_state_size` - 64-bit VM state size
/// * `disk_size` - Virtual disk size at snapshot creation
/// * `icount` - qemu record/replay icount; `u64::MAX` means absent
/// * `extra_data_size` - Length of the source extra-data section
#[allow(clippy::too_many_arguments)]
pub fn snapshot_entry_message(
    id: &str,
    name: &str,
    l1_table_offset: u64,
    l1_size: u32,
    date_sec_hi: u32,
    date_sec_lo: u32,
    date_nsec: u32,
    vm_clock_nsec: u64,
    vm_state_size: u64,
    disk_size: u64,
    icount: u64,
    extra_data_size: u32,
) -> guest_::GuestMessage {
    let mut msg = guest_::GuestMessage::default();
    msg.level = guest_::Level::Info;

    let mut entry = guest_::SnapshotEntryMessage::default();
    push_str(&mut entry.id, id);
    push_str_256(&mut entry.name, name);
    entry.l1_table_offset = l1_table_offset;
    entry.l1_size = l1_size;
    entry.date_sec_hi = date_sec_hi;
    entry.date_sec_lo = date_sec_lo;
    entry.date_nsec = date_nsec;
    entry.vm_clock_nsec = vm_clock_nsec;
    entry.vm_state_size = vm_state_size;
    entry.disk_size = disk_size;
    entry.icount = icount;
    entry.extra_data_size = extra_data_size;

    msg.payload = Some(guest_::GuestMessage_::Payload::SnapshotEntry(entry));
    msg
}

/// Build a `SnapshotResultMessage` envelope for the snapshot
/// operation's terminator summary. Sent once per invocation,
/// after the last [`snapshot_entry_message`] (or as the only
/// message for the mutating modes).
///
/// # Arguments
/// * `mode` - Echo of the requested mode (0=list, 1=apply,
///   2=create, 3=delete); mirrors `SnapshotConfig::MODE_*`
/// * `error` - 0 = ok, non-zero mirrors `SnapshotResult::ERROR_*`
/// * `snapshots_emitted` - Count of `SnapshotEntryMessage`
///   records sent during this invocation (list mode only;
///   0 otherwise)
/// * `assigned_id` - Auto-assigned snapshot ID returned by
///   `MODE_CREATE`; empty for the other modes
pub fn snapshot_result_message(
    mode: u32,
    error: u32,
    snapshots_emitted: u32,
    assigned_id: &str,
) -> guest_::GuestMessage {
    let mut msg = guest_::GuestMessage::default();
    msg.level = guest_::Level::Info;

    let mut result = guest_::SnapshotResultMessage::default();
    result.mode = mode;
    result.error = error;
    result.snapshots_emitted = snapshots_emitted;
    push_str_64(&mut result.assigned_id, assigned_id);

    msg.payload = Some(guest_::GuestMessage_::Payload::SnapshotResult(result));
    msg
}

// =============================================================================
// VMM -> Guest configuration message support
// =============================================================================

use micropb::{MessageDecode, PbDecoder};

/// Decode a VmmConfig message from a framed buffer (for guest side).
///
/// Returns the decoded config and the number of bytes consumed,
/// or None if decoding failed or buffer is incomplete.
pub fn decode_vmm_config_framed(buf: &[u8]) -> Option<(guest_::VmmConfig, usize)> {
    if buf.len() < FRAME_HEADER_SIZE {
        return None;
    }

    let msg_len = u16::from_le_bytes([buf[0], buf[1]]) as usize;
    let total_len = FRAME_HEADER_SIZE + msg_len;

    if buf.len() < total_len {
        return None;
    }

    let msg_buf = &buf[FRAME_HEADER_SIZE..total_len];
    let mut decoder = PbDecoder::new(msg_buf);
    let mut config = guest_::VmmConfig::default();

    config.decode(&mut decoder, msg_buf.len()).ok()?;

    Some((config, total_len))
}

#[cfg(feature = "std")]
mod decode {
    //! Decoding support for VMM side (requires std feature).

    use super::guest_;
    use micropb::{MessageDecode, PbDecoder};

    /// Decode a framed message from a buffer.
    ///
    /// Returns the decoded message and the number of bytes consumed,
    /// or None if decoding failed or buffer is incomplete.
    pub fn decode_framed(buf: &[u8]) -> Option<(guest_::GuestMessage, usize)> {
        if buf.len() < super::FRAME_HEADER_SIZE {
            return None;
        }

        let msg_len = u16::from_le_bytes([buf[0], buf[1]]) as usize;
        let total_len = super::FRAME_HEADER_SIZE + msg_len;

        if buf.len() < total_len {
            return None;
        }

        let msg_buf = &buf[super::FRAME_HEADER_SIZE..total_len];
        let mut decoder = PbDecoder::new(msg_buf);
        let mut msg = guest_::GuestMessage::default();

        msg.decode(&mut decoder, msg_buf.len()).ok()?;

        Some((msg, total_len))
    }
}

#[cfg(feature = "std")]
pub use decode::decode_framed;

#[cfg(feature = "std")]
extern crate alloc;

#[cfg(feature = "std")]
mod vmm_config_support {
    //! VmmConfig encoding support for VMM side (requires std feature).

    extern crate alloc;
    use alloc::vec::Vec;

    use super::guest_;
    use super::MAX_MESSAGE_SIZE;
    use micropb::{MessageEncode, PbEncoder};

    /// Encode a VmmConfig message with length-prefix framing into a Vec.
    ///
    /// Returns the encoded bytes, or None if encoding failed.
    pub fn encode_vmm_config_framed(config: &guest_::VmmConfig) -> Option<Vec<u8>> {
        // Encode message into a heapless Vec first (micropb requires PbWrite trait)
        let mut encode_buf: heapless::Vec<u8, MAX_MESSAGE_SIZE> = heapless::Vec::new();
        let mut encoder = PbEncoder::new(&mut encode_buf);
        config.encode(&mut encoder).ok()?;

        let msg_len = encode_buf.len();
        if msg_len > u16::MAX as usize {
            return None;
        }

        // Build framed message with length prefix
        let mut result = Vec::with_capacity(super::FRAME_HEADER_SIZE + msg_len);
        let len_bytes = (msg_len as u16).to_le_bytes();
        result.push(len_bytes[0]);
        result.push(len_bytes[1]);
        result.extend_from_slice(&encode_buf);

        Some(result)
    }

    /// Helper to create a VmmConfig with device sector sizes and progress interval.
    ///
    /// # Arguments
    ///
    /// * `input_sector_size` - Sector size for input device in bytes
    /// * `output_sector_size` - Sector size for output device in bytes
    /// * `progress_percent` - Progress update interval (0=none, 1=every 1%, etc.)
    pub fn vmm_config(
        input_sector_size: u32,
        output_sector_size: u32,
        progress_percent: u32,
    ) -> guest_::VmmConfig {
        let mut config = guest_::VmmConfig::default();

        // Add input device config
        let mut input_dev = guest_::DeviceConfig::default();
        super::push_str(&mut input_dev.name, "input");
        input_dev.sector_size = input_sector_size;
        let _ = config.devices.push(input_dev);

        // Add output device config
        let mut output_dev = guest_::DeviceConfig::default();
        super::push_str(&mut output_dev.name, "output");
        output_dev.sector_size = output_sector_size;
        let _ = config.devices.push(output_dev);

        // Set progress interval
        config.progress_percent = progress_percent;

        config
    }

    /// Helper to create a VmmConfig with only an input device.
    ///
    /// Use this for operations that don't need an output device (e.g., info).
    ///
    /// # Arguments
    ///
    /// * `input_sector_size` - Sector size for input device in bytes
    pub fn vmm_config_input_only(input_sector_size: u32) -> guest_::VmmConfig {
        let mut config = guest_::VmmConfig::default();

        // Add input device config only
        let mut input_dev = guest_::DeviceConfig::default();
        super::push_str(&mut input_dev.name, "input");
        input_dev.sector_size = input_sector_size;
        let _ = config.devices.push(input_dev);

        // No progress reporting needed for info
        config.progress_percent = 100;

        config
    }

    /// Helper to create a VmmConfig with multiple input devices
    /// for backing chain operations (check --chain, future convert).
    ///
    /// Device 0 is named "input", devices 1..N-1 are named "input1",
    /// "input2", etc. No output device is included.
    ///
    /// # Arguments
    ///
    /// * `sector_size` - Transport sector size for all input devices in bytes.
    ///   This is the virtio-block I/O granularity, not a format-level property,
    ///   so using the same value for all chain devices is correct.
    /// * `device_count` - Number of input devices (chain length)
    pub fn vmm_config_chain(sector_size: u32, device_count: usize) -> guest_::VmmConfig {
        let mut config = guest_::VmmConfig::default();

        for i in 0..device_count {
            let mut dev = guest_::DeviceConfig::default();
            if i == 0 {
                super::push_str(&mut dev.name, "input");
            } else {
                // Format: "input1", "input2", ..., "input15"
                let mut buf = [0u8; 8];
                let name = format_chain_device_name(&mut buf, i);
                super::push_str(&mut dev.name, name);
            }
            dev.sector_size = sector_size;
            let _ = config.devices.push(dev);
        }

        config.progress_percent = 100;
        config
    }

    /// Helper to create a VmmConfig with multiple input devices
    /// (backing chain) plus one output device for convert operations.
    ///
    /// Input devices are named "input", "input1", "input2", etc.
    /// The output device is named "output".
    ///
    /// # Arguments
    ///
    /// * `sector_size` - Transport sector size for input devices
    /// * `output_sector_size` - Transport sector size for output device
    /// * `input_device_count` - Number of input devices (chain length)
    /// * `progress_percent` - Progress update interval
    pub fn vmm_config_chain_with_output(
        sector_size: u32,
        output_sector_size: u32,
        input_device_count: usize,
        progress_percent: u32,
    ) -> guest_::VmmConfig {
        let mut config = guest_::VmmConfig::default();

        for i in 0..input_device_count {
            let mut dev = guest_::DeviceConfig::default();
            if i == 0 {
                super::push_str(&mut dev.name, "input");
            } else {
                let mut buf = [0u8; 8];
                let name = format_chain_device_name(&mut buf, i);
                super::push_str(&mut dev.name, name);
            }
            dev.sector_size = sector_size;
            let _ = config.devices.push(dev);
        }

        // Add output device
        let mut output_dev = guest_::DeviceConfig::default();
        super::push_str(&mut output_dev.name, "output");
        output_dev.sector_size = output_sector_size;
        let _ = config.devices.push(output_dev);

        config.progress_percent = progress_percent;
        config
    }

    /// Format a chain device name like "input1", "input2", etc.
    fn format_chain_device_name(buf: &mut [u8; 8], index: usize) -> &str {
        let prefix = b"input";
        buf[..5].copy_from_slice(prefix);
        // Write index as ASCII digit(s)
        if index < 10 {
            buf[5] = b'0' + index as u8;
            core::str::from_utf8(&buf[..6]).unwrap_or("input0")
        } else {
            buf[5] = b'0' + (index / 10) as u8;
            buf[6] = b'0' + (index % 10) as u8;
            core::str::from_utf8(&buf[..7]).unwrap_or("input00")
        }
    }
}

#[cfg(feature = "std")]
pub use vmm_config_support::{
    encode_vmm_config_framed, vmm_config, vmm_config_chain, vmm_config_chain_with_output,
    vmm_config_input_only,
};
