//! The two serial ports a guest and the VMM talk over: the framed protobuf
//! messages on COM1, in both directions, and the plain text debug output on
//! COM2.
//!
//! The decoder also keeps the last refusal or failure of each kind the guest
//! reported. The wording a user reads for one does not belong here: it is in
//! [`failure`], which is a child module so that it can read the decoder's
//! private fields. Acting on a decoded message is the run loop's work.

pub(crate) mod failure;

use std::collections::VecDeque;

use guest_protocol::{decode_framed, encode_vmm_config_framed, guest_, FRAME_HEADER_SIZE};

use crate::escape::terminal_safe;
use failure::exception_name;

// Serial port (COM1 - protobuf messages)
pub(crate) const SERIAL_PORT: u16 = 0x3f8;

// Debug port (COM2 - plain text debug output)
pub(crate) const DEBUG_PORT: u16 = 0x2f8;

/// Serial decoder for framed protobuf messages.
///
/// Uses VecDeque for O(1) removal from the front when discarding invalid bytes
/// or draining consumed data, compared to Vec's O(n) operations.
pub(crate) struct SerialDecoder {
    buffer: VecDeque<u8>,
    /// The last guest CPU exception the IDT reported, as `(vector, rip)`.
    /// Set when an `error` message with `op=cpu-exception` is decoded so a
    /// run loop that ends without a result can say *why* (issue #375)
    /// instead of the opaque "guest did not return a result".
    last_cpu_exception: Option<(u32, u64)>,
    /// The last differencing-image read refusal the guest reported, as
    /// the `status` field of an `error` message whose `operation` is
    /// `shared::DifferencingRefusal::OPERATION` (one of that type's
    /// `STATUS_*` constants). Sibling to `last_cpu_exception`, following
    /// the same issue #375 pattern: `convert`, `compare` and `check` have
    /// no result struct to carry this fact, so it travels on `send_error`
    /// instead and is captured here for a resultless run loop to explain.
    pub(crate) last_differencing_refusal: Option<u32>,
    /// The virtual byte offset of the cluster whose L2 entry the guest
    /// last refused as what qemu calls an invalid cluster entry:
    /// the `sector` field of an `error` message whose `operation` is
    /// `shared::InvalidL2EntryRefusal::OPERATION`. Same pattern as the
    /// two above: the chain reader returns a bare bool, so the reason
    /// travels on `send_error` and the tail of the run loop renders it
    /// instead of the generic failure text.
    last_invalid_l2_entry: Option<u64>,
    /// The last qcow2 L2 entry the guest refused because the image has an
    /// external data file and the entry breaks one of qemu's rules for
    /// one (#803), as `(guest cluster offset, status)`: the `sector` and
    /// `status` fields of an `error` message whose `operation` is
    /// `shared::DataFileEntryRefusal::OPERATION`. Same pattern as
    /// `last_invalid_l2_entry`, and rendered wherever that is.
    last_data_file_entry: Option<(u64, u32)>,
    /// The last qcow2 L2 entry the guest refused under one of qemu's
    /// two host-offset corruption rules (#812) -- an unaligned host
    /// cluster offset, or the all-zeroes flag in a pre-v3 image -- as
    /// `(guest cluster offset, status)`: the `sector` and `status`
    /// fields of an `error` message whose `operation` is
    /// `shared::MalformedL2EntryRefusal::OPERATION`. Same pattern as
    /// `last_data_file_entry`, and rendered wherever that is.
    last_malformed_l2_entry: Option<(u64, u32)>,
    /// The device and sector of the last failed request the guest
    /// reported: the `device` and `sector` fields of an `error` message
    /// whose `operation` is `shared::IoFailure::OPERATION`. Same
    /// pattern as `last_invalid_l2_entry` -- the guest's I/O helpers
    /// return a bare bool, so the reason travels on `send_error` and
    /// the tail of the run loop renders it instead of the generic
    /// failure text.
    ///
    /// `device` is which of the operation's devices the failed request
    /// was made against (`input` or `output`); `sector` is the sector
    /// the operation was reading or writing, counted in *that*
    /// device's sector size, which convert does not always configure
    /// alike for the input chain and the output. `status` carries
    /// nothing for this marker and is not kept.
    last_io_failure: Option<(String, u64)>,
    /// The host byte offset of a VHD block the reader refused because
    /// its BAT entry places it on the image's own structure: an `error`
    /// message whose `operation` is
    /// `shared::VhdBlockPlacementRefusal::OPERATION` (issue #909). A
    /// chain read has no result struct to carry the reason, so without
    /// this the refusal reached the user as a read failure at an offset
    /// with nothing said about the rule.
    ///
    /// Last-wins, like every other refusal this decoder keeps. `convert`
    /// and `dd` stop at the first refusal, so for them last is first;
    /// an operation that reads on past one (`compare`, `bench`) reports
    /// the most recent refused block, not the earliest.
    last_vhd_block_placement: Option<u64>,
    /// Whether `info` refused a VHD whose footer copy at offset 0 fails
    /// its checksum: an `error` message whose `operation` is
    /// `shared::VhdFooterChecksumRefusal::OPERATION` (issue #583). `info`
    /// sends no result for an image it will not read, so this is what
    /// [`info_without_a_result`] renders in place of the generic text.
    pub(crate) vhd_footer_checksum_refused: bool,
    /// The `ImageFormat` code of the structured target `convert` refused
    /// to write from a native LUKS container holding a raw payload: an
    /// `error` message whose `operation` is
    /// `shared::LuksStructuredTargetRefusal::OPERATION` (issue #1102).
    pub(crate) luks_structured_target: Option<u32>,
}

/// Maximum serial decoder buffer size: frame header + max protobuf message
/// plus a small margin. Rejects length prefixes claiming more than this.
const MAX_SERIAL_BUFFER: usize = FRAME_HEADER_SIZE + guest_protocol::MAX_MESSAGE_SIZE + 256;

impl SerialDecoder {
    pub(crate) fn new() -> Self {
        Self {
            buffer: VecDeque::new(),
            last_cpu_exception: None,
            last_differencing_refusal: None,
            last_invalid_l2_entry: None,
            last_data_file_entry: None,
            last_malformed_l2_entry: None,
            last_io_failure: None,
            last_vhd_block_placement: None,
            vhd_footer_checksum_refused: false,
            luks_structured_target: None,
        }
    }

    /// Add a byte and try to decode a message
    pub(crate) fn add_byte(&mut self, byte: u8) -> Option<guest_::GuestMessage> {
        self.buffer.push_back(byte);

        // Need at least header to check length
        if self.buffer.len() < FRAME_HEADER_SIZE {
            return None;
        }

        // Check if we have a complete message
        let msg_len = u16::from_le_bytes([self.buffer[0], self.buffer[1]]) as usize;
        let total_len = FRAME_HEADER_SIZE + msg_len;

        // Reject oversized length prefixes -- no valid message exceeds
        // MAX_MESSAGE_SIZE, so discard the leading byte and resync.
        if total_len > MAX_SERIAL_BUFFER {
            self.buffer.pop_front();
            return None;
        }

        if self.buffer.len() < total_len {
            return None;
        }

        // Make buffer contiguous for decode_framed which needs &[u8]
        let slice = self.buffer.make_contiguous();

        // Try to decode
        if let Some((msg, consumed)) = decode_framed(slice) {
            self.buffer.drain(..consumed);
            // Capture a guest-reported CPU exception so a resultless run
            // loop can explain the failure (issue #375).
            if let Some(guest_::GuestMessage_::Payload::Error(err)) = &msg.payload {
                if err.operation == "cpu-exception" {
                    self.last_cpu_exception = Some((err.status, err.sector));
                } else if err.operation == shared::DifferencingRefusal::OPERATION {
                    self.last_differencing_refusal = Some(err.status);
                } else if err.operation == shared::VhdFooterChecksumRefusal::OPERATION {
                    self.vhd_footer_checksum_refused = true;
                } else if err.operation == shared::LuksStructuredTargetRefusal::OPERATION {
                    // `status` is the requested target's `ImageFormat` code.
                    self.luks_structured_target = Some(err.status);
                } else if err.operation == shared::VhdBlockPlacementRefusal::OPERATION {
                    // `sector` is the refused block's host byte offset.
                    self.last_vhd_block_placement = Some(err.sector);
                } else if err.operation == shared::InvalidL2EntryRefusal::OPERATION {
                    // `sector` is the virtual byte offset of the refused read.
                    self.last_invalid_l2_entry = Some(err.sector);
                } else if err.operation == shared::DataFileEntryRefusal::OPERATION {
                    // `sector` is the refused cluster's virtual byte offset,
                    // `status` the rule its entry breaks.
                    self.last_data_file_entry = Some((err.sector, err.status));
                } else if err.operation == shared::MalformedL2EntryRefusal::OPERATION {
                    // As above: the cluster's virtual byte offset, and
                    // which of qemu's two host-offset rules it breaks.
                    self.last_malformed_l2_entry = Some((err.sector, err.status));
                } else if err.operation == shared::IoFailure::OPERATION {
                    // A request against one of the operation's devices
                    // was completed with an error status: `device` is
                    // the device it was made against and `sector` the
                    // sector the operation was on, in that device's
                    // sector size. `status` is unused here.
                    self.last_io_failure = Some((err.device.as_str().to_string(), err.sector));
                }
            }
            return Some(msg);
        }

        // Decode failed - discard first byte and try again later (O(1) with VecDeque)
        self.buffer.pop_front();
        None
    }
}

/// Serial transmitter for sending config to guest
pub(crate) struct SerialTransmitter {
    pub(crate) buffer: Vec<u8>,
    position: usize,
}

impl SerialTransmitter {
    pub(crate) fn new() -> Self {
        Self {
            buffer: Vec::new(),
            position: 0,
        }
    }

    /// Queue a config message for transmission
    pub(crate) fn queue_config(&mut self, config: &guest_::VmmConfig) {
        if let Some(encoded) = encode_vmm_config_framed(config) {
            self.buffer = encoded;
            self.position = 0;
        }
    }

    /// Get next byte to transmit, or None if buffer is empty
    pub(crate) fn next_byte(&mut self) -> Option<u8> {
        if self.position < self.buffer.len() {
            let byte = self.buffer[self.position];
            self.position += 1;
            Some(byte)
        } else {
            None
        }
    }

    /// Check if there's data to transmit
    pub(crate) fn has_data(&self) -> bool {
        self.position < self.buffer.len()
    }
}

/// Debug output buffer - collects characters until newline, then prints.
/// Truncates lines longer than MAX_DEBUG_LINE to prevent unbounded growth.
pub(crate) struct DebugBuffer {
    line: Vec<u8>,
}

const MAX_DEBUG_LINE: usize = 4096;

impl DebugBuffer {
    pub(crate) fn new() -> Self {
        Self { line: Vec::new() }
    }

    /// Add a byte; if it's a newline, return the complete line.
    /// Lines exceeding MAX_DEBUG_LINE are forcibly flushed.
    ///
    /// The guest writes these bytes while parsing an untrusted image, so
    /// the line is returned through `terminal_safe`: every caller only
    /// logs it, and none of them can then forward a control character.
    /// The bytes are decoded as UTF-8 first, so non-ASCII text the guest
    /// prints reads as itself rather than as escaped C1 characters.
    pub(crate) fn add_byte(&mut self, byte: u8) -> Option<String> {
        if byte == b'\n' || self.line.len() >= MAX_DEBUG_LINE {
            if byte != b'\n' {
                self.line.push(byte);
            }
            let result = std::mem::take(&mut self.line);
            Some(terminal_safe(&String::from_utf8_lossy(&result)).into_owned())
        } else {
            self.line.push(byte);
            None
        }
    }
}

/// Format a guest message for display.
///
/// The record is a single line, and every string field in it came from
/// the guest, so the finished line goes through `terminal_safe` as a
/// whole rather than field by field.
pub(crate) fn format_message(msg: &guest_::GuestMessage) -> String {
    let level = match msg.level {
        l if l == guest_::Level::Debug => "DEBUG",
        l if l == guest_::Level::Info => "INFO",
        l if l == guest_::Level::Progress => "PROGRESS",
        l if l == guest_::Level::Error => "ERROR",
        l if l == guest_::Level::Complete => "COMPLETE",
        _ => "UNKNOWN",
    };

    let payload_str = match &msg.payload {
        Some(guest_::GuestMessage_::Payload::Init(init)) => {
            format!(
                "init stage={} device={} address=0x{:x}",
                init.stage, init.device, init.address
            )
        }
        Some(guest_::GuestMessage_::Payload::Capacity(cap)) => {
            format!(
                "capacity device={} sectors={} bytes={}",
                cap.device, cap.sectors, cap.bytes
            )
        }
        Some(guest_::GuestMessage_::Payload::Progress(prog)) => {
            format!(
                "progress op={} {}/{} ({}%)",
                prog.operation, prog.current, prog.total, prog.percent
            )
        }
        Some(guest_::GuestMessage_::Payload::Error(err)) => {
            if err.operation == "cpu-exception" {
                // The guest IDT caught a CPU exception (issue #375): status
                // is the vector, sector is the faulting RIP.
                format!(
                    "error op={} device={} rip=0x{:x} vector={} ({})",
                    err.operation,
                    err.device,
                    err.sector,
                    err.status,
                    exception_name(err.status)
                )
            } else if err.operation == shared::InvalidL2EntryRefusal::OPERATION {
                // The chain reader refused a corrupt qcow2 L2 entry:
                // sector is the virtual byte offset, status the chain
                // device whose L2 table holds the entry.
                format!(
                    "error op={} device={} virtual_offset={} chain_device={}",
                    err.operation, err.device, err.sector, err.status
                )
            } else if err.operation == shared::DataFileEntryRefusal::OPERATION {
                // A data-file image's L2 entry broke one of qemu's rules
                // for such images: sector is the cluster's virtual byte
                // offset, status the rule.
                format!(
                    "error op={} device={} virtual_offset={} rule={}",
                    err.operation, err.device, err.sector, err.status
                )
            } else if err.operation == shared::IoFailure::OPERATION {
                // A request against one of the operation's devices was
                // completed with an error status: sector is the sector
                // the operation was on, in that device's sector size.
                // status carries nothing for this marker, so it is left
                // out rather than printed as a misleading zero.
                format!(
                    "error op={} device={} sector={}",
                    err.operation, err.device, err.sector
                )
            } else {
                format!(
                    "error op={} device={} sector={} status={}",
                    err.operation, err.device, err.sector, err.status
                )
            }
        }
        Some(guest_::GuestMessage_::Payload::Complete(comp)) => {
            format!(
                "complete op={} count={} success={}",
                comp.operation, comp.count, comp.success
            )
        }
        Some(guest_::GuestMessage_::Payload::InfoResult(info)) => {
            let mut details = format!(
                "info_result format={} version={} virtual_size={} actual_size={} cluster_size={} flags=0x{:x}",
                info.format, info.version, info.virtual_size, info.actual_size, info.cluster_size, info.flags
            );
            if !info.backing_file.is_empty() {
                details.push_str(&format!(" backing_file={}", info.backing_file));
            }
            if !info.external_data_file.is_empty() {
                details.push_str(&format!(" external_data_file={}", info.external_data_file));
            }
            details
        }
        Some(guest_::GuestMessage_::Payload::CheckResult(check)) => {
            format!(
                "check_result format={} errors={} corruptions={} leaks={} flags=0x{:x}",
                check.format, check.total_errors, check.corruptions, check.leaks, check.flags
            )
        }
        Some(guest_::GuestMessage_::Payload::CompareResult(cmp)) => {
            format!(
                "compare_result identical={} first_mismatch_offset={} total_bytes_compared={} flags=0x{:x}",
                cmp.identical, cmp.first_mismatch_offset, cmp.total_bytes_compared, cmp.flags
            )
        }
        Some(guest_::GuestMessage_::Payload::MeasureResult(m)) => {
            format!(
                "measure_result target_format={} required={} fully_allocated={} \
                resolved_unit_size={} error={}",
                m.target_format, m.required, m.fully_allocated, m.resolved_unit_size, m.error
            )
        }
        Some(guest_::GuestMessage_::Payload::CreateResult(c)) => {
            format!(
                "create_result target_format={} resolved_virtual_size={} \
                metadata_bytes_written={} file_size_after={} resolved_unit_size={} error={}",
                c.target_format,
                c.resolved_virtual_size,
                c.metadata_bytes_written,
                c.file_size_after,
                c.resolved_unit_size,
                c.error
            )
        }
        Some(guest_::GuestMessage_::Payload::ResizeResult(r)) => {
            format!(
                "resize_result target_format={} resolved_new_virtual_size={} \
                file_size_before={} file_size_after={} action={} error={}",
                r.target_format,
                r.resolved_new_virtual_size,
                r.file_size_before,
                r.file_size_after,
                r.action,
                r.error
            )
        }
        Some(guest_::GuestMessage_::Payload::RebaseResult(r)) => {
            format!(
                "rebase_result overlay_format={} mode={} clusters_copied={} \
                bytes_copied={} error={}",
                r.overlay_format, r.mode, r.clusters_copied, r.bytes_copied, r.error
            )
        }
        Some(guest_::GuestMessage_::Payload::AmendResult(a)) => {
            format!(
                "amend_result target_format={} action={} resulting_version={} \
                lazy_refcounts={} error={}",
                a.target_format, a.action, a.resulting_version, a.lazy_refcounts, a.error
            )
        }
        Some(guest_::GuestMessage_::Payload::BitmapResult(b)) => {
            format!(
                "bitmap_result target_format={} error={} action={} \
                actions_applied={} resulting_nb_bitmaps={}",
                b.target_format, b.error, b.action, b.actions_applied, b.resulting_nb_bitmaps
            )
        }
        Some(guest_::GuestMessage_::Payload::BenchStart(_)) => {
            "bench_start (timing bracket opens)".to_string()
        }
        Some(guest_::GuestMessage_::Payload::BenchResult(r)) => {
            format!(
                "bench_result error={} requests_completed={} \
                flushes_issued={} error_detail={}",
                r.error, r.requests_completed, r.flushes_issued, r.error_detail
            )
        }
        Some(guest_::GuestMessage_::Payload::CommitResult(c)) => {
            format!(
                "commit_result overlay_format={} backing_format={} \
                clusters_committed={} bytes_committed={} \
                overlay_clusters_cleared={} error={}",
                c.overlay_format,
                c.backing_format,
                c.clusters_committed,
                c.bytes_committed,
                c.overlay_clusters_cleared,
                c.error
            )
        }
        Some(guest_::GuestMessage_::Payload::MapExtent(e)) => {
            format!(
                "map_extent start={} length={} state={} file_offset={}",
                e.start, e.length, e.state, e.file_offset
            )
        }
        Some(guest_::GuestMessage_::Payload::MapResult(r)) => {
            format!(
                "map_result source_format={} extents_emitted={} \
                virtual_size={} error={}",
                r.source_format, r.extents_emitted, r.virtual_size, r.error
            )
        }
        Some(guest_::GuestMessage_::Payload::SnapshotEntry(e)) => {
            format!(
                "snapshot_entry id={} name={} l1_table_offset={} \
                l1_size={} date_sec_hi={} date_sec_lo={} date_nsec={} \
                vm_clock_nsec={} vm_state_size={} disk_size={} \
                icount={} extra_data_size={}",
                e.id,
                e.name,
                e.l1_table_offset,
                e.l1_size,
                e.date_sec_hi,
                e.date_sec_lo,
                e.date_nsec,
                e.vm_clock_nsec,
                e.vm_state_size,
                e.disk_size,
                e.icount,
                e.extra_data_size
            )
        }
        Some(guest_::GuestMessage_::Payload::SnapshotResult(r)) => {
            format!(
                "snapshot_result mode={} error={} snapshots_emitted={} \
                assigned_id={}",
                r.mode, r.error, r.snapshots_emitted, r.assigned_id
            )
        }
        None => "empty payload".to_string(),
    };

    format!("[{level}] {}", terminal_safe(&payload_str))
}

#[cfg(test)]
mod debug_buffer_tests {
    use super::DebugBuffer;

    fn feed(bytes: &[u8]) -> Vec<String> {
        let mut buffer = DebugBuffer::new();
        bytes.iter().filter_map(|b| buffer.add_byte(*b)).collect()
    }

    #[test]
    fn utf8_text_reads_as_itself() {
        assert_eq!(
            feed("caf\u{e9} \u{4e2d}.vhd\n".as_bytes()),
            ["caf\u{e9} \u{4e2d}.vhd"]
        );
    }

    #[test]
    fn control_characters_are_escaped() {
        assert_eq!(feed(b"a\x1b[2Jb\rc\n"), ["a\\u{1b}[2Jb\\rc"]);
        // A raw C1 byte is not valid UTF-8, so it decodes to U+FFFD
        // rather than to the single-byte CSI it would be as Latin-1.
        assert_eq!(feed(b"x\x9by\n"), ["x\u{fffd}y"]);
    }
}
