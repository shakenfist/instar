//! Why a guest failed, in the words the user reads: the messages rendered from
//! what the serial decoder captured, and from the reason a backing store gave
//! when it refused a request.
//!
//! Capturing a refusal is [`super`]'s work, and deciding when to render one is
//! the operation's.

use std::path::Path;

use super::SerialDecoder;
use crate::chain::DifferencingComposition;
use crate::escape::{self, terminal_safe_path};
use crate::image_format::image_format_name;

/// Human-readable name for an Intel exception vector (0..=31), used when
/// the guest IDT reports a caught CPU exception (issue #375).
pub(super) fn exception_name(vector: u32) -> &'static str {
    match vector {
        0 => "divide error (#DE)",
        1 => "debug (#DB)",
        2 => "non-maskable interrupt (NMI)",
        3 => "breakpoint (#BP)",
        4 => "overflow (#OF)",
        5 => "bound range exceeded (#BR)",
        6 => "invalid opcode (#UD)",
        7 => "device not available (#NM)",
        8 => "double fault (#DF)",
        10 => "invalid TSS (#TS)",
        11 => "segment not present (#NP)",
        12 => "stack-segment fault (#SS)",
        13 => "general protection fault (#GP)",
        14 => "page fault (#PF)",
        16 => "x87 floating-point (#MF)",
        17 => "alignment check (#AC)",
        18 => "machine check (#MC)",
        19 => "SIMD floating-point (#XM)",
        21 => "control protection (#CP)",
        _ => "reserved/unknown exception",
    }
}

/// What [`SerialDecoder::io_failure_error`] needs from the run loop to
/// render a captured I/O failure.
///
/// The guest reports the device that failed and a sector number: it
/// knows neither the path the user typed nor what the host thought went
/// wrong. Turning the sector into a byte offset needs the sector size
/// *that* device was created with, and convert's output device does not
/// always share the input chain's, so both pairs travel together.
pub(crate) struct IoFailureContext<'a> {
    /// The input image as the user spelled it, with the sector size the
    /// input chain's devices were created with, and what the backing
    /// store said if an input device refused a request.
    pub(crate) input: IoFailureSide<'a>,
    /// The output image as the user spelled it, with the sector size the
    /// output device was created with, and what the backing store said
    /// if the output device refused a request.
    pub(crate) output: IoFailureSide<'a>,
}

/// One side of an operation, as the renderer needs to describe it.
pub(crate) struct IoFailureSide<'a> {
    /// The image as the user spelled it on the command line.
    pub(crate) path: &'a str,
    /// The sector size this side's devices were created with, which is
    /// what turns the guest's sector number into a byte offset.
    pub(crate) sector_size: u32,
    /// What the backing store said when it refused a request on this
    /// side, where the host recorded a reason -- "Input/output error"
    /// for an `EIO`. The guest cannot supply this: the virtio status
    /// byte carries one bit of reason, and the errno is the most useful
    /// word in the finished message. `None` for a failure the host did
    /// not cause, such as a chain read the guest gave up on for its own
    /// reasons -- and `None` for the side that did not fail, so that a
    /// message about one side can never quote the other's errno.
    pub(crate) reason: Option<String>,
}

/// qemu's wording for a VHD whose footer copy at offset 0 fails its
/// checksum, or `None` if that is not what the guest refused.
///
/// Every operation that reads a VHD can reach this refusal, because
/// `VhdState::init` raises it, and every one of them should say the same
/// thing: qemu-img prints `Could not open 'X': Incorrect header
/// checksum` for `info`, `map`, `measure` and `convert` alike. Before
/// this, only `info` and chain discovery said so, while `map` reported
/// an unrecognised format and `measure` an unsupported one -- for an
/// image whose format was recognised and then refused (issue #909).
pub(crate) fn vhd_footer_checksum_error(decoder: &SerialDecoder, input: &str) -> Option<String> {
    if !decoder.vhd_footer_checksum_refused {
        return None;
    }
    let path = escape::terminal_safe_path(Path::new(input));
    Some(format!(
        "Could not open '{path}': Incorrect header checksum \
         (the VHD footer copy at offset 0 does not match its checksum)"
    ))
}

/// The error for a `convert` the guest refused because the input is a
/// native LUKS container whose payload would have been written as raw
/// sectors under a structured target's name, or `None` if that is not
/// what the guest refused.
///
/// `op` is the subcommand, as it is for every sibling refusal rendered
/// from the same branch. `dd` shares convert's binary and cannot name a
/// passphrase, so it stops at "LUKS container requires
/// --luks-passphrase" before the guest reaches this refusal -- but the
/// branch it is rendered in is dd's too, and a hardcoded name would be
/// wrong the day `dd` grows the flag.
pub(crate) fn luks_structured_target_error(
    decoder: &SerialDecoder,
    op: &str,
    input: &str,
    output: &str,
) -> Option<String> {
    let target = decoder.luks_structured_target?;
    Some(format!(
        "{op}: cannot write {} output {} from the LUKS container {}: the container does \
         not hold a qcow2 image, so its decrypted payload could only be written as raw \
         sectors, and writing a {} image from it is not supported. Convert it to raw with \
         -O raw instead",
        image_format_name(target),
        escape::terminal_safe_path(Path::new(output)),
        escape::terminal_safe_path(Path::new(input)),
        image_format_name(target),
    ))
}

/// The error for an `info` run that ended without a result.
///
/// The guest sends no result for an image it refuses, and both info run
/// loops used to treat that differently: the chain-discovery one failed
/// with generic text, and `instar info` itself printed nothing and
/// exited 0. Both now fail, and name the reason when the guest gave one.
///
/// `io_error` is what the backing store said if it refused a read of the
/// input. The VHD footer refusal outranks it, because that marker is the
/// guest's own diagnosis of what it read, where a failed read means it
/// read nothing; either outranks the generic text.
pub(crate) fn info_without_a_result(
    decoder: &SerialDecoder,
    input: &str,
    io_error: Option<&str>,
) -> String {
    if let Some(refusal) = vhd_footer_checksum_error(decoder, input) {
        return refusal;
    }
    match io_error {
        Some(reason) => input_read_failure_error(
            "info",
            "the input image",
            input,
            reason,
            "no information was read",
        ),
        None => "No info result received from guest".to_string(),
    }
}

/// The error for an operation whose read of an input the backing store
/// refused, when the guest sent no result and so named no offset.
///
/// This is [`SerialDecoder::io_failure_error`]'s sentence without the
/// offset: `info` and `check` do not report the failed sector the way
/// `convert`, `dd` and `copy` do, because the guest sends no result at all
/// when its first read fails, so the reason is all there is to add and
/// for a remote input it is the whole story. `which` says which image,
/// `path` is the name the input is reported under -- always from
/// `fetch::input_display`, which redacts a URL -- and `outcome` what did
/// not happen. `compare` does not use this: its guest reports a failed read
/// as a flagged result that names the side and the offset.
pub(crate) fn input_read_failure_error(
    op: &str,
    which: &str,
    path: &str,
    reason: &str,
    outcome: &str,
) -> String {
    input_failure_error("reading", op, which, path, reason, outcome)
}

/// As [`input_read_failure_error`], for a caller whose input it also
/// writes, where the recorded reason may be a write or a flush.
///
/// `check --repair` rewrites metadata in place through the same device,
/// so the failure `io_error_for` hands back is not necessarily a read's
/// and "reading" would name the wrong operation. Everything else about
/// the sentence is the same.
pub(crate) fn input_access_failure_error(
    op: &str,
    which: &str,
    path: &str,
    reason: &str,
    outcome: &str,
) -> String {
    input_failure_error("accessing", op, which, path, reason, outcome)
}

/// The shared sentence behind [`input_read_failure_error`] and
/// [`input_access_failure_error`], which differ only in `verb`.
fn input_failure_error(
    verb: &str,
    op: &str,
    which: &str,
    path: &str,
    reason: &str,
    outcome: &str,
) -> String {
    format!(
        "{op}: {verb} {which}, {}, failed: {reason}; {outcome}",
        terminal_safe_path(Path::new(path))
    )
}

impl SerialDecoder {
    /// Whether the guest refused a qcow2 L2 entry by name: as an invalid
    /// entry, under a data-file rule, or under one of qemu's two
    /// host-offset corruption rules. A run loop that saw one renders
    /// [`Self::l2_entry_refusal_error`] instead of its own result or
    /// failure text.
    pub(crate) fn l2_entry_refused(&self) -> bool {
        self.last_invalid_l2_entry.is_some()
            || self.last_data_file_entry.is_some()
            || self.last_malformed_l2_entry.is_some()
    }

    /// The terminal error for a read or metadata walk the guest ended by
    /// refusing a qcow2 L2 entry: [`Self::malformed_l2_entry_error`],
    /// [`Self::data_file_entry_error`] or
    /// [`Self::invalid_l2_entry_error`], whichever the decoder captured.
    /// The three are kept behind one entry point so that an operation
    /// that renders one cannot forget the others (#665 was a refusal
    /// raised with no renderer).
    pub(crate) fn l2_entry_refusal_error(&self, op: &str) -> String {
        if self.last_malformed_l2_entry.is_some() {
            self.malformed_l2_entry_error(op)
        } else if self.last_data_file_entry.is_some() {
            self.data_file_entry_error(op)
        } else {
            self.invalid_l2_entry_error(op)
        }
    }

    /// Whether the reader refused a VHD block for its placement.
    pub(crate) fn vhd_block_placement_refused(&self) -> bool {
        self.last_vhd_block_placement.is_some()
    }

    /// Format the terminal error for a read the reader refused because
    /// a VHD BAT entry places its block on the image's own structure.
    ///
    /// The wording matches what `map` and `measure` say for the same
    /// image, so one image gets one answer whichever operation is asked
    /// -- and it adds the host offset, which only the chain reader
    /// knows. qemu reads such a block out (measured: `qemu-img convert`
    /// of a crafted fixture yields the image's own `cxsparse` header as
    /// payload), so there is no qemu wording to match and instar is
    /// deliberately stricter.
    pub(crate) fn vhd_block_placement_refusal_error(&self, op: &str) -> String {
        match self.last_vhd_block_placement {
            Some(offset) => format!(
                "{op}: source block table names a block inside the image's own \
                 structure, at host offset {offset} ({offset:#x}); the format is \
                 recognised, the image is malformed"
            ),
            None => format!("{op}: guest did not return a result"),
        }
    }

    /// Format the terminal error for a read or walk the guest refused
    /// under one of qemu's two host-offset corruption rules (#812).
    /// Sibling to [`Self::data_file_entry_error`].
    ///
    /// The wording is qemu's (`block/qcow2-cluster.c:659-662` and
    /// `:688-692` at v10.0.0), so a user who has seen `qemu-img` refuse
    /// the image recognises the same refusal here. qemu also prints the
    /// L2 table's offset and the entry's index, which the refusal does
    /// not carry; the guest cluster offset it names is the virtual
    /// offset given here.
    fn malformed_l2_entry_error(&self, op: &str) -> String {
        match self.last_malformed_l2_entry {
            Some((offset, status)) => {
                let what = match status {
                    shared::MalformedL2EntryRefusal::STATUS_UNALIGNED_HOST_OFFSET => {
                        "Cluster allocation offset unaligned"
                    }
                    shared::MalformedL2EntryRefusal::STATUS_ZERO_FLAG_PRE_V3 => {
                        "Zero cluster entry found in pre-v3 image"
                    }
                    // Only the guest writes the port, so this is a guest
                    // that knows a rule this host does not, or a garbled
                    // frame: say so, rather than describe the image.
                    _ => {
                        return format!(
                            "{op}: guest refused a qcow2 L2 entry with an unrecognised \
                             corruption status {status} at virtual offset {offset} ({offset:#x})"
                        );
                    }
                };
                format!("{op}: {what} at virtual offset {offset} ({offset:#x})")
            }
            None => format!("{op}: guest did not return a result"),
        }
    }

    /// Format the terminal error for a read the guest refused because a
    /// data-file image's L2 entry breaks one of qemu's rules for such
    /// images (#803). Sibling to [`Self::invalid_l2_entry_error`].
    ///
    /// The wording is qemu's (`block/qcow2-cluster.c:670-673` and
    /// `:698-702` at v10.0.0), so a user who has seen `qemu-img` refuse
    /// the image can recognise the same refusal here. qemu's offset
    /// message also prints the entry's host offset, which the refusal
    /// does not carry; the guest cluster offset it names is the virtual
    /// offset given here.
    fn data_file_entry_error(&self, op: &str) -> String {
        match self.last_data_file_entry {
            Some((offset, status)) => {
                let what = match status {
                    shared::DataFileEntryRefusal::STATUS_COMPRESSED => {
                        "Compressed cluster entry found in image with external data file"
                    }
                    shared::DataFileEntryRefusal::STATUS_HOST_OFFSET_MISMATCH => {
                        "External data file host cluster offset does not match guest cluster \
                         offset"
                    }
                    // Only the guest writes the port, so this is a guest
                    // that knows a rule this host does not, or a garbled
                    // frame: say so, rather than describe the image.
                    _ => {
                        return format!(
                            "{op}: guest refused a qcow2 L2 entry with an unrecognised data-file \
                             refusal status {status} at virtual offset {offset} ({offset:#x})"
                        );
                    }
                };
                format!("{op}: {what} at virtual offset {offset} ({offset:#x})")
            }
            None => format!("{op}: guest did not return a result"),
        }
    }

    /// Format the terminal error for a read the guest refused because a
    /// qcow2 L2 entry is corrupt. Sibling to
    /// [`Self::differencing_refusal_error`]: the chain reader returns a
    /// bare bool to convert, dd, compare, bench and rebase, so the reason
    /// travels on `send_error` and is rendered here from what the decoder
    /// captured. Without a captured refusal, fall back to the generic
    /// message.
    ///
    /// The wording keeps qemu's "Invalid cluster entry found", which is
    /// what `qemu-img` prints for the same image, so a user who has seen
    /// one can recognise the other. The virtual offset is that of the
    /// cluster the entry describes, wherever in it the refused read
    /// began, so `dd`, `convert`, `map` and `measure` all name the same
    /// offset for the same entry.
    fn invalid_l2_entry_error(&self, op: &str) -> String {
        match self.last_invalid_l2_entry {
            Some(offset) => format!(
                "{op}: Invalid cluster entry found at virtual offset {offset} ({offset:#x}): \
                 corrupt qcow2 L2 entry"
            ),
            None => format!("{op}: guest did not return a result"),
        }
    }

    /// Format the terminal error for an operation the guest ended
    /// because a request against one of its devices failed.
    ///
    /// Ordered *after* [`Self::differencing_refusal_error`] and
    /// [`Self::l2_entry_refusal_error`] wherever all three are
    /// rendered, and that order is load-bearing: most of the sites that
    /// raise this signal are chain reads, and a chain read returns the
    /// same bare `false` for a failed request as for a structural
    /// refusal. A refusal that named itself is the better answer, so it
    /// must win; this is what is left when nothing did.
    ///
    /// The wording follows [`compare_failure_error`], which is the
    /// house style for a read that failed: name the image by the path
    /// the user passed, give the offset in decimal and hex, and end by
    /// saying what did not happen. The offset is called an offset
    /// rather than a virtual offset because the sites raising this do
    /// not all count the same way -- a chain read's sector is virtual,
    /// a LUKS payload read's is a physical offset into the image, and a
    /// write's is an offset into the output file -- and only the device
    /// that failed is known here.
    ///
    /// With no failed request captured, a CPU exception the guest IDT
    /// reported is named instead, as [`Self::no_result_error`] names it
    /// for the operations that render through that (issue #375): a
    /// guest that faulted mid-copy otherwise said only that the copy
    /// failed. A failed request wins over an exception because it is the
    /// cause the guest identified; a fault after one is its aftermath.
    ///
    /// With nothing captured at all this is the generic text it
    /// replaces, so one call site cannot render one of the two and
    /// forget the other.
    /// That text names the operation, where the string it replaces said
    /// "convert" for `dd` as well; nothing asserts the old wording for
    /// `dd`, and `docs/quirks/detection.md`'s record of it describes a release
    /// that predates the named refusals.
    pub(crate) fn io_failure_error(&self, op: &str, context: &IoFailureContext) -> String {
        let Some((device, sector)) = &self.last_io_failure else {
            if self.last_cpu_exception.is_some() {
                return self.no_result_error(op);
            }
            return format!("{op} operation failed");
        };

        // Only the output device is written to, so any other device the
        // guest can name is one of the input chain's. The side chosen
        // here also chooses the errno, so the two cannot disagree.
        let (doing, side) = if device == "output" {
            ("writing the output image", &context.output)
        } else {
            ("reading the input image", &context.input)
        };
        let offset = sector.saturating_mul(side.sector_size as u64);

        // `dd` and `convert` share this run loop and this renderer, and
        // each has to say what it did not do. `copy` has its own run
        // loop and the same thing to say as `dd`: it writes sectors
        // through to the output without interpreting a format, so there
        // is no image it could have failed to produce.
        let outcome = if op == "dd" || op == "copy" {
            "the data was not copied"
        } else {
            "the image was not converted"
        };

        let path = terminal_safe_path(Path::new(side.path));
        match &side.reason {
            Some(reason) => format!(
                "{op}: {doing}, {path}, failed at offset {offset} ({offset:#x}): {reason}; \
                 {outcome}"
            ),
            None => {
                format!("{op}: {doing}, {path}, failed at offset {offset} ({offset:#x}); {outcome}")
            }
        }
    }

    /// Format the terminal error for a run loop that ended without a
    /// result. If the guest IDT reported a CPU exception (issue #375),
    /// name the vector and faulting address; otherwise fall back to the
    /// generic message.
    pub(crate) fn no_result_error(&self, op: &str) -> String {
        match self.last_cpu_exception {
            Some((vector, rip)) => format!(
                "{op}: guest CPU exception: {} at guest RIP 0x{rip:x}",
                exception_name(vector)
            ),
            None => format!("{op}: guest did not return a result"),
        }
    }

    /// Format the terminal error for a read entry point that refused a
    /// differencing (parent-referencing) VHD or VHDX source. Sibling to
    /// [`Self::no_result_error`], following the same issue #375 pattern:
    /// `convert`, `compare` and `check` have no result struct (and
    /// `CompareResult`/`CheckResult` carry no error codes) to hold a
    /// per-op error code, so the guest reports the refusal over
    /// `send_error` instead and this formatter renders whatever the
    /// decoder captured. Without a captured refusal, fall back to the
    /// generic message.
    ///
    /// `composition` is why there are two sentences rather than one.
    /// Some operations read a differencing child against its parent and
    /// reach this formatter only when the chain they were given has no
    /// parent in it; others compose nothing and decline such a source
    /// however complete the chain is. One message cannot be honest for
    /// both: told "no parent is in the chain" by an operation that was
    /// never going to read one, a user whose previous command converted
    /// the same image successfully would go looking for a missing file
    /// that is sitting right there. So each caller states the same
    /// capability here as it states to [`discover_backing_chain`] --
    /// `measure`, which walks no chain at all, has only this one to
    /// state -- and the operation is named either way.
    pub(crate) fn differencing_refusal_error(
        &self,
        op: &str,
        composition: DifferencingComposition,
    ) -> String {
        match self.last_differencing_refusal {
            Some(status) => {
                let format_name = match status {
                    shared::DifferencingRefusal::STATUS_VHD => "VHD",
                    shared::DifferencingRefusal::STATUS_VHDX => "VHDX",
                    _ => "image",
                };
                match composition {
                    // "in the chain {op} was given" rather than
                    // "source is": for `rebase` the differencing image
                    // is never the source, because the overlay must be
                    // qcow2 or vmdk, so this fires only for a member of
                    // the old or new backing chain. The same holds for
                    // a `convert` or `compare` of a qcow2 overlay whose
                    // backing is a parentless differencing image. The
                    // source is in the chain it was given, so this
                    // wording stays true when the source *is* the
                    // differencing image.
                    DifferencingComposition::Supported => format!(
                        "{op}: a differencing {format_name} image in the chain {op} \
                         was given has no parent behind it, so the sectors it leaves \
                         to its parent could not be composed"
                    ),
                    DifferencingComposition::Unsupported => format!(
                        "{op}: source is a differencing {format_name} image, and {op} \
                         reads an image on its own rather than composing a parent \
                         into it, so the sectors it leaves to its parent could not \
                         be composed"
                    ),
                }
            }
            None => format!("{op}: guest did not return a result"),
        }
    }
}

#[cfg(test)]
mod guest_exception_tests {
    //! Tests for the guest CPU-exception reporting path (issue #375):
    //! when the guest IDT catches a fault, a resultless run loop must
    //! explain *why* instead of the opaque "guest did not return a result".

    use crate::image_format::IMAGE_FORMAT_QCOW2;

    #[test]
    fn exception_name_maps_key_vectors() {
        assert!(super::exception_name(6).contains("#UD"));
        assert!(super::exception_name(13).contains("#GP"));
        assert!(super::exception_name(14).contains("#PF"));
        assert!(super::exception_name(8).contains("#DF"));
        // Reserved / out-of-range vectors get a stable fallback.
        assert_eq!(super::exception_name(9), "reserved/unknown exception");
        assert_eq!(super::exception_name(99), "reserved/unknown exception");
    }

    #[test]
    fn no_result_error_is_generic_without_an_exception() {
        let decoder = super::SerialDecoder::new();
        assert_eq!(
            decoder.no_result_error("amend"),
            "amend: guest did not return a result"
        );
    }

    #[test]
    fn no_result_error_names_the_exception_when_captured() {
        let mut decoder = super::SerialDecoder::new();
        // Mimic add_byte having decoded `op=cpu-exception status=6 sector=RIP`.
        decoder.last_cpu_exception = Some((6, 0x300ec));
        let msg = decoder.no_result_error("amend");
        assert!(msg.contains("amend: guest CPU exception"), "{msg}");
        assert!(msg.contains("invalid opcode (#UD)"), "{msg}");
        assert!(msg.contains("0x300ec"), "{msg}");
    }

    #[test]
    fn differencing_refusal_error_is_generic_without_a_refusal() {
        let decoder = super::SerialDecoder::new();
        for composition in [
            super::DifferencingComposition::Supported,
            super::DifferencingComposition::Unsupported,
        ] {
            assert_eq!(
                decoder.differencing_refusal_error("convert", composition),
                "convert: guest did not return a result"
            );
        }
    }

    #[test]
    fn differencing_refusal_error_names_the_format_when_captured() {
        let mut decoder = super::SerialDecoder::new();
        decoder.last_differencing_refusal = Some(shared::DifferencingRefusal::STATUS_VHD);
        let msg = decoder
            .differencing_refusal_error("convert", super::DifferencingComposition::Supported);
        assert!(msg.contains("convert: a differencing VHD image"), "{msg}");

        let mut decoder = super::SerialDecoder::new();
        decoder.last_differencing_refusal = Some(shared::DifferencingRefusal::STATUS_VHDX);
        let msg = decoder
            .differencing_refusal_error("compare", super::DifferencingComposition::Supported);
        assert!(msg.contains("compare: a differencing VHDX image"), "{msg}");
    }

    /// The refusal is rendered from a branch `dd` shares, where every
    /// sibling takes the subcommand. A hardcoded "convert" there names
    /// a subcommand the user did not run.
    #[test]
    fn luks_structured_target_error_names_the_subcommand() {
        let mut decoder = super::SerialDecoder::new();
        assert!(
            super::luks_structured_target_error(&decoder, "convert", "in.luks", "out.qcow2")
                .is_none(),
            "no refusal was captured"
        );

        decoder.luks_structured_target = Some(IMAGE_FORMAT_QCOW2);
        let msg =
            super::luks_structured_target_error(&decoder, "dd", "in.luks", "out.qcow2").unwrap();
        assert!(msg.starts_with("dd: cannot write"), "{msg}");

        let msg = super::luks_structured_target_error(&decoder, "convert", "in.luks", "out.qcow2")
            .unwrap();
        assert!(msg.starts_with("convert: cannot write"), "{msg}");
    }

    /// The two halves of a half-lifted tree must not contradict each
    /// other. An operation that composes reaches this formatter only
    /// when the chain it was handed held no parent, and must say so; an
    /// operation that composes nothing must say that instead, or a user
    /// whose `convert` of the same image has just succeeded is sent
    /// looking for a file that is not missing. Neither may claim instar
    /// cannot compose such a chain, and neither may cite a plan.
    #[test]
    fn differencing_refusal_error_distinguishes_the_two_halves_of_the_policy() {
        let mut decoder = super::SerialDecoder::new();
        decoder.last_differencing_refusal = Some(shared::DifferencingRefusal::STATUS_VHD);

        let composing = decoder
            .differencing_refusal_error("convert", super::DifferencingComposition::Supported);
        assert!(
            composing.contains("in the chain convert was given has no parent behind it"),
            "{composing}"
        );

        let refusing = decoder
            .differencing_refusal_error("check", super::DifferencingComposition::Unsupported);
        assert!(
            refusing.contains("check reads an image on its own"),
            "{refusing}"
        );
        assert!(
            !refusing.contains("chain"),
            "an operation that never resolves a parent must not blame the \
             chain for lacking one: {refusing}"
        );

        for msg in [&composing, &refusing] {
            assert!(
                msg.starts_with("convert: ") || msg.starts_with("check: "),
                "{msg}"
            );
            assert!(
                !msg.contains("PLAN-"),
                "no user-visible string may cite a plan file: {msg}"
            );
            assert!(
                !msg.contains("instar cannot"),
                "the message must not claim instar cannot compose a chain it \
                 does compose: {msg}"
            );
        }
    }

    #[test]
    fn invalid_l2_entry_error_is_generic_without_a_refusal() {
        let decoder = super::SerialDecoder::new();
        assert_eq!(
            decoder.invalid_l2_entry_error("convert"),
            "convert: guest did not return a result"
        );
    }

    #[test]
    fn invalid_l2_entry_error_names_qemu_wording_and_the_offset() {
        // Mimic add_byte having decoded an error whose operation is the
        // invalid-entry marker and whose sector is the virtual offset.
        let mut decoder = super::SerialDecoder::new();
        decoder.last_invalid_l2_entry = Some(65536);
        for op in ["convert", "dd", "compare", "bench", "rebase"] {
            let msg = decoder.invalid_l2_entry_error(op);
            assert!(msg.starts_with(&format!("{op}: ")), "{msg}");
            assert!(msg.contains("Invalid cluster entry found"), "{msg}");
            assert!(msg.contains("virtual offset 65536 (0x10000)"), "{msg}");
            assert!(!msg.contains("PLAN-"), "{msg}");
        }
    }

    #[test]
    fn add_byte_captures_the_invalid_l2_entry_refusal() {
        // The guest raises the refusal through send_error with the
        // marker as the operation and the virtual offset as the sector;
        // the decoder must capture exactly that and nothing else.
        let msg = guest_protocol::error_message(
            shared::InvalidL2EntryRefusal::OPERATION,
            "input",
            196608,
            0,
        );
        let mut framed = [0u8; 256];
        let n = guest_protocol::encode_framed(&msg, &mut framed).expect("encode");
        let mut decoder = super::SerialDecoder::new();
        let mut decoded = 0;
        for &b in &framed[..n] {
            if decoder.add_byte(b).is_some() {
                decoded += 1;
            }
        }
        assert_eq!(decoded, 1);
        assert_eq!(decoder.last_invalid_l2_entry, Some(196608));
        assert_eq!(decoder.last_differencing_refusal, None);
        assert_eq!(decoder.last_cpu_exception, None);
    }

    #[test]
    fn data_file_entry_error_names_qemu_wording_for_each_rule() {
        // qemu's wording, block/qcow2-cluster.c:670-673 and :698-702 at
        // v10.0.0, for each status the guest raises (#803).
        for (status, words) in [
            (
                shared::DataFileEntryRefusal::STATUS_COMPRESSED,
                "Compressed cluster entry found in image with external data file",
            ),
            (
                shared::DataFileEntryRefusal::STATUS_HOST_OFFSET_MISMATCH,
                "External data file host cluster offset does not match guest cluster offset",
            ),
        ] {
            let mut decoder = super::SerialDecoder::new();
            decoder.last_data_file_entry = Some((65536, status));
            assert!(decoder.l2_entry_refused());
            for op in [
                "convert", "dd", "compare", "bench", "rebase", "map", "measure",
            ] {
                let msg = decoder.l2_entry_refusal_error(op);
                assert_eq!(
                    msg,
                    format!("{op}: {words} at virtual offset 65536 (0x10000)")
                );
            }
        }
    }

    #[test]
    fn malformed_l2_entry_error_names_qemu_wording_for_each_rule() {
        // qemu's wording, block/qcow2-cluster.c:659-662 and :688-692 at
        // v10.0.0, for each host-offset rule the guest raises (#812).
        // These two apply to every qcow2 image rather than only to one
        // with an external data file, so they are rendered by their own
        // function and need their own pin. The assertion that
        // `l2_entry_refused` is true for this field alone is what makes
        // the refusal reach the user at all.
        for (status, words) in [
            (
                shared::MalformedL2EntryRefusal::STATUS_UNALIGNED_HOST_OFFSET,
                "Cluster allocation offset unaligned",
            ),
            (
                shared::MalformedL2EntryRefusal::STATUS_ZERO_FLAG_PRE_V3,
                "Zero cluster entry found in pre-v3 image",
            ),
        ] {
            let mut decoder = super::SerialDecoder::new();
            decoder.last_malformed_l2_entry = Some((65536, status));
            assert!(decoder.l2_entry_refused());
            for op in [
                "convert", "dd", "compare", "bench", "rebase", "map", "measure",
            ] {
                let msg = decoder.l2_entry_refusal_error(op);
                assert_eq!(
                    msg,
                    format!("{op}: {words} at virtual offset 65536 (0x10000)")
                );
            }
        }
    }

    #[test]
    fn data_file_entry_error_names_an_unrecognised_status_as_such() {
        // A status this host does not know is a fact about the guest, not
        // about the image: the message must say the status was not
        // recognised and give its value, not describe a corrupt entry.
        // Truncated frames have decoded as 0 and 22, so both are pinned.
        for status in [0, 22, u32::MAX] {
            let mut decoder = super::SerialDecoder::new();
            decoder.last_data_file_entry = Some((65536, status));
            let msg = decoder.l2_entry_refusal_error("dd");
            assert_eq!(
                msg,
                format!(
                    "dd: guest refused a qcow2 L2 entry with an unrecognised data-file \
                     refusal status {status} at virtual offset 65536 (0x10000)"
                )
            );
            assert!(!msg.contains("corrupt"), "{msg}");
        }
    }

    #[test]
    fn l2_entry_refusal_error_renders_whichever_refusal_was_captured() {
        let mut decoder = super::SerialDecoder::new();
        assert!(!decoder.l2_entry_refused());
        assert_eq!(
            decoder.l2_entry_refusal_error("map"),
            "map: guest did not return a result"
        );
        decoder.last_invalid_l2_entry = Some(0);
        assert!(decoder.l2_entry_refused());
        assert!(decoder
            .l2_entry_refusal_error("map")
            .contains("Invalid cluster entry found"));
    }

    #[test]
    fn add_byte_captures_the_data_file_entry_refusal() {
        // The guest raises the refusal with the marker as the operation,
        // the cluster's virtual offset as the sector and the rule as the
        // status; the decoder must capture exactly that and nothing else.
        let msg = guest_protocol::error_message(
            shared::DataFileEntryRefusal::OPERATION,
            "input",
            131072,
            shared::DataFileEntryRefusal::STATUS_HOST_OFFSET_MISMATCH,
        );
        let mut framed = [0u8; 256];
        let n = guest_protocol::encode_framed(&msg, &mut framed).expect("encode");
        let mut decoder = super::SerialDecoder::new();
        let mut decoded = 0;
        for &b in &framed[..n] {
            if decoder.add_byte(b).is_some() {
                decoded += 1;
            }
        }
        assert_eq!(decoded, 1);
        assert_eq!(
            decoder.last_data_file_entry,
            Some((
                131072,
                shared::DataFileEntryRefusal::STATUS_HOST_OFFSET_MISMATCH
            ))
        );
        assert_eq!(decoder.last_invalid_l2_entry, None);
        assert_eq!(decoder.last_malformed_l2_entry, None);
        assert_eq!(decoder.last_differencing_refusal, None);
        assert_eq!(decoder.last_cpu_exception, None);
    }

    /// The refusal reaches `map` and `measure` too, which have a result
    /// code of their own to override, so the renderer is theirs as much
    /// as `info`'s -- and it escapes the path it quotes, because the
    /// name came off the command line and reaches a terminal.
    #[test]
    fn the_footer_checksum_refusal_renders_for_any_operation() {
        let decoder = super::SerialDecoder::new();
        assert_eq!(
            super::vhd_footer_checksum_error(&decoder, "x.vhd"),
            None,
            "a run with no refusal captured must not claim a bad checksum"
        );

        let msg = guest_protocol::error_message(
            shared::VhdFooterChecksumRefusal::OPERATION,
            "input",
            0,
            0,
        );
        let mut framed = [0u8; 256];
        let n = guest_protocol::encode_framed(&msg, &mut framed).expect("encode");
        let mut decoder = super::SerialDecoder::new();
        for &b in &framed[..n] {
            decoder.add_byte(b);
        }

        let text = super::vhd_footer_checksum_error(&decoder, "x.vhd")
            .expect("a captured refusal renders");
        assert!(
            text.starts_with("Could not open 'x.vhd': Incorrect header checksum"),
            "{text}"
        );

        let escaped = super::vhd_footer_checksum_error(&decoder, "a\x1b[2Jb.vhd")
            .expect("a captured refusal renders");
        assert!(
            escaped.contains("a\\u{1b}[2Jb.vhd"),
            "the quoted path reached the terminal unescaped: {escaped}"
        );
    }

    #[test]
    fn info_names_a_vhd_footer_checksum_refusal_in_qemus_wording() {
        // `info` sends no result for a VHD whose footer copy at offset 0
        // fails its checksum, only this marker. Without the capture, or
        // without the renderer reading it, the failure is generic text
        // -- or, before #583's follow-up, `instar info` exited 0 having
        // printed nothing at all.
        let decoder = super::SerialDecoder::new();
        assert_eq!(
            super::info_without_a_result(&decoder, "x.vhd", None),
            "No info result received from guest"
        );
        // A recorded read failure is named, and a footer refusal still
        // wins over it.
        assert_eq!(
            super::info_without_a_result(&decoder, "x.vhd", Some("Input/output error")),
            "info: reading the input image, x.vhd, failed: Input/output error; \
             no information was read"
        );

        let msg = guest_protocol::error_message(
            shared::VhdFooterChecksumRefusal::OPERATION,
            "input",
            0,
            0,
        );
        let mut framed = [0u8; 256];
        let n = guest_protocol::encode_framed(&msg, &mut framed).expect("encode");
        let mut decoder = super::SerialDecoder::new();
        for &b in &framed[..n] {
            decoder.add_byte(b);
        }
        assert!(decoder.vhd_footer_checksum_refused);
        assert_eq!(decoder.last_differencing_refusal, None);
        for io_error in [None, Some("Input/output error")] {
            let text = super::info_without_a_result(&decoder, "x.vhd", io_error);
            assert!(
                text.starts_with("Could not open 'x.vhd': Incorrect header checksum"),
                "{text}"
            );
        }
    }

    #[test]
    fn add_byte_captures_the_malformed_l2_entry_refusal() {
        // As for the data-file refusal above, under this marker: the
        // cluster's virtual byte offset as the sector, and which of
        // qemu's two host-offset rules the entry breaks as the status.
        // Nothing else may be captured, because `l2_entry_refusal_error`
        // picks the renderer by which field is set.
        let msg = guest_protocol::error_message(
            shared::MalformedL2EntryRefusal::OPERATION,
            "input",
            131072,
            shared::MalformedL2EntryRefusal::STATUS_UNALIGNED_HOST_OFFSET,
        );
        let mut framed = [0u8; 256];
        let n = guest_protocol::encode_framed(&msg, &mut framed).expect("encode");
        let mut decoder = super::SerialDecoder::new();
        let mut decoded = 0;
        for &b in &framed[..n] {
            if decoder.add_byte(b).is_some() {
                decoded += 1;
            }
        }
        assert_eq!(decoded, 1);
        assert_eq!(
            decoder.last_malformed_l2_entry,
            Some((
                131072,
                shared::MalformedL2EntryRefusal::STATUS_UNALIGNED_HOST_OFFSET
            ))
        );
        assert_eq!(decoder.last_data_file_entry, None);
        assert_eq!(decoder.last_invalid_l2_entry, None);
        assert_eq!(decoder.last_differencing_refusal, None);
        assert_eq!(decoder.last_cpu_exception, None);
    }

    /// The images and sector sizes a convert run would hand the
    /// renderer, with the reason recorded against the input side.
    /// 512-byte sectors on both sides, so a sector number reads
    /// straight off as 512 times itself.
    fn io_failure_context(reason: Option<&str>) -> super::IoFailureContext<'static> {
        super::IoFailureContext {
            input: super::IoFailureSide {
                path: "src.qcow2",
                sector_size: 512,
                reason: reason.map(str::to_string),
            },
            output: super::IoFailureSide {
                path: "out.raw",
                sector_size: 512,
                reason: None,
            },
        }
    }

    #[test]
    fn io_failure_error_is_generic_without_a_captured_failure() {
        let decoder = super::SerialDecoder::new();
        for op in ["convert", "dd"] {
            assert_eq!(
                decoder.io_failure_error(op, &io_failure_context(None)),
                format!("{op} operation failed")
            );
        }
    }

    /// A guest that faulted without a failed request to blame is named
    /// by its exception, for every operation sharing this renderer --
    /// `copy`, `convert` and `dd` alike.
    #[test]
    fn io_failure_error_names_a_cpu_exception_when_no_request_failed() {
        let mut decoder = super::SerialDecoder::new();
        decoder.last_cpu_exception = Some((6, 0x300ec));
        for op in ["copy", "convert", "dd"] {
            assert_eq!(
                decoder.io_failure_error(op, &io_failure_context(None)),
                format!("{op}: guest CPU exception: invalid opcode (#UD) at guest RIP 0x300ec")
            );
        }
        // A failed request is the cause the guest identified, so it
        // still wins over an exception raised after it.
        decoder.last_io_failure = Some(("input".to_string(), 5120));
        assert!(decoder
            .io_failure_error("copy", &io_failure_context(None))
            .starts_with("copy: reading the input image"));
    }

    #[test]
    fn io_failure_error_names_the_image_the_offset_and_the_reason() {
        // Mimic add_byte having decoded `op=io-failure device=input
        // sector=5120`: an input read that failed 2.5 MiB in.
        let mut decoder = super::SerialDecoder::new();
        decoder.last_io_failure = Some(("input".to_string(), 5120));
        let msg =
            decoder.io_failure_error("convert", &io_failure_context(Some("Input/output error")));
        assert_eq!(
            msg,
            "convert: reading the input image, src.qcow2, failed at offset 2621440 \
             (0x280000): Input/output error; the image was not converted"
        );
        // Without a reason from the host the sentence still names the
        // image and the offset, and does not invent an errno.
        let msg = decoder.io_failure_error("convert", &io_failure_context(None));
        assert_eq!(
            msg,
            "convert: reading the input image, src.qcow2, failed at offset 2621440 \
             (0x280000); the image was not converted"
        );
    }

    /// `copy` renders through the same formatter, and says what it did
    /// not do in its own terms: it writes sectors through without
    /// interpreting a format, so there is no image it failed to produce.
    #[test]
    fn io_failure_error_says_copy_did_not_copy_the_data() {
        let mut decoder = super::SerialDecoder::new();
        decoder.last_io_failure = Some(("input".to_string(), 5120));
        let msg = decoder.io_failure_error("copy", &io_failure_context(Some("Input/output error")));
        assert_eq!(
            msg,
            "copy: reading the input image, src.qcow2, failed at offset 2621440 \
             (0x280000): Input/output error; the data was not copied"
        );
        assert!(
            !msg.contains("converted"),
            "copy converts nothing, so it must not claim an image was not converted: {msg}"
        );
    }

    /// A write failure names the *output* image, and takes its sector
    /// size from the output device, which convert does not always
    /// configure the same as the input chain's.
    #[test]
    fn io_failure_error_names_the_output_image_for_a_failed_write() {
        let mut decoder = super::SerialDecoder::new();
        decoder.last_io_failure = Some(("output".to_string(), 3));
        let context = super::IoFailureContext {
            input: super::IoFailureSide {
                path: "src.qcow2",
                sector_size: 65536,
                reason: None,
            },
            output: super::IoFailureSide {
                path: "out.qcow2",
                sector_size: 512,
                reason: Some("No space left on device".to_string()),
            },
        };
        assert_eq!(
            decoder.io_failure_error("convert", &context),
            "convert: writing the output image, out.qcow2, failed at offset 1536 (0x600): \
             No space left on device; the image was not converted"
        );
    }

    /// The errno comes from the side the guest named, not from whichever
    /// device recorded one first. An input device that failed earlier in
    /// the run -- a chain read the operation recovered from, or a read
    /// that failed after the write already had -- must not have its
    /// errno attached to the output image's sentence.
    #[test]
    fn io_failure_error_does_not_quote_the_other_sides_errno() {
        let mut decoder = super::SerialDecoder::new();
        decoder.last_io_failure = Some(("output".to_string(), 3));
        let context = super::IoFailureContext {
            input: super::IoFailureSide {
                path: "src.qcow2",
                sector_size: 512,
                reason: Some("Input/output error".to_string()),
            },
            output: super::IoFailureSide {
                path: "out.qcow2",
                sector_size: 512,
                reason: None,
            },
        };
        let msg = decoder.io_failure_error("convert", &context);
        assert_eq!(
            msg,
            "convert: writing the output image, out.qcow2, failed at offset 1536 (0x600); \
             the image was not converted"
        );
        assert!(
            !msg.contains("Input/output error"),
            "the output image's failure quoted the input device's errno: {msg}"
        );
    }

    /// `dd` shares this run loop and this renderer, and says what *it*
    /// did not do.
    #[test]
    fn io_failure_error_has_a_dd_spelling() {
        let mut decoder = super::SerialDecoder::new();
        decoder.last_io_failure = Some(("input".to_string(), 1));
        let msg = decoder.io_failure_error("dd", &io_failure_context(Some("Input/output error")));
        assert_eq!(
            msg,
            "dd: reading the input image, src.qcow2, failed at offset 512 (0x200): \
             Input/output error; the data was not copied"
        );
    }

    #[test]
    fn add_byte_captures_the_io_failure() {
        // The guest raises it with the marker as the operation, the
        // device that failed and the sector it was on; the decoder must
        // capture exactly that and no refusal.
        let msg = guest_protocol::error_message(shared::IoFailure::OPERATION, "input", 640, 0);
        let mut framed = [0u8; 256];
        let n = guest_protocol::encode_framed(&msg, &mut framed).expect("encode");
        let mut decoder = super::SerialDecoder::new();
        let mut decoded = 0;
        for &b in &framed[..n] {
            if decoder.add_byte(b).is_some() {
                decoded += 1;
            }
        }
        assert_eq!(decoded, 1);
        assert_eq!(decoder.last_io_failure, Some(("input".to_string(), 640)));
        assert!(!decoder.l2_entry_refused());
        assert_eq!(decoder.last_differencing_refusal, None);
        assert_eq!(decoder.last_cpu_exception, None);
    }
}
