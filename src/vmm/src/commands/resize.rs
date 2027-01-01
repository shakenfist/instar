//! The `resize` subcommand: its arguments, the host-side probe of the
//! target, the raw resize the host does by itself, and the guest launch
//! that resizes the other supported formats in place.
//!
//! Preallocation, image locking and the VHDX size limit are shared with
//! other subcommands and do not belong here.

use std::path::Path;
use std::sync::{Arc, Mutex};

use clap::Args;
use guest_protocol::{guest_, vmm_config};
use kvm_bindings::kvm_userspace_memory_region;
use kvm_ioctls::{Kvm, VcpuExit};
use log::debug;
use vm_memory::{Bytes, GuestAddress, GuestMemoryBackend};

use crate::backing::{self, PathOrigin};
use crate::escape::json_escape;
use crate::guest_vm::{
    create_guest_memory, device_vq_base, load_guest_binary, read_mmio_data, run_guest, setup_cpuid,
    setup_gdt, setup_page_tables, setup_regs, setup_sregs, write_mmio_data, DeviceSet,
    GUEST_CODE_BASE, GUEST_MEM_SIZE, OPERATION_CONFIG_ADDR, OPERATION_LOAD_ADDR,
};
use crate::image_format::{
    image_format_name, IMAGE_FORMAT_QCOW2, IMAGE_FORMAT_RAW, IMAGE_FORMAT_VHD, IMAGE_FORMAT_VHDX,
    IMAGE_FORMAT_VMDK4,
};
use crate::ioevent::IoEvent;
use crate::output_file::apply_preallocation;
use crate::runtime_files::get_binary_path;
use crate::serial::{
    format_message, DebugBuffer, SerialDecoder, SerialTransmitter, DEBUG_PORT, SERIAL_PORT,
};
use crate::size::parse_qemu_img_size;
use crate::stats::VmmStats;
use crate::vhdx_output::check_vhdx_virtual_size;
use crate::virtio::VirtioBlockDevice;
use crate::{chain, image_lock, io_thread, kvm_stats};

// ResizeConfig constants (must match shared crate)
const RESIZE_CONFIG_MAGIC: u32 = 0x52455349; // "RESI"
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

/// Arguments for `instar resize`.  Mirrors qemu-img resize's
/// surface (see `docs/resize.md`).
#[derive(Args, Debug)]
pub(crate) struct ResizeArgs {
    /// Image file to resize.
    pub(crate) filename: String,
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

/// Run the resize operation.
pub(crate) fn run_resize(
    args: ResizeArgs,
    verbose: bool,
) -> Result<(), Box<dyn std::error::Error>> {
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
pub(super) struct ProbedResizeTarget {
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
pub(super) fn probe_resize_target(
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

#[cfg(test)]
mod resize_probe_tests;

#[cfg(test)]
mod resize_size_parser_tests {
    //! Unit tests for `parse_resize_size`, `map_resize_error` and the
    //! `resize` arguments clap parses.
    //! Integration coverage of the wired `resize` path lives in
    //! `tests/test_resize.py`.
    use super::*;
    use crate::cli::{Cli, Commands};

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
