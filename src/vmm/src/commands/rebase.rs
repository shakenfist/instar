//! The `rebase` subcommand: its arguments, the host-side probe of the
//! overlay, the discovery of its old and new backing chains, and the
//! guest launch that changes which backing file the overlay names.
//!
//! Walking a chain, and the primitives that attach and describe its
//! images, are shared with other subcommands. Deciding that rebase's old
//! and new chains are two segments rather than one is this module's, and
//! is done here.

use std::path::Path;
use std::sync::{Arc, Mutex};

use clap::Args;
use guest_protocol::{guest_, vmm_config_chain_with_output};
use kvm_bindings::kvm_userspace_memory_region;
use kvm_ioctls::{Kvm, VcpuExit};
use log::debug;
use vm_memory::{Bytes, GuestAddress, GuestMemoryBackend};

use crate::backing::{self, BackingStore, PathOrigin};
use crate::chain::{BackingChain, DifferencingComposition};
use crate::chain_devices::{
    chain_devices_base, open_chain_devices, write_chain_config_header, write_chain_device_entries,
};
use crate::chain_discovery::{discover_backing_chain, refuse_windows_backing_argument, ChainUse};
use crate::escape::json_escape;
use crate::guest_vm::{
    create_guest_memory, device_vq_base, load_guest_binary, read_mmio_data, run_guest, setup_cpuid,
    setup_gdt, setup_page_tables, setup_regs, setup_sregs, write_mmio_data, DeviceSet,
    CHAIN_CONFIG_ADDR, GUEST_CODE_BASE, GUEST_MEM_SIZE, OPERATION_CONFIG_ADDR, OPERATION_LOAD_ADDR,
};
use crate::image_format::{
    image_format_name, IMAGE_FORMAT_QCOW2, IMAGE_FORMAT_RAW, IMAGE_FORMAT_VMDK4,
};
use crate::ioevent::IoEvent;
use crate::runtime_files::get_binary_path;
use crate::serial::{
    format_message, DebugBuffer, SerialDecoder, SerialTransmitter, DEBUG_PORT, SERIAL_PORT,
};
use crate::stats::VmmStats;
use crate::virtio::VirtioBlockDevice;
use crate::{config, io_thread, kvm_stats};

const REBASE_CONFIG_MAGIC: u32 = 0x52454241; // "REBA"
const REBASE_CONFIG_FLAG_UNSAFE: u32 = 1 << 0;
#[allow(dead_code)]
const REBASE_CONFIG_FLAG_QUIET: u32 = 1 << 1;
const REBASE_CONFIG_FLAG_DETACH: u32 = 1 << 2;

/// Arguments for `instar rebase`. Mirrors `qemu-img rebase`'s
/// surface (see `docs/rebase.md`).
#[derive(Args, Debug)]
pub(crate) struct RebaseArgs {
    /// Overlay image file to rebase.
    pub(crate) filename: String,
    /// Force the overlay format detection (qcow2 / vmdk).
    #[arg(short = 'f', long)]
    format: Option<String>,
    /// New backing file path. Empty string detaches the
    /// overlay from its backing chain.
    #[arg(short = 'b', long = "backing", value_name = "BACKING")]
    pub(crate) backing: String,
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

/// Probed metadata for the overlay being rebased.
#[allow(dead_code)]
pub(super) struct ProbedRebaseTarget {
    format: u32,
    current_virtual_size: u64,
    current_file_size: u64,
    overlay_cluster_size: u32,
}

/// Probe the overlay's format and key metadata. Reads the
/// first 4 KiB sector-0 region via the host (the same
/// pre-launch pattern resize uses).
pub(super) fn probe_rebase_target(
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
pub(crate) fn run_rebase(
    args: RebaseArgs,
    verbose: bool,
) -> Result<(), Box<dyn std::error::Error>> {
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
