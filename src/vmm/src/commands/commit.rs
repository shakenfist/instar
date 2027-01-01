//! The `commit` subcommand: its arguments, the sandboxed probes of the
//! overlay and its backing file, the checks that decide which file may
//! be written, and the guest launch that copies the overlay's data into
//! it.
//!
//! How a backing reference is validated, and how a chain is walked and
//! attached to the guest, is shared with other subcommands and does not
//! belong here.

use std::path::Path;
use std::sync::{Arc, Mutex};

use clap::Args;
use guest_protocol::{guest_, vmm_config_chain_with_output};
use kvm_bindings::kvm_userspace_memory_region;
use kvm_ioctls::{Kvm, VcpuExit};
use log::debug;
use vm_memory::{Bytes, GuestAddress, GuestMemoryBackend};

use crate::backing::{self, BackingStore, PathOrigin};
use crate::chain::{
    reference_spells_path, validate_backing_path, validate_backing_write_target, BackingChain,
    ChainError, ChainImage, DifferencingComposition, ImageFormat,
};
use crate::chain_devices::{open_chain_devices_rw, write_chain_config};
use crate::chain_discovery::{discover_backing_chain, ChainUse};
use crate::escape::{json_escape, terminal_safe_path};
use crate::guest_vm::{
    create_guest_memory, device_vq_base, load_guest_binary, read_mmio_data, run_guest, setup_cpuid,
    setup_gdt, setup_page_tables, setup_regs, setup_sregs, write_mmio_data, DeviceSet,
    GUEST_CODE_BASE, GUEST_MEM_SIZE, OPERATION_CONFIG_ADDR, OPERATION_LOAD_ADDR,
};
use crate::image_format::{
    image_format_name, IMAGE_FORMAT_LUKS, IMAGE_FORMAT_QCOW1, IMAGE_FORMAT_QCOW2, IMAGE_FORMAT_RAW,
    IMAGE_FORMAT_VHD, IMAGE_FORMAT_VHDX, IMAGE_FORMAT_VMDK3, IMAGE_FORMAT_VMDK4,
};
use crate::info_probe::execute_info_operation;
use crate::ioevent::IoEvent;
use crate::runtime_files::get_binary_path;
use crate::serial::{
    format_message, DebugBuffer, SerialDecoder, SerialTransmitter, DEBUG_PORT, SERIAL_PORT,
};
use crate::stats::VmmStats;
use crate::virtio::VirtioBlockDevice;
use crate::{config, io_thread, kvm_stats};

const COMMIT_CONFIG_MAGIC: u32 = 0x434F4D4D; // "COMM"
const COMMIT_CONFIG_FLAG_QUIET: u32 = 1 << 0;

/// Arguments for `instar commit`. Mirrors `qemu-img commit`'s
/// surface (see `docs/commit.md`).
#[derive(Args, Debug)]
pub(crate) struct CommitArgs {
    /// Overlay image file to commit.
    pub(crate) filename: String,
    /// Force the overlay format detection (qcow2 / vmdk).
    #[arg(short = 'f', long)]
    format: Option<String>,
    /// Backing file to commit into. Optional; when omitted the
    /// host resolves the overlay's recorded immediate parent.
    /// v1 only supports the overlay's immediate parent;
    /// intermediate-image commits are deferred.
    #[arg(short = 'b', long = "base", value_name = "BASE")]
    pub(crate) base: Option<String>,
    /// Suppress the success line on stdout. Errors still go
    /// to stderr.
    #[arg(short = 'q', long)]
    quiet: bool,
    /// Output format.
    #[arg(long, default_value = "human", value_parser = ["human", "json"])]
    output: String,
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
pub(crate) fn run_commit(
    args: CommitArgs,
    verbose: bool,
) -> Result<(), Box<dyn std::error::Error>> {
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
