//! The `bitmap` subcommand: its arguments, the checks of the command line,
//! the ordering of the action flags as typed, the host-side probe that
//! refuses any image but a qcow2, and the guest launch that changes its
//! persistent dirty bitmaps in place.
//!
//! Deciding whether a qcow2 image and its bitmaps can take the actions,
//! and rewriting them, happen in the guest and do not belong here.

use std::path::Path;
use std::sync::{Arc, Mutex};

use clap::Args;
use guest_protocol::{guest_, vmm_config_input_only};
use kvm_bindings::kvm_userspace_memory_region;
use kvm_ioctls::{Kvm, VcpuExit};
use log::debug;
use vm_memory::{Bytes, GuestAddress, GuestMemoryBackend};

use crate::backing::{self, PathOrigin};
use crate::guest_vm::{
    create_guest_memory, device_vq_base, load_guest_binary, read_mmio_data, run_guest, setup_cpuid,
    setup_gdt, setup_page_tables, setup_regs, setup_sregs, write_mmio_data, DeviceSet,
    GUEST_CODE_BASE, GUEST_MEM_SIZE, OPERATION_CONFIG_ADDR, OPERATION_LOAD_ADDR,
};
use crate::image_format::IMAGE_FORMAT_QCOW2;
use crate::ioevent::IoEvent;
use crate::runtime_files::get_binary_path;
use crate::serial::{
    format_message, DebugBuffer, SerialDecoder, SerialTransmitter, DEBUG_PORT, SERIAL_PORT,
};
use crate::size::parse_qemu_img_size;
use crate::stats::VmmStats;
use crate::virtio::VirtioBlockDevice;
use crate::{io_thread, kvm_stats};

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
pub(crate) struct BitmapArgs {
    /// Image file.
    pub(crate) filename: String,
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
    pub(crate) source_file: Option<String>,
    /// Not yet supported; rejected at runtime.
    #[arg(short = 'F', long = "source-format", value_name = "FMT")]
    source_format: Option<String>,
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
pub(crate) fn run_bitmap(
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

/// Snapshot of what the host probed from the qcow2 target file
/// before launching the bitmap guest. Mirrors `ProbedAmendTarget`,
/// but the bitmap cross-check additionally needs the autoclear
/// feature word (read from offset 88) and the bitmaps-extension
/// summary (`nb_bitmaps` + the bitmap directory location/size),
/// which `QcowHeader` does not expose — those come from
/// `qcow2::parse_header_extensions`. The guest re-derives every one
/// of these itself and returns `ERROR_HEADER_MISMATCH` on any
/// disagreement, so they must be derived exactly as the guest does.
pub(super) struct ProbedBitmapTarget {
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
pub(super) fn probe_bitmap_target(
    path: &str,
) -> Result<ProbedBitmapTarget, Box<dyn std::error::Error>> {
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
    use crate::cli::Cli;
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
