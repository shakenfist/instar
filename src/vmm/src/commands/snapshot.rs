//! The `snapshot` subcommand: its arguments, the checks of the command line,
//! the choice of mode, and the two guest launches: one that reads an
//! image's snapshot table to list it, and one that creates, deletes or
//! applies a snapshot in place.
//!
//! How a listing is printed belongs in `render`. Deciding whether a qcow2
//! image can take a change, and making it, happen in the guest and do not
//! belong here.

mod render;

use std::path::Path;
use std::sync::{Arc, Mutex};

use clap::Args;
use guest_protocol::{guest_, vmm_config_input_only};
use kvm_bindings::kvm_userspace_memory_region;
use kvm_ioctls::{Kvm, VcpuExit};
use log::{debug, warn};
use vm_memory::{Bytes, GuestAddress, GuestMemoryBackend};

use self::render::SnapshotRenderer;
use crate::backing::BackingStore;
use crate::guest_vm::{
    create_guest_memory, device_vq_base, load_guest_binary, read_mmio_data, run_guest, setup_cpuid,
    setup_gdt, setup_page_tables, setup_regs, setup_sregs, write_mmio_data, DeviceSet,
    GUEST_CODE_BASE, GUEST_MEM_SIZE, MAX_SECTOR_SIZE, OPERATION_CONFIG_ADDR, OPERATION_LOAD_ADDR,
};
use crate::ioevent::IoEvent;
use crate::runtime_files::get_binary_path;
use crate::serial::{
    format_message, DebugBuffer, SerialDecoder, SerialTransmitter, DEBUG_PORT, SERIAL_PORT,
};
use crate::stats::VmmStats;
use crate::version::{self, resolve_output_profile};
use crate::virtio::VirtioBlockDevice;
use crate::{fetch, io_thread, kvm_stats};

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
pub(crate) struct SnapshotArgs {
    /// Source image file. Required.
    pub(crate) filename: String,

    /// List all snapshots in the image.
    #[arg(short = 'l', long, group = "mode")]
    pub(crate) list: bool,

    /// Apply (goto) the named snapshot.
    #[arg(short = 'a', long, group = "mode", value_name = "SNAPSHOT")]
    pub(crate) apply: Option<String>,

    /// Create a new snapshot with the given name.
    #[arg(short = 'c', long, group = "mode", value_name = "NAME")]
    pub(crate) create: Option<String>,

    /// Delete the named snapshot.
    #[arg(short = 'd', long, group = "mode", value_name = "SNAPSHOT")]
    pub(crate) delete: Option<String>,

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

// ================================================================
// Snapshot subcommand.
//
// List mode (`instar snapshot -l`) plus the mutating modes
// (-c/-d/-a). Two CLI behaviours match qemu-img snapshot:
//   `-U` with a mutating mode is refused before any file access.
//   Bare `instar snapshot FILE` defaults to list.
// ================================================================

/// Entry point for the `snapshot` subcommand.
pub(crate) fn run_snapshot(
    args: SnapshotArgs,
    verbose: bool,
) -> Result<(), Box<dyn std::error::Error>> {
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

#[cfg(test)]
mod snapshot_mode_tests {
    //! Unit tests for `snapshot_error_message`, for what `run_snapshot`
    //! refuses before it opens the image, and for when it lists.
    use super::*;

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
    fn minimal_snapshot_args(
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
        let args = minimal_snapshot_args(true, Some("snap1"), None, None, false);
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
        let args = minimal_snapshot_args(true, None, Some("snap1"), None, false);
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
        let args = minimal_snapshot_args(true, None, None, Some("snap1"), false);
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
    // `minimal_snapshot_args` proves the validation path (not
    // file-not-found) produced the error. Unit tests rather than only
    // harness coverage (tools/snapshot-create-refusals.sh), which a
    // silent regression of the host-side check would not necessarily
    // fail deterministically in CI's unit lane.

    #[test]
    fn snapshot_create_empty_name_refused_host_side() {
        let args = minimal_snapshot_args(false, Some(""), None, None, false);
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
        let args = minimal_snapshot_args(false, Some(&long), None, None, false);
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
            let args = minimal_snapshot_args(false, None, delete, apply, false);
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
    fn snapshot_force_share_with_list_proceeds_past_force_share_gate() {
        // -U -l must NOT be refused at the force-share gate;
        // the error that follows is file-not-found (or similar),
        // NOT a force-share message.
        let args = minimal_snapshot_args(true, None, None, None, true);
        let err = run_snapshot(args, false).unwrap_err();
        let msg = err.to_string();
        assert!(
            !msg.contains("force-share") && !msg.contains("sharing-safe"),
            "force-share-mutation gate must not fire for -U -l; got: {}",
            msg
        );
    }

    // --- bare filename (no mode flag) defaults to list, like qemu ---

    #[test]
    fn snapshot_bare_filename_dispatches_to_list() {
        // No mode flag → list path. The list path fails because
        // the file doesn't exist, but the error must not be a
        // force-share or "required mode" clap error.
        let args = minimal_snapshot_args(false, None, None, None, false);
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
            "expected file-not-found after bare-file-list dispatch, got: {}",
            msg
        );
    }
}
