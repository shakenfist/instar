//! The run of the sandboxed `info` operation that other operations use to
//! learn what an image is before they read it: its format, its size and the
//! files its header names.
//!
//! The `info` subcommand's own run does not belong here. It asks the guest
//! for more and prints the answer. Nor does following the files a header
//! names, which is for the caller to decide.

use std::path::Path;
use std::sync::{Arc, Mutex};

use guest_protocol::{guest_, vmm_config_input_only};
use kvm_bindings::kvm_userspace_memory_region;
use kvm_ioctls::{Kvm, VcpuExit};
use vm_memory::{Bytes, GuestAddress, GuestMemoryBackend};

use crate::backing::{input_byte_length, BackingStore, PathOrigin};
use crate::chain::InfoOperationResult;
use crate::escape::terminal_safe_path;
use crate::guest_vm::{
    create_guest_memory, device_vq_base, load_guest_binary, read_mmio_data, run_guest, setup_cpuid,
    setup_gdt, setup_page_tables, setup_regs, setup_sregs, write_mmio_data, DeviceSet,
    GUEST_CODE_BASE, GUEST_MEM_SIZE, OPERATION_CONFIG_ADDR, OPERATION_LOAD_ADDR,
};
use crate::info_error::{ClassifyInfoFailure, InfoOperationError};
use crate::io_thread;
use crate::ioevent::IoEvent;
use crate::runtime_files::get_binary_path;
use crate::serial::failure::{info_without_a_result, input_read_failure_error};
use crate::serial::{DebugBuffer, SerialDecoder, SerialTransmitter, DEBUG_PORT, SERIAL_PORT};
use crate::stats::VmmStats;
use crate::virtio::VirtioBlockDevice;

// InfoConfig constants (must match shared crate)
pub(crate) const INFO_CONFIG_MAGIC: u32 = 0x494E464F; // "INFO"
pub(crate) const INFO_CONFIG_FLAG_DETAILED: u32 = 1 << 0;
pub(crate) const INFO_CONFIG_FLAG_SECURITY_CHECK: u32 = 1 << 1;
pub(crate) const INFO_CONFIG_FLAG_UNSAFE_QUIRKS: u32 = 1 << 2;

/// Execute the info operation on a single image file and capture the result.
///
/// This function sets up and runs the KVM guest with the info operation,
/// then captures and returns the result instead of printing it.
///
/// # Arguments
///
/// * `input_path` - Path to the image file to analyze
/// * `sector_size` - Sector size for the virtio-block device
/// * `unsafe_quirks` - Enable unsafe qemu-img compatibility mode (accepts any file as RAW)
/// * `origin` - Whether the path was typed or read out of an image
///
/// # Returns
///
/// The captured info operation result, or an error if the operation failed.
pub(crate) fn execute_info_operation(
    input_path: &Path,
    sector_size: u32,
    unsafe_quirks: bool,
    origin: PathOrigin,
) -> Result<InfoOperationResult, InfoOperationError> {
    Ok(execute_info_operation_measured(input_path, sector_size, unsafe_quirks, origin)?.0)
}

/// [`execute_info_operation`], also returning the length of the input as
/// measured for the probe -- for a walked path, from the descriptor the
/// probe read, so a caller that records a length records the file's.
pub(crate) fn execute_info_operation_measured(
    input_path: &Path,
    sector_size: u32,
    unsafe_quirks: bool,
    origin: PathOrigin,
) -> Result<(InfoOperationResult, u64), InfoOperationError> {
    // A walked path is opened once, refusing to follow a symlink that was
    // not there when the walk proved the path, and measured from that
    // descriptor. This probe is where the geometry comes from, so a probe
    // of one file and an attachment of another is the whole of the second
    // variant in issue #660.
    //
    // Measuring the file and opening it are the image's own dead ends -- a
    // parent that was replaced, or one this user cannot read -- rather than
    // the sandbox being unavailable.
    let (input_backing, input_size) = if origin == PathOrigin::Walked {
        BackingStore::open_proved(input_path).not_described()?
    } else {
        // Not the stat's length, which is zero for a device node (#1045).
        let input_size = input_byte_length(input_path).not_described()?;
        (
            BackingStore::open(input_path, true, None, false).not_described()?,
            input_size,
        )
    };

    // The store is let go here: a path can be opened again for nothing, so
    // there is nobody for it to be handed on to.
    let described = execute_info_operation_on(
        input_backing,
        input_size,
        &input_path.display().to_string(),
        sector_size,
        unsafe_quirks,
    )?;
    Ok((described.result, input_size))
}

/// What the sandboxed parse found, and the store it read it through.
///
/// The store comes back so that a caller which goes on to run a second
/// guest over the same bytes reads them through the same open input. For a
/// remote input that is the difference between one fetcher and two, and --
/// the reason it is not merely an optimisation -- between one pinned
/// version of the object and two that nothing compares with each other.
pub(crate) struct DescribedInput {
    /// What the parse reported.
    pub(crate) result: InfoOperationResult,
    /// The store the parse read through, still open.
    pub(crate) input_backing: BackingStore,
}

/// Execute the info operation over an input that is already open, and give
/// the input back.
///
/// Split from [`execute_info_operation`] so that an input with no path can
/// be described at all: the format a chain config declares for a device has
/// to come from the sandboxed parse, and for a remote input the only way to
/// reach its bytes is the fetcher already serving them. The caller passes
/// the store it opened, the length the protocol reported for it, and the
/// name a failure should be reported under.
///
/// The store returns on the success path only. Every failure drops it, and
/// so reaps a remote input's fetcher, because a failure here ends the
/// operation: there is no second guest for the bytes to be handed to.
pub(crate) fn execute_info_operation_on(
    input_backing: BackingStore,
    input_size: u64,
    input_name: &str,
    sector_size: u32,
    unsafe_quirks: bool,
) -> Result<DescribedInput, InfoOperationError> {
    // Auto-discover binaries in same directory as executable
    let core_path = get_binary_path("core.bin");
    let operation_path = get_binary_path("info.bin");

    // Load core binary (device init, call table setup)
    let core_code = load_guest_binary(
        core_path
            .to_str()
            .ok_or("core binary path is not valid UTF-8")
            .sandbox()?,
    )
    .sandbox()?;

    // Load operation binary (info)
    let operation_code = load_guest_binary(
        operation_path
            .to_str()
            .ok_or("operation binary path is not valid UTF-8")
            .sandbox()?,
    )
    .sandbox()?;

    // Open KVM
    let kvm = Kvm::new().sandbox()?;

    // Create VM
    let vm = kvm.create_vm().sandbox()?;

    // Create guest memory
    let guest_mem = create_guest_memory(GUEST_MEM_SIZE).sandbox()?;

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
        vm.set_user_memory_region(mem_region).sandbox()?;
    }

    // Set up GDT
    setup_gdt(&guest_mem).sandbox()?;

    // Set up page tables (identity map)
    setup_page_tables(&guest_mem, GUEST_MEM_SIZE).sandbox()?;

    // Load core binary at GUEST_CODE_BASE (0x10000)
    guest_mem
        .write_slice(&core_code, GuestAddress(GUEST_CODE_BASE))
        .sandbox()?;

    // Load operation binary at OPERATION_LOAD_ADDR (0x30000)
    guest_mem
        .write_slice(&operation_code, GuestAddress(OPERATION_LOAD_ADDR))
        .sandbox()?;

    // Write InfoConfig at OPERATION_CONFIG_ADDR (0x19000)
    let mut info_flags: u32 = INFO_CONFIG_FLAG_DETAILED | INFO_CONFIG_FLAG_SECURITY_CHECK;
    if unsafe_quirks {
        info_flags |= INFO_CONFIG_FLAG_UNSAFE_QUIRKS;
    }
    guest_mem
        .write_obj(INFO_CONFIG_MAGIC, GuestAddress(OPERATION_CONFIG_ADDR))
        .sandbox()?;
    guest_mem
        .write_obj(info_flags, GuestAddress(OPERATION_CONFIG_ADDR + 4))
        .sandbox()?;
    // The input's own length (offset 280), not the capacity its device
    // advertises: `input_size` here is what the probe measured, and a
    // trailing footer is counted back from it.
    guest_mem
        .write_obj(input_size, GuestAddress(OPERATION_CONFIG_ADDR + 280))
        .sandbox()?;

    // Create device set for managing virtio-block devices
    let mut device_set = DeviceSet::new(&guest_mem);

    // Create virtio-block device (input only for info operation)
    let input_mmio = device_set.device_mmio_base(0);
    let input_vq = device_vq_base(0);
    let input_device = VirtioBlockDevice::new(
        input_backing,
        input_size,
        sector_size as u64,
        true, // read-only
        input_mmio,
        input_vq,
    );

    // Wrap device in Arc<Mutex<>> and add to device set
    let input_device = Arc::new(Mutex::new(input_device));
    device_set.add_device(Arc::clone(&input_device), true);

    // Wrap guest memory in Arc for sharing
    let guest_mem = Arc::new(guest_mem);

    // Create shared statistics tracker
    let vmm_stats = Arc::new(Mutex::new(VmmStats::new()));

    // Set up ioeventfd for queue notifications
    let mut io_thread: Option<io_thread::IoThread> = None;
    let mut input_evt = IoEvent::new(input_mmio).sandbox()?;

    match input_evt.register(&vm) {
        Ok(()) => {
            // Create IoDevice entries via DeviceSet
            let io_devices = device_set.create_io_devices(vec![input_evt]);

            // Start the I/O thread
            io_thread = Some(io_thread::IoThread::new(
                io_devices,
                Arc::clone(&guest_mem),
                Arc::clone(&vmm_stats),
            ));
        }
        Err(_) => {
            // Fall back to VM exits for queue processing
        }
    }

    // Create vCPU
    let mut vcpu = vm.create_vcpu(0).sandbox()?;
    setup_cpuid(&kvm, &vcpu).sandbox()?;

    // Set up registers
    let mut sregs = vcpu.get_sregs().sandbox()?;
    setup_sregs(&mut sregs);
    vcpu.set_sregs(&sregs).sandbox()?;

    let mut regs = vcpu.get_regs().sandbox()?;
    setup_regs(&mut regs);
    vcpu.set_regs(&regs).sandbox()?;

    // Create serial decoder for protobuf messages from guest
    let mut serial_decoder = SerialDecoder::new();

    // Create serial transmitter for sending config to guest
    let mut serial_transmitter = SerialTransmitter::new();

    // Create debug buffer for COM2 output
    let mut debug_buffer = DebugBuffer::new();

    // Queue the configuration message for transmission
    let config = vmm_config_input_only(sector_size);
    serial_transmitter.queue_config(&config);

    // Variable to capture the result
    let mut captured_result: Option<InfoOperationResult> = None;

    // Run the vCPU loop
    loop {
        // Both of what this can raise are the host's: the vCPU ioctl
        // failing, and the failure the I/O thread had no other way to
        // report. Neither says anything about the image.
        match run_guest(&mut vcpu, &io_thread).sandbox()? {
            VcpuExit::Hlt => {
                break;
            }
            VcpuExit::IoOut(port, data) => {
                if port == SERIAL_PORT {
                    for &byte in data {
                        if let Some(msg) = serial_decoder.add_byte(byte) {
                            // Capture InfoResult
                            if let Some(guest_::GuestMessage_::Payload::InfoResult(info)) =
                                &msg.payload
                            {
                                captured_result = Some(InfoOperationResult {
                                    format: info.format.to_string(),
                                    virtual_size: info.virtual_size,
                                    actual_size: info.actual_size,
                                    cluster_size: info.cluster_size,
                                    flags: info.flags,
                                    backing_file: if info.backing_file.is_empty() {
                                        None
                                    } else {
                                        Some(info.backing_file.to_string())
                                    },
                                    external_data_file: if info.external_data_file.is_empty() {
                                        None
                                    } else {
                                        Some(info.external_data_file.to_string())
                                    },
                                });
                            }
                        }
                    }
                } else if port == DEBUG_PORT {
                    for &byte in data {
                        debug_buffer.add_byte(byte);
                    }
                }
            }
            VcpuExit::IoIn(port, data) => {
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
                let value = device_set.mmio_read(addr);
                write_mmio_data(data, value);
            }
            VcpuExit::MmioWrite(addr, data) => {
                let value = read_mmio_data(data);
                if let Some((device_index, should_process)) = device_set.mmio_write(addr, value) {
                    if io_thread.is_none() && should_process {
                        device_set
                            .process_queue_for_device(device_index, &guest_mem, &vmm_stats)
                            .sandbox()?;
                    }
                }
            }
            // A guest that crashed, a vCPU the kernel would not enter,
            // and an exit this loop does not know are all instar's, not
            // the image's: an operator whose chain listing stopped here
            // has a broken instar rather than a short chain.
            VcpuExit::Shutdown => {
                return Err(InfoOperationError::SandboxUnavailable(
                    "VM shutdown (possible triple fault)".into(),
                ));
            }
            VcpuExit::FailEntry(reason, cpu) => {
                return Err(InfoOperationError::SandboxUnavailable(
                    format!("VM entry failed: reason=0x{reason:x}, cpu={cpu}").into(),
                ));
            }
            exit => {
                return Err(InfoOperationError::SandboxUnavailable(
                    format!("unexpected VM exit: {exit:?}").into(),
                ));
            }
        }
    }

    if let Some(mut thread) = io_thread {
        thread.stop();
    }

    let Some(result) = captured_result else {
        // One input device, so the reason came from the file `input_name`
        // names and nothing else. An operation that attaches a chain cannot
        // say that, and check says so differently for that reason.
        let reason = device_set.io_error_for(true);
        return Err(InfoOperationError::ImageNotDescribed(
            info_without_a_result(&serial_decoder, input_name, reason.as_deref()).into(),
        ));
    };

    // `thread.stop()` above joins the I/O thread, and that join -- not the
    // order these lines happen to be written in -- is what makes taking the
    // store back sound: until the join returns, the I/O thread may be inside
    // a read through this very store, and no `Arc` count proves otherwise
    // because it holds one of the clones. The set holds the other, and
    // `reclaim_probed_input` is what reads its reason, drops it and takes the
    // device back, in that order and only in that order.
    let device = reclaim_probed_input(device_set, input_device, input_name).not_described()?;

    Ok(DescribedInput {
        result,
        input_backing: device.into_backing(),
    })
}

/// Take the probed input device back, or say why it cannot be handed on.
///
/// A probe that parsed a header still cannot serve the operation if one of
/// its reads failed: a fetch client ends on its first failed exchange, so
/// the store would be backed by a connection that can no longer answer. The
/// input side is the side asked because a probe attaches one input device
/// and nothing else, so a reason recorded on any other side would not be
/// this read's. A device poisoned by a panicking I/O thread panics in
/// `io_error_for` before the final `into_inner` can report it; that arm is
/// only for completeness.
///
/// This applies to a local `instar info` too, which discards the store: a
/// result derived partly from a failed read is not one to print.
///
/// The set arrives by value, and the device only leaves through here, so
/// there is no path to the store that skips the question. That is the
/// point: the ordering this depends on -- the set's reason read before the
/// set goes, and the device reclaimed only after both -- cannot be
/// rearranged by a caller.
fn reclaim_probed_input(
    device_set: DeviceSet,
    input_device: Arc<Mutex<VirtioBlockDevice>>,
    input_name: &str,
) -> Result<VirtioBlockDevice, String> {
    let read_failure = device_set.io_error_for(true);
    drop(device_set);
    if let Some(reason) = read_failure {
        return Err(input_read_failure_error(
            "info",
            "the input image",
            input_name,
            &reason,
            "the result was not used",
        ));
    }
    let shown = terminal_safe_path(Path::new(input_name));
    Arc::try_unwrap(input_device)
        .map_err(|_| {
            format!("the input device for {shown} outlived the guest that was reading it")
        })?
        .into_inner()
        .map_err(|_| format!("the input device for {shown} was poisoned by a failed read"))
}

#[cfg(test)]
mod probe_reclaim_tests {
    //! Tests for `reclaim_probed_input`, which decides whether the device a
    //! probe read through may be handed on to the operation.

    /// A probe as it stands when the guest has finished: one read-only
    /// input device, the set holding one clone of it and the caller the
    /// other, over a file that exists so the store opens. Nothing reads
    /// through it -- what is under test is what the set's recorded reason
    /// does, not how it came to be recorded.
    fn probed_input(
        directory: &std::path::Path,
        io_error: Option<std::io::Error>,
    ) -> (
        crate::guest_vm::DeviceSet,
        std::sync::Arc<std::sync::Mutex<super::VirtioBlockDevice>>,
        String,
    ) {
        let path = directory.join("input.vhd");
        std::fs::write(&path, [0u8; 512]).expect("write the input");
        let backing = super::BackingStore::open(&path, true, None, false).expect("open the input");
        let mut device =
            super::VirtioBlockDevice::new(backing, 512, 512, true, 0x10000000, 0x100000);
        if let Some(err) = io_error {
            device.note_io_error(&err);
        }
        let input_device = std::sync::Arc::new(std::sync::Mutex::new(device));
        let guest_mem = crate::guest_vm::create_guest_memory(crate::guest_vm::GUEST_MEM_SIZE)
            .expect("allocate guest memory");
        let mut device_set = crate::guest_vm::DeviceSet::new(&guest_mem);
        device_set.add_device(std::sync::Arc::clone(&input_device), true);
        (device_set, input_device, path.display().to_string())
    }

    #[test]
    fn a_probe_whose_read_failed_does_not_hand_its_store_to_the_operation() {
        // The conjunction this guards is a probe that parsed a header and
        // *then* failed a read: the guest sends a result, so the no-result
        // path above is not taken, and the store looks usable while its
        // fetch client is finished. Before this was checked, that store was
        // handed to the operation, which then read through a connection
        // that could no longer answer.
        let directory = tempfile::TempDir::new().expect("a temporary directory");
        let (device_set, input_device, input_name) =
            probed_input(directory.path(), Some(std::io::Error::from_raw_os_error(5)));
        // A reclaimed device has no `Debug`, so the outcome is matched
        // rather than compared: the Ok arm is the regression.
        match super::reclaim_probed_input(device_set, input_device, &input_name) {
            Err(message) => assert_eq!(
                message,
                format!(
                    "info: reading the input image, {input_name}, failed: Input/output error; \
                     the result was not used"
                )
            ),
            Ok(_) => panic!("the store was handed on although a read behind it failed"),
        }
    }

    #[test]
    fn a_probe_that_read_cleanly_hands_its_store_on() {
        // The other half: a result with no recorded failure must yield the
        // device, or every remote probe would refuse. Reclaiming it also
        // proves the set released the clone it held, which is what makes
        // `Arc::try_unwrap` the right check rather than a hopeful one.
        let directory = tempfile::TempDir::new().expect("a temporary directory");
        let (device_set, input_device, input_name) = probed_input(directory.path(), None);
        let device = super::reclaim_probed_input(device_set, input_device, &input_name)
            .expect("the store is handed on");
        assert_eq!(device.last_io_error(), None);
    }
}
