//! The virtual machine a guest operation runs in: where things sit in guest
//! memory, the state a vCPU starts in, the devices the guest reaches over
//! MMIO, and the way into the guest.
//!
//! What one operation does with that machine does not belong here: its
//! config, its run loop and the reading of its result stay with the
//! operation. Answering a device's requests is `virtio`'s work, and finding
//! the guest binaries on the host is the caller's.

use std::sync::{Arc, Mutex};

use kvm_bindings::{kvm_regs, kvm_segment, kvm_sregs, KVM_MAX_CPUID_ENTRIES};
use kvm_ioctls::{Kvm, VcpuExit, VcpuFd};
use vm_memory::{Bytes, GuestAddress, GuestMemoryBackend, GuestMemoryMmap};

use crate::io_thread::{self, DeviceRole, IoDevice};
use crate::ioevent::IoEvent;
use crate::stats::VmmStats;
use crate::virtio::VirtioBlockDevice;

// Memory layout constants (import shared ones from the shared crate)
pub(crate) const GDT_BASE: u64 = 0x1000;
pub(crate) const PAGE_TABLE_BASE: u64 = 0x2000;
pub(crate) const GUEST_CODE_BASE: u64 = 0x10000;
pub(crate) const OPERATION_LOAD_ADDR: u64 = shared::OPERATION_LOAD_ADDR as u64;
pub(crate) const OPERATION_CONFIG_ADDR: u64 = shared::OPERATION_CONFIG_ADDR as u64;
#[allow(dead_code)] // Chain config for the chain-reading ops (check, compare, convert)
pub(crate) const CHAIN_CONFIG_ADDR: u64 = shared::CHAIN_CONFIG_ADDR as u64;
pub(crate) const OUTPUT_CONFIG_ADDR: u64 = shared::OUTPUT_CONFIG_ADDR as u64;
pub(crate) const VMM_PARAMS_ADDR: u64 = shared::VMM_PARAMS_ADDR as u64;

// Stack: generous allocation for complex operations like qemu-img info
// Place at 16MB with 4MB size to handle deep call stacks
pub(crate) const STACK_BASE: u64 = shared::STACK_BASE as u64;
pub(crate) const STACK_SIZE: u64 = 0x400000; // 4MB
pub(crate) const STACK_TOP: u64 = STACK_BASE + STACK_SIZE - 8;

// Virtio MMIO regions (must be OUTSIDE guest memory region for KVM to trap)
// Default MMIO base for 32MB guest memory (256MB, well outside memory region).
// `mmio_base_for` places the window higher when guest memory exceeds this.
const DEFAULT_MMIO_BASE: u64 = 0x10000000;
const MMIO_SIZE: u64 = 0x1000; // 4KB per device

// Virtqueue memory regions (inside guest memory)
// Each device gets 64KB for virtqueue structures
const VQ_BASE_START: u64 = shared::VQ_BASE_START as u64; // 1MB
const VQ_SIZE_PER_DEVICE: u64 = 0x10000; // 64KB per device

// Maximum number of devices in a backing chain (matches config default)
// This limits: MMIO range (16 * 4KB = 64KB) and VQ range (16 * 64KB = 1MB)
const MAX_CHAIN_DEPTH: usize = 16;

/// Where the device window starts for a guest with this much memory.
///
/// KVM only traps an access to an address no memory slot covers. A window
/// inside guest memory is ordinary RAM: the guest reads zeroes where a
/// device should answer, and no request reaches the host (issue #1230).
fn mmio_base_for(guest_mem_size: u64) -> u64 {
    if guest_mem_size <= DEFAULT_MMIO_BASE {
        DEFAULT_MMIO_BASE
    } else {
        // The first 1GB boundary at or above the end of guest memory.
        guest_mem_size.next_multiple_of(1 << 30)
    }
}

/// Calculate virtqueue base address for device at given index.
#[inline]
pub(crate) fn device_vq_base(device_index: usize) -> u64 {
    VQ_BASE_START + (device_index as u64 * VQ_SIZE_PER_DEVICE)
}

// DMA buffer pool (inside guest memory, used by guest not VMM)
#[allow(dead_code)]
const DMA_POOL_BASE: u64 = 0x200000;

// Total guest memory: 32MB (generous for complex operations)
pub(crate) const GUEST_MEM_SIZE: u64 = 0x2000000;

// Maximum sector size supported by guest (must match guest's MAX_SECTOR_SIZE)
pub(crate) const MAX_SECTOR_SIZE: u32 = 65536; // 64KB

// GDT segment selectors
const CODE_SELECTOR: u16 = 0x08;
const DATA_SELECTOR: u16 = 0x10;

// Control register bits
const CR0_PE: u64 = 1 << 0;
const CR0_PG: u64 = 1 << 31;
const CR4_PAE: u64 = 1 << 5;
const EFER_LME: u64 = 1 << 8;
const EFER_LMA: u64 = 1 << 10;

// Page table entry flags
const PTE_PRESENT: u64 = 1 << 0;
const PTE_WRITABLE: u64 = 1 << 1;
const PTE_PAGE_SIZE: u64 = 1 << 7;

// ============================================================================
// Multi-device management
//
// All operations use DeviceSet for device management. This provides:
// - Unified MMIO dispatch to correct device based on address
// - Support for N input devices (backing chains)
// - Consistent device index assignment
// ============================================================================

/// A managed device in the DeviceSet.
struct ManagedDevice {
    /// The virtio-block device
    device: Arc<Mutex<VirtioBlockDevice>>,
    /// MMIO base address for this device
    mmio_base: u64,
    /// Whether this is a read (input) or write (output) device
    is_input: bool,
}

/// Manages a set of virtio-block devices for an operation.
///
/// This struct handles MMIO dispatch to the correct device based on address,
/// and provides a unified interface for all operations.
///
/// # Device Layout
///
/// Devices are assigned sequential MMIO addresses from the base
/// `mmio_base_for` returns for the guest's memory size. The addresses below assume
/// the default, `DEFAULT_MMIO_BASE`; a guest with more memory has a higher one:
/// - Device 0: MMIO at 0x10000000, VQ at 0x100000 (typically top image/input)
/// - Device 1: MMIO at 0x10001000, VQ at 0x110000 (backing file or output)
/// - Device N: MMIO at 0x10000000 + N*0x1000, VQ at 0x100000 + N*0x10000
///
/// # Usage
///
/// - `info`: 1 input device (device 0)
/// - `copy`: 1 input + 1 output (devices 0 and 1)
/// - `convert`: N input devices for chain + 1 output
/// - `compare`: Two chains of input devices
pub(crate) struct DeviceSet {
    /// All managed devices in order of their device index
    devices: Vec<ManagedDevice>,
    /// Where the device window starts in the guest these devices belong to
    mmio_base: u64,
}

impl DeviceSet {
    /// Create an empty device set for the guest that owns this memory.
    pub(crate) fn new(guest_mem: &GuestMemoryMmap) -> Self {
        Self {
            devices: Vec::new(),
            mmio_base: mmio_base_for(guest_mem.last_addr().0 + 1),
        }
    }

    /// Calculate MMIO base address for device at given index.
    /// Index 0 = first input device (top of chain), higher indices = backing files.
    /// For operations with output, output device uses index after all inputs.
    pub(crate) fn device_mmio_base(&self, device_index: usize) -> u64 {
        self.mmio_base + (device_index as u64 * MMIO_SIZE)
    }

    /// Add a device at the next available index.
    /// Returns the device index assigned.
    ///
    /// A VMDK descriptor's extents cannot reach here, and not because a
    /// caller remembers to count them: `ChainImage::data_devices`
    /// returns nothing for a descriptor, and the chain openers attach a
    /// device for each image and for each of those, so a descriptor and
    /// all of its extents are one call whatever the extent count. What
    /// bounds the extents instead is `shared::MAX_CHAIN_EXTENTS`, on the
    /// table the host writes them to.
    ///
    /// # Panics
    ///
    /// Panics if the maximum chain depth (MAX_CHAIN_DEPTH) would be exceeded.
    pub(crate) fn add_device(
        &mut self,
        device: Arc<Mutex<VirtioBlockDevice>>,
        is_input: bool,
    ) -> usize {
        assert!(
            self.devices.len() < MAX_CHAIN_DEPTH,
            "Maximum chain depth ({MAX_CHAIN_DEPTH}) exceeded"
        );
        let index = self.devices.len();
        let mmio_base = self.device_mmio_base(index);
        self.devices.push(ManagedDevice {
            device,
            mmio_base,
            is_input,
        });
        index
    }

    /// Get the number of devices.
    #[allow(dead_code)] // Will be used by convert/compare operations
    fn len(&self) -> usize {
        self.devices.len()
    }

    /// Check if the device set is empty.
    #[allow(dead_code)] // Will be used by convert/compare operations
    fn is_empty(&self) -> bool {
        self.devices.is_empty()
    }

    /// Get a device by index.
    #[allow(dead_code)] // Will be used by convert/compare operations
    fn get(&self, index: usize) -> Option<&Arc<Mutex<VirtioBlockDevice>>> {
        self.devices.get(index).map(|d| &d.device)
    }

    /// Find device index and offset for an MMIO address.
    /// Returns (device_index, offset_within_device) or None if address is invalid.
    ///
    /// O(n) linear scan is acceptable here: n ≤ MAX_CHAIN_DEPTH (16), and the
    /// simple iteration over a small contiguous Vec is cache-friendly and likely
    /// faster than a hash map for this size.
    fn find_device_for_mmio(&self, addr: u64) -> Option<(usize, u32)> {
        for (index, managed) in self.devices.iter().enumerate() {
            let range_start = managed.mmio_base;
            let range_end = range_start + MMIO_SIZE;
            if addr >= range_start && addr < range_end {
                return Some((index, (addr - range_start) as u32));
            }
        }
        None
    }

    /// Handle MMIO read, dispatching to the correct device.
    pub(crate) fn mmio_read(&self, addr: u64) -> u32 {
        if let Some((index, offset)) = self.find_device_for_mmio(addr) {
            self.devices[index]
                .device
                .lock()
                .expect("lock poisoned")
                .mmio_read(offset)
        } else {
            log::debug!("Unknown MMIO read at 0x{addr:x}");
            0
        }
    }

    /// Handle MMIO write, dispatching to the correct device.
    /// Returns (device_index, should_process_queue) if a device was found.
    pub(crate) fn mmio_write(&self, addr: u64, value: u32) -> Option<(usize, bool)> {
        if let Some((index, offset)) = self.find_device_for_mmio(addr) {
            let mut device = self.devices[index].device.lock().expect("lock poisoned");
            device.mmio_write(offset, value);
            Some((index, device.should_process_queue()))
        } else {
            log::debug!("Unknown MMIO write at 0x{addr:x}");
            None
        }
    }

    /// Process queue for a device and record stats.
    pub(crate) fn process_queue_for_device(
        &self,
        index: usize,
        guest_mem: &GuestMemoryMmap,
        vmm_stats: &Arc<Mutex<VmmStats>>,
    ) -> Result<(), Box<dyn std::error::Error>> {
        let managed = &self.devices[index];
        let io_stats = managed
            .device
            .lock()
            .expect("lock poisoned")
            .process_queue(guest_mem)?;

        let mut stats = vmm_stats.lock().expect("lock poisoned");
        if managed.is_input {
            stats.record_read(io_stats.bytes_read, io_stats.sectors_read);
        } else {
            stats.record_write(io_stats.bytes_written, io_stats.sectors_written);
        }
        Ok(())
    }

    /// What the backing store said the first time a device on the given
    /// side of the operation failed to service a request, if one did.
    ///
    /// Such a request is still completed, with an error status, so the
    /// guest fails its operation and names the sector and the device it
    /// was on; this is the reason to go with it.
    ///
    /// The side is a parameter rather than this scanning every device
    /// because the guest names which side failed, and pairing that with
    /// the first reason any device happened to record is how an output
    /// write's message comes to carry an input read's errno. Within one
    /// side the first recorded reason still wins, which for an operation
    /// that stops on its first failed request is the reason it stopped.
    pub(crate) fn io_error_for(&self, is_input: bool) -> Option<String> {
        self.devices
            .iter()
            .filter(|managed| managed.is_input == is_input)
            .find_map(|managed| {
                let device = managed.device.lock().expect("lock poisoned");
                device.last_io_error().map(str::to_string)
            })
    }

    /// Create IoDevice entries for the I/O thread.
    pub(crate) fn create_io_devices(&self, events: Vec<IoEvent>) -> Vec<IoDevice> {
        assert_eq!(
            events.len(),
            self.devices.len(),
            "Must provide one IoEvent per device"
        );

        self.devices
            .iter()
            .zip(events)
            .enumerate()
            .map(|(index, (managed, ioevent))| {
                let role = if managed.is_input {
                    if index == 0 {
                        DeviceRole::Input
                    } else {
                        DeviceRole::Backing(index as u32 - 1)
                    }
                } else {
                    DeviceRole::Output
                };
                IoDevice {
                    role,
                    device: Arc::clone(&managed.device),
                    ioevent,
                }
            })
            .collect()
    }
}

/// Enter the guest, and say what happened if entering it failed.
///
/// Every run loop enters the guest through here rather than calling
/// `vcpu.run()` itself, because an interrupted `KVM_RUN` is how the I/O
/// thread reports a failure it has no other way to report.
///
/// A virtqueue the host cannot read -- a malformed descriptor chain, or
/// a descriptor naming an address outside guest memory -- leaves the
/// device with no status byte it can trust, so nothing is written to
/// the used ring and the guest's wait for that request never ends. The
/// I/O thread cannot fail the run, so it records the failure and
/// signals this thread out of `KVM_RUN`, which `kvm-ioctls` reports as
/// an `EINTR`. The signal is only the delivery; the recorded message is
/// the reason, and without it the run would hang until it was
/// interrupted by hand (issue #932). This also makes the two
/// queue-service paths agree: the vCPU-exit fallback propagated the
/// same error and always did fail the run.
///
/// The recorded failure is consulted on every exit, not only on an
/// interrupted one. A failure recorded while the vCPU was already out
/// of `KVM_RUN` is otherwise never seen if the next exit is one the
/// loop ends on -- `HLT` -- and the run reports success over it. The
/// check is one atomic load while nothing is recorded.
pub(crate) fn run_guest<'vcpu>(
    vcpu: &'vcpu mut VcpuFd,
    io_thread: &Option<io_thread::IoThread>,
) -> Result<VcpuExit<'vcpu>, Box<dyn std::error::Error>> {
    let result = vcpu.run();
    if let Some(failure) = io_thread.as_ref().and_then(|t| t.fatal_error()) {
        return Err(failure.into());
    }
    Ok(result?)
}

pub(crate) fn load_guest_binary(path: &str) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    use std::io::Read;
    let mut file = std::fs::File::open(path)?;
    let mut code = Vec::new();
    file.read_to_end(&mut code)?;
    Ok(code)
}

/// Allocate guest memory, and leave the guest the address of its devices.
///
/// The address is written here so that no operation can size its guest
/// without telling the guest where that put the device window.
pub(crate) fn create_guest_memory(
    size: u64,
) -> Result<GuestMemoryMmap, Box<dyn std::error::Error>> {
    let regions = vec![(GuestAddress(0), size as usize)];
    let guest_mem = GuestMemoryMmap::<()>::from_ranges(&regions)?;
    guest_mem.write_obj(mmio_base_for(size), GuestAddress(VMM_PARAMS_ADDR))?;
    Ok(guest_mem)
}

pub(crate) fn setup_gdt(guest_mem: &GuestMemoryMmap) -> Result<(), Box<dyn std::error::Error>> {
    // Null descriptor
    guest_mem.write_obj(0u64, GuestAddress(GDT_BASE))?;
    // 64-bit code segment
    guest_mem.write_obj(0x00AF_9A00_0000_FFFFu64, GuestAddress(GDT_BASE + 8))?;
    // 64-bit data segment
    guest_mem.write_obj(0x00CF_9200_0000_FFFFu64, GuestAddress(GDT_BASE + 16))?;
    Ok(())
}

pub(crate) fn setup_page_tables(
    guest_mem: &GuestMemoryMmap,
    guest_mem_size: u64,
) -> Result<(), Box<dyn std::error::Error>> {
    let pml4_addr = PAGE_TABLE_BASE;
    let pdpt_addr = PAGE_TABLE_BASE + 0x1000;
    let pd_base = PAGE_TABLE_BASE + 0x2000;

    // PML4[0] -> PDPT
    guest_mem.write_obj(
        pdpt_addr | PTE_PRESENT | PTE_WRITABLE,
        GuestAddress(pml4_addr),
    )?;

    // Coverage must include both guest memory AND the MMIO region.
    // MMIO is placed above guest memory when guest_mem_size > DEFAULT_MMIO_BASE.
    let mmio_base = mmio_base_for(guest_mem_size);
    let mmio_end = mmio_base + MMIO_SIZE * MAX_CHAIN_DEPTH as u64;
    let coverage = guest_mem_size.max(mmio_end);

    // For >1GB: multiple PD pages, each covering 1GB (512 × 2MB pages).
    // Page table area 0x2000-0x10000 fits PML4 + PDPT + up to 12 PD pages = 12GB.
    let num_gb = coverage.div_ceil(1 << 30);
    let num_pd_pages = num_gb.max(1);
    let max_pd_pages = (GUEST_CODE_BASE - pd_base) / 0x1000;
    if num_pd_pages > max_pd_pages {
        return Err(format!(
            "guest memory {num_gb}GB requires {num_pd_pages} PD pages, max {max_pd_pages} ({max_pd_pages}GB)"
        )
        .into());
    }

    // PDPT[i] -> PD[i] for each GB of memory
    for gb in 0..num_pd_pages {
        let pd_addr = pd_base + gb * 0x1000;
        guest_mem.write_obj(
            pd_addr | PTE_PRESENT | PTE_WRITABLE,
            GuestAddress(pdpt_addr + gb * 8),
        )?;
    }

    // PD entries: identity-map with 2MB pages (full PD pages)
    for gb in 0..num_pd_pages {
        let pd_addr = pd_base + gb * 0x1000;
        for j in 0..512u64 {
            let phys_addr = (gb * 512 + j) * 0x200000;
            let entry = phys_addr | PTE_PRESENT | PTE_WRITABLE | PTE_PAGE_SIZE;
            guest_mem.write_obj(entry, GuestAddress(pd_addr + j * 8))?;
        }
    }

    Ok(())
}

/// Give the vCPU the guest CPUID KVM wants to see before it will accept
/// long-mode control registers.
///
/// A freshly created vCPU has an empty guest CPUID, which advertises no
/// long mode. Linux 6.12.112 started validating EFER against the guest's
/// capabilities in `KVM_SET_SREGS`, so the `EFER.LME | EFER.LMA` that
/// `setup_sregs` writes is refused with EINVAL unless the CPUID is set
/// first. Older kernels asked no such question, which is why every vCPU
/// here ran without a CPUID for as long as it did.
///
/// The supported CPUID is what KVM itself reports, so the guest sees the
/// host's features rather than a hand-built subset; the operations run in
/// here read it only for long mode.
pub(crate) fn setup_cpuid(kvm: &Kvm, vcpu: &VcpuFd) -> Result<(), kvm_ioctls::Error> {
    let cpuid = kvm.get_supported_cpuid(KVM_MAX_CPUID_ENTRIES)?;
    vcpu.set_cpuid2(&cpuid)
}

pub(crate) fn setup_sregs(sregs: &mut kvm_sregs) {
    sregs.cr0 = CR0_PE | CR0_PG;
    sregs.cr3 = PAGE_TABLE_BASE;
    sregs.cr4 = CR4_PAE;
    sregs.efer = EFER_LME | EFER_LMA;

    sregs.gdt.base = GDT_BASE;
    sregs.gdt.limit = 23;

    sregs.cs = make_segment(CODE_SELECTOR, 0, 0xFFFF_FFFF, 11, true);
    let data_seg = make_segment(DATA_SELECTOR, 0, 0xFFFF_FFFF, 3, false);
    sregs.ds = data_seg;
    sregs.es = data_seg;
    sregs.fs = data_seg;
    sregs.gs = data_seg;
    sregs.ss = data_seg;

    sregs.idt.base = 0;
    sregs.idt.limit = 0;
}

fn make_segment(selector: u16, base: u64, limit: u32, seg_type: u8, code: bool) -> kvm_segment {
    kvm_segment {
        base,
        limit,
        selector,
        type_: seg_type,
        present: 1,
        dpl: 0,
        db: 0,
        s: 1,
        l: if code { 1 } else { 0 },
        g: 1,
        avl: 0,
        unusable: 0,
        padding: 0,
    }
}

pub(crate) fn setup_regs(regs: &mut kvm_regs) {
    regs.rip = GUEST_CODE_BASE;
    regs.rsp = STACK_TOP;
    regs.rflags = 0x2;
    regs.rax = 0;
    regs.rbx = 0;
    regs.rcx = 0;
    regs.rdx = 0;
    regs.rsi = 0;
    regs.rdi = 0;
    regs.rbp = 0;
    regs.r8 = 0;
    regs.r9 = 0;
    regs.r10 = 0;
    regs.r11 = 0;
    regs.r12 = 0;
    regs.r13 = 0;
    regs.r14 = 0;
    regs.r15 = 0;
}

pub(crate) fn read_mmio_data(data: &[u8]) -> u32 {
    match data.len() {
        1 => data[0] as u32,
        2 => u16::from_le_bytes([data[0], data[1]]) as u32,
        4 => u32::from_le_bytes([data[0], data[1], data[2], data[3]]),
        _ => 0,
    }
}

pub(crate) fn write_mmio_data(data: &mut [u8], value: u32) {
    match data.len() {
        1 => data[0] = value as u8,
        2 => {
            let bytes = (value as u16).to_le_bytes();
            data[0] = bytes[0];
            data[1] = bytes[1];
        }
        4 => {
            let bytes = value.to_le_bytes();
            data[..4].copy_from_slice(&bytes);
        }
        8 => {
            let bytes = (value as u64).to_le_bytes();
            data[..8].copy_from_slice(&bytes);
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MIB: u64 = 1 << 20;

    /// What `--max-guest-memory` can ask for, around both boundaries the
    /// placement has: the default base, and the 1GB rounding above it.
    const SIZES: [u64; 7] = [
        GUEST_MEM_SIZE,
        256 * MIB,
        257 * MIB,
        512 * MIB,
        1024 * MIB,
        1025 * MIB,
        2048 * MIB,
    ];

    #[test]
    fn devices_sit_above_guest_memory_whatever_its_size() {
        for size in SIZES {
            let guest_mem = create_guest_memory(size).unwrap();
            let device_set = DeviceSet::new(&guest_mem);
            let base = device_set.device_mmio_base(0);
            assert!(base >= size, "{size:#x}: devices at {base:#x} are in RAM");
        }
    }

    #[test]
    fn a_guest_is_told_where_its_devices_are() {
        for size in SIZES {
            let guest_mem = create_guest_memory(size).unwrap();
            let told: u64 = guest_mem.read_obj(GuestAddress(VMM_PARAMS_ADDR)).unwrap();
            let base = DeviceSet::new(&guest_mem).device_mmio_base(0);
            assert_eq!(told, base, "{size:#x}");
        }
    }

    #[test]
    fn page_tables_reach_the_last_device() {
        for size in SIZES {
            let guest_mem = create_guest_memory(size).unwrap();
            setup_page_tables(&guest_mem, size).unwrap();
            let last = DeviceSet::new(&guest_mem).device_mmio_base(MAX_CHAIN_DEPTH - 1);
            let pdpt = PAGE_TABLE_BASE + 0x1000;
            let entry: u64 = guest_mem
                .read_obj(GuestAddress(pdpt + (last >> 30) * 8))
                .unwrap();
            assert_ne!(entry & PTE_PRESENT, 0, "{size:#x}: {last:#x} is unmapped");
        }
    }
}
