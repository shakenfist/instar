//! Attaching a discovered chain to a guest: laying a VMDK descriptor's
//! extent files out as one device, opening each image's files as
//! virtio-block devices, and writing the chain config that tells the guest
//! which device is which.
//!
//! Deciding what a chain may name (`chain.rs`, `chain_discovery.rs`) and
//! printing one (`chain_print.rs`) do not belong here.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use log::debug;
use vm_memory::{Bytes, GuestAddress, GuestMemoryMmap};

use crate::backing::{input_byte_length, BackingStore, PathOrigin};
use crate::chain::{BackingChain, ChainImage, ImageFormat};
use crate::escape::terminal_safe_path;
use crate::guest_vm::{device_vq_base, DeviceSet, CHAIN_CONFIG_ADDR};
use crate::ioevent::IoEvent;
use crate::output_extents::VMDK_SECTOR_SIZE;
use crate::virtio::VirtioBlockDevice;

// The guest's device budget, which every chain-reading op is checked
// against. An alias for the shared crate's constant rather than a copy
// of its value: this number now decides whether an operation fails
// instead of what gets logged, and two guards in `main.rs` reach for
// `shared::MAX_CHAIN_DEVICES` directly, so a second 16 here would be a
// drift that made a pre-check and its backstop disagree about the
// budget. An alias cannot drift, so there is nothing to assert about
// it.
pub(crate) const MAX_CHAIN_DEVICES: usize = shared::MAX_CHAIN_DEVICES;

/// Byte address in guest memory of the chain config's device array.
pub(crate) const fn chain_devices_base() -> u64 {
    CHAIN_CONFIG_ADDR + 16
}

/// Byte address of the chain config's segment array. Derived from the
/// device array's byte length for the same reason as the device stride
/// in [`write_chain_device_entries`]: a field added to a device entry
/// moves everything after it, and a literal would stay behind.
const fn chain_segments_base() -> u64 {
    chain_devices_base()
        + (MAX_CHAIN_DEVICES * core::mem::size_of::<shared::ChainDeviceInfo>()) as u64
}

/// Byte address of the chain config's `extent_count`.
const fn chain_extent_count_addr() -> u64 {
    chain_segments_base()
        + (shared::MAX_CHAIN_SEGMENTS * core::mem::size_of::<shared::ChainSegment>()) as u64
}

/// Byte address of the chain config's extent table. `ChainExtent` is
/// 8-aligned, so four bytes of padding follow the `u32` count.
const fn chain_extents_base() -> u64 {
    chain_extent_count_addr() + 8
}

/// One extent of a VMDK descriptor, placed in the single device the
/// descriptor and all of its extents are attached as.
#[derive(Debug)]
struct DescriptorExtent {
    /// Absolute, allowlist-validated path to the extent file.
    path: PathBuf,
    /// Byte offset within the device at which this extent's file begins.
    device_offset: u64,
    /// Length of the extent's own file on disk.
    file_length: u64,
    /// Bytes of the device given to this extent: its file's length
    /// padded up to a 512-byte boundary.
    device_len: u64,
    /// Bytes of the virtual disk the descriptor declares for it.
    virtual_span: u64,
    /// `shared::ChainExtent::KIND_FLAT` or `KIND_SPARSE`.
    kind: u32,
}

/// Lay a VMDK descriptor's extent files out as the one device the
/// descriptor is attached as.
///
/// The files go end to end in descriptor order. What each one
/// contributes is its own length, never the span the descriptor
/// declares for it: a sparse extent whose grains are all allocated is
/// longer than its span and a span would cut it short, while one that
/// is mostly holes is far shorter and a span would leave the next
/// extent's base inside a gap the guest would read as that extent's
/// header.
///
/// Each contribution is padded up to a 512-byte boundary. Sparse VMDK
/// counts sectors of 512 bytes from the start of its own file, and the
/// guest refuses a sparse extent whose base is not a multiple of 512
/// because only then does its header, and every entry of its tables,
/// sit whole inside one device sector. qemu writes extent files in
/// whole sectors, so for every image either reader has seen the padding
/// is nothing; where a file does end mid-sector, the padding reads as
/// zeros and nothing addresses it, because a flat read stops at the
/// extent's `file_length` and a sparse one is held inside its own file.
/// The extent lengths are the ones chain discovery measured, so two
/// calls for one image agree however the files change underneath. The
/// only thing a changed file can cost is content: a member shorter than
/// its declared length reads as zeros past its end, which is what the
/// extent's own span says is there.
fn layout_descriptor_extents(
    image: &ChainImage,
) -> Result<Vec<DescriptorExtent>, Box<dyn std::error::Error>> {
    // The guest's table is a fixed array in a page of its own, so an
    // image with more extents than it holds is refused rather than
    // read as its first MAX_CHAIN_EXTENTS. qemu has no such limit;
    // lifting this one means moving the config region.
    let count = image.external_data_files.len();
    if count > shared::MAX_CHAIN_EXTENTS {
        return Err(format!(
            "VMDK descriptor '{}' declares {count} extents, more than the {} the \
             guest's extent table holds; refusing to read part of the image",
            terminal_safe_path(&image.path),
            shared::MAX_CHAIN_EXTENTS
        )
        .into());
    }

    let mut laid_out = Vec::with_capacity(count);
    let mut device_offset = 0u64;
    for extent in &image.external_data_files {
        // Every table entry has to state a kind, and the guest refuses
        // one left at zero rather than guessing from the bytes. The
        // descriptor's extent line is where the kind comes from, so an
        // extent that reached here without one is a host bug: it is
        // refused with the file named instead of at guest init, where
        // nothing would say which file was at fault.
        let kind = match extent.vmdk_extent_kind {
            Some(crate::chain::VmdkExtentKind::Flat) => shared::ChainExtent::KIND_FLAT,
            Some(crate::chain::VmdkExtentKind::Sparse) => shared::ChainExtent::KIND_SPARSE,
            None => {
                return Err(format!(
                    "internal error: VMDK descriptor '{}' extent '{}' reached device \
                     attachment without the kind its descriptor line declared",
                    terminal_safe_path(&image.path),
                    terminal_safe_path(&extent.path)
                )
                .into());
            }
        };

        // The length comes from the single measurement chain discovery
        // took, not from a fresh one: this function runs twice for one
        // image -- once to tell the guest where each extent begins in
        // the device, once to open the files as that device -- and two
        // measurements of a file that changed in between would put the
        // same extent at two different offsets. See
        // `ExternalDataFile::file_length`.
        let file_length = extent.file_length.clone().map_err(|e| {
            format!(
                "VMDK descriptor '{}' extent '{}': {e}",
                terminal_safe_path(&image.path),
                terminal_safe_path(&extent.path)
            )
        })?;

        let too_long = || -> Box<dyn std::error::Error> {
            format!(
                "VMDK descriptor '{}' extents do not fit one device's address space",
                terminal_safe_path(&image.path)
            )
            .into()
        };
        let device_len = file_length
            .checked_next_multiple_of(VMDK_SECTOR_SIZE)
            .ok_or_else(too_long)?;

        // A sparse extent has to hold the metadata its own header
        // declares, and one that cannot is refused here, as it is when
        // qemu-img opens the image, rather than left for the guest's
        // walk to find a table running off its end. The test is on the
        // length in whole sectors, which is the one qemu measured to
        // refuse 327,168 bytes of a 327,680-byte header and open
        // 327,169. A longer file is fine: the grains need not fill it.
        if kind == shared::ChainExtent::KIND_SPARSE {
            match &extent.sparse_header {
                Some(Ok(header)) => {
                    if device_len < header.overhead_bytes {
                        return Err(format!(
                            "VMDK descriptor '{}' extent '{}' is truncated: its header \
                             declares {} bytes of metadata and the file is {file_length} \
                             bytes",
                            terminal_safe_path(&image.path),
                            terminal_safe_path(&extent.path),
                            header.overhead_bytes
                        )
                        .into());
                    }
                }
                Some(Err(reason)) => {
                    return Err(format!(
                        "VMDK descriptor '{}' extent '{}' {reason}",
                        terminal_safe_path(&image.path),
                        terminal_safe_path(&extent.path)
                    )
                    .into());
                }
                None => {
                    return Err(format!(
                        "internal error: VMDK descriptor '{}' sparse extent '{}' reached \
                         device attachment without the header read when it was discovered",
                        terminal_safe_path(&image.path),
                        terminal_safe_path(&extent.path)
                    )
                    .into());
                }
            }
        }
        let next_offset = device_offset.checked_add(device_len).ok_or_else(too_long)?;

        laid_out.push(DescriptorExtent {
            path: extent.path.clone(),
            device_offset,
            file_length,
            device_len,
            virtual_span: extent.extent_size,
            kind,
        });
        device_offset = next_offset;
    }

    Ok(laid_out)
}

/// The capacity of the device a descriptor's extents make up: every
/// file's contribution, padding included.
///
/// This and not the sum of the spans is what the device holds, and the
/// guest bounds a flat read against it rather than against the extent's
/// own length.
fn descriptor_device_capacity(extents: &[DescriptorExtent]) -> u64 {
    extents
        .last()
        .map_or(0, |last| last.device_offset + last.device_len)
}

/// Open the backing store for one chain image's device, and the
/// capacity to expose for it.
///
/// A VMDK descriptor's device is its extent files concatenated, so the
/// guest can reach each of them at the offset the extent table gives
/// it. Every other image's device is the image's own file. The
/// descriptor's own bytes are not in the device at all: they are the
/// descriptor's text, and the disk's content is the extents.
///
/// A `Walked` path is opened once, and its length comes from that
/// descriptor rather than from a second open of the name: the geometry
/// handed to the guest has to describe the file the guest will read.
/// Extent files are always image-named, whatever their owner's origin, so
/// a descriptor's members take the proved open either way.
fn open_chain_image_backing(
    image: &ChainImage,
    origin: PathOrigin,
) -> Result<(BackingStore, u64), Box<dyn std::error::Error>> {
    if image.is_vmdk_descriptor() {
        let extents = layout_descriptor_extents(image)?;
        let members: Vec<(PathBuf, u64)> = extents
            .iter()
            .map(|extent| (extent.path.clone(), extent.device_len))
            .collect();
        let capacity = descriptor_device_capacity(&extents);
        return Ok((BackingStore::open_concatenated(&members, true)?, capacity));
    }
    if origin == PathOrigin::Walked {
        return Ok(BackingStore::open_proved(&image.path)?);
    }
    let backing = BackingStore::open(&image.path, true, None, false)?;
    let capacity = input_byte_length(&image.path)?;
    Ok((backing, capacity))
}

/// The guest address of one field of the device entry based at `$base`.
///
/// The offsets come from `shared::ChainDeviceInfo` rather than from literals
/// at the write sites, so a field added to it moves every write with it. A
/// literal would keep writing at the old layout while the guest read at the
/// new one, and the entry stride -- which is taken from the type already --
/// would be the only half that moved.
///
/// It fixes the offset and not the width: `write_obj` is generic, so the
/// value's type must match the field's.
macro_rules! device_field {
    ($base:expr, $field:ident) => {
        GuestAddress($base + core::mem::offset_of!(shared::ChainDeviceInfo, $field) as u64)
    };
}

/// Write device info entries for a single backing chain to guest memory.
///
/// Writes one `ChainDeviceInfo` entry per device, the first at
/// `devices_base + start_idx * size_of::<ChainDeviceInfo>()`.
/// If the chain has an external data file, it is inserted as device `start_idx + 1`
/// (between the top image and the rest of the backing chain).
///
/// Every data device written -- a qcow2's external data file -- carries
/// `ChainDeviceInfo::FLAG_DATA_DEVICE`, and nothing else does. The slot
/// after an owner is otherwise indistinguishable from a raw backing
/// file, and the guest's chain reader read it as one (issue #792). The
/// guest checks the marks against `ChainConfig::data_devices_are_owned`
/// before it reads.
///
/// A VMDK descriptor takes no data devices. It is written as one
/// device, whose bytes are its extent files laid end to end, and this
/// is also where the extent table entries naming those files are
/// written. `extent_cursor` is how far the table has been filled: an
/// operation reading two images calls this twice, and the guest
/// requires the devices' slices to tile the table from its first entry
/// in device order (`ChainConfig::extents_are_sound`), so the second
/// call must carry on where the first stopped rather than start again
/// at zero.
///
/// Returns the number of device entries written.
pub(crate) fn write_chain_device_entries(
    guest_mem: &GuestMemoryMmap,
    chain: &BackingChain,
    devices_base: u64,
    start_idx: usize,
    extent_cursor: &mut usize,
) -> Result<usize, Box<dyn std::error::Error>> {
    // Refused here rather than truncated, and here rather than in the
    // callers, because this is the one function every caller reaches
    // the guest's device array through: write_chain_config for a
    // single chain, run_compare and run_rebase_guest for two of them
    // at successive start_idx. The refusal used to live in
    // write_chain_config alone, so the two-chain paths kept the silent
    // `break` this replaces -- and a prefix of the chain the user
    // asked about is a wrong answer reported as a success.
    //
    // A backstop: no command reaches it today, because each counts the
    // devices of the chain it is about to write and refuses an
    // over-budget one itself, with a message naming the operation.
    // What it closes is a caller whose own count drifts from the chain
    // it passes, which the budget makes easy to get wrong -- it is in
    // devices and not images, so `security.max_chain_depth` (16 by
    // default, and configurable upwards) counts images while
    // total_devices() adds a slot for each qcow2 external data file. A
    // guard taking its number from the depth limit would undershoot by
    // one per data file. A VMDK descriptor's extents add no slot: they
    // share the descriptor's own device and are described by the extent
    // table, so an extent costs a table entry, which is bounded
    // separately below.
    let needed = chain.total_devices();
    if start_idx + needed > MAX_CHAIN_DEVICES {
        return Err(format!(
            "chain needs {needed} device slots from slot {start_idx}, which exceeds \
             the maximum of {MAX_CHAIN_DEVICES} devices; refusing to pass a truncated \
             chain to the guest"
        )
        .into());
    }

    // The bound is still enforced slot by slot below. The check above
    // is on total_devices(), which is exactly what this loop writes --
    // one slot per image, one per external data file -- so the two can
    // only disagree if one of them is wrong, and then the loop would
    // write past the device array into whatever follows it in guest
    // memory. It refuses rather than breaking, because breaking is
    // what handed the guest a prefix of the chain in the first place.
    fn overflowed(idx: usize) -> Box<dyn std::error::Error> {
        format!(
            "internal error: the chain config needs more than the \
             {MAX_CHAIN_DEVICES} device slots the guest can hold (at slot \
             {idx}); refusing to truncate it"
        )
        .into()
    }

    // The entry stride comes from the shared type rather than from a
    // literal of its own. A field added to ChainDeviceInfo moves every
    // entry after the first, and a literal here would go on writing at
    // the old stride while the guest read at the new one -- which is a
    // whole config misread, not a missing field.
    const ENTRY_SIZE: u64 = core::mem::size_of::<shared::ChainDeviceInfo>() as u64;

    // Same reasoning for the extent table's stride.
    const EXTENT_SIZE: u64 = core::mem::size_of::<shared::ChainExtent>() as u64;

    let mut idx = start_idx;

    for image in chain.images().iter() {
        if idx >= MAX_CHAIN_DEVICES {
            return Err(overflowed(idx));
        }

        // A VMDK descriptor and all of its extents are one device,
        // whose bytes are the extent files laid end to end. Where the
        // files sit in it is worked out here and again by
        // `open_chain_image_backing`, which opens them as that device.
        // Both read the extent lengths chain discovery recorded rather
        // than measuring the files again, so the two cannot put an
        // extent at different offsets -- that divergence is a read of
        // one extent's offset inside another's bytes, reported as a
        // success.
        let descriptor_extents = if image.is_vmdk_descriptor() {
            layout_descriptor_extents(image)?
        } else {
            Vec::new()
        };

        // Per-descriptor the bound is checked in the layout above. This
        // is the table as a whole, which several descriptors share: a
        // flat image with a flat parent is two of them, and `compare`
        // packs two chains into one table.
        let table_end = *extent_cursor + descriptor_extents.len();
        if table_end > shared::MAX_CHAIN_EXTENTS {
            return Err(format!(
                "the chain's images declare more extents than the {} the guest's \
                 extent table holds ({} laid out before '{}' and {} more for it); \
                 refusing to pass a truncated image to the guest",
                shared::MAX_CHAIN_EXTENTS,
                *extent_cursor,
                terminal_safe_path(&image.path),
                descriptor_extents.len()
            )
            .into());
        }

        let dev_offset = devices_base + (idx as u64 * ENTRY_SIZE);
        // `read_format`, not `format`: the guest is being told how to
        // read these bytes, not what to call them. The two differ only
        // for a member the secure-mode info gate named `unknown`, which
        // the guest's chain reader already reads through its raw arm --
        // so this is what the operations that allowlist their readable
        // formats needed to see all along.
        guest_mem.write_obj(
            image.format.read_format().to_shared_format_u32(),
            device_field!(dev_offset, format),
        )?;
        // The flags are the info operation's, which runs on the image's
        // own bytes. The data device mark is the host's statement about
        // a slot's role, so it is cleared here rather than trusted: an
        // image must not be able to make the guest step over itself.
        guest_mem.write_obj(
            image.flags & !shared::ChainDeviceInfo::FLAG_DATA_DEVICE,
            device_field!(dev_offset, flags),
        )?;
        guest_mem.write_obj(image.virtual_size, device_field!(dev_offset, virtual_size))?;
        guest_mem.write_obj(image.actual_size, device_field!(dev_offset, actual_size))?;
        guest_mem.write_obj(image.cluster_size, device_field!(dev_offset, cluster_size))?;

        // If this image has an external data device, point to it. A
        // descriptor has none, because its extents are not devices, so
        // this stays zero for one and the guest reads its content
        // through the extent table alone.
        let data_dev_idx: u32 = if image.data_device_count() > 0 {
            (idx + 1) as u32
        } else {
            0 // data is in self
        };
        guest_mem.write_obj(data_dev_idx, device_field!(dev_offset, data_device_idx))?;

        // The device's slice of the extent table. Zero and zero for
        // every device that is a single file, which is the value the
        // guest reads as "this device has no extent table entries".
        let first_extent: u32 = if descriptor_extents.is_empty() {
            0
        } else {
            *extent_cursor as u32
        };
        guest_mem.write_obj(first_extent, device_field!(dev_offset, first_extent))?;
        guest_mem.write_obj(
            descriptor_extents.len() as u32,
            device_field!(dev_offset, extent_count),
        )?;

        for extent in &descriptor_extents {
            let entry = chain_extents_base() + (*extent_cursor as u64 * EXTENT_SIZE);
            guest_mem.write_obj(extent.device_offset, GuestAddress(entry))?;
            guest_mem.write_obj(extent.file_length, GuestAddress(entry + 8))?;
            guest_mem.write_obj(extent.virtual_span, GuestAddress(entry + 16))?;
            guest_mem.write_obj(extent.kind, GuestAddress(entry + 24))?;
            guest_mem.write_obj(0u32, GuestAddress(entry + 28))?;
            *extent_cursor += 1;
        }

        idx += 1;

        // Insert external data file device entries after this image.
        // A descriptor's extents are not among them: they share the
        // descriptor's device and were written to the extent table
        // above, so neither this loop nor the slot bound above ever
        // sees one.
        for data_file in image.data_devices() {
            if idx >= MAX_CHAIN_DEVICES {
                return Err(overflowed(idx));
            }
            // The length chain discovery measured, like every other
            // figure in this table and like the extent lengths above,
            // rather than a second measurement of the same file.
            let data_size = data_file.file_length.clone().unwrap_or(0);
            let dev_offset = devices_base + (idx as u64 * ENTRY_SIZE);
            guest_mem.write_obj(
                ImageFormat::Raw.to_shared_format_u32(),
                device_field!(dev_offset, format),
            )?;
            guest_mem.write_obj(
                shared::ChainDeviceInfo::FLAG_DATA_DEVICE,
                device_field!(dev_offset, flags),
            )?;
            guest_mem.write_obj(
                data_file.extent_size,
                device_field!(dev_offset, virtual_size),
            )?;
            guest_mem.write_obj(data_size, device_field!(dev_offset, actual_size))?;
            guest_mem.write_obj(0u32, device_field!(dev_offset, cluster_size))?;
            guest_mem.write_obj(0u32, device_field!(dev_offset, data_device_idx))?;
            // A data device is a single file and owns no extents.
            guest_mem.write_obj(0u32, device_field!(dev_offset, first_extent))?;
            guest_mem.write_obj(0u32, device_field!(dev_offset, extent_count))?;
            idx += 1;
        }
    }

    Ok(idx - start_idx)
}

/// Open virtio-block devices for a backing chain, including data file if present.
///
/// After the top image (first in chain), if the chain has an external data file,
/// it is opened as a separate read-only device. Remaining backing chain images follow.
///
/// Returns the number of devices opened.
pub(crate) fn open_chain_devices(
    chain: &BackingChain,
    sector_size: u64,
    device_set: &mut DeviceSet,
    io_events: &mut Vec<IoEvent>,
    start_idx: usize,
    label: &str,
) -> Result<usize, Box<dyn std::error::Error>> {
    let mut idx = start_idx;

    // The chain says where its top came from; `rebase` attaches one whose
    // top is a walked reference, so reading `Argument` off index 0 opened
    // that reference by name.
    for (position, image) in chain.images().iter().enumerate() {
        let (backing, file_size) = open_chain_image_backing(image, chain.origin_of(position))?;
        let mmio = device_set.device_mmio_base(idx);
        let vq = device_vq_base(idx);
        let device = VirtioBlockDevice::new(
            backing,
            file_size,
            sector_size,
            true, // read-only
            mmio,
            vq,
        );
        // The path goes last: it is image-derived text, and a line that
        // ends with it is what lets a reader -- and
        // `test_verbose_stderr_escapes_chain_device_paths` -- see the
        // whole escaped name without anything of ours after it.
        debug!(
            "Created {} device [{}] at MMIO 0x{:x} ({} extent(s), {} bytes): {}",
            label,
            idx,
            mmio,
            image.external_data_files.len(),
            file_size,
            terminal_safe_path(&image.path)
        );
        let device = Arc::new(Mutex::new(device));
        device_set.add_device(Arc::clone(&device), true);
        io_events.push(IoEvent::new(mmio)?);
        idx += 1;

        // Insert external data file devices after this image. A VMDK
        // descriptor's extents are inside the device opened above and
        // are never attached as devices of their own, which is what
        // keeps a 26-extent image's slot count at one.
        for data_file in image.data_devices() {
            // An external data file's path is image-derived at every
            // position in the chain, the top image's included, so it is
            // opened as proved and measured from that descriptor.
            let (data_backing, data_size) = BackingStore::open_proved(&data_file.path)?;
            let mmio = device_set.device_mmio_base(idx);
            let vq = device_vq_base(idx);
            let device = VirtioBlockDevice::new(
                data_backing,
                data_size,
                sector_size,
                true, // read-only
                mmio,
                vq,
            );
            debug!(
                "Created {} data file device [{}] at MMIO 0x{:x}: {}",
                label,
                idx,
                mmio,
                terminal_safe_path(&data_file.path)
            );
            let device = Arc::new(Mutex::new(device));
            device_set.add_device(Arc::clone(&device), true);
            io_events.push(IoEvent::new(mmio)?);
            idx += 1;
        }
    }

    Ok(idx - start_idx)
}

/// Variant of [`open_chain_devices`] that opens specific slots
/// with read-write access instead of read-only.
///
/// `rw_slots` lists the device-slot indices (relative to
/// `start_idx`, i.e. 0 = first opened image, 1 = second, ...)
/// that should be attached via [`BackingStore::open_rw_existing`].
/// Every other slot is opened read-only just as
/// [`open_chain_devices`] does. The virtio device is also
/// constructed with `read_only=false` for RW slots so that the
/// guest's `write_input_sector` reaches the file rather than
/// being rejected by the device's read-only feature flag.
///
/// Designed for commit, where the overlay attached as input
/// slot 0 needs RW so the overlay-clear pass can zero its L2 /
/// refcount entries. Rebase does not use this variant — the
/// overlay being rebased is the output device, not an input.
/// Bench also uses it for `-w`, attaching the top image RW at
/// slot 0.
///
/// The `rw_slots` indices count chain images and external data
/// files in the same order they would be attached by
/// `open_chain_devices`, starting from `0`. Indices outside the
/// number of devices actually opened are ignored, matching the
/// "tolerate extra entries" convention used by the chain
/// helpers elsewhere in this file.
///
/// A writable slot is opened by name, so it may only be one the operator
/// typed: slot 0, the top image. A walked image or an external data file
/// is image-derived and would need [`crate::backing::open_writable`]; a `rw_slots`
/// entry asking for either is an error in every build.
#[allow(clippy::too_many_arguments)]
pub(crate) fn open_chain_devices_rw(
    chain: &BackingChain,
    sector_size: u64,
    device_set: &mut DeviceSet,
    io_events: &mut Vec<IoEvent>,
    start_idx: usize,
    label: &str,
    rw_slots: &[usize],
    rw_capacity_hint: Option<u64>,
) -> Result<usize, Box<dyn std::error::Error>> {
    let mut idx = start_idx;
    let mut slot_in_chain: usize = 0;

    // `slot_in_chain` counts devices, data devices included, so the chain
    // position an origin depends on is the enumeration and not that counter.
    for (position, image) in chain.images().iter().enumerate() {
        let origin = chain.origin_of(position);
        let is_rw = rw_slots.contains(&slot_in_chain);
        // A descriptor's device spans its extent files, and a write
        // across them cannot be routed without saying which file it
        // belongs in -- that is the write path, which nothing here
        // reads an image for. Refused with the image named rather than
        // left to fail inside the backing store.
        if is_rw && image.is_vmdk_descriptor() {
            return Err(format!(
                "{label}: '{}' is a VMDK descriptor and cannot be attached for \
                 writing; its content is in its extent files",
                terminal_safe_path(&image.path)
            )
            .into());
        }
        // An RW slot may need to grow past its current EOF (bench's
        // qcow2 `-w` appends fresh data / L2 / refcount clusters). When
        // a capacity hint is supplied, expose it to BOTH the backing
        // store (so `write_at` accepts the appended offsets) and the
        // virtio device capacity (so `get_input_capacity` — which the
        // guest's `cluster_lookup` bounds-checks against — covers them).
        // The file still grows sparsely on demand; the hint is only an
        // upper bound. RO slots and hint-less RW slots keep the file's
        // current size as the capacity.
        let (backing, on_disk_size) = if is_rw {
            // `open_rw_existing` opens by name, so a walked path may not
            // reach it: the chain that carries one is a parents-only
            // sub-chain, every entry of which is a reference an image named.
            // Refused rather than asserted, because a debug assertion holds
            // in no release build and the open it guards is the unproved
            // second resolution issue #660 is about.
            if origin != PathOrigin::Argument {
                return Err(format!(
                    "{label}: '{}' was read out of an image and cannot be attached for \
                     writing; only a path the operator named may be",
                    terminal_safe_path(&image.path)
                )
                .into());
            }
            (
                BackingStore::open_rw_existing(&image.path, rw_capacity_hint)?,
                std::fs::metadata(&image.path)?.len(),
            )
        } else {
            open_chain_image_backing(image, origin)?
        };
        let file_size = if is_rw {
            rw_capacity_hint.unwrap_or(on_disk_size).max(on_disk_size)
        } else {
            on_disk_size
        };
        let mmio = device_set.device_mmio_base(idx);
        let vq = device_vq_base(idx);
        let device = VirtioBlockDevice::new(backing, file_size, sector_size, !is_rw, mmio, vq);
        debug!(
            "Created {} device [{}] at MMIO 0x{:x} ({}): {}",
            label,
            idx,
            mmio,
            if is_rw { "rw" } else { "ro" },
            terminal_safe_path(&image.path)
        );
        let device = Arc::new(Mutex::new(device));
        device_set.add_device(Arc::clone(&device), true);
        io_events.push(IoEvent::new(mmio)?);
        idx += 1;
        slot_in_chain += 1;

        // A descriptor's extents are in the device opened above, not
        // devices of their own, so `slot_in_chain` does not advance for
        // them and an `rw_slots` index still counts devices.
        for data_file in image.data_devices() {
            let is_rw = rw_slots.contains(&slot_in_chain);
            if is_rw {
                return Err(format!(
                    "an external data file ('{}') is named by an image; opening one read-write is \
                     deliberately unimplemented",
                    terminal_safe_path(&data_file.path)
                )
                .into());
            }
            let (data_backing, data_size) = BackingStore::open_proved(&data_file.path)?;
            let mmio = device_set.device_mmio_base(idx);
            let vq = device_vq_base(idx);
            let device =
                VirtioBlockDevice::new(data_backing, data_size, sector_size, !is_rw, mmio, vq);
            debug!(
                "Created {} data file device [{}] at MMIO 0x{:x} ({}): {}",
                label,
                idx,
                mmio,
                if is_rw { "rw" } else { "ro" },
                terminal_safe_path(&data_file.path)
            );
            let device = Arc::new(Mutex::new(device));
            device_set.add_device(Arc::clone(&device), true);
            io_events.push(IoEvent::new(mmio)?);
            idx += 1;
            slot_in_chain += 1;
        }
    }

    Ok(idx - start_idx)
}

/// Write the `ChainConfig` header and segmentation to guest memory at
/// CHAIN_CONFIG_ADDR.
///
/// The device entries themselves are written separately, by one or more
/// `write_chain_device_entries` calls, because an operation reading two
/// images packs two chains into the one array. `segments` describes
/// what those calls laid out: one `(first, count)` pair per independent
/// chain, in device order, which is exactly what the guest hands its
/// chain reader. They must tile `[0, device_count)` exactly, and that
/// is checked here as well as in the guest — the host has a real error
/// channel, so a segmentation bug should surface as a message rather
/// than as a guest that declines to start.
///
/// `extent_count` is how far those calls filled the extent table, which
/// is how much of it the guest reads. The entries themselves are
/// written beside the device entries that own them, because a device's
/// slice of the table and the device's own entry describe one
/// attachment.
pub(crate) fn write_chain_config_header(
    guest_mem: &GuestMemoryMmap,
    device_count: usize,
    segments: &[shared::ChainSegment],
    extent_count: usize,
) -> Result<(), Box<dyn std::error::Error>> {
    // Layout matches shared::ChainConfig exactly:
    // - magic: u32 (offset 0)
    // - device_count: u32 (offset 4)
    // - version: u32 (offset 8)
    // - segment_count: u32 (offset 12)
    // - devices: [ChainDeviceInfo; 16] (offset 16)
    // - segments: [ChainSegment; 16] (offset 656)
    // - extent_count: u32 (offset 784)
    // - extents: [ChainExtent; 64] (offset 792, 8-aligned, so four bytes
    //   of padding follow extent_count)
    // - _reserved: [u8; 64] (offset 2840)
    //
    // ChainDeviceInfo layout (40 bytes each):
    // - format: u32 (offset 0)
    // - flags: u32 (offset 4)
    // - virtual_size: u64 (offset 8)
    // - actual_size: u64 (offset 16)
    // - cluster_size: u32 (offset 24)
    // - data_device_idx: u32 (offset 28)
    // - first_extent: u32 (offset 32)
    // - extent_count: u32 (offset 36)
    //
    // ChainSegment layout (8 bytes each):
    // - first: u32 (offset 0)
    // - count: u32 (offset 4)
    //
    // ChainExtent layout (32 bytes each):
    // - device_offset: u64 (offset 0)
    // - file_length: u64 (offset 8)
    // - virtual_span: u64 (offset 16)
    // - kind: u32 (offset 24)
    // - _reserved: u32 (offset 28)
    if segments.len() > shared::MAX_CHAIN_SEGMENTS {
        return Err(format!(
            "chain config describes {} chains, more than the {} the config holds",
            segments.len(),
            shared::MAX_CHAIN_SEGMENTS
        )
        .into());
    }
    if !shared::ChainSegment::covers(segments, device_count) {
        return Err(format!(
            "chain config segmentation {:?} does not cover its {device_count} devices exactly",
            segments
                .iter()
                .map(|s| (s.first, s.count))
                .collect::<Vec<_>>()
        )
        .into());
    }
    if extent_count > shared::MAX_CHAIN_EXTENTS {
        return Err(format!(
            "chain config describes {extent_count} extents, more than the {} the \
             config holds",
            shared::MAX_CHAIN_EXTENTS
        )
        .into());
    }

    // The magic and the version come from the shared crate the guest
    // is built against, not from copies kept here: two definitions let
    // a change reach one side only, which is the skew both exist to
    // refuse.
    guest_mem.write_obj(shared::ChainConfig::MAGIC, GuestAddress(CHAIN_CONFIG_ADDR))?;
    guest_mem.write_obj(device_count as u32, GuestAddress(CHAIN_CONFIG_ADDR + 4))?;
    guest_mem.write_obj(
        shared::ChainConfig::VERSION,
        GuestAddress(CHAIN_CONFIG_ADDR + 8),
    )?;
    guest_mem.write_obj(segments.len() as u32, GuestAddress(CHAIN_CONFIG_ADDR + 12))?;

    // Derived for the same reason as the device stride in
    // write_chain_device_entries: the byte length of the device array is
    // what puts the segments where the guest looks for them, and a
    // literal would stay behind when a device entry grows.
    let segments_base = chain_segments_base();
    for (i, seg) in segments.iter().enumerate() {
        let seg_offset = segments_base + (i as u64 * 8);
        guest_mem.write_obj(seg.first, GuestAddress(seg_offset))?;
        guest_mem.write_obj(seg.count, GuestAddress(seg_offset + 4))?;
    }

    guest_mem.write_obj(extent_count as u32, GuestAddress(chain_extent_count_addr()))?;

    Ok(())
}

/// Write a ChainConfig structure to guest memory at CHAIN_CONFIG_ADDR
/// for an operation whose devices form a single backing chain.
///
/// This populates the chain config with metadata about all devices in the
/// backing chain, allowing guest operations to understand the chain structure
/// without parsing image headers. If the chain has an external data file,
/// it is inserted as device 1 between the top image and the backing chain.
///
/// An operation that attaches two unrelated images (`compare`, or
/// `rebase` with a new backing chain) must not use this: the guest
/// would be told that the second image is behind the first. Those
/// callers write their device entries themselves and declare one
/// segment per chain.
///
/// # Arguments
///
/// * `guest_mem` - Guest memory to write to
/// * `chain` - The backing chain to convert and write
///
/// # Returns
///
/// Ok(()) on success, error on memory write failure
pub(crate) fn write_chain_config(
    guest_mem: &GuestMemoryMmap,
    chain: &BackingChain,
) -> Result<(), Box<dyn std::error::Error>> {
    // An over-budget chain is refused by write_chain_device_entries
    // below rather than written as its first MAX_CHAIN_DEVICES slots,
    // and the refusal is there and not here so that it also covers
    // run_compare and run_rebase_guest, which write entries for two
    // chains without going through this function.
    //
    // No command reaches it: all four callers of this function refuse
    // an over-budget chain at the command level first, and each counts
    // the devices of the very chain it then writes here -- run_check
    // and run_bench from `chain.total_devices()`, execute_convert from
    // that plus its output slot, and run_commit from the overlay plus
    // the backing's parents, which is the same arithmetic as the
    // `combined_chain` it hands over, because that overlay's
    // ChainImage is built with no external data files.
    //
    // Write device entries (handles data file insertion) before the
    // header, so `device_count` and the segment are the count of slots
    // actually written rather than a separately derived figure: the
    // entry writer inserts a slot per external data file, so a count
    // taken from the images alone would name slots the guest was never
    // given.
    let devices_base = chain_devices_base();
    let mut extent_count = 0usize;
    let device_count =
        write_chain_device_entries(guest_mem, chain, devices_base, 0, &mut extent_count)?;

    // One chain, every device in it: device 0 is the top image and
    // each following slot is behind the one before it.
    let segments = [shared::ChainSegment {
        first: 0,
        count: device_count as u32,
    }];
    write_chain_config_header(guest_mem, device_count, &segments, extent_count)?;

    debug!(
        "Wrote chain config at 0x{CHAIN_CONFIG_ADDR:x} ({device_count} devices, \
         1 chain, {extent_count} extents)"
    );

    Ok(())
}

/// Write the device entry for one image with no chain behind it, in slot
/// `idx`.
///
/// One slot, nothing behind it, and no extent-table entries. Its own function
/// because an operation that attaches two inputs puts one of these in a slot
/// that is not slot 0, so the slot cannot be the writer's own assumption.
///
/// The field offsets and the entry stride both come from the shared type, for
/// the reason [`write_chain_device_entries`] takes them from there: a field
/// added to `ChainDeviceInfo` moves the entries after the first and the
/// fields within each, and a literal here would write at the old layout
/// while the guest read at the new one. See `device_field!`.
pub(crate) fn write_standalone_device_entry(
    guest_mem: &GuestMemoryMmap,
    devices_base: u64,
    idx: usize,
    format: ImageFormat,
    virtual_size: u64,
    actual_size: u64,
    cluster_size: u32,
) -> Result<(), Box<dyn std::error::Error>> {
    const ENTRY_SIZE: u64 = core::mem::size_of::<shared::ChainDeviceInfo>() as u64;

    let dev_offset = devices_base + (idx as u64 * ENTRY_SIZE);
    // `read_format`, not `format`: the guest is being told how to read
    // these bytes, not what to call them.
    guest_mem.write_obj(
        format.read_format().to_shared_format_u32(),
        device_field!(dev_offset, format),
    )?;
    // No flags: the info parse's flags describe features the chain reader
    // does not consult for a single device, and the data-device mark is the
    // host's statement about a slot's role, which this slot does not have.
    guest_mem.write_obj(0u32, device_field!(dev_offset, flags))?;
    guest_mem.write_obj(virtual_size, device_field!(dev_offset, virtual_size))?;
    guest_mem.write_obj(actual_size, device_field!(dev_offset, actual_size))?;
    guest_mem.write_obj(cluster_size, device_field!(dev_offset, cluster_size))?;
    // Its data is in itself, it owns no extent-table entries.
    guest_mem.write_obj(0u32, device_field!(dev_offset, data_device_idx))?;
    guest_mem.write_obj(0u32, device_field!(dev_offset, first_extent))?;
    guest_mem.write_obj(0u32, device_field!(dev_offset, extent_count))?;

    Ok(())
}

/// Write a ChainConfig describing one standalone image in slot 0.
///
/// For a source that is not a file on this machine, and so has no
/// [`ChainImage`] to describe it: a `ChainImage` is a path plus what the
/// info parse said about it, and an input that has no path cannot have one
/// without inventing a path that names nothing.
///
/// There is one device and nothing behind it. An image whose header names a
/// backing file is not one of these -- the caller refuses that before it
/// gets here -- because declaring a backing chain of one for a differencing
/// image would have the guest read the child's unwritten clusters as the
/// child's own bytes, and report the result as a success.
///
/// The slot itself is written by [`write_standalone_device_entry`], which an
/// operation attaching two inputs reaches for its own slots.
pub(crate) fn write_single_image_chain_config(
    guest_mem: &GuestMemoryMmap,
    format: ImageFormat,
    virtual_size: u64,
    actual_size: u64,
    cluster_size: u32,
) -> Result<(), Box<dyn std::error::Error>> {
    write_standalone_device_entry(
        guest_mem,
        chain_devices_base(),
        0,
        format,
        virtual_size,
        actual_size,
        cluster_size,
    )?;

    let segments = [shared::ChainSegment { first: 0, count: 1 }];
    write_chain_config_header(guest_mem, 1, &segments, 0)?;

    debug!(
        "Wrote chain config at 0x{CHAIN_CONFIG_ADDR:x} (1 device, 1 chain, 0 extents, \
         format={format})"
    );

    Ok(())
}

/// Create a single-device BackingChain from image info for simple operations.
///
/// This is used to populate chain config even for operations on single images
/// without backing files, providing a consistent interface for operations.
#[allow(dead_code)] // Not currently called; kept for single-image chain-reading ops
fn create_single_image_chain(
    path: &Path,
    format: ImageFormat,
    virtual_size: u64,
    actual_size: u64,
    cluster_size: u32,
    flags: u32,
) -> BackingChain {
    let mut chain = BackingChain::new(PathOrigin::Argument);
    chain.push(ChainImage {
        path: path.to_path_buf(),
        format,
        virtual_size,
        actual_size,
        cluster_size,
        backing_file_raw: None,
        flags,
        external_data_files: Vec::new(),
    });
    chain
}

#[cfg(test)]
pub(crate) mod chain_config_writer_tests;
