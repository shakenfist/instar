//! The chain config the host writes, read back as the guest's own
//! type and checked against the rule the guest checks it with.
use super::*;
use crate::chain::ExternalDataFile;
use crate::guest_vm::{create_guest_memory, GUEST_MEM_SIZE};
use std::path::PathBuf;
use tempfile::TempDir;

pub(crate) fn image(format: ImageFormat, flags: u32, extents: &[u64]) -> ChainImage {
    ChainImage {
        path: PathBuf::from("/nonexistent/image"),
        format,
        virtual_size: 1 << 20,
        actual_size: 1 << 20,
        cluster_size: 0,
        backing_file_raw: None,
        flags,
        external_data_files: extents
            .iter()
            .map(|&extent_size| ExternalDataFile {
                path: PathBuf::from("/nonexistent/data"),
                extent_size,
                vmdk_extent_kind: None,
                file_length: Ok(extent_size),
                sparse_header: None,
            })
            .collect(),
    }
}

/// A VMDK descriptor image whose extent files exist on disk, since
/// the host lays them out from their real lengths.
///
/// Each entry is `(file length, declared span, kind)`. The image's
/// `virtual_size` is the sum of the spans, which is what the
/// resolver reports for a real descriptor.
fn descriptor(
    dir: &std::path::Path,
    extents: &[(u64, u64, crate::chain::VmdkExtentKind)],
) -> ChainImage {
    let mut files = Vec::with_capacity(extents.len());
    for (i, (file_length, span, kind)) in extents.iter().enumerate() {
        let path = dir.join(format!("extent-s{i:03}.vmdk"));
        std::fs::write(&path, vec![0u8; *file_length as usize]).expect("write extent");
        // A sparse extent's header, as discovery would have read
        // it: a plain grain size and no metadata the file has to
        // be long enough to hold.
        let sparse_header = (*kind == crate::chain::VmdkExtentKind::Sparse).then_some(Ok(
            crate::chain::SparseExtentHeader {
                grain_size_bytes: 65536,
                overhead_bytes: 0,
                capacity_bytes: *span,
            },
        ));
        files.push(ExternalDataFile {
            path,
            extent_size: *span,
            vmdk_extent_kind: Some(*kind),
            file_length: Ok(*file_length),
            sparse_header,
        });
    }
    ChainImage {
        path: dir.join("descriptor.vmdk"),
        format: ImageFormat::VmdkDescriptor,
        virtual_size: extents.iter().map(|(_, span, _)| *span).sum(),
        actual_size: 1024,
        cluster_size: 0,
        backing_file_raw: None,
        flags: 0,
        external_data_files: files,
    }
}

/// Read the config back out of guest memory as the type the guest
/// parses it with.
pub(crate) fn read_back(guest_mem: &GuestMemoryMmap) -> shared::ChainConfig {
    let mut bytes = [0u8; core::mem::size_of::<shared::ChainConfig>()];
    guest_mem
        .read_slice(&mut bytes, GuestAddress(CHAIN_CONFIG_ADDR))
        .expect("read back");
    // SAFETY: ChainConfig is repr(C) and made of integers only, so
    // every bit pattern is a valid value; read_unaligned copies it
    // out of a byte buffer with no alignment of its own.
    unsafe { core::ptr::read_unaligned(bytes.as_ptr() as *const shared::ChainConfig) }
}

/// Guest memory covering the whole chain config page.
pub(crate) fn config_memory() -> GuestMemoryMmap {
    GuestMemoryMmap::<()>::from_ranges(&[(GuestAddress(CHAIN_CONFIG_ADDR), 0x2000)])
        .expect("guest memory")
}

pub(crate) fn chain(images: Vec<ChainImage>) -> BackingChain {
    chain_of(PathOrigin::Argument, images)
}

/// A chain whose top came from `origin`, which is how `rebase` and
/// `commit` build a parents-only sub-chain: every entry of one, the
/// first included, is a reference an image named.
fn chain_of(origin: PathOrigin, images: Vec<ChainImage>) -> BackingChain {
    let mut chain = BackingChain::new(origin);
    for image in images {
        chain.push(image);
    }
    chain
}

/// The config for one image that is not a file describes exactly one
/// device, in one chain, with nothing behind it.
///
/// The guest's own soundness rules are what this is checked against,
/// because they are what refuses a config: a declared device the
/// segmentation does not cover, or a data-device index pointing at a
/// slot that was never written, is a config the guest rejects and a run
/// that fails with nothing said about the image.
#[test]
fn a_single_image_config_declares_one_device_and_no_chain_behind_it() {
    let guest_mem = config_memory();
    write_single_image_chain_config(&guest_mem, ImageFormat::Qcow2, 1 << 30, 1 << 20, 65536)
        .expect("one image");

    let config = read_back(&guest_mem);
    assert!(config.is_valid());
    assert_eq!(config.device_count, 1);
    assert_eq!(config.segment_count, 1);
    assert_eq!(config.extent_count, 0);
    assert_eq!(config.devices[0].virtual_size, 1 << 30);
    assert_eq!(config.devices[0].actual_size, 1 << 20);
    assert_eq!(config.devices[0].cluster_size, 65536);
    assert_eq!(config.devices[0].extent_count, 0);
    // Its data is in itself: a non-zero index here would send the
    // guest to a slot nothing was written to.
    assert_eq!(config.devices[0].data_device_idx, 0);
    assert!(!config.devices[0].is_data_device());
    assert!(config.segmentation_covers(1));
    assert!(config.data_devices_are_owned(1));
    assert!(config.extents_are_sound(1));
}

/// The format the guest is told to read the bytes with is the read
/// format, not the name the image is reported under.
///
/// The two differ for exactly the member whose format the secure-mode
/// info gate could not name, which the guest's chain reader reads
/// through its raw arm. Writing the display format instead would hand
/// the guest a format it has no reader for, and the run would fail as
/// an unsupported format for an image instar can read.
#[test]
fn a_single_image_config_states_the_read_format() {
    let guest_mem = config_memory();
    write_single_image_chain_config(&guest_mem, ImageFormat::Unknown, 1 << 20, 1 << 20, 0)
        .expect("one image");
    let config = read_back(&guest_mem);
    assert_eq!(
        config.devices[0].format,
        ImageFormat::Unknown.read_format().to_shared_format_u32()
    );
}

// Unit-level because there is nothing reachable to drive: every
// caller refuses an over-budget chain before the writer sees one
// (see write_chain_device_entries), so an end-to-end case would be
// asserting the caller's guard, not this one. What has to hold is
// the writer's own contract, which is what these assert.
#[test]
fn write_chain_config_refuses_a_chain_deeper_than_the_guest_can_hold() {
    let guest_mem =
        GuestMemoryMmap::<()>::from_ranges(&[(GuestAddress(CHAIN_CONFIG_ADDR), 0x2000)])
            .expect("guest memory");
    let deep = chain(
        (0..MAX_CHAIN_DEVICES + 1)
            .map(|_| image(ImageFormat::Qcow2, 0, &[]))
            .collect(),
    );
    let err = write_chain_config(&guest_mem, &deep)
        .expect_err("a chain the guest cannot hold must be refused");
    let message = err.to_string();
    // The depth and the limit both have to be in the message: the
    // caller that hits this is the one that forgot to check, and
    // the numbers are what says by how much.
    assert!(
        message.contains(&(MAX_CHAIN_DEVICES + 1).to_string())
            && message.contains(&MAX_CHAIN_DEVICES.to_string()),
        "message must name the depth and the limit: {message}"
    );

    // The boundary itself is accepted, so the refusal is not one
    // device early.
    let at_limit = chain(
        (0..MAX_CHAIN_DEVICES)
            .map(|_| image(ImageFormat::Qcow2, 0, &[]))
            .collect(),
    );
    write_chain_config(&guest_mem, &at_limit)
        .expect("a chain exactly at the limit must be written");
}

// The two-chain callers -- run_compare and run_rebase_guest --
// write entries for each chain at successive start_idx without
// going through write_chain_config, so the budget has to hold
// against the slots already written and not just against one
// chain's own length. That is the case the refusal used to miss.
#[test]
fn write_chain_device_entries_refuses_a_second_chain_that_does_not_fit() {
    let guest_mem =
        GuestMemoryMmap::<()>::from_ranges(&[(GuestAddress(CHAIN_CONFIG_ADDR), 0x2000)])
            .expect("guest memory");
    let devices_base = chain_devices_base();
    let mut extent_count = 0usize;
    let ten = chain((0..10).map(|_| image(ImageFormat::Qcow2, 0, &[])).collect());
    let seven = chain((0..7).map(|_| image(ImageFormat::Qcow2, 0, &[])).collect());
    let written = write_chain_device_entries(&guest_mem, &ten, devices_base, 0, &mut extent_count)
        .expect("ten devices fit");
    assert_eq!(written, 10);
    // Seven would fit on its own; after ten it does not.
    write_chain_device_entries(&guest_mem, &seven, devices_base, 0, &mut extent_count)
        .expect("seven devices fit on their own");
    let err =
        write_chain_device_entries(&guest_mem, &seven, devices_base, written, &mut extent_count)
            .expect_err("a second chain past the budget must be refused");
    let message = err.to_string();
    assert!(
        message.contains("10") && message.contains(&MAX_CHAIN_DEVICES.to_string()),
        "message must name the slot it starts at and the limit: {message}"
    );
    // The combined boundary is accepted, so the refusal is not one
    // device early for the two-chain callers either.
    let six = chain((0..6).map(|_| image(ImageFormat::Qcow2, 0, &[])).collect());
    write_chain_device_entries(&guest_mem, &six, devices_base, written, &mut extent_count)
        .expect("ten plus six is exactly the budget");
}

// A data file takes a device slot of its own, so a chain can be
// inside the depth limit in images and over the budget in devices.
// That is the drift the backstop exists for, so it is asserted in
// the shape a caller would hit it in.
#[test]
fn write_chain_device_entries_counts_data_files_towards_the_budget() {
    let guest_mem =
        GuestMemoryMmap::<()>::from_ranges(&[(GuestAddress(CHAIN_CONFIG_ADDR), 0x2000)])
            .expect("guest memory");
    let devices_base = chain_devices_base();
    let mut extent_count = 0usize;
    // Sixteen images is exactly the budget; make one of them carry
    // a data file and the same sixteen images need seventeen slots.
    let mut images: Vec<ChainImage> = (0..MAX_CHAIN_DEVICES)
        .map(|_| image(ImageFormat::Qcow2, 0, &[]))
        .collect();
    images[0] = image(
        ImageFormat::Qcow2,
        shared::InfoResult::FLAG_HAS_EXTERNAL_DATA,
        &[1 << 20],
    );
    let with_data = chain(images);
    assert_eq!(with_data.total_devices(), MAX_CHAIN_DEVICES + 1);
    let err =
        write_chain_device_entries(&guest_mem, &with_data, devices_base, 0, &mut extent_count)
            .expect_err("a data file takes a slot, so this is over the budget");
    assert!(
        err.to_string()
            .contains(&(MAX_CHAIN_DEVICES + 1).to_string()),
        "message must name the slots the chain needs: {err}"
    );
}

#[test]
fn write_chain_device_entries_marks_every_data_device_and_nothing_else() {
    use crate::chain::VmdkExtentKind::{Flat, Sparse};

    let tmp = TempDir::new().unwrap();
    let guest_mem = config_memory();
    // `compare`'s packing of two chains: a data-file qcow2 over a raw
    // backing file, whose info flags claim the data device mark for
    // the image itself, and a descriptor with two extents over a
    // parent. The descriptor's extents are not devices, so the
    // second chain is two slots and not four.
    let chain1 = chain(vec![
        image(
            ImageFormat::Qcow2,
            shared::ChainDeviceInfo::FLAG_DATA_DEVICE | shared::InfoResult::FLAG_HAS_EXTERNAL_DATA,
            &[1 << 20],
        ),
        image(ImageFormat::Raw, 0, &[]),
    ]);
    let chain2 = chain(vec![
        descriptor(
            tmp.path(),
            &[(4096, 1 << 19, Flat), (8192, 1 << 19, Sparse)],
        ),
        image(ImageFormat::Raw, 0, &[]),
    ]);
    let devices_base = chain_devices_base();
    let mut extent_count = 0usize;
    let n1 = write_chain_device_entries(&guest_mem, &chain1, devices_base, 0, &mut extent_count)
        .expect("chain 1");
    let n2 = write_chain_device_entries(&guest_mem, &chain2, devices_base, n1, &mut extent_count)
        .expect("chain 2");
    assert_eq!((n1, n2), (3, 2));
    let segments = [
        shared::ChainSegment { first: 0, count: 3 },
        shared::ChainSegment { first: 3, count: 2 },
    ];
    write_chain_config_header(&guest_mem, n1 + n2, &segments, extent_count).expect("header");

    let config = read_back(&guest_mem);

    assert!(config.is_valid());
    let marked: Vec<bool> = config.devices[..5]
        .iter()
        .map(|d| d.is_data_device())
        .collect();
    assert_eq!(marked, [false, true, false, false, false]);
    assert_eq!(config.devices[0].data_device_idx, 1);
    // A descriptor's content is its extents, so it names no data
    // device at all.
    assert_eq!(config.devices[3].data_device_idx, 0);
    assert_eq!(config.devices[3].extent_count, 2);
    // The info flags survive; only the mark an image cannot give
    // itself is cleared.
    assert_eq!(
        config.devices[0].flags,
        shared::InfoResult::FLAG_HAS_EXTERNAL_DATA
    );
    assert!(config.segmentation_covers(5));
    assert!(
        config.data_devices_are_owned(5),
        "the guest must accept the layout the host writes"
    );
    assert!(
        config.extents_are_sound(5),
        "the guest must accept the extent table the host writes"
    );
}

// The whole point of the extent table: a descriptor is one device
// whatever its extent count, and each entry says where that
// extent's file sits in the device, how long the file is, how much
// of the virtual disk it covers, and which kind it is.
#[test]
fn write_chain_device_entries_lays_a_descriptors_extents_out_as_one_device() {
    use crate::chain::VmdkExtentKind::{Flat, Sparse};

    let tmp = TempDir::new().unwrap();
    let guest_mem = config_memory();
    // A flat extent whose file is shorter than its span, a sparse
    // one whose file is shorter still, and a flat one whose file
    // does not end on a 512-byte boundary followed by a sparse one
    // -- which is what makes the padding visible.
    let image = descriptor(
        tmp.path(),
        &[
            (4096, 1 << 20, Flat),
            (2048, 1 << 20, Sparse),
            (1000, 1 << 20, Flat),
            (1536, 1 << 20, Sparse),
        ],
    );
    let one = chain(vec![image]);
    assert_eq!(
        one.total_devices(),
        1,
        "a descriptor and its extents are one device"
    );

    let mut extent_count = 0usize;
    let written =
        write_chain_device_entries(&guest_mem, &one, chain_devices_base(), 0, &mut extent_count)
            .expect("entries");
    assert_eq!(written, 1);
    assert_eq!(extent_count, 4);
    write_chain_config_header(
        &guest_mem,
        written,
        &[shared::ChainSegment { first: 0, count: 1 }],
        extent_count,
    )
    .expect("header");

    let config = read_back(&guest_mem);
    assert_eq!(config.extent_count, 4);
    assert_eq!(config.devices[0].first_extent, 0);
    assert_eq!(config.devices[0].extent_count, 4);
    let laid_out: Vec<(u64, u64, u64, u32)> = config
        .device_extents(0)
        .iter()
        .map(|e| (e.device_offset, e.file_length, e.virtual_span, e.kind))
        .collect();
    assert_eq!(
        laid_out,
        vec![
            (0, 4096, 1 << 20, shared::ChainExtent::KIND_FLAT),
            (4096, 2048, 1 << 20, shared::ChainExtent::KIND_SPARSE),
            // The third file is 1000 bytes, so it is given 1024 and
            // the fourth begins on a 512-byte boundary.
            (6144, 1000, 1 << 20, shared::ChainExtent::KIND_FLAT),
            (7168, 1536, 1 << 20, shared::ChainExtent::KIND_SPARSE),
        ],
        "offsets are the running sum of the files' own lengths, padded to 512"
    );
    for extent in config.device_extents(0) {
        if extent.kind == shared::ChainExtent::KIND_SPARSE {
            assert_eq!(
                extent.device_offset % 512,
                0,
                "sparse VMDK counts 512-byte sectors from its own file's start"
            );
        }
    }
    assert!(config.extents_are_sound(1));
}

// The device the host opens and the offsets it tells the guest come
// from one layout, so a read at an entry's `device_offset` has to
// land on that extent's own first byte.
#[test]
fn a_descriptors_device_reads_each_extent_where_its_entry_says() {
    use crate::chain::VmdkExtentKind::Flat;

    let tmp = TempDir::new().unwrap();
    let image = descriptor(tmp.path(), &[(1000, 1 << 20, Flat), (512, 1 << 20, Flat)]);
    // Make each file's bytes name it, so a read at the wrong offset
    // cannot pass.
    for (i, extent) in image.external_data_files.iter().enumerate() {
        let len = std::fs::metadata(&extent.path).unwrap().len() as usize;
        std::fs::write(&extent.path, vec![b'A' + i as u8; len]).unwrap();
    }

    let laid_out = layout_descriptor_extents(&image).expect("layout");
    let (mut store, capacity) =
        open_chain_image_backing(&image, PathOrigin::Argument).expect("device");
    assert_eq!(capacity, 1024 + 512, "the padded lengths are the device");
    assert_eq!(capacity, descriptor_device_capacity(&laid_out));

    for (extent, expected) in laid_out.iter().zip([b'A', b'B']) {
        let mut buf = [0u8; 4];
        store
            .read_at(extent.device_offset, &mut buf)
            .expect("read the extent's first bytes");
        assert_eq!(buf, [expected; 4], "extent at {}", extent.device_offset);
    }
    // The padding at the end of the first file is this extent's,
    // and reads as zeros rather than as the next file's first bytes.
    let mut buf = [0u8; 8];
    store.read_at(1000, &mut buf).expect("read the padding");
    assert_eq!(buf, [0u8; 8]);
}

// The layout runs twice for one image -- once for the guest's table,
// once to open the device -- and a file measured in each pass would
// put the same extent at two offsets. The lengths come from chain
// discovery instead, so a file that changes afterwards moves
// nothing: the guest's entry still names the byte the device serves
// there. Measured per pass, the second extent's base would move with
// the first file's growth and this read would land in the first
// extent's zero padding, reported as a successful read of the
// second extent.
#[test]
fn a_descriptors_layout_ignores_a_file_that_changed_after_discovery() {
    use crate::chain::VmdkExtentKind::Flat;

    let tmp = TempDir::new().unwrap();
    let image = descriptor(tmp.path(), &[(1024, 1 << 20, Flat), (512, 1 << 20, Flat)]);
    for (i, extent) in image.external_data_files.iter().enumerate() {
        let len = std::fs::metadata(&extent.path).unwrap().len() as usize;
        std::fs::write(&extent.path, vec![b'A' + i as u8; len]).unwrap();
    }

    // What the guest is told, before anything grows.
    let told = layout_descriptor_extents(&image).expect("layout");

    // The first extent grows by a sector, as an untrusted writer
    // holding the file could make it between the two passes.
    let first = &image.external_data_files[0].path;
    std::fs::write(first, vec![b'A'; 1024 + 512]).unwrap();

    let after = layout_descriptor_extents(&image).expect("layout again");
    assert_eq!(
        after
            .iter()
            .map(|e| (e.device_offset, e.device_len, e.file_length))
            .collect::<Vec<_>>(),
        told.iter()
            .map(|e| (e.device_offset, e.device_len, e.file_length))
            .collect::<Vec<_>>(),
        "the layout is the lengths discovery recorded, not the files as they are now"
    );

    let (mut store, capacity) =
        open_chain_image_backing(&image, PathOrigin::Argument).expect("device");
    assert_eq!(capacity, 1024 + 512);
    let mut buf = [0u8; 4];
    store
        .read_at(told[1].device_offset, &mut buf)
        .expect("read the second extent");
    assert_eq!(
        buf, [b'B'; 4],
        "the second extent is still where the guest was told it is"
    );
}

// An extent reaches attachment with no kind only through a host bug,
// and the refusal names both files rather than leaving the guest to
// fail on a zero kind with nothing to say which file it was.
#[test]
fn layout_descriptor_extents_refuses_an_extent_whose_kind_did_not_arrive() {
    use crate::chain::VmdkExtentKind::Flat;

    let tmp = TempDir::new().unwrap();
    let mut image = descriptor(tmp.path(), &[(512, 1 << 20, Flat), (512, 1 << 20, Flat)]);
    image.external_data_files[1].vmdk_extent_kind = None;

    let err = layout_descriptor_extents(&image)
        .expect_err("an extent with no kind is refused")
        .to_string();
    assert!(err.contains("internal error"), "{err}");
    assert!(
        err.contains(&image.path.display().to_string()),
        "names the descriptor: {err}"
    );
    assert!(
        err.contains(&image.external_data_files[1].path.display().to_string()),
        "names the extent: {err}"
    );
}

/// A descriptor of sparse extents whose files are `lengths` long,
/// each header declaring `overhead_bytes` of metadata.
fn sparse_descriptor(dir: &std::path::Path, lengths: &[u64], overhead_bytes: u64) -> ChainImage {
    use crate::chain::VmdkExtentKind::Sparse;

    let extents: Vec<(u64, u64, crate::chain::VmdkExtentKind)> =
        lengths.iter().map(|&len| (len, 1 << 31, Sparse)).collect();
    let mut image = descriptor(dir, &extents);
    for file in &mut image.external_data_files {
        file.sparse_header = Some(Ok(crate::chain::SparseExtentHeader {
            grain_size_bytes: 65536,
            overhead_bytes,
            capacity_bytes: 1 << 31,
        }));
    }
    image
}

// qemu-img refuses to open an image whose sparse extent is shorter
// than the metadata its header declares, at any position, so the
// check is on every extent and not on the first. The boundary is
// the one measured against it: an extent declaring 640 sectors of
// metadata is refused at 327,168 bytes and opens at 327,169, which
// is whole sectors compared with whole sectors.
#[test]
fn layout_descriptor_extents_refuses_a_sparse_extent_shorter_than_its_metadata() {
    let tmp = TempDir::new().unwrap();
    let overhead = 640 * 512;
    let image = sparse_descriptor(tmp.path(), &[overhead, overhead - 512, overhead], overhead);

    let err = layout_descriptor_extents(&image)
        .expect_err("a truncated second extent is refused")
        .to_string();
    assert!(err.contains("is truncated"), "{err}");
    assert!(err.contains(&format!("declares {overhead} bytes")), "{err}");
    assert!(
        err.contains(&format!("file is {} bytes", overhead - 512)),
        "{err}"
    );
    assert!(
        err.contains(&image.path.display().to_string()),
        "names the descriptor: {err}"
    );
    assert!(
        err.contains(&image.external_data_files[1].path.display().to_string()),
        "names the extent: {err}"
    );
}

#[test]
fn layout_descriptor_extents_measures_a_sparse_extent_against_its_metadata_in_sectors() {
    let tmp = TempDir::new().unwrap();
    let overhead = 640 * 512;
    // One byte into the last sector still fills it, as it does for
    // qemu-img; the whole sector before does not.
    for (length, accepted) in [
        (overhead - 512, false),
        (overhead - 511, true),
        (overhead, true),
        (overhead + 1, true),
        (overhead * 4, true),
    ] {
        let dir = tmp.path().join(format!("l{length}"));
        std::fs::create_dir(&dir).unwrap();
        let image = sparse_descriptor(&dir, &[length], overhead);
        assert_eq!(
            layout_descriptor_extents(&image).is_ok(),
            accepted,
            "an extent of {length} bytes declaring {overhead} of metadata"
        );
    }
}

// An extent whose header could not be used is refused with the
// reason discovery gave, and the file named. This is what an
// overwritten magic reached before: the extent was attached as if it
// were raw and the guest was left to fail, or to say nothing.
#[test]
fn layout_descriptor_extents_refuses_a_sparse_extent_whose_header_was_unusable() {
    let tmp = TempDir::new().unwrap();
    let mut image = sparse_descriptor(tmp.path(), &[4096, 4096], 0);
    image.external_data_files[0].sparse_header = Some(Err(
        "is not in VMDK format: its header does not carry the sparse extent magic".to_string(),
    ));

    let err = layout_descriptor_extents(&image)
        .expect_err("an extent with a bad magic is refused")
        .to_string();
    assert!(err.contains("is not in VMDK format"), "{err}");
    assert!(
        err.contains(&image.path.display().to_string()),
        "names the descriptor: {err}"
    );
    assert!(
        err.contains(&image.external_data_files[0].path.display().to_string()),
        "names the extent: {err}"
    );

    // The same on a later extent, because an extent that is not the
    // first is no less part of the image.
    let mut later = sparse_descriptor(tmp.path(), &[4096, 4096, 4096], 0);
    later.external_data_files[2].sparse_header = Some(Err(
        "header could not be read: Input/output error".to_string(),
    ));
    let err = layout_descriptor_extents(&later)
        .expect_err("an unreadable header on the last extent is refused")
        .to_string();
    assert!(err.contains("could not be read"), "{err}");
}

// A sparse extent whose header was never read is a host bug, as an
// extent with no kind is: the length check would otherwise be
// skipped without a word.
#[test]
fn layout_descriptor_extents_refuses_a_sparse_extent_whose_header_did_not_arrive() {
    let tmp = TempDir::new().unwrap();
    let mut image = sparse_descriptor(tmp.path(), &[4096], 0);
    image.external_data_files[0].sparse_header = None;

    let err = layout_descriptor_extents(&image)
        .expect_err("a sparse extent with no header is refused")
        .to_string();
    assert!(err.contains("internal error"), "{err}");
    assert!(
        err.contains(&image.external_data_files[0].path.display().to_string()),
        "names the extent: {err}"
    );
}

// A flat extent has no header and no metadata, so the length check
// has nothing to say about it however short it is.
#[test]
fn layout_descriptor_extents_does_not_apply_the_metadata_test_to_a_flat_extent() {
    use crate::chain::VmdkExtentKind::Flat;

    let tmp = TempDir::new().unwrap();
    let image = descriptor(tmp.path(), &[(512, 1 << 20, Flat), (512, 1 << 20, Flat)]);
    assert!(layout_descriptor_extents(&image).is_ok());
}

// A length discovery could not take is carried to attachment rather
// than reported as a zero-length extent, which would hand the guest
// a device whose extents all sit at offset zero.
#[test]
fn layout_descriptor_extents_refuses_an_extent_it_could_not_measure() {
    use crate::chain::VmdkExtentKind::Flat;

    let tmp = TempDir::new().unwrap();
    let mut image = descriptor(tmp.path(), &[(512, 1 << 20, Flat)]);
    image.external_data_files[0].file_length = Err("No such file or directory".to_string());

    let err = layout_descriptor_extents(&image)
        .expect_err("an unmeasured extent is refused")
        .to_string();
    assert!(err.contains("No such file or directory"), "{err}");
    assert!(
        err.contains(&image.external_data_files[0].path.display().to_string()),
        "names the extent: {err}"
    );
}

// A descriptor's device spans several files, so a write across it
// cannot be routed to one of them. The refusal is here rather than
// inside the backing store, which would report the same thing
// without naming the image.
#[test]
fn open_chain_devices_rw_refuses_a_vmdk_descriptor_in_a_writable_slot() {
    use crate::chain::VmdkExtentKind::Flat;

    let tmp = TempDir::new().unwrap();
    let descriptor_image = descriptor(tmp.path(), &[(512, 1 << 20, Flat)]);
    let expected_path = descriptor_image.path.display().to_string();
    let one = chain(vec![descriptor_image]);
    let mut device_set = DeviceSet::new(&create_guest_memory(GUEST_MEM_SIZE).unwrap());
    let mut io_events: Vec<IoEvent> = Vec::new();

    let err = open_chain_devices_rw(
        &one,
        512,
        &mut device_set,
        &mut io_events,
        0,
        "bench",
        &[0],
        None,
    )
    .expect_err("a descriptor cannot be attached for writing")
    .to_string();
    assert!(err.contains("cannot be attached for writing"), "{err}");
    assert!(err.contains(&expected_path), "names the image: {err}");
    assert!(
        err.contains("extent files"),
        "says where the content is: {err}"
    );

    // The same descriptor in a read-only slot opens, so the refusal
    // is the write, not the format.
    assert_eq!(
        open_chain_devices_rw(
            &one,
            512,
            &mut device_set,
            &mut io_events,
            0,
            "bench",
            &[],
            None,
        )
        .expect("read-only is fine"),
        1
    );
}

#[test]
fn open_chain_devices_rw_refuses_a_walked_image_in_a_writable_slot() {
    // A writable slot is opened by name, through `open_rw_existing`,
    // which is the unproved second resolution of a path the walk already
    // proved. Only an operator-typed path may reach it -- and index 0 is
    // not that path in a parents-only sub-chain, which is what `rebase`
    // attaches and what reading the origin off the position called an
    // argument.
    let tmp = TempDir::new().unwrap();
    let path = tmp.path().join("parent.qcow2");
    std::fs::write(&path, vec![0u8; 512]).unwrap();
    let image = ChainImage {
        path: path.clone(),
        format: ImageFormat::Qcow2,
        virtual_size: 1 << 20,
        actual_size: 512,
        cluster_size: 65536,
        backing_file_raw: None,
        flags: 0,
        external_data_files: Vec::new(),
    };
    let mut device_set = DeviceSet::new(&create_guest_memory(GUEST_MEM_SIZE).unwrap());
    let mut io_events: Vec<IoEvent> = Vec::new();

    let err = open_chain_devices_rw(
        &chain_of(PathOrigin::Walked, vec![image.clone()]),
        512,
        &mut device_set,
        &mut io_events,
        0,
        "rebase-old",
        &[0],
        None,
    )
    .expect_err("a walked path cannot be attached for writing")
    .to_string();
    assert!(err.contains("was read out of an image"), "{err}");
    assert!(
        err.contains(&path.display().to_string()),
        "names the image: {err}"
    );

    // The same image at the top of a chain the operator named opens, so
    // the refusal is the origin and not the file.
    assert_eq!(
        open_chain_devices_rw(
            &chain_of(PathOrigin::Argument, vec![image]),
            512,
            &mut device_set,
            &mut io_events,
            0,
            "bench",
            &[0],
            None,
        )
        .expect("an operator-typed top is writable"),
        1
    );
}

// `compare` and `rebase` write two chains into one table, and the
// guest requires the slices to tile it from entry zero in device
// order. A second chain that started again at zero would have both
// descriptors reading the first one's extents.
#[test]
fn write_chain_device_entries_tiles_the_extent_table_across_two_chains() {
    use crate::chain::VmdkExtentKind::Flat;

    let first_dir = TempDir::new().unwrap();
    let second_dir = TempDir::new().unwrap();
    let guest_mem = config_memory();
    let chain1 = chain(vec![descriptor(
        first_dir.path(),
        &[(512, 1 << 20, Flat), (512, 1 << 20, Flat)],
    )]);
    let chain2 = chain(vec![descriptor(
        second_dir.path(),
        &[
            (1024, 1 << 20, Flat),
            (1024, 1 << 20, Flat),
            (1024, 1 << 20, Flat),
        ],
    )]);
    let devices_base = chain_devices_base();
    let mut extent_count = 0usize;
    let n1 = write_chain_device_entries(&guest_mem, &chain1, devices_base, 0, &mut extent_count)
        .expect("chain 1");
    let n2 = write_chain_device_entries(&guest_mem, &chain2, devices_base, n1, &mut extent_count)
        .expect("chain 2");
    assert_eq!((n1, n2, extent_count), (1, 1, 5));
    let segments = [
        shared::ChainSegment { first: 0, count: 1 },
        shared::ChainSegment { first: 1, count: 1 },
    ];
    write_chain_config_header(&guest_mem, n1 + n2, &segments, extent_count).expect("header");

    let config = read_back(&guest_mem);
    assert_eq!(
        (
            config.devices[0].first_extent,
            config.devices[0].extent_count
        ),
        (0, 2)
    );
    assert_eq!(
        (
            config.devices[1].first_extent,
            config.devices[1].extent_count
        ),
        (2, 3)
    );
    // The second descriptor's files start again at zero inside its
    // own device, because each device is a concatenation of its own.
    assert_eq!(config.device_extents(1)[0].device_offset, 0);
    assert!(config.extents_are_sound(2));
}

// The table is a fixed array in a page of its own, so an image with
// more extents than it holds is refused with the bound named rather
// than read as its first MAX_CHAIN_EXTENTS. Asserted against the
// layout rather than the writer, because the writer has a bound of
// its own -- the table several descriptors share -- and a test of
// one that the other also satisfies would prove neither.
#[test]
fn layout_descriptor_extents_refuses_more_extents_than_the_table_holds() {
    use crate::chain::VmdkExtentKind::Flat;

    let tmp = TempDir::new().unwrap();
    let too_many: Vec<(u64, u64, crate::chain::VmdkExtentKind)> = (0..shared::MAX_CHAIN_EXTENTS
        + 1)
        .map(|_| (512u64, 1u64 << 20, Flat))
        .collect();
    let over = descriptor(tmp.path(), &too_many);
    let err = layout_descriptor_extents(&over)
        .expect_err("an image past the table's size must be refused");
    let message = err.to_string();
    assert!(
        message.contains(&shared::MAX_CHAIN_EXTENTS.to_string())
            && message.contains(&(shared::MAX_CHAIN_EXTENTS + 1).to_string()),
        "message must name the bound and the count: {message}"
    );

    // The boundary itself is accepted, so the refusal is not one
    // extent early, and a table exactly full is written.
    let at_limit: Vec<(u64, u64, crate::chain::VmdkExtentKind)> = (0..shared::MAX_CHAIN_EXTENTS)
        .map(|_| (512u64, 1u64 << 20, Flat))
        .collect();
    let full_descriptor = descriptor(tmp.path(), &at_limit);
    assert_eq!(
        layout_descriptor_extents(&full_descriptor)
            .expect("a descriptor exactly at the bound")
            .len(),
        shared::MAX_CHAIN_EXTENTS
    );
    let guest_mem = config_memory();
    let full = chain(vec![full_descriptor]);
    let mut extent_count = 0usize;
    write_chain_device_entries(
        &guest_mem,
        &full,
        chain_devices_base(),
        0,
        &mut extent_count,
    )
    .expect("a table exactly full must be written");
    assert_eq!(extent_count, shared::MAX_CHAIN_EXTENTS);
}

// Two descriptors can each be inside the bound and together over
// it: a descriptor with a descriptor parent, or `compare`'s two
// inputs.
#[test]
fn write_chain_device_entries_refuses_a_second_descriptor_the_table_cannot_hold() {
    use crate::chain::VmdkExtentKind::Flat;

    let first_dir = TempDir::new().unwrap();
    let second_dir = TempDir::new().unwrap();
    let guest_mem = config_memory();
    let half: Vec<(u64, u64, crate::chain::VmdkExtentKind)> =
        (0..40).map(|_| (512u64, 1u64 << 20, Flat)).collect();
    let chain1 = chain(vec![descriptor(first_dir.path(), &half)]);
    let chain2 = chain(vec![descriptor(second_dir.path(), &half)]);
    let devices_base = chain_devices_base();
    let mut extent_count = 0usize;
    write_chain_device_entries(&guest_mem, &chain1, devices_base, 0, &mut extent_count)
        .expect("forty extents fit on their own");
    let err = write_chain_device_entries(&guest_mem, &chain2, devices_base, 1, &mut extent_count)
        .expect_err("eighty extents do not fit the table");
    let message = err.to_string();
    assert!(
        message.contains(&shared::MAX_CHAIN_EXTENTS.to_string()) && message.contains("40"),
        "message must name the bound and what was already laid out: {message}"
    );
}
