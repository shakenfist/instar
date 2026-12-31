//! What an operation reads: a chain of files on this machine, or one image
//! with no path and no chain behind it. Resolving an argument to one of the
//! two, and attaching either to a guest read-only.
//!
//! Walking a chain (`chain_discovery.rs`), the devices and config entries a
//! chain needs (`chain_devices.rs`), and an input one subcommand attaches in
//! a way of its own do not belong here.

use std::path::Path;
use std::sync::{Arc, Mutex};

use log::debug;
use vm_memory::GuestMemoryMmap;

use crate::backing::PathOrigin;
use crate::chain::{BackingChain, ChainError, DifferencingComposition, ImageFormat};
use crate::chain_devices::{
    open_chain_devices, write_chain_config, write_chain_device_entries,
    write_single_image_chain_config, write_standalone_device_entry, MAX_CHAIN_DEVICES,
};
use crate::chain_discovery::{discover_backing_chain, ChainUse};
use crate::config;
use crate::escape::terminal_safe;
use crate::fetch;
use crate::guest_vm::{device_vq_base, DeviceSet};
use crate::info_probe::{execute_info_operation_on, DescribedInput};
use crate::ioevent::IoEvent;
use crate::sector_rounding::{sector_rounded_length, unroundable};
use crate::virtio::VirtioBlockDevice;

/// One standalone image, open, with what the sandboxed parse said about it.
///
/// What a [`crate::chain::ChainImage`] holds for an image that is a file, for
/// an image that is not one: the fields a chain config entry needs, and the store
/// its bytes come from. There is no path, because the input this describes
/// has none, and a path invented for it would name nothing.
pub(crate) struct StandaloneImage {
    /// The bytes, and for a remote input the fetcher serving them.
    opened: fetch::OpenedInput,
    /// The name the image is reported under, which for an input with no path
    /// is the only thing a message about it can name.
    name: String,
    /// The format the sandboxed info parse detected.
    format: ImageFormat,
    /// The image's virtual size, as the chain config states it.
    virtual_size: u64,
    /// What the image occupies, as the chain config states it: the figure a
    /// format reader locates end-relative structures against, such as a
    /// streamOptimized VMDK's footer.
    actual_size: u64,
    /// The cluster size the parse reported, 0 for a format with none.
    cluster_size: u32,
}

/// Describe an image that has no path, and no chain behind it.
///
/// Chain discovery cannot be asked: it canonicalises the top image and runs
/// the sandboxed info parse once per level, resolving each backing
/// reference against the directory of the image that named it. An input
/// with no path has no directory, so the walk has no second step -- which
/// is why an input that *names* a backing file is refused here rather than
/// read as though it had none. Read standalone, a differencing image's
/// unwritten clusters would be reported as its own bytes, and the run would
/// exit 0 on numbers measured against the wrong image.
///
/// The format comes from the same sandboxed parse chain discovery uses, and
/// for the same reason: the host does not read image headers. The parse runs
/// in a guest of its own, over the same open input the operation's guest
/// then reads: the parse's VM gives the store back and a fresh device is
/// built around it. Opening the input a second time instead would describe
/// one version of a remote object and read another, because each open pins
/// its own, and nothing compares the two.
fn describe_standalone_image(
    source: &fetch::InputSource,
    name: &str,
    sector_size: u32,
    verbose: bool,
    spool: Option<&Path>,
) -> Result<StandaloneImage, Box<dyn std::error::Error>> {
    let fetch::OpenedInput {
        backing: mut probe_backing,
        device_size: probe_length,
        apparent_size,
        disk_size,
    } = fetch::open_info_input(source, verbose, spool)?;
    // A VMDK descriptor names its extents as siblings of itself, so it is the
    // same case as an external data file and is refused for the same reason:
    // the extent is a second object, named relative to a descriptor that has
    // no directory. Asked of the bytes rather than of the request target,
    // because what the URL ends in is a guess about somebody else's naming.
    if fetch::reads_as_vmdk_descriptor(&mut probe_backing) {
        return Err(format!(
            "instar cannot read {name} because it is a VMDK descriptor, whose extents are \
             sibling files named relative to the descriptor, and so further objects a URL \
             cannot name; pass a local path"
        )
        .into());
    }
    let DescribedInput {
        result: described,
        input_backing,
    } = execute_info_operation_on(probe_backing, probe_length, name, sector_size, false)
        .map_err(|e| format!("error describing {name}: {e}"))?;

    if let Some(backing) = described.backing_file.as_deref() {
        return Err(format!(
            "instar cannot read {name} because its header names the backing file '{}', and a \
             backing reference is resolved against the directory of the image that named it, \
             which a URL has not got; pass a local path",
            terminal_safe(backing)
        )
        .into());
    }
    if let Some(data_file) = described.external_data_file.as_deref() {
        return Err(format!(
            "instar cannot read {name} because its header names the external data file '{}', \
             which is a sibling of the image and so a second object a URL cannot name; pass a \
             local path",
            terminal_safe(data_file)
        )
        .into());
    }

    // A detected-but-unsupported format is refused rather than read as raw,
    // the rule chain discovery applies at every level, tested against the
    // format string before `from_str` collapses it so that a future
    // detect-only format is refused without an edit here. `iso` is exempt
    // for qemu parity and `raw`/`unknown` pass through to keep the
    // secure-mode partition gate's behaviour.
    if matches!(
        ImageFormat::from_str(&described.format),
        ImageFormat::Unknown
    ) && !matches!(described.format.as_str(), "raw" | "unknown" | "iso")
    {
        return Err(format!(
            "instar cannot read {name} because it is {}, a format detected but not supported \
             for reading",
            terminal_safe(&described.format)
        )
        .into());
    }

    let format = ImageFormat::from_str(&described.format);
    // The input the parse read, handed on to the operation's own VM behind a
    // device of its own. The measurements come from the open the store is
    // still serving, so the format and cluster size above and every byte the
    // operation reads describe the same object: a remote source pins one
    // version per open, and two opens pin two.
    let opened = fetch::OpenedInput {
        backing: input_backing,
        device_size: probe_length,
        apparent_size,
        disk_size,
    };
    // A raw or unknown image has no header stating a virtual size, so the
    // guest reports the capacity of the device it was handed; the length
    // rounded up to a 512-byte sector is what qemu-img reports, the same
    // rule chain discovery applies to a raw member.
    let virtual_size = if matches!(format, ImageFormat::Raw | ImageFormat::Unknown) {
        sector_rounded_length(opened.apparent_size).ok_or_else(|| {
            format!(
                "{}: {}",
                terminal_safe(name),
                unroundable("file length", opened.apparent_size, 512)
            )
        })?
    } else {
        described.virtual_size
    };
    // The parse reports 0 for most non-qcow2 formats by design, and the
    // chain config needs a real figure. For an image that is a file that
    // is its length on disk; for one that is not, the only length anybody
    // has is the capacity the fetcher's probe measured.
    let actual_size = if described.actual_size > 0 {
        described.actual_size
    } else {
        opened.apparent_size
    };

    Ok(StandaloneImage {
        opened,
        name: name.to_string(),
        format,
        virtual_size,
        actual_size,
        cluster_size: described.cluster_size,
    })
}

/// Where the bytes an operation reads come from.
///
/// One shape for every operation that reads an image and may be given one
/// with no path: the two cases are a chain of files on this machine and one
/// image that is not a file, and which one an argument is decides nothing
/// else about how the operation runs.
pub(crate) enum ImageInput {
    /// A local image and the backing chain discovered behind it.
    Chain(BackingChain),
    /// One image with no chain behind it, already open. What an input with
    /// no path reduces to: see [`describe_standalone_image`].
    ///
    /// Boxed, where the chain beside it is already a pointer: the described
    /// image carries an open input, and a remote one carries a fetcher, a
    /// client and a byte counter with it, so held inline the variant made
    /// every `ImageInput` -- including the chain case, which is three words
    /// -- the size of the largest thing a standalone input can be. One
    /// allocation per input is not a cost anything here can measure.
    Standalone(Box<StandaloneImage>),
}

impl ImageInput {
    /// How many virtio devices the input occupies, counting a chain member's
    /// data devices. An input with no path is always exactly one.
    pub(crate) fn total_devices(&self) -> usize {
        match self {
            Self::Chain(chain) => chain.total_devices(),
            Self::Standalone(_) => 1,
        }
    }

    /// The format of the image the user named, which for a chain is its top.
    pub(crate) fn top_format(&self) -> ImageFormat {
        match self {
            Self::Chain(chain) => chain.images()[0].format,
            Self::Standalone(image) => image.format,
        }
    }

    /// The virtual size of the image the user named: the size a conversion
    /// of the whole input produces.
    pub(crate) fn top_virtual_size(&self) -> u64 {
        match self {
            Self::Chain(chain) => chain.images()[0].virtual_size,
            Self::Standalone(image) => image.virtual_size,
        }
    }

    /// Every image the input holds, as the name it is reported under, its
    /// format and the cluster size the parse reported.
    ///
    /// For a host-side check that has to hold for each member of a chain and
    /// equally for an input that is one image, so that the check is written
    /// once rather than once per shape.
    pub(crate) fn members(&self) -> Vec<(String, ImageFormat, u32)> {
        match self {
            Self::Chain(chain) => chain
                .images()
                .iter()
                .map(|image| {
                    (
                        image.path.display().to_string(),
                        image.format,
                        image.cluster_size,
                    )
                })
                .collect(),
            Self::Standalone(image) => {
                vec![(image.name.clone(), image.format, image.cluster_size)]
            }
        }
    }
}

/// Resolve an input argument to the images an operation will read.
///
/// A path takes chain discovery, which walks the backing references and is
/// the only way a chain is ever read. Anything else -- an `http` URL, and a
/// `file://` URL too, which is served through a fetcher exactly as a remote
/// one is -- has no directory to resolve a backing reference against, so it
/// is read as one image or refused: see [`describe_standalone_image`].
///
/// `chain_error` words a discovery failure, because each operation words it
/// as its own and two of them single out an unsupported input format with a
/// prefix the user has seen on every other message from that subcommand.
///
/// The fetcher a URL needs is started here, before this resolve's own VM
/// opens `/dev/kvm`: a child cannot inherit a descriptor its parent has not
/// opened yet, so none of that VM's descriptors may be created first.
///
/// A caller that resolves one input therefore starts its fetcher with no
/// `/dev/kvm` open anywhere in the process. `compare` resolves two, and
/// resolving the first runs an info VM, so the second input's fetcher is
/// spawned after a `/dev/kvm` has been opened and closed. Nothing is
/// inherited -- the handle is a local of `execute_info_operation_on`, and
/// the KVM crate opens close-on-exec -- but there the ordering is not what
/// carries it.
pub(crate) fn resolve_image_input(
    source: &fetch::InputSource,
    name: &str,
    sector_size: u32,
    verbose: bool,
    spool: Option<&Path>,
    chain_error: impl FnOnce(&ChainError) -> String,
) -> Result<ImageInput, Box<dyn std::error::Error>> {
    match source {
        fetch::InputSource::Path(path) => {
            let security_config = config::load_config().config.security;
            let chain = discover_backing_chain(
                path,
                PathOrigin::Argument,
                sector_size,
                &security_config,
                ChainUse::Compose,
                DifferencingComposition::Supported,
            )
            .map_err(|e| chain_error(&e))?;
            Ok(ImageInput::Chain(chain))
        }
        fetch::InputSource::FileUrl(_) | fetch::InputSource::Url(_) => {
            Ok(ImageInput::Standalone(Box::new(describe_standalone_image(
                source,
                name,
                sector_size,
                verbose,
                spool,
            )?)))
        }
    }
}

/// Attach a resolved input read-only, and write the chain config describing
/// it.
///
/// The read-only attach every reading operation makes, for both shapes of
/// input: the discovered chain, or the one image that is not a file. Slot 0
/// upwards, so an operation with an output device places it after this.
///
/// `label` names the slots in the debug log, where an operation with more
/// than one set of devices distinguishes them.
pub(crate) fn attach_image_input_read_only(
    input: ImageInput,
    guest_mem: &GuestMemoryMmap,
    device_set: &mut DeviceSet,
    io_events: &mut Vec<IoEvent>,
    sector_size: u32,
    label: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    match input {
        ImageInput::Chain(chain) => {
            open_chain_devices(&chain, sector_size as u64, device_set, io_events, 0, label)?;
            write_chain_config(guest_mem, &chain)?;
        }
        ImageInput::Standalone(image) => {
            // Read off before the store is moved into the device: the
            // config describes the image the device was built from, and
            // after the move there is nothing left to ask.
            let (format, virtual_size, actual_size, cluster_size) = (
                image.format,
                image.virtual_size,
                image.actual_size,
                image.cluster_size,
            );
            open_standalone_device(*image, sector_size as u64, device_set, io_events, 0, label)?;
            write_single_image_chain_config(
                guest_mem,
                format,
                virtual_size,
                actual_size,
                cluster_size,
            )?;
        }
    }
    Ok(())
}

/// Attach one image with no chain behind it read-only, in slot `idx`.
///
/// Split out of [`attach_image_input_read_only`] because an operation that
/// attaches two inputs puts the second one in a slot that is not slot 0, and
/// because that operation writes its own chain config: two inputs are two
/// segments, and this function describes no segmentation.
fn open_standalone_device(
    image: StandaloneImage,
    sector_size: u64,
    device_set: &mut DeviceSet,
    io_events: &mut Vec<IoEvent>,
    idx: usize,
    label: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let mmio = device_set.device_mmio_base(idx);
    let vq = device_vq_base(idx);
    let capacity = image.opened.device_size;
    // Moved by value into the device, as `run_info` does: the store owns
    // the fetcher, so the child is waited for when the device is dropped,
    // whichever way this function returns.
    let device = VirtioBlockDevice::new(
        image.opened.backing,
        capacity,
        sector_size,
        true, // read-only
        mmio,
        vq,
    );
    debug!(
        "Created {label} device [{idx}] at MMIO 0x{mmio:x} (0 extent(s), {capacity} bytes): \
         a source with no path"
    );
    let device = Arc::new(Mutex::new(device));
    device_set.add_device(Arc::clone(&device), true);
    io_events.push(IoEvent::new(mmio)?);
    Ok(())
}

/// Open the devices a resolved input is read through, from slot `start_idx`,
/// and return how many slots it took.
///
/// For an operation that attaches two unrelated inputs: the slot an input
/// starts at is the caller's to decide, and so is the chain config, because
/// the guest has to be told that the second input is beside the first and not
/// behind it. An operation with one input calls
/// [`attach_image_input_read_only`], which settles both.
pub(crate) fn open_image_input_devices(
    input: ImageInput,
    sector_size: u64,
    device_set: &mut DeviceSet,
    io_events: &mut Vec<IoEvent>,
    start_idx: usize,
    label: &str,
) -> Result<usize, Box<dyn std::error::Error>> {
    match input {
        ImageInput::Chain(chain) => {
            open_chain_devices(&chain, sector_size, device_set, io_events, start_idx, label)
        }
        ImageInput::Standalone(image) => {
            open_standalone_device(*image, sector_size, device_set, io_events, start_idx, label)?;
            Ok(1)
        }
    }
}

/// Write the device entries describing a resolved input, from slot
/// `start_idx`, and return how many slots were written.
///
/// The counterpart of [`open_image_input_devices`] on the config side, and
/// the figure a caller's segment is sized from: it is what the entry writer
/// reports it wrote rather than a count derived from the input, because a
/// chain's writer inserts a slot per external data file.
pub(crate) fn write_image_input_device_entries(
    guest_mem: &GuestMemoryMmap,
    input: &ImageInput,
    devices_base: u64,
    start_idx: usize,
    extent_cursor: &mut usize,
) -> Result<usize, Box<dyn std::error::Error>> {
    match input {
        ImageInput::Chain(chain) => {
            write_chain_device_entries(guest_mem, chain, devices_base, start_idx, extent_cursor)
        }
        ImageInput::Standalone(image) => {
            // The bound the chain writer enforces for itself, enforced here
            // for the same reason: a slot past the array is a write into
            // whatever follows the device entries in guest memory.
            if start_idx >= MAX_CHAIN_DEVICES {
                return Err(format!(
                    "an image needs a device slot at {start_idx}, which exceeds the \
                     maximum of {MAX_CHAIN_DEVICES} devices; refusing to pass a \
                     truncated input to the guest"
                )
                .into());
            }
            write_standalone_device_entry(
                guest_mem,
                devices_base,
                start_idx,
                image.format,
                image.virtual_size,
                image.actual_size,
                image.cluster_size,
            )?;
            Ok(1)
        }
    }
}

#[cfg(test)]
mod image_input_tests {
    //! What an operation reads, answered the same way for a chain of files
    //! and for one image that is not a file. Every assertion here is about
    //! the second case having no path: nothing an operation asks of its
    //! input may be answered by inventing one.
    use super::*;
    use crate::chain::ChainImage;
    use crate::guest_vm::MAX_SECTOR_SIZE;
    use std::path::PathBuf;
    use tempfile::TempDir;

    /// An image with no path, open, described as the parse would describe it.
    fn standalone(name: &str, format: ImageFormat, cluster_size: u32) -> (TempDir, ImageInput) {
        let dir = TempDir::new().expect("temp dir");
        let path = dir.path().join("image");
        std::fs::write(&path, vec![0u8; 4096]).expect("write image");
        let opened = fetch::open_info_input(&fetch::InputSource::Path(path), false, None)
            .expect("open the image");
        (
            dir,
            ImageInput::Standalone(Box::new(StandaloneImage {
                opened,
                name: name.to_string(),
                format,
                virtual_size: 1 << 20,
                actual_size: 4096,
                cluster_size,
            })),
        )
    }

    fn chain_member(path: &str, format: ImageFormat, cluster_size: u32) -> ChainImage {
        ChainImage {
            path: PathBuf::from(path),
            format,
            virtual_size: 1 << 20,
            actual_size: 4096,
            cluster_size,
            backing_file_raw: None,
            flags: 0,
            external_data_files: Vec::new(),
        }
    }

    /// One image is one device, whatever is behind the chain that is not
    /// there: the figure the serial config and an output slot's index are
    /// both taken from.
    #[test]
    fn an_input_with_no_path_is_one_device() {
        let (_dir, input) = standalone("https://host/image.qcow2", ImageFormat::Qcow2, 65536);
        assert_eq!(input.total_devices(), 1);
        assert_eq!(input.top_format(), ImageFormat::Qcow2);
        assert_eq!(input.top_virtual_size(), 1 << 20);
    }

    /// The one member is named by the name the input is reported under --
    /// the URL -- because a host-side refusal has to name the image the
    /// user asked for and there is no path to name instead.
    #[test]
    fn an_input_with_no_path_is_its_own_only_member() {
        let (_dir, input) = standalone("https://host/image.qcow2", ImageFormat::Qcow2, 4 << 20);
        assert_eq!(
            input.members(),
            vec![(
                "https://host/image.qcow2".to_string(),
                ImageFormat::Qcow2,
                4 << 20
            )],
            "a member of an input with no path was not named by its URL"
        );
    }

    /// A chain answers for every image in it, top first, so a check written
    /// against `members` covers a parent as it always did.
    #[test]
    fn a_chain_answers_for_every_image_in_it() {
        let mut built = BackingChain::new(PathOrigin::Argument);
        for member in [
            chain_member("/images/top.qcow2", ImageFormat::Qcow2, 65536),
            chain_member("/images/base.raw", ImageFormat::Raw, 0),
        ] {
            built.push(member);
        }
        let input = ImageInput::Chain(built);
        assert_eq!(input.total_devices(), 2);
        assert_eq!(input.top_format(), ImageFormat::Qcow2);
        assert_eq!(
            input.members(),
            vec![
                ("/images/top.qcow2".to_string(), ImageFormat::Qcow2, 65536),
                ("/images/base.raw".to_string(), ImageFormat::Raw, 0),
            ]
        );
    }

    /// A VMDK descriptor read standalone is refused by name. Its extents
    /// are siblings named relative to a descriptor that has no directory,
    /// so a conversion of one would read the descriptor's text as the
    /// image's bytes. The refusal is asked of the bytes, which is why a
    /// file holding them proves it without a URL.
    #[test]
    fn a_descriptor_with_no_chain_behind_it_is_refused_by_name() {
        let dir = TempDir::new().expect("temp dir");
        let path = dir.path().join("flat.vmdk");
        std::fs::write(&path, b"# Disk DescriptorFile\nversion=1\n").expect("write descriptor");
        let described = describe_standalone_image(
            &fetch::InputSource::Path(path),
            "https://host/flat.vmdk",
            MAX_SECTOR_SIZE,
            false,
            None,
        );
        let message = match described {
            Ok(_) => panic!("a descriptor was described as a standalone image"),
            Err(err) => err.to_string(),
        };
        assert!(
            message.contains("VMDK descriptor") && message.contains("https://host/flat.vmdk"),
            "the descriptor refusal does not name the image and why: {message}"
        );
    }
}

#[cfg(test)]
mod image_input_config_tests {
    //! The chain config written for an input that has no path, alone and
    //! beside another input, read back as the guest's own type.
    use super::*;
    use crate::chain_devices::chain_config_writer_tests::{chain, config_memory, image, read_back};
    use crate::chain_devices::{chain_devices_base, write_chain_config_header};

    /// An input with no path, open, described as the parse would describe
    /// it. Opened from a file because an `OpenedInput` is the real thing in
    /// either case; what is being tested is the config written for an input
    /// that has no chain, not where its bytes come from.
    fn standalone(format: ImageFormat, cluster_size: u32) -> (tempfile::TempDir, ImageInput) {
        let dir = tempfile::TempDir::new().expect("temp dir");
        let path = dir.path().join("image");
        std::fs::write(&path, vec![0u8; 4096]).expect("write image");
        let opened = fetch::open_info_input(&fetch::InputSource::Path(path), false, None)
            .expect("open the image");
        (
            dir,
            ImageInput::Standalone(Box::new(StandaloneImage {
                opened,
                name: "https://host/image".to_string(),
                format,
                virtual_size: 1 << 20,
                actual_size: 4096,
                cluster_size,
            })),
        )
    }

    /// Two inputs with no path sit in successive slots, each its own chain.
    ///
    /// The shape `compare` writes when both of its images are URLs, which
    /// nothing else produces. The guest's own soundness rules are what it
    /// is checked against: a segmentation that does not tile the device
    /// array, or a second input declared as the first's backing file, is
    /// either refused by the guest or answered against the wrong bytes.
    #[test]
    fn two_inputs_with_no_path_each_get_their_own_slot_and_segment() {
        let guest_mem = config_memory();
        let devices_base = chain_devices_base();
        let (_dir1, input1) = standalone(ImageFormat::Qcow2, 65536);
        let (_dir2, input2) = standalone(ImageFormat::Raw, 0);
        let mut extent_count = 0usize;

        let first = write_image_input_device_entries(
            &guest_mem,
            &input1,
            devices_base,
            0,
            &mut extent_count,
        )
        .expect("the first input");
        let second = write_image_input_device_entries(
            &guest_mem,
            &input2,
            devices_base,
            first,
            &mut extent_count,
        )
        .expect("the second input");
        assert_eq!((first, second), (1, 1));
        write_chain_config_header(
            &guest_mem,
            first + second,
            &[
                shared::ChainSegment {
                    first: 0,
                    count: first as u32,
                },
                shared::ChainSegment {
                    first: first as u32,
                    count: second as u32,
                },
            ],
            extent_count,
        )
        .expect("two chains of one");

        let config = read_back(&guest_mem);
        assert!(config.is_valid());
        assert_eq!(config.device_count, 2);
        assert_eq!(config.segment_count, 2);
        assert_eq!((config.segments[0].first, config.segments[0].count), (0, 1));
        assert_eq!((config.segments[1].first, config.segments[1].count), (1, 1));
        // Each slot describes its own image, so the second input is not
        // read with the first's format.
        assert_eq!(
            config.devices[0].format,
            ImageFormat::Qcow2.to_shared_format_u32()
        );
        assert_eq!(
            config.devices[1].format,
            ImageFormat::Raw.to_shared_format_u32()
        );
        assert!(config.segmentation_covers(2));
        assert!(config.data_devices_are_owned(2));
        assert!(config.extents_are_sound(2));
    }

    /// A chain and an input with no path pack into one device array: the
    /// slot an input starts at is the caller's, so the mixed case needs no
    /// arm of its own.
    #[test]
    fn a_chain_and_an_input_with_no_path_pack_into_successive_slots() {
        let guest_mem = config_memory();
        let devices_base = chain_devices_base();
        let chained = ImageInput::Chain(chain(vec![
            image(ImageFormat::Qcow2, 0, &[]),
            image(ImageFormat::Raw, 0, &[]),
        ]));
        let (_dir, standalone_input) = standalone(ImageFormat::Qcow2, 65536);
        let mut extent_count = 0usize;

        let first = write_image_input_device_entries(
            &guest_mem,
            &chained,
            devices_base,
            0,
            &mut extent_count,
        )
        .expect("the chain");
        let second = write_image_input_device_entries(
            &guest_mem,
            &standalone_input,
            devices_base,
            first,
            &mut extent_count,
        )
        .expect("the input with no path");
        assert_eq!((first, second), (2, 1));
        write_chain_config_header(
            &guest_mem,
            first + second,
            &[
                shared::ChainSegment {
                    first: 0,
                    count: first as u32,
                },
                shared::ChainSegment {
                    first: first as u32,
                    count: second as u32,
                },
            ],
            extent_count,
        )
        .expect("a chain beside one image");

        let config = read_back(&guest_mem);
        assert!(config.is_valid());
        assert_eq!(config.device_count, 3);
        assert_eq!((config.segments[1].first, config.segments[1].count), (2, 1));
        assert!(config.segmentation_covers(3));
        assert!(config.data_devices_are_owned(3));
    }

    /// An input with no path is refused a slot past the device array, the
    /// bound the chain writer enforces for itself: a slot the guest cannot
    /// hold is a write into whatever follows the entries.
    #[test]
    fn an_input_with_no_path_is_refused_a_slot_past_the_device_array() {
        let guest_mem = config_memory();
        let (_dir, input) = standalone(ImageFormat::Qcow2, 65536);
        let mut extent_count = 0usize;
        let err = write_image_input_device_entries(
            &guest_mem,
            &input,
            chain_devices_base(),
            MAX_CHAIN_DEVICES,
            &mut extent_count,
        )
        .expect_err("slot 16 is past the device array");
        assert!(
            err.to_string().contains(&MAX_CHAIN_DEVICES.to_string()),
            "message must name the bound: {err}"
        );
    }
}
