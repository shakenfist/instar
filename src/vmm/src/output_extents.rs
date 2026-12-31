//! The extent table of an output made of several extent files: laying the
//! extents out as the one device the guest writes them all through, and
//! writing the config page that tells the guest where each one begins.
//!
//! What a subformat puts in an extent, and what its extent files are called,
//! does not belong here. Nor does the read side, where an image being read
//! names its extents.

use std::path::PathBuf;

use log::debug;
use vm_memory::{Bytes, GuestAddress, GuestMemoryMmap};

use crate::guest_vm::OUTPUT_CONFIG_ADDR;

/// The 512-byte unit sparse VMDK counts its sectors in, whatever
/// sector size the virtio device is configured with.
///
/// An alias of `shared::VMDK_SECTOR_SIZE` rather than a second 512:
/// the rounding this name is used for is what makes a read-side
/// extent boundary land on a sector, and the write side's extent
/// table requires the same of its reserved runs, so the two cannot be
/// allowed to drift apart.
pub(crate) const VMDK_SECTOR_SIZE: u64 = shared::VMDK_SECTOR_SIZE;

/// What one extent of a multi-extent output is to hold, before the
/// layout decides where on the device it lands.
///
/// The span and the kind are what a caller asking for an output knows:
/// how much of the virtual disk this extent covers, and whether its
/// file is to be those sectors byte for byte or a sparse image of its
/// own. `shared::OutputExtent::reserved_length` is not here because it
/// is what [`layout_output_extents`] works out from them: the room an
/// extent's file is given on the device is the device's business, and
/// the extent's span is not the same quantity.
///
/// A structure rather than a `(u64, u32)` tuple because an extent's run
/// is not always its span: a sparse extent's file holds its header, its
/// grain directory and its grain tables as well as the grains, and the
/// run must have room for them. How much room is the sparse geometry's
/// to say, so the caller carries it in `metadata_length` and the layout
/// only adds it. The host reserves that room; it does not know what
/// goes in it.
#[derive(Debug, Clone, Copy)]
pub(crate) struct OutputExtentRequest {
    /// Bytes of the virtual disk this extent covers, which is the
    /// sector count the descriptor written for the output declares for
    /// it. A whole number of [`VMDK_SECTOR_SIZE`] sectors and never
    /// zero.
    pub(crate) virtual_span: u64,

    /// How the extent's file is to hold its span.
    pub(crate) kind: crate::chain::VmdkExtentKind,

    /// Bytes of the extent's file that hold something other than the
    /// span's grains, on top of the span: a sparse extent's is its
    /// geometry's `metadata_len_bytes`, and a flat extent's is zero,
    /// because its file is the span byte for byte. The extent's run is
    /// reserved to hold `virtual_span + metadata_length`.
    ///
    /// [`layout_output_extents`] refuses a flat request stating a
    /// non-zero one, rather than reserving room no writer will fill.
    pub(crate) metadata_length: u64,
}

/// A multi-extent output's extent table, the capacity of the device its
/// runs tile, and the sector size they were rounded to: one value,
/// because the three have to agree and nothing downstream can tell that
/// they do not.
///
/// The safety properties of a multi-extent output -- a write routed to
/// the one file whose run contains it, a write spanning two runs
/// refused, the guest resolving a virtual offset to the right extent
/// base -- all hold only while the store's member lengths, the table the
/// guest reads, and the device's capacity and sector size are readings
/// of one layout. They used to be four independently computed
/// quantities, so a caller that computed any of them twice got a store
/// whose boundaries were not the ones the guest resolved against, and
/// nothing on either side could notice: every piece was internally
/// consistent.
///
/// So the only way to get one of these is to lay a request list out with
/// [`layout_output_extents`], which computes all three from the
/// requests; no constructor outside tests (this module's and
/// `vmdk_create`'s) takes them separately, and the fields are private
/// so none can be replaced afterwards.
/// [`OutputExtentTable::members`] is likewise the only thing that pairs
/// the runs with the files that hold them, which is what keeps
/// `BackingStore::open_concatenated_rw`'s plain `&[(PathBuf, u64)]`
/// honest without that constructor having to know what an extent table
/// is.
pub(crate) struct OutputExtentTable {
    /// The extents, in layout order, tiling the device from offset zero.
    extents: Vec<shared::OutputExtent>,

    /// The byte capacity the output device is built with: where the last
    /// run ends.
    ///
    /// The reserved runs and not the spans. A run is the room the device
    /// gives an extent's file and a span is the part of the virtual disk
    /// that file holds, and the two are only equal for a flat extent
    /// whose span is already whole device sectors. A capacity summed from
    /// the spans would be short of the device the extents were laid out
    /// in, so the last extent's run would hang off the end of it.
    device_capacity: u64,

    /// The sector size the output device is built with, which is what
    /// the runs were rounded up to.
    sector_size: u64,
}

impl OutputExtentTable {
    /// The extents, in layout order.
    pub(crate) fn extents(&self) -> &[shared::OutputExtent] {
        &self.extents
    }

    /// The byte capacity the output device must be built with.
    pub(crate) fn device_capacity(&self) -> u64 {
        self.device_capacity
    }

    /// The sector size the output device must be built with.
    pub(crate) fn sector_size(&self) -> u64 {
        self.sector_size
    }

    /// Pair each extent's reserved run with the file that is to hold it,
    /// in layout order, for `BackingStore::open_concatenated_rw`.
    ///
    /// The store's member lengths come from here and from nowhere else,
    /// which is what makes the boundaries the store refuses to write
    /// across the boundaries the table publishes. A caller holding both
    /// the table and a list of paths has nothing left to compute.
    ///
    /// A path list of the wrong length is a caller bug and is refused
    /// rather than truncated or padded: a store opened from a prefix of
    /// the table would be short of the device the guest was told about,
    /// and one padded from nothing would have members the descriptor
    /// does not name. The message is a fragment, so the caller can put
    /// its own operation's name in front of it.
    pub(crate) fn members(&self, paths: &[PathBuf]) -> Result<Vec<(PathBuf, u64)>, String> {
        if paths.len() != self.extents.len() {
            return Err(format!(
                "{} extent files for an output extent table of {} extents",
                paths.len(),
                self.extents.len()
            ));
        }
        Ok(paths
            .iter()
            .cloned()
            .zip(self.extents.iter().map(|extent| extent.reserved_length))
            .collect())
    }

    /// A table assembled from parts rather than laid out, for the tests
    /// of the refusals [`write_output_config`] and the store constructor
    /// make.
    ///
    /// Those refusals are the host catching itself writing a page the
    /// guest would decline, and a laid-out table cannot reach them --
    /// which is the point of this type and is why they are otherwise
    /// untestable. Gated to tests so that the invariant the type exists
    /// for still holds everywhere an image is written.
    #[cfg(test)]
    pub(crate) fn from_parts(
        extents: Vec<shared::OutputExtent>,
        device_capacity: u64,
        sector_size: u64,
    ) -> Self {
        Self {
            extents,
            device_capacity,
            sector_size,
        }
    }
}

/// Lay a multi-extent output's extents out as the one device the guest
/// writes them all through.
///
/// The reserved runs tile the device from offset zero in request order,
/// so extent *k + 1* begins exactly where *k*'s run ends. That exactness
/// is what lets the host route a write to the one file whose run
/// contains it, and lets a write that would leave that run be refused
/// rather than divided between two files.
///
/// What each extent reserves is its span plus its metadata length,
/// rounded up to `sector_size`, the sector size the output device is
/// built with -- deliberately not to [`VMDK_SECTOR_SIZE`], which is the
/// rule the extent table's own soundness check applies. That rule is
/// necessary and not sufficient.
/// The guest writes through virtio in whole device sectors, so a
/// boundary inside a device sector leaves a sector of the device that no
/// write can ever reach: every write covering it spans two runs, and
/// such a write is refused. `--output-sector-size` defaults to 65536 and
/// an uncompressed VMDK output is built with exactly that, while a full
/// split extent is two gigabytes, which is a whole number of 64 KiB
/// sectors. So every extent but the last is device-sector aligned by
/// accident, and the last -- the remainder -- is the one where the
/// hazard is. Rounding here is what closes it, because the table's own
/// check is a function of the table alone and cannot see how large the
/// device's sectors are.
///
/// The cost is that the last extent's run can be up to one device sector
/// longer than its span needs, which is a run reserved rather than a
/// file written: trimming an extent's file to the length it ended up
/// wanting is a separate step, taken once the guest has finished writing
/// it.
///
/// The capacity the output device is to be built with comes back in the
/// [`OutputExtentTable`] rather than being left for the caller to sum,
/// because a caller that summed it differently would build a device the
/// published table does not fit.
pub(crate) fn layout_output_extents(
    requests: &[OutputExtentRequest],
    sector_size: u64,
) -> Result<OutputExtentTable, Box<dyn std::error::Error>> {
    if requests.is_empty() {
        return Err(
            "an output made of extent files must have at least one extent; refusing to \
             describe an output with none"
                .into(),
        );
    }

    // The guest's table is a fixed array in a page of its own, so an
    // output with more extents than it holds is refused rather than
    // described as far as the table reaches -- which would be an image
    // whose later extents the guest never learns the base of, and lays
    // at the start of the device instead.
    if requests.len() > shared::MAX_OUTPUT_EXTENTS {
        return Err(format!(
            "an output of {} extents has more than the {} the guest's output extent \
             table holds; refusing to describe part of it",
            requests.len(),
            shared::MAX_OUTPUT_EXTENTS
        )
        .into());
    }

    // Rounding to a sector size that is not itself whole 512-byte
    // sectors would produce runs the guest's own soundness check
    // refuses, so the page would be written and then declined. Refused
    // here, where the sector size came from, rather than at the writer,
    // where the run it produced is all that is left to name.
    if sector_size == 0 || !sector_size.is_multiple_of(VMDK_SECTOR_SIZE) {
        return Err(format!(
            "output device sector size {sector_size} is not a whole number of \
             {VMDK_SECTOR_SIZE}-byte sectors; an extent run rounded up to it would not \
             be one the guest accepts"
        )
        .into());
    }

    let mut laid_out = Vec::with_capacity(requests.len());
    let mut device_offset = 0u64;
    for (index, request) in requests.iter().enumerate() {
        if request.virtual_span == 0 {
            return Err(format!(
                "output extent {index} covers no part of the virtual disk; an extent \
                 with no span is not one a descriptor could name"
            )
            .into());
        }

        // The span is stated in a descriptor line in sectors, so one
        // that is not a whole sector cannot be written into a line and
        // is refused rather than rounded here: rounding it would leave
        // the stated spans summing to something other than the capacity
        // the image declares, and nothing afterwards says which extent
        // was adjusted.
        if !request.virtual_span.is_multiple_of(VMDK_SECTOR_SIZE) {
            return Err(format!(
                "output extent {index} covers {} bytes of the virtual disk, which is \
                 not a whole number of the {VMDK_SECTOR_SIZE}-byte sectors a \
                 descriptor states a span in",
                request.virtual_span
            )
            .into());
        }

        // A flat extent's file is its span byte for byte, so it has no
        // metadata to reserve room for. Refused here rather than laid
        // out with room nothing will fill: a reservation no writer uses
        // is not a failure anything downstream notices, so the only
        // place it can be caught is where the request is read.
        if matches!(request.kind, crate::chain::VmdkExtentKind::Flat)
            && request.metadata_length != 0
        {
            return Err(format!(
                "output extent {index} is flat but asks for {} bytes of metadata room; a \
                 flat extent's file is its span byte for byte and has no metadata",
                request.metadata_length
            )
            .into());
        }

        let too_long = || -> Box<dyn std::error::Error> {
            format!(
                "an output of {} extents does not fit one device's address space",
                requests.len()
            )
            .into()
        };
        let reserved_length = request
            .virtual_span
            .checked_add(request.metadata_length)
            .and_then(|room| room.checked_next_multiple_of(sector_size))
            .ok_or_else(too_long)?;
        let next_offset = device_offset
            .checked_add(reserved_length)
            .ok_or_else(too_long)?;

        laid_out.push(shared::OutputExtent {
            device_offset,
            reserved_length,
            virtual_span: request.virtual_span,
            kind: match request.kind {
                crate::chain::VmdkExtentKind::Flat => shared::OutputExtent::KIND_FLAT,
                crate::chain::VmdkExtentKind::Sparse => shared::OutputExtent::KIND_SPARSE,
            },
            _reserved: 0,
        });
        device_offset = next_offset;
    }

    // `device_offset` is where the last run ends, and it is the sum the
    // loop already checked for overflow, so the device's capacity is
    // read off the layout rather than summed a second time.
    Ok(OutputExtentTable {
        extents: laid_out,
        device_capacity: device_offset,
        sector_size,
    })
}

/// Byte address in guest memory of the output config's extent table.
///
/// `OutputExtent` is 8-aligned and the count before it is a `u32`, so
/// the four bytes of padding the structure names are part of this
/// distance: a writer that put the table four bytes earlier would write
/// its first entry across the padding and the count.
const fn output_extents_base() -> u64 {
    OUTPUT_CONFIG_ADDR + 16
}

// The writer addresses each entry by its stride from that base, so the
// page has to hold the whole table: one the host could fill past the
// page's end would write into the guard gap that keeps a data page
// overrun away from the virtqueues. The structure's own fit is asserted
// beside its definition in the shared crate; this is the arithmetic the
// writer does, which that assert does not cover.
const _: () = assert!(
    16 + shared::MAX_OUTPUT_EXTENTS * core::mem::size_of::<shared::OutputExtent>()
        <= shared::OUTPUT_CONFIG_MAX_SIZE,
    "the output config's extent table does not fit the page at OUTPUT_CONFIG_ADDR"
);

/// Write the output extent table to guest memory at
/// `OUTPUT_CONFIG_ADDR`, for an output whose bytes are several extent
/// files behind one device.
///
/// This is how the guest learns where the boundaries are. Without it a
/// sparse split image would be written wrongly and silently -- every
/// extent's header and grain directory laid at the start of the device,
/// which is the first file -- because nothing in the data says where one
/// extent's metadata belongs.
///
/// The device's capacity and its sector size come out of the same
/// [`OutputExtentTable`] as the extents, so the page cannot describe a
/// device other than the one the extents were laid out in. They are
/// still checked against the table rather than taken on trust, because
/// the guest checks the same thing from its own side and a page it
/// declines is the host disagreeing with itself: nothing here is a
/// statement about the image the user asked for, so a refusal is
/// reported as an internal error and not as a bad input.
///
/// Every refusal below is a page the guest would decline or act on
/// wrongly, and each is refused here where the figures have names,
/// rather than left to a guest whose only channel is a debug line. A
/// laid-out table satisfies all of them by construction; what they catch
/// is a table assembled some other way.
pub(crate) fn write_output_config(
    guest_mem: &GuestMemoryMmap,
    table: &OutputExtentTable,
) -> Result<(), Box<dyn std::error::Error>> {
    let extents = table.extents();
    let device_capacity = table.device_capacity();
    let sector_size = table.sector_size();

    // Layout matches shared::OutputConfig exactly:
    // - magic: u32 (offset 0)
    // - version: u32 (offset 4)
    // - extent_count: u32 (offset 8)
    // - _pad: u32 (offset 12)
    // - extents: [OutputExtent; 64] (offset 16)
    // - _reserved: [u8; 64] (offset 2064)
    //
    // OutputExtent layout (32 bytes each):
    // - device_offset: u64 (offset 0)
    // - reserved_length: u64 (offset 8)
    // - virtual_span: u64 (offset 16)
    // - kind: u32 (offset 24)
    // - _reserved: u32 (offset 28)
    //
    // This header is not laid out like the chain config's, which is
    // magic, device_count, version, segment_count: its count is at +4
    // and its version at +8, and this page has them the other way
    // round. The two offsets carried over from write_chain_config_header
    // would write a version where the count belongs and a count where
    // the version does, which is the one wrong page the guest's version
    // check cannot refuse, because a small count and a version of 1 are
    // both plausible in either field.
    // `output_config_page_is_laid_out_by_hand` pins the offsets used
    // here against hand-computed numbers.
    if extents.is_empty() {
        return Err(
            "internal error: refusing to write an output config naming no extents; a \
             config with none does not describe an output"
                .into(),
        );
    }
    if extents.len() > shared::MAX_OUTPUT_EXTENTS {
        return Err(format!(
            "internal error: an output config of {} extents has more than the {} the \
             guest's output extent table holds",
            extents.len(),
            shared::MAX_OUTPUT_EXTENTS
        )
        .into());
    }
    if sector_size == 0 || !sector_size.is_multiple_of(VMDK_SECTOR_SIZE) {
        return Err(format!(
            "internal error: output device sector size {sector_size} is not a whole \
             number of {VMDK_SECTOR_SIZE}-byte sectors"
        )
        .into());
    }

    // The guest writes through virtio in whole device sectors, so a run
    // that is not whole device sectors puts a boundary inside a sector,
    // and every write covering that sector spans two runs and is
    // refused. The sector is then unwritable for the life of the image,
    // and the table's own soundness check says yes to it: that check
    // holds runs to 512 bytes, which this is stricter than and has to
    // be, because only this side knows how large the device's sectors
    // are.
    for (index, extent) in extents.iter().enumerate() {
        if !extent.reserved_length.is_multiple_of(sector_size) {
            return Err(format!(
                "internal error: output extent {index} reserves {} bytes, which is not \
                 a whole number of the output device's {sector_size}-byte sectors; the \
                 boundary would fall inside a sector no write could reach",
                extent.reserved_length
            )
            .into());
        }
    }

    // A device whose byte capacity is not whole sectors has the same
    // hazard at its end, and the guest cannot see it: virtio advertises
    // a capacity in sectors, rounded up, so the guest is told about a
    // last sector the device only partly has.
    if !device_capacity.is_multiple_of(sector_size) {
        return Err(format!(
            "internal error: output device capacity {device_capacity} is not a whole \
             number of its own {sector_size}-byte sectors"
        )
        .into());
    }

    // Asked of the guest's own predicates rather than restated here.
    // They are what the guest gates the page on, so a second copy of
    // their rules on this side is a second thing to keep in step, and
    // the failure if it drifts is a page written and then declined with
    // nothing on this side admitting why.
    let mut config = shared::OutputConfig::new();
    config.extent_count = extents.len() as u32;
    config.extents[..extents.len()].copy_from_slice(extents);
    if !config.is_valid() || !config.extents_are_sound() {
        return Err(
            "internal error: the output config's extent table is not one the guest \
             accepts; its extents must tile the device from zero with no gap and no \
             overlap, each stating a kind and whole-sector run and span"
                .into(),
        );
    }

    // The same comparison the guest makes before it writes anything,
    // made here as well because the guest's refusal arrives as a debug
    // line from inside the sandbox and this one names both figures. The
    // runs tile the device from zero, so their total is the device
    // address the last run ends at, and a device shorter than that has
    // extents whose bytes have nowhere to go.
    let reserved_total = extents
        .iter()
        .try_fold(0u64, |total, extent| {
            total.checked_add(extent.reserved_length)
        })
        .ok_or_else(|| -> Box<dyn std::error::Error> {
            "internal error: an output config's reserved runs do not fit one device's \
             address space"
                .into()
        })?;
    // The guest's comparison is `<=`, so a total that is exactly the
    // device is the accepted case, not the boundary one past it.
    if reserved_total > device_capacity {
        return Err(format!(
            "internal error: an output config of {} extents reserves {reserved_total} \
             bytes of a {device_capacity}-byte output device",
            extents.len()
        )
        .into());
    }

    // The magic and the version come from the shared crate the guest is
    // built against, not from copies kept here: two definitions let a
    // change reach one side only, which is the skew the version field
    // exists to refuse.
    guest_mem.write_obj(
        shared::OutputConfig::MAGIC,
        GuestAddress(OUTPUT_CONFIG_ADDR),
    )?;
    guest_mem.write_obj(
        shared::OutputConfig::VERSION,
        GuestAddress(OUTPUT_CONFIG_ADDR + 4),
    )?;
    guest_mem.write_obj(extents.len() as u32, GuestAddress(OUTPUT_CONFIG_ADDR + 8))?;
    // The padding is written rather than left as found. The guest reads
    // the page as a structure, so those four bytes are part of the value
    // whether a reader looks at them or not, and a page written over an
    // earlier one would otherwise keep its predecessor's.
    guest_mem.write_obj(0u32, GuestAddress(OUTPUT_CONFIG_ADDR + 12))?;

    // The stride is the entry's own size rather than a literal 32, for
    // the reason the chain writer derives its device stride: a field
    // added to the entry moves every entry after it, and a literal
    // would stay behind.
    let extents_base = output_extents_base();
    let stride = core::mem::size_of::<shared::OutputExtent>() as u64;
    for (index, extent) in extents.iter().enumerate() {
        let entry = extents_base + index as u64 * stride;
        guest_mem.write_obj(extent.device_offset, GuestAddress(entry))?;
        guest_mem.write_obj(extent.reserved_length, GuestAddress(entry + 8))?;
        guest_mem.write_obj(extent.virtual_span, GuestAddress(entry + 16))?;
        guest_mem.write_obj(extent.kind, GuestAddress(entry + 24))?;
        guest_mem.write_obj(0u32, GuestAddress(entry + 28))?;
    }

    debug!(
        "Wrote output config at 0x{OUTPUT_CONFIG_ADDR:x} ({} extents, {reserved_total} \
         bytes reserved of a {device_capacity}-byte device in {sector_size}-byte sectors)",
        extents.len()
    );

    Ok(())
}

#[cfg(test)]
mod output_config_writer_tests {
    //! The output extent table the host writes for an output made of
    //! several extent files, read back as the guest's own type and
    //! checked against the rules the guest checks it with.
    use super::*;
    use crate::chain::VmdkExtentKind::{Flat, Sparse};

    /// The sector size an uncompressed VMDK output's device is built
    /// with, which is what `--output-sector-size` defaults to.
    const DEVICE_SECTOR: u64 = 65536;

    fn request(virtual_span: u64, kind: crate::chain::VmdkExtentKind) -> OutputExtentRequest {
        OutputExtentRequest {
            virtual_span,
            kind,
            metadata_length: 0,
        }
    }

    fn request_with_metadata(
        virtual_span: u64,
        kind: crate::chain::VmdkExtentKind,
        metadata_length: u64,
    ) -> OutputExtentRequest {
        OutputExtentRequest {
            virtual_span,
            kind,
            metadata_length,
        }
    }

    /// The message a refused layout carries.
    ///
    /// The layout returns a table of the guest's own extent type, which
    /// derives no `Debug` -- none of the structures on that page do --
    /// so the `Ok` side cannot be unwrapped by `expect_err`, and `what`
    /// says what the call was expected to refuse.
    fn refusal(
        result: Result<OutputExtentTable, Box<dyn std::error::Error>>,
        what: &str,
    ) -> String {
        match result {
            Ok(table) => panic!(
                "{what} (laid out {} extents instead)",
                table.extents().len()
            ),
            Err(err) => err.to_string(),
        }
    }

    /// Guest memory covering the whole output config page.
    fn config_memory() -> GuestMemoryMmap {
        GuestMemoryMmap::<()>::from_ranges(&[(
            GuestAddress(OUTPUT_CONFIG_ADDR),
            shared::OUTPUT_CONFIG_MAX_SIZE,
        )])
        .expect("guest memory")
    }

    /// Read the page back out of guest memory as the type the guest
    /// parses it with.
    fn read_back(guest_mem: &GuestMemoryMmap) -> shared::OutputConfig {
        let mut bytes = [0u8; core::mem::size_of::<shared::OutputConfig>()];
        guest_mem
            .read_slice(&mut bytes, GuestAddress(OUTPUT_CONFIG_ADDR))
            .expect("read back");
        // SAFETY: OutputConfig is repr(C) and made of integers only, so
        // every bit pattern is a valid value; read_unaligned copies it
        // out of a byte buffer with no alignment of its own.
        unsafe { core::ptr::read_unaligned(bytes.as_ptr() as *const shared::OutputConfig) }
    }

    // The host writes these offsets one field at a time rather than
    // copying a structure in, so they are an ABI and asserted as
    // numbers. The chain config's header has its count where this one
    // has its version, so a writer that carried those offsets over
    // writes a plausible page: here the count would read 1 and the
    // version 2, and both assertions below fail.
    #[test]
    fn output_config_page_is_laid_out_by_hand() {
        let guest_mem = config_memory();
        let table = layout_output_extents(
            &[
                request(DEVICE_SECTOR, Flat),
                request_with_metadata(2 * DEVICE_SECTOR, Sparse, DEVICE_SECTOR),
            ],
            DEVICE_SECTOR,
        )
        .expect("layout");
        assert_eq!(table.device_capacity(), 4 * DEVICE_SECTOR);
        write_output_config(&guest_mem, &table).expect("write the page");

        let at_u32 = |offset: u64| {
            guest_mem
                .read_obj::<u32>(GuestAddress(OUTPUT_CONFIG_ADDR + offset))
                .expect("read a u32")
        };
        let at_u64 = |offset: u64| {
            guest_mem
                .read_obj::<u64>(GuestAddress(OUTPUT_CONFIG_ADDR + offset))
                .expect("read a u64")
        };
        assert_eq!(at_u32(0), shared::OutputConfig::MAGIC);
        assert_eq!(at_u32(4), 1, "the version is at +4, not the extent count");
        assert_eq!(at_u32(8), 2, "the extent count is at +8, not the version");
        assert_eq!(at_u32(12), 0, "the padding is written, not left as found");

        // The first entry starts at +16, past the padding, and each one
        // is 32 bytes: device_offset, reserved_length, virtual_span,
        // then the kind and its reserved word.
        assert_eq!(at_u64(16), 0);
        assert_eq!(at_u64(24), DEVICE_SECTOR);
        assert_eq!(at_u64(32), DEVICE_SECTOR);
        assert_eq!(at_u32(40), shared::OutputExtent::KIND_FLAT);
        assert_eq!(at_u32(44), 0);
        assert_eq!(at_u64(48), DEVICE_SECTOR);
        assert_eq!(at_u64(56), 3 * DEVICE_SECTOR);
        assert_eq!(at_u64(64), 2 * DEVICE_SECTOR);
        assert_eq!(at_u32(72), shared::OutputExtent::KIND_SPARSE);
        assert_eq!(at_u32(76), 0);
    }

    // The page is checked with the guest's own predicates rather than a
    // copy of their rules, which is the only check that cannot drift
    // from what the guest will actually do with the page.
    #[test]
    fn output_config_the_host_writes_is_one_the_guest_accepts() {
        let guest_mem = config_memory();
        let spans = [2 * DEVICE_SECTOR, 5 * DEVICE_SECTOR, DEVICE_SECTOR];
        let metadata = DEVICE_SECTOR;
        let table = layout_output_extents(
            &[
                request(spans[0], Flat),
                request_with_metadata(spans[1], Sparse, metadata),
                request(spans[2], Flat),
            ],
            DEVICE_SECTOR,
        )
        .expect("layout");
        assert_eq!(table.device_capacity(), 9 * DEVICE_SECTOR);
        assert_eq!(table.sector_size(), DEVICE_SECTOR);
        write_output_config(&guest_mem, &table).expect("write");

        let config = read_back(&guest_mem);
        assert!(config.is_valid(), "the guest must accept the header");
        assert!(
            config.extents_are_sound(),
            "the guest must accept the extent table"
        );
        assert_eq!(config.extent_count, 3);
        assert_eq!(config._pad, 0);
        assert_eq!(
            config
                .extents()
                .iter()
                .map(|e| (e.device_offset, e.reserved_length, e.virtual_span, e.kind))
                .collect::<Vec<_>>(),
            vec![
                (0, spans[0], spans[0], shared::OutputExtent::KIND_FLAT),
                (
                    spans[0],
                    spans[1] + metadata,
                    spans[1],
                    shared::OutputExtent::KIND_SPARSE
                ),
                (
                    spans[0] + spans[1] + metadata,
                    spans[2],
                    spans[2],
                    shared::OutputExtent::KIND_FLAT
                ),
            ],
            "the table the guest reads is the one the host laid out"
        );
    }

    // A sparse extent's file holds its metadata as well as its grains,
    // so its run covers both.
    #[test]
    fn layout_output_extents_reserves_a_sparse_extents_metadata_beside_its_span() {
        let span = 4 * DEVICE_SECTOR;
        let metadata = 2 * DEVICE_SECTOR;
        let table = layout_output_extents(
            &[request_with_metadata(span, Sparse, metadata)],
            DEVICE_SECTOR,
        )
        .expect("layout");
        let extents = table.extents();

        assert_eq!(extents[0].reserved_length, span + metadata);
        assert_eq!(
            extents[0].virtual_span, span,
            "the span is what the descriptor states and does not grow"
        );
    }

    // Metadata that is not a whole number of device sectors is what
    // pushes a run past a sector boundary, and the rounding absorbs it.
    #[test]
    fn layout_output_extents_rounds_metadata_that_crosses_a_device_sector_boundary() {
        let span = 3 * DEVICE_SECTOR;
        let metadata = VMDK_SECTOR_SIZE;
        let table = layout_output_extents(
            &[
                request_with_metadata(span, Sparse, metadata),
                request(DEVICE_SECTOR, Flat),
            ],
            DEVICE_SECTOR,
        )
        .expect("layout");
        let extents = table.extents();

        assert_eq!(
            extents[0].reserved_length,
            4 * DEVICE_SECTOR,
            "the metadata takes the run into a fourth device sector"
        );
        assert_eq!(
            extents[1].device_offset,
            4 * DEVICE_SECTOR,
            "the next run begins on a device sector boundary"
        );
    }

    // Only the extent with metadata grows; a flat extent beside it is
    // reserved exactly as it was before metadata was stated.
    #[test]
    fn layout_output_extents_grows_only_the_sparse_extents_run_in_a_mixed_layout() {
        let metadata = 3 * DEVICE_SECTOR;
        let table = layout_output_extents(
            &[
                request(2 * DEVICE_SECTOR, Flat),
                request_with_metadata(2 * DEVICE_SECTOR, Sparse, metadata),
                request(DEVICE_SECTOR + VMDK_SECTOR_SIZE, Flat),
            ],
            DEVICE_SECTOR,
        )
        .expect("layout");
        let extents = table.extents();

        assert_eq!(extents[0].reserved_length, 2 * DEVICE_SECTOR);
        assert_eq!(extents[1].device_offset, 2 * DEVICE_SECTOR);
        assert_eq!(extents[1].reserved_length, 2 * DEVICE_SECTOR + metadata);
        assert_eq!(extents[2].device_offset, 7 * DEVICE_SECTOR);
        assert_eq!(extents[2].reserved_length, 2 * DEVICE_SECTOR);
    }

    // A full split extent is a whole number of device sectors by
    // accident, and the last extent is a remainder that need not be.
    // Rounding to 512 would leave its run ending inside a device sector,
    // which the table's own soundness check accepts and no write can
    // ever reach.
    #[test]
    fn layout_output_extents_rounds_a_remainder_to_the_devices_sector() {
        let full = 2 * 1024 * 1024 * 1024u64;
        let remainder = 3 * DEVICE_SECTOR + VMDK_SECTOR_SIZE;
        let table = layout_output_extents(
            &[request(full, Flat), request(remainder, Flat)],
            DEVICE_SECTOR,
        )
        .expect("layout");
        let extents = table.extents();

        assert_eq!(extents[0].reserved_length, full, "a full extent is exact");
        assert_eq!(
            extents[1].reserved_length,
            4 * DEVICE_SECTOR,
            "the remainder is rounded to the device's sector, not to {VMDK_SECTOR_SIZE}"
        );
        assert_ne!(
            extents[1].reserved_length,
            remainder.next_multiple_of(VMDK_SECTOR_SIZE),
            "rounding to the ABI's sector would be a shorter run"
        );
        assert_eq!(
            extents[1].virtual_span, remainder,
            "the span is what the descriptor states and is not rounded"
        );
        assert_eq!(extents[1].device_offset, full, "the runs tile from zero");
        assert_eq!(
            table.device_capacity(),
            full + 4 * DEVICE_SECTOR,
            "the device is the runs, not the spans"
        );
    }

    /// One extent of `reserved_length` bytes, whole 512-byte sectors,
    /// covering its own run.
    ///
    /// Hand-built, for the writer's refusals: a laid-out table rounds
    /// every run to its own device's sector size, so a run that is not
    /// whole device sectors is not something [`layout_output_extents`]
    /// can produce. That is the invariant the table type exists for, and
    /// it is why these tests assemble one from parts.
    fn hand_built_extent(reserved_length: u64) -> shared::OutputExtent {
        shared::OutputExtent {
            device_offset: 0,
            reserved_length,
            virtual_span: reserved_length,
            kind: shared::OutputExtent::KIND_FLAT,
            _reserved: 0,
        }
    }

    // The refusal is the device's sector size and not the ABI's: the
    // same table is written when the device's sectors are the ABI's.
    #[test]
    fn write_output_config_refuses_a_run_that_is_not_whole_device_sectors() {
        let guest_mem = config_memory();
        let extents = vec![hand_built_extent(3 * VMDK_SECTOR_SIZE)];

        let table = OutputExtentTable::from_parts(extents.clone(), DEVICE_SECTOR, DEVICE_SECTOR);
        let err = write_output_config(&guest_mem, &table)
            .expect_err("a run inside a device sector must be refused")
            .to_string();
        assert!(err.contains(&DEVICE_SECTOR.to_string()), "{err}");
        assert!(
            err.contains(&(3 * VMDK_SECTOR_SIZE).to_string()),
            "names the run: {err}"
        );
        assert!(
            err.contains("no write could reach"),
            "says what the cost is: {err}"
        );

        let on_abi_sectors =
            OutputExtentTable::from_parts(extents, 3 * VMDK_SECTOR_SIZE, VMDK_SECTOR_SIZE);
        write_output_config(&guest_mem, &on_abi_sectors)
            .expect("the same table on a 512-byte-sector device is whole sectors");
    }

    // The guest compares the reserved total with the device's bytes and
    // accepts equality, so the equal case is the one that must be
    // written. One byte past it is not a case the other rules leave
    // reachable -- every run and the capacity itself are whole device
    // sectors -- so the smallest overrun there is is one sector, and
    // that is what is asserted.
    #[test]
    fn write_output_config_refuses_a_table_the_device_cannot_hold() {
        let guest_mem = config_memory();
        let table = layout_output_extents(
            &[request(DEVICE_SECTOR, Flat), request(DEVICE_SECTOR, Flat)],
            DEVICE_SECTOR,
        )
        .expect("layout");
        let reserved_total = table.device_capacity();
        assert_eq!(reserved_total, 2 * DEVICE_SECTOR);

        write_output_config(&guest_mem, &table)
            .expect("a total exactly the device's capacity is accepted");

        // A device shorter than the runs the table publishes, which the
        // layout cannot produce: it sizes the device to the runs.
        let short = OutputExtentTable::from_parts(
            table.extents().to_vec(),
            reserved_total - DEVICE_SECTOR,
            DEVICE_SECTOR,
        );
        let err = write_output_config(&guest_mem, &short)
            .expect_err("a total past the device's capacity must be refused")
            .to_string();
        assert!(err.contains(&reserved_total.to_string()), "{err}");
        assert!(
            err.contains(&(reserved_total - DEVICE_SECTOR).to_string()),
            "names the device: {err}"
        );
    }

    // A capacity that is not whole device sectors has the same
    // unwritable tail, and virtio rounds the figure it advertises up, so
    // the guest is told the sector is there in full.
    #[test]
    fn write_output_config_refuses_a_device_that_is_not_whole_sectors() {
        let guest_mem = config_memory();
        let laid_out =
            layout_output_extents(&[request(DEVICE_SECTOR, Flat)], DEVICE_SECTOR).expect("layout");
        let part_sector_device = OutputExtentTable::from_parts(
            laid_out.extents().to_vec(),
            DEVICE_SECTOR + VMDK_SECTOR_SIZE,
            DEVICE_SECTOR,
        );
        let err = write_output_config(&guest_mem, &part_sector_device)
            .expect_err("a part-sector device must be refused")
            .to_string();
        assert!(
            err.contains(&(DEVICE_SECTOR + VMDK_SECTOR_SIZE).to_string()),
            "names the capacity: {err}"
        );
    }

    // The runs have to tile the device exactly, because routing a write
    // to the one file whose run contains it rests on there being no gap
    // between them. Checked with the guest's predicate, so a table built
    // by hand somewhere else is refused by the same rule the guest
    // applies.
    #[test]
    fn write_output_config_refuses_runs_that_do_not_tile_the_device() {
        let guest_mem = config_memory();
        let gapped = OutputExtentTable::from_parts(
            vec![
                hand_built_extent(DEVICE_SECTOR),
                shared::OutputExtent {
                    device_offset: 2 * DEVICE_SECTOR,
                    reserved_length: DEVICE_SECTOR,
                    virtual_span: DEVICE_SECTOR,
                    kind: shared::OutputExtent::KIND_FLAT,
                    _reserved: 0,
                },
            ],
            3 * DEVICE_SECTOR,
            DEVICE_SECTOR,
        );
        let err = write_output_config(&guest_mem, &gapped)
            .expect_err("a gap between two runs must be refused")
            .to_string();
        assert!(err.contains("tile the device"), "{err}");

        // The page is refused, not half written: nothing was written
        // before the checks, so the guest would find no config at all
        // rather than one naming the first extent.
        assert_eq!(
            guest_mem
                .read_obj::<u32>(GuestAddress(OUTPUT_CONFIG_ADDR))
                .expect("read the magic"),
            0,
            "a refused page leaves no magic behind"
        );
    }

    // The table is a fixed array in a page of its own, so an output with
    // more extents than it holds is refused with the bound named rather
    // than described as far as the table reaches.
    #[test]
    fn layout_output_extents_refuses_more_extents_than_the_table_holds() {
        let too_many: Vec<OutputExtentRequest> = (0..shared::MAX_OUTPUT_EXTENTS + 1)
            .map(|_| request(DEVICE_SECTOR, Flat))
            .collect();
        let err = refusal(
            layout_output_extents(&too_many, DEVICE_SECTOR),
            "an output past the table's size must be refused",
        );
        assert!(
            err.contains(&shared::MAX_OUTPUT_EXTENTS.to_string())
                && err.contains(&(shared::MAX_OUTPUT_EXTENTS + 1).to_string()),
            "message must name the bound and the count: {err}"
        );

        // The boundary itself is laid out and written, so the refusal is
        // not one extent early and a table exactly full is a table the
        // guest accepts.
        let at_limit = &too_many[..shared::MAX_OUTPUT_EXTENTS];
        let table =
            layout_output_extents(at_limit, DEVICE_SECTOR).expect("an output exactly at the bound");
        assert_eq!(table.extents().len(), shared::MAX_OUTPUT_EXTENTS);
        let guest_mem = config_memory();
        write_output_config(&guest_mem, &table).expect("a table exactly full must be written");
        assert!(read_back(&guest_mem).extents_are_sound());
    }

    // An output with no extents, a span no descriptor line could state,
    // and a device sector size the ABI's own rule would refuse a run
    // rounded to: each is the host disagreeing with itself before
    // anything is written.
    #[test]
    fn layout_output_extents_refuses_what_it_cannot_describe() {
        let err = refusal(
            layout_output_extents(&[], DEVICE_SECTOR),
            "an output with no extents must be refused",
        );
        assert!(err.contains("at least one extent"), "{err}");

        let err = refusal(
            layout_output_extents(&[request(0, Flat)], DEVICE_SECTOR),
            "an extent covering nothing must be refused",
        );
        assert!(err.contains("covers no part"), "{err}");

        let err = refusal(
            layout_output_extents(
                &[request(DEVICE_SECTOR, Flat), request(1000, Flat)],
                DEVICE_SECTOR,
            ),
            "a span that is not whole sectors must be refused",
        );
        assert!(
            err.contains("1000") && err.contains(&VMDK_SECTOR_SIZE.to_string()),
            "names the span and the sector: {err}"
        );

        for sector_size in [0, 1000] {
            let err = refusal(
                layout_output_extents(&[request(DEVICE_SECTOR, Flat)], sector_size),
                "a sector size the ABI's rule would refuse must be refused",
            );
            assert!(err.contains(&sector_size.to_string()), "{err}");
        }
    }

    // A flat extent's file is its span byte for byte, so metadata room
    // asked for one is a request that disagrees with itself. Nothing
    // downstream notices a run reserved larger than its file wants, so
    // this refusal is the only thing that catches it.
    #[test]
    fn layout_output_extents_refuses_metadata_on_a_flat_extent() {
        let err = refusal(
            layout_output_extents(
                &[request_with_metadata(DEVICE_SECTOR, Flat, VMDK_SECTOR_SIZE)],
                DEVICE_SECTOR,
            ),
            "a flat extent asking for metadata room must be refused",
        );
        assert!(
            err.contains("flat") && err.contains(&VMDK_SECTOR_SIZE.to_string()),
            "names the kind and the length it asked for: {err}"
        );

        // The same length on a sparse extent is the ordinary case, so
        // the refusal is about the kind and not about the length.
        layout_output_extents(
            &[request_with_metadata(
                DEVICE_SECTOR,
                Sparse,
                VMDK_SECTOR_SIZE,
            )],
            DEVICE_SECTOR,
        )
        .expect("a sparse extent of the same metadata length lays out");
    }

    // The span and the metadata are added before the run is rounded, so
    // the addition can overflow on its own. No geometry reaches this --
    // it is a backstop -- and a backstop with no test is indis-
    // tinguishable from one that saturates instead of refusing.
    #[test]
    fn layout_output_extents_refuses_a_metadata_length_that_overflows_the_span() {
        let err = refusal(
            layout_output_extents(
                &[request_with_metadata(DEVICE_SECTOR, Sparse, u64::MAX)],
                DEVICE_SECTOR,
            ),
            "a metadata length that overflows the span must be refused",
        );
        assert!(
            err.contains("does not fit one device's address space"),
            "{err}"
        );
    }

    // The writer's own bounds, which are not the layout's: a table can
    // reach it from anywhere, and a page naming no extents is one the
    // guest declines with nothing on this side saying why.
    #[test]
    fn write_output_config_refuses_a_table_it_cannot_describe() {
        let guest_mem = config_memory();
        let empty = OutputExtentTable::from_parts(Vec::new(), DEVICE_SECTOR, DEVICE_SECTOR);
        let err = write_output_config(&guest_mem, &empty)
            .expect_err("a config naming no extents must be refused")
            .to_string();
        assert!(err.contains("naming no extents"), "{err}");

        let sound =
            layout_output_extents(&[request(DEVICE_SECTOR, Flat)], DEVICE_SECTOR).expect("layout");
        for sector_size in [0, 1000] {
            let odd_sector =
                OutputExtentTable::from_parts(sound.extents().to_vec(), DEVICE_SECTOR, sector_size);
            let err = write_output_config(&guest_mem, &odd_sector)
                .expect_err("a sector size that is not whole ABI sectors must be refused")
                .to_string();
            assert!(err.contains(&sector_size.to_string()), "{err}");
        }
    }

    // The runs the store is opened with come from the table, so the one
    // thing a caller still supplies is the list of files -- and a list
    // of the wrong length is refused rather than paired as far as it
    // goes. Truncating would open a store short of the device the guest
    // was told about, which is a disagreement of exactly the kind this
    // type exists to make unconstructible.
    #[test]
    fn output_extent_table_refuses_a_path_list_that_is_not_one_per_extent() {
        let table = layout_output_extents(
            &[request(DEVICE_SECTOR, Flat), request(DEVICE_SECTOR, Flat)],
            DEVICE_SECTOR,
        )
        .expect("layout");

        let paths: Vec<PathBuf> = vec!["one".into(), "two".into()];
        assert_eq!(
            table.members(&paths).expect("one file per extent"),
            vec![
                (PathBuf::from("one"), DEVICE_SECTOR),
                (PathBuf::from("two"), DEVICE_SECTOR),
            ],
            "each file is paired with its own extent's run, in layout order"
        );

        for wrong in [&paths[..1], &paths[..0]] {
            let err = table
                .members(wrong)
                .expect_err("a path list that is not one per extent must be refused");
            assert!(
                err.contains(&wrong.len().to_string()) && err.contains('2'),
                "names both counts: {err}"
            );
        }
    }
}
