//! Converting into the VMDK subformats whose output is a descriptor and
//! a set of extent files beside it.
//!
//! Only the subformat-specific driver lives here. Everything convert
//! shares between its outputs -- the config the guest is handed, the
//! binaries, the device set, the vCPU loop -- stays in `main.rs` and is
//! called from there, because duplicating any of it is how two outputs
//! come to send the guest different configurations. This is the same
//! line the split *create* drivers are drawn on.
//!
//! The flat subformat needs no guest writer: convert's single-extent
//! flat output already works by overriding the target format to Raw and
//! letting the host write the descriptor afterwards, so the split one is
//! that same trick with a concatenated store of extent files in place of
//! one file. The guest writes raw sectors and never learns the output is
//! a VMDK.

use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use crate::created_files::CreatedOutputFiles;
use crate::escape::terminal_safe_path;
use crate::vmdk_create::{
    open_vmdk_split_extents, vmdk_split_descriptor_for_finished_extents,
    vmdk_split_layout_and_paths, SplitOpenError, VmdkExtentPaths,
};

/// A split VMDK conversion's output, derived and bounded before
/// anything is created.
///
/// The three readings of it -- how the virtual disk is cut, what the
/// extent files are called, and where each one sits on the device the
/// guest writes through -- are held together because they have to
/// agree and because nothing downstream could tell that they do not: a
/// store opened from one cutting and a descriptor stating another are
/// each internally consistent.
pub(super) struct SplitFlatOutput {
    /// The descriptor, which is the path the user named.
    descriptor: PathBuf,
    /// How the virtual disk is cut into extents, which is what the
    /// descriptor states and what each extent's file ends at.
    layout: vmdk::SplitLayout,
    /// The extent file names derived from the descriptor's.
    paths: VmdkExtentPaths,
    /// Where each extent's file sits on the one device the guest writes
    /// every extent through.
    table: crate::OutputExtentTable,
}

impl SplitFlatOutput {
    /// Cut `virtual_size` into extents, derive their names and lay them
    /// out on the output device, refusing anything instar cannot write
    /// before a file exists.
    ///
    /// `virtual_size` is the size the conversion's output will declare,
    /// which is settled before any output file is opened; it is taken
    /// rather than re-derived so that the cut, the device and the
    /// descriptor are three readings of the one figure.
    ///
    /// The refusals are the shared ones: a size needing more extents
    /// than the guest's extent table holds, a size of nothing, and an
    /// extent name no descriptor could quote. Create's refusal of a
    /// derived extent that is already on disk is deliberately not among
    /// them -- convert's contract is to truncate the output it was
    /// given, and qemu-img truncates such an extent in place rather
    /// than refusing it (measured against 10.0.13, with a second hard
    /// link kept to the file to show it was the same inode).
    pub(super) fn derive(
        descriptor: &Path,
        virtual_size: u64,
        sector_size: u64,
    ) -> Result<Self, Box<dyn std::error::Error>> {
        let (layout, paths) = vmdk_split_layout_and_paths(
            descriptor,
            virtual_size,
            vmdk::SplitKind::Flat,
            "convert",
        )?;

        // One request per extent, each covering the part of the virtual
        // disk that extent holds and reserving nothing beyond it: a flat
        // extent's file is its span byte for byte.
        let requests: Vec<crate::OutputExtentRequest> = (0..layout.extent_count)
            .map(|index| crate::OutputExtentRequest {
                virtual_span: layout.sectors_of_extent(index) * shared::VMDK_SECTOR_SIZE,
                kind: crate::chain::VmdkExtentKind::Flat,
                metadata_length: 0,
            })
            .collect();
        let table = crate::layout_output_extents(&requests, sector_size)
            .map_err(|e| format!("convert: {e}"))?;

        Ok(Self {
            descriptor: descriptor.to_path_buf(),
            layout,
            paths,
            table,
        })
    }

    /// The extent table the output device is built from: its runs, and
    /// the capacity they tile. Both come from the one layout, so a
    /// caller cannot build a device the table does not fit.
    pub(super) fn table(&self) -> &crate::OutputExtentTable {
        &self.table
    }

    /// The extent files, in extent order, for a caller deciding what a
    /// failure leaves behind.
    pub(super) fn extent_paths(&self) -> impl Iterator<Item = &Path> {
        self.paths.extents.iter().map(|(path, _)| path.as_path())
    }

    /// Open every extent file as the one writable store the guest
    /// writes the whole image through.
    ///
    /// A failure part-way through removes the files this call made and
    /// keeps the ones it found. Nothing has been converted at that
    /// point -- the guest has not run -- so what would be left is a
    /// partial set of empty extents that no descriptor names, which is
    /// litter rather than the partial output convert deliberately keeps
    /// after a conversion that wrote bytes. An extent that was already
    /// on disk is not in the record, so it is kept -- emptied and
    /// extended to its run in place, which is what a writer whose
    /// contract is to truncate the output it was given leaves, and what
    /// qemu-img 10.0.13 leaves.
    pub(super) fn open(
        &self,
        opened: &mut CreatedOutputFiles,
    ) -> Result<crate::backing::BackingStore, Box<dyn std::error::Error>> {
        match open_vmdk_split_extents(&self.layout, &self.paths, &self.table, "convert", opened) {
            Ok(store) => Ok(store),
            Err(SplitOpenError::Refused(message)) => Err(message.into()),
            Err(SplitOpenError::Io(e)) => {
                opened.remove_created();
                Err(format!(
                    "convert: opening the vmdk twoGbMaxExtentFlat extents of '{}' failed: {}",
                    terminal_safe_path(&self.descriptor),
                    e
                )
                .into())
            }
        }
    }

    /// Finish the output: trim every extent to the length the image
    /// needs, sync them, and only then write the descriptor that names
    /// them. Returns the descriptor's length.
    ///
    /// Each extent's file ends at its span, which is what qemu-img
    /// leaves a flat extent at. The device's runs are the spans rounded
    /// up to a whole device sector, so the last extent can have been
    /// given up to one sector more room than the image declares, and the
    /// guest writes a zero-padded final sector into it; the trim is what
    /// takes that padding back off, as the single-file raw path's own
    /// truncate does.
    ///
    /// The descriptor goes last and only once every extent is finalised,
    /// which the token `finish_extents` issues is what enforces rather
    /// than asks for. qemu-img does the opposite -- measured on 10.0.13,
    /// a complete descriptor naming every extent is on disk within
    /// 21 ms, before any data -- and that difference is kept on purpose:
    /// it is what makes a conversion that fails part-way leave a set of
    /// files rather than an image that reads as one and is not.
    pub(super) fn finish(
        &self,
        store: &mut crate::backing::BackingStore,
    ) -> Result<u64, Box<dyn std::error::Error>> {
        use std::io::Write;

        let spans: Vec<Option<u64>> = (0..self.layout.extent_count)
            .map(|index| Some(self.layout.sectors_of_extent(index) * shared::VMDK_SECTOR_SIZE))
            .collect();
        let finished = store.finish_extents(&spans).map_err(|e| {
            format!(
                "convert: finishing the vmdk twoGbMaxExtentFlat extents of '{}' failed: {}",
                terminal_safe_path(&self.descriptor),
                e
            )
        })?;

        let text = vmdk_split_descriptor_for_finished_extents(
            &self.layout,
            &self.paths,
            &finished,
            "convert",
        )?;
        // Mode 0644, which is the mode the extents were opened with, so
        // an image's descriptor and the files it names do not end up
        // with different permissions under a permissive umask. It is
        // also the mode qemu-img leaves both at.
        let mut descriptor = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o644)
            .open(&self.descriptor)
            .map_err(|e| {
                format!(
                    "convert: open '{}' for write failed: {}",
                    terminal_safe_path(&self.descriptor),
                    e
                )
            })?;
        descriptor.write_all(&text).map_err(|e| {
            format!(
                "convert: write '{}' failed: {}",
                terminal_safe_path(&self.descriptor),
                e
            )
        })?;
        descriptor.sync_all().map_err(|e| {
            format!(
                "convert: sync '{}' failed: {}",
                terminal_safe_path(&self.descriptor),
                e
            )
        })?;
        Ok(text.len() as u64)
    }
}

#[cfg(test)]
mod split_flat_convert_tests {
    //! Unit tests for the host half of a split flat conversion: what it
    //! refuses before anything exists, how the device it opens is laid
    //! out, and what it leaves on disk.
    //!
    //! The conversion itself needs a guest, so byte comparison against
    //! qemu's pinned output lives in the Python suite.
    use super::*;
    use tempfile::TempDir;

    /// Bytes in every extent but the last.
    const EXTENT_BYTES: u64 = vmdk::SPLIT_EXTENT_SECTORS * 512;
    /// The largest image the guest's extent table can describe: 128 GiB.
    const MAX_BYTES: u64 = vmdk::MAX_EXTENTS as u64 * EXTENT_BYTES;
    /// The output device sector convert defaults to.
    const DEVICE_SECTOR: u64 = 65536;

    #[test]
    fn one_byte_past_the_table_is_refused_before_anything_is_created() {
        let dir = TempDir::new().unwrap();
        let descriptor = dir.path().join("out.vmdk");
        let err = SplitFlatOutput::derive(&descriptor, MAX_BYTES + 1, DEVICE_SECTOR)
            .err()
            .expect("a size past the extent ceiling must be refused")
            .to_string();

        assert!(err.starts_with("convert: "), "{err}");
        assert!(err.contains("needs 65 extents"), "{err}");
        assert!(
            err.contains("the 64 the guest's extent table holds"),
            "{err}"
        );
        assert!(err.contains(&format!("{} bytes", MAX_BYTES + 1)), "{err}");
        assert!(err.contains("not qemu's"), "{err}");
        assert!(!descriptor.exists(), "the refusal created the descriptor");
        assert!(!dir.path().join("out-f001.vmdk").exists());
    }

    /// The last extent's run is its span rounded up to a whole device
    /// sector, because the guest writes whole sectors and a boundary
    /// inside one would leave a sector no write could reach. The earlier
    /// extents are two gigabytes, which is already whole sectors.
    #[test]
    fn a_remainder_extent_reserves_a_whole_device_sector() {
        let dir = TempDir::new().unwrap();
        let output = SplitFlatOutput::derive(
            &dir.path().join("out.vmdk"),
            EXTENT_BYTES + 512,
            DEVICE_SECTOR,
        )
        .expect("two extents");

        let extents = output.table().extents();
        assert_eq!(extents.len(), 2);
        assert_eq!(extents[0].virtual_span, EXTENT_BYTES);
        assert_eq!(extents[0].reserved_length, EXTENT_BYTES);
        assert_eq!(extents[1].virtual_span, 512);
        assert_eq!(extents[1].reserved_length, DEVICE_SECTOR);
        assert_eq!(
            output.table().device_capacity(),
            EXTENT_BYTES + DEVICE_SECTOR
        );
    }

    /// A conversion opens the extents it derived, whatever is at those
    /// paths, and finishes each one at the span the descriptor states --
    /// which is the padding the device's whole-sector runs added taken
    /// back off, and is the length qemu-img leaves a flat extent at.
    #[test]
    fn finishing_trims_every_extent_to_its_span_and_writes_the_descriptor_last() {
        let dir = TempDir::new().unwrap();
        let descriptor = dir.path().join("out.vmdk");
        let output = SplitFlatOutput::derive(&descriptor, EXTENT_BYTES + 512, DEVICE_SECTOR)
            .expect("two extents");

        let mut opened = CreatedOutputFiles::default();
        let mut store = output.open(&mut opened).expect("nothing is in the way");
        assert!(
            !descriptor.exists(),
            "the descriptor must not exist while the extents are being written"
        );

        let length = output.finish(&mut store).expect("two extents finalise");
        let paths: Vec<&Path> = output.extent_paths().collect();
        assert_eq!(
            std::fs::metadata(paths[0]).unwrap().len(),
            EXTENT_BYTES,
            "a full extent is its span"
        );
        assert_eq!(
            std::fs::metadata(paths[1]).unwrap().len(),
            512,
            "the remainder extent kept the device sector's padding"
        );

        let text = std::fs::read(&descriptor).unwrap();
        assert_eq!(text.len() as u64, length);
        let text = String::from_utf8(text).expect("a descriptor is text");
        assert!(text.contains("out-f001.vmdk"), "{text}");
        assert!(text.contains("out-f002.vmdk"), "{text}");
    }
}
