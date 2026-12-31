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
//! The two subformats differ only in what is inside an extent, so they
//! share one driver here rather than having one each. A flat extent's
//! file is the slice of the virtual disk it covers, byte for byte, so
//! the guest writes raw sectors through the concatenated store and never
//! learns the output is a VMDK; a sparse extent is a VMDK in its own
//! right, so the guest is handed the extent table and writes each
//! extent's header, grain directories and grain tables itself. The host
//! does the same things in the same order for both -- refuse, lay out,
//! open, run, trim, descriptor last -- and the one place it does not is
//! how an extent's finished length is arrived at.

use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use crate::created_files::CreatedOutputFiles;
use crate::escape::terminal_safe_path;
use crate::output_extents::{layout_output_extents, OutputExtentRequest, OutputExtentTable};
use crate::vmdk_create::{
    open_vmdk_split_extents, vmdk_split_descriptor_for_finished_extents,
    vmdk_split_layout_and_paths, SplitOpenError, VmdkExtentPaths,
};

/// What is inside each of a split conversion's extent files, which is
/// the whole of the difference between the two subformats.
enum SplitExtentShape {
    /// Each extent's file is the part of the virtual disk it covers,
    /// byte for byte: no header, no tables, and a length the host knows
    /// before the guest runs.
    Flat,
    /// Each extent is a sparse VMDK, with the geometry its metadata
    /// regions were reserved from. The file ends after the extent's last
    /// allocated grain, and how many grains an extent allocated is
    /// something only the guest that wrote them counted.
    Sparse {
        /// One geometry per extent, in extent order.
        geometries: Vec<vmdk::SparseGeometry>,
    },
}

impl SplitExtentShape {
    /// The subformat this shape is, for the messages that name it.
    fn subformat(&self) -> &'static str {
        match self {
            Self::Flat => "twoGbMaxExtentFlat",
            Self::Sparse { .. } => "twoGbMaxExtentSparse",
        }
    }
}

/// A split VMDK conversion's output, derived and bounded before
/// anything is created.
///
/// The three readings of it -- how the virtual disk is cut, what the
/// extent files are called, and where each one sits on the device the
/// guest writes through -- are held together because they have to
/// agree and because nothing downstream could tell that they do not: a
/// store opened from one cutting and a descriptor stating another are
/// each internally consistent.
pub(super) struct SplitOutput {
    /// The descriptor, which is the path the user named.
    descriptor: PathBuf,
    /// How the virtual disk is cut into extents, which is what the
    /// descriptor states and what each extent's file ends at.
    layout: vmdk::SplitLayout,
    /// The extent file names derived from the descriptor's.
    paths: VmdkExtentPaths,
    /// Where each extent's file sits on the one device the guest writes
    /// every extent through.
    table: OutputExtentTable,
    /// What each extent file holds.
    shape: SplitExtentShape,
}

impl SplitOutput {
    /// Cut `virtual_size` into flat extents, derive their names and lay
    /// them out on the output device, refusing anything instar cannot
    /// write before a file exists.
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
    pub(super) fn derive_flat(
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
        let requests: Vec<OutputExtentRequest> = (0..layout.extent_count)
            .map(|index| OutputExtentRequest {
                virtual_span: layout.sectors_of_extent(index) * shared::VMDK_SECTOR_SIZE,
                kind: crate::chain::VmdkExtentKind::Flat,
                metadata_length: 0,
            })
            .collect();
        let table =
            layout_output_extents(&requests, sector_size).map_err(|e| format!("convert: {e}"))?;

        Ok(Self {
            descriptor: descriptor.to_path_buf(),
            layout,
            paths,
            table,
            shape: SplitExtentShape::Flat,
        })
    }

    /// The same for sparse extents, each of which needs room for its
    /// metadata and for whole grains on top of its span.
    ///
    /// Two things are reserved beyond the span. The metadata regions,
    /// whose length is the geometry's and which the guest recomputes
    /// from the same three figures and checks its run against, so a host
    /// that reserved for some other geometry is refused rather than
    /// written into. And the part of the extent's last grain that lies
    /// past its span: a span ending inside a grain still allocates the
    /// whole of it, so an extent whose span is not a whole number of
    /// grains -- which the remainder extent of most images is -- needs
    /// more room than its metadata and its span together.
    ///
    /// The output device's sectors are the unit every one of those
    /// bytes is written in, and a grain smaller than one would leave the
    /// extent's last device sector reaching past the length the format
    /// ends at, by an amount only the guest's grain count would say. So
    /// the device is given the smaller of the sector size asked for and
    /// the grain, which is the rule convert already applies to a QCOW2
    /// output's cluster, and it is the table that carries it to the
    /// device.
    pub(super) fn derive_sparse(
        descriptor: &Path,
        virtual_size: u64,
        sector_size: u64,
        grain_size: u64,
    ) -> Result<Self, Box<dyn std::error::Error>> {
        let (layout, paths) = vmdk_split_layout_and_paths(
            descriptor,
            virtual_size,
            vmdk::SplitKind::Sparse,
            "convert",
        )?;

        let grain_size_sectors = grain_size / shared::VMDK_SECTOR_SIZE;
        let mut geometries = Vec::with_capacity(layout.extent_count as usize);
        let mut requests = Vec::with_capacity(layout.extent_count as usize);
        for index in 0..layout.extent_count {
            let span_sectors = layout.sectors_of_extent(index);
            let geometry = vmdk::sparse_geometry(
                span_sectors,
                grain_size_sectors,
                vmdk::DEFAULT_NUM_GTES_PER_GT,
            )
            .map_err(|e| {
                format!(
                    "internal error: convert: vmdk twoGbMaxExtentSparse extent {index} of \
                     {span_sectors} sectors has no sparse geometry at a grain of \
                     {grain_size} bytes: {e:?}"
                )
            })?;
            let span = span_sectors * shared::VMDK_SECTOR_SIZE;
            let whole_grains = geometry
                .grain_count
                .checked_mul(grain_size)
                .ok_or("internal error: convert: a vmdk extent's grains do not fit a disk")?;
            // `whole_grains` is the span rounded up to a grain, so this
            // never goes negative; it is the metadata plus the tail of
            // the span's last grain.
            let metadata_length = geometry
                .metadata_len_bytes
                .checked_add(whole_grains.saturating_sub(span))
                .ok_or("internal error: convert: a vmdk extent's reservation does not fit")?;
            requests.push(OutputExtentRequest {
                virtual_span: span,
                kind: crate::chain::VmdkExtentKind::Sparse,
                metadata_length,
            });
            geometries.push(geometry);
        }

        let table = layout_output_extents(&requests, sector_size.min(grain_size))
            .map_err(|e| format!("convert: {e}"))?;

        Ok(Self {
            descriptor: descriptor.to_path_buf(),
            layout,
            paths,
            table,
            shape: SplitExtentShape::Sparse { geometries },
        })
    }

    /// The extent table the output device is built from: its runs, the
    /// capacity they tile and the sector size they were rounded to. All
    /// come from the one layout, so a caller cannot build a device the
    /// table does not fit.
    pub(super) fn table(&self) -> &OutputExtentTable {
        &self.table
    }

    /// Whether the guest writes the extents as sparse VMDKs, which is
    /// the one thing about a split output the guest has to be told.
    pub(super) fn is_sparse(&self) -> bool {
        matches!(self.shape, SplitExtentShape::Sparse { .. })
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
                Err(crate::image_lock::open_failure(
                    || {
                        format!(
                            "convert: opening the vmdk {} extents of '{}' failed",
                            self.shape.subformat(),
                            terminal_safe_path(&self.descriptor)
                        )
                    },
                    &e,
                )
                .into())
            }
        }
    }

    /// The length each extent's file is to end at.
    ///
    /// A flat extent ends at its span, which is what qemu-img leaves one
    /// at and which the host knew before the guest ran. The device's
    /// runs are the spans rounded up to a whole device sector, so the
    /// last extent can have been given up to one sector more room than
    /// the image declares and the guest writes a zero-padded final
    /// sector into it; trimming is what takes that padding back off, as
    /// the single-file raw path's own truncate does.
    ///
    /// A sparse extent ends after its last allocated grain, at
    /// `metadata + allocated * grain`, and nothing on the host counted
    /// the allocated grains: a grain the conversion found to be all
    /// zeros takes no room at all, so the length is a property of the
    /// input's holes. It is read from the furthest byte each extent was
    /// written at instead, which is that length exactly, because the
    /// guest writes an extent's metadata -- all of it at the low offsets
    /// -- after the grains that follow it. An extent that allocated
    /// nothing is left at its metadata's end, which is where qemu-img
    /// leaves one too.
    ///
    /// That a mark is such a length is checked rather than assumed. It
    /// has to be the metadata's end plus a whole number of grains, and
    /// no further than every grain of the span allocated; anything else
    /// means the guest placed a grain somewhere this host did not
    /// reserve for, and trimming to it would cut an extent in the middle
    /// of a grain its own tables point at.
    fn true_lengths(
        &self,
        store: &crate::backing::BackingStore,
    ) -> Result<Vec<Option<u64>>, Box<dyn std::error::Error>> {
        let geometries = match &self.shape {
            SplitExtentShape::Flat => {
                return Ok((0..self.layout.extent_count)
                    .map(|index| {
                        Some(self.layout.sectors_of_extent(index) * shared::VMDK_SECTOR_SIZE)
                    })
                    .collect())
            }
            SplitExtentShape::Sparse { geometries } => geometries,
        };

        let marks = store.extent_high_water_marks()?;
        if marks.len() != geometries.len() {
            return Err(format!(
                "internal error: convert: {} vmdk twoGbMaxExtentSparse extents were written \
                 for an image of {} extents",
                marks.len(),
                geometries.len()
            )
            .into());
        }

        marks
            .iter()
            .zip(geometries)
            .enumerate()
            .map(|(index, (mark, geometry))| {
                let metadata = geometry.metadata_len_bytes;
                let grain = geometry.grain_size_sectors * shared::VMDK_SECTOR_SIZE;
                let grains = mark
                    .checked_sub(metadata)
                    .filter(|past_metadata| past_metadata.is_multiple_of(grain))
                    .map(|past_metadata| past_metadata / grain)
                    .filter(|grains| *grains <= geometry.grain_count);
                match grains {
                    Some(_) => Ok(Some(*mark)),
                    None => Err(format!(
                        "internal error: convert: the vmdk twoGbMaxExtentSparse extent '{}' \
                         was written to byte {mark}, which is not its {metadata} bytes of \
                         metadata and a whole number of its {} grains of {grain} bytes; \
                         refusing to trim an extent to a length inside one of its own grains",
                        terminal_safe_path(self.paths.extents[index].0.as_path()),
                        geometry.grain_count
                    )
                    .into()),
                }
            })
            .collect()
    }

    /// Finish the output: trim every extent to the length the image
    /// needs, sync them, and only then write the descriptor that names
    /// them. Returns the descriptor's length.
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

        let lengths = self.true_lengths(store)?;
        let finished = store.finish_extents(&lengths).map_err(|e| {
            format!(
                "convert: finishing the vmdk {} extents of '{}' failed: {}",
                self.shape.subformat(),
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
mod split_convert_tests {
    //! Unit tests for the host half of a split conversion: what it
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
        let err = SplitOutput::derive_flat(&descriptor, MAX_BYTES + 1, DEVICE_SECTOR)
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
        let output = SplitOutput::derive_flat(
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
        let output = SplitOutput::derive_flat(&descriptor, EXTENT_BYTES + 512, DEVICE_SECTOR)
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

    /// The grain convert defaults to, which is also the default device
    /// sector: the two being equal is why the default geometry needs no
    /// whole-grain reservation of its own.
    const GRAIN: u64 = 65536;
    /// A whole-image virtual size small enough to open in a unit test
    /// and still be cut into one sparse extent.
    const SMALL_IMAGE: u64 = 2 * 1024 * 1024;

    /// The geometry `derive_sparse` reserves an extent of `span` bytes
    /// from, computed here from the crate rather than copied, so a test
    /// asserting a reservation is asserting what the guest will ask for.
    fn geometry_of(span: u64, grain: u64) -> vmdk::SparseGeometry {
        vmdk::sparse_geometry(span / 512, grain / 512, vmdk::DEFAULT_NUM_GTES_PER_GT)
            .expect("a sparse geometry")
    }

    /// A span ending inside a grain allocates the whole grain, so the
    /// run has to hold every grain of the span and not only the span.
    ///
    /// Asserted at a 512-byte device sector, because at the default one
    /// the rounding hides it: a 64 KiB device sector rounds the span up
    /// to the same boundary the grain does, so a reservation of the
    /// metadata alone happens to be long enough and the rule is
    /// untested where it sits.
    #[test]
    fn a_sparse_remainder_extent_reserves_whole_grains() {
        let dir = TempDir::new().unwrap();
        let output = SplitOutput::derive_sparse(
            &dir.path().join("out.vmdk"),
            EXTENT_BYTES + 512,
            512,
            GRAIN,
        )
        .expect("two extents");

        let extents = output.table().extents();
        assert_eq!(extents.len(), 2);
        assert_eq!(extents[1].virtual_span, 512);
        assert_eq!(extents[1].kind, shared::OutputExtent::KIND_SPARSE);
        let geometry = geometry_of(512, GRAIN);
        assert_eq!(geometry.grain_count, 1);
        assert_eq!(
            extents[1].reserved_length,
            geometry.metadata_len_bytes + GRAIN,
            "the one grain the 512-byte span allocates has no room in the run"
        );
    }

    /// A grain smaller than the device sector would leave the extent's
    /// last device sector reaching past the length the format ends at,
    /// and nothing on the host could say by how much. The device is
    /// given the grain instead.
    #[test]
    fn a_grain_below_the_device_sector_narrows_the_device() {
        let dir = TempDir::new().unwrap();
        let output = SplitOutput::derive_sparse(
            &dir.path().join("out.vmdk"),
            SMALL_IMAGE,
            DEVICE_SECTOR,
            4096,
        )
        .expect("one extent");

        assert_eq!(output.table().sector_size(), 4096);
        let geometry = geometry_of(SMALL_IMAGE, 4096);
        assert_eq!(
            output.table().extents()[0].reserved_length,
            geometry.metadata_len_bytes + geometry.grain_count * 4096
        );
    }

    /// Play the guest: write some of an extent's grains and then its
    /// metadata, which is the order the writer works in, and the extent
    /// is trimmed to where those grains ended.
    ///
    /// This is the length qemu-img leaves -- the metadata and one grain
    /// for each one allocated -- and it is a figure only the writer
    /// knows, because a grain the conversion found to be zeros takes no
    /// room.
    #[test]
    fn a_sparse_extent_is_trimmed_to_where_its_grains_ended() {
        let dir = TempDir::new().unwrap();
        let descriptor = dir.path().join("out.vmdk");
        let output = SplitOutput::derive_sparse(&descriptor, SMALL_IMAGE, DEVICE_SECTOR, GRAIN)
            .expect("one extent");
        let geometry = geometry_of(SMALL_IMAGE, GRAIN);

        let mut opened = CreatedOutputFiles::default();
        let mut store = output.open(&mut opened).expect("nothing is in the way");
        let grain = vec![0x5au8; GRAIN as usize];
        for index in 0..3u64 {
            store
                .write_at(geometry.metadata_len_bytes + index * GRAIN, &grain)
                .expect("a grain inside the run");
        }
        store
            .write_at(0, &vec![0u8; geometry.metadata_len_bytes as usize])
            .expect("the metadata, which the writer places last");

        output.finish(&mut store).expect("one extent finalises");
        let paths: Vec<&Path> = output.extent_paths().collect();
        assert_eq!(
            std::fs::metadata(paths[0]).unwrap().len(),
            geometry.metadata_len_bytes + 3 * GRAIN
        );
        assert!(descriptor.exists(), "the descriptor is written last");
    }

    /// A furthest byte that is not the metadata plus whole grains is
    /// refused rather than trimmed to, because cutting an extent inside
    /// a grain its own tables point at reads back as half a grain of
    /// zeros. Nothing names the extents afterwards.
    #[test]
    fn a_sparse_extent_written_inside_a_grain_is_refused() {
        let dir = TempDir::new().unwrap();
        let descriptor = dir.path().join("out.vmdk");
        let output = SplitOutput::derive_sparse(&descriptor, SMALL_IMAGE, DEVICE_SECTOR, GRAIN)
            .expect("one extent");
        let geometry = geometry_of(SMALL_IMAGE, GRAIN);

        let mut opened = CreatedOutputFiles::default();
        let mut store = output.open(&mut opened).expect("nothing is in the way");
        store
            .write_at(geometry.metadata_len_bytes + 512, &[0x5a; 512])
            .expect("a write inside the run");

        let err = output
            .finish(&mut store)
            .err()
            .expect("an extent written past a grain boundary must be refused")
            .to_string();
        assert!(err.starts_with("internal error: convert: "), "{err}");
        assert!(err.contains("out-s001.vmdk"), "{err}");
        assert!(err.contains("whole number of its"), "{err}");
        assert!(
            !descriptor.exists(),
            "a refused output was given a descriptor naming its extents"
        );
    }
}
