//! Printing a discovered backing chain, human and JSON, and the figures
//! the chain itself does not hold: a member's disk size and, for a VMDK
//! descriptor, its cluster size. The measuring of extent files is here too,
//! and `info` of a single image shares it.
//!
//! Walking a chain (`chain_discovery.rs`), opening its files as devices and
//! the rest of what `info` prints do not belong here.

use std::path::Path;

use crate::chain::{BackingChain, ChainImage, ImageFormat};
use crate::escape::{json_escape, terminal_safe, terminal_safe_path};
use crate::size::format_size_human;

/// The allocation of one file, as qemu-img's `actual-size` (JSON) and
/// `disk size` (human) report it: `st_blocks * 512`, so a sparse file
/// counts only the blocks it really holds. `apparent` asks for the file's
/// length instead, which is what `--ignore-quirks` substitutes everywhere
/// else a disk size is printed. Returns None when the file cannot be
/// stat'd, leaving the fallback to the caller.
pub(crate) fn file_disk_size(path: &Path, apparent: bool) -> Option<u64> {
    let metadata = std::fs::metadata(path).ok()?;
    if apparent {
        return Some(metadata.len());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        Some(metadata.blocks() * 512)
    }
    #[cfg(not(unix))]
    {
        Some(metadata.len())
    }
}

/// Each extent file's own allocation, in the order given. An extent that
/// cannot be stat'd falls back to the size its descriptor declares for
/// it. This is the one place extents are measured, so `info` and
/// `info --chain` cannot come to different figures for the same image.
pub(crate) fn measure_extent_files<'a>(
    extents: impl Iterator<Item = (&'a Path, u64)>,
    apparent: bool,
) -> Vec<u64> {
    extents
        .map(|(path, declared)| file_disk_size(path, apparent).unwrap_or(declared))
        .collect()
}

/// A descriptor's allocation plus every extent's: the image's allocation.
pub(crate) fn sum_with_descriptor(descriptor: u64, extents: &[u64]) -> u64 {
    extents
        .iter()
        .fold(descriptor, |acc, size| acc.saturating_add(*size))
}

/// The allocation a chain member is reported with.
///
/// A VMDK descriptor is the text file alone as far as `actual_size` goes
/// (the guest device table reads that field for the descriptor's own
/// device), so the image's allocation, which qemu-img reports as the sum
/// over the descriptor and its extents, is worked out here where the
/// chain is printed, and honours `--ignore-quirks` like every other
/// disk size. Any other member reports `actual_size` as discovered.
fn chain_member_disk_size(image: &ChainImage, apparent: bool) -> u64 {
    if image.format != ImageFormat::VmdkDescriptor {
        return image.actual_size;
    }
    let descriptor = file_disk_size(&image.path, apparent).unwrap_or(image.actual_size);
    let extents = measure_extent_files(
        image
            .external_data_files
            .iter()
            .map(|e| (e.path.as_path(), e.extent_size)),
        apparent,
    );
    sum_with_descriptor(descriptor, &extents)
}

/// The cluster size a chain member is reported with, and 0 for a member
/// that reports none.
///
/// A VMDK descriptor carries `cluster_size` 0 through chain discovery,
/// because the field is also written into the guest's device table and
/// the descriptor's own device has no cluster size; the figure qemu-img
/// reports for such a member comes from its sparse extents' headers and
/// is worked out here, where the chain is printed, so that `info` and
/// `info --chain` cannot come to different answers for one image. Any
/// other member reports the cluster size discovery found for it.
fn chain_member_cluster_size(image: &ChainImage) -> u64 {
    if image.format != ImageFormat::VmdkDescriptor {
        return u64::from(image.cluster_size);
    }
    // An extent whose kind did not survive discovery is neither flat
    // nor sparse here, so the image-wide figure is withheld rather than
    // taken from the extents that did arrive with one.
    let extents: Option<Vec<_>> = image
        .external_data_files
        .iter()
        .map(|extent| {
            extent
                .vmdk_extent_kind
                .map(|kind| (extent.path.as_path(), kind))
        })
        .collect();
    extents
        .and_then(crate::chain::descriptor_cluster_size)
        .unwrap_or_else(|| u64::from(image.cluster_size))
}

/// Print the backing chain in human-readable format
///
/// `apparent` is `--ignore-quirks`: report file lengths rather than
/// allocated blocks.
pub(crate) fn print_backing_chain(chain: &BackingChain, apparent: bool) {
    println!("Chain: {} image(s)", chain.len());
    for image in chain.images() {
        for data_file in &image.external_data_files {
            // A VMDK descriptor's files are extents of its one device,
            // not data files of a device of their own.
            let label = if image.format == ImageFormat::VmdkDescriptor {
                "VMDK extent"
            } else {
                "External data file"
            };
            println!("  {}: {}", label, terminal_safe_path(&data_file.path));
        }
    }
    for (i, image) in chain.images().iter().enumerate() {
        let backing_info = match &image.backing_file_raw {
            Some(bf) => format!(" -> {}", terminal_safe(bf)),
            None => String::new(),
        };
        println!(
            "  [{}] {} ({}){}",
            i,
            terminal_safe_path(&image.path),
            image.format,
            backing_info
        );
        println!(
            "      virtual size: {} ({} bytes)",
            format_size_human(image.virtual_size, false),
            image.virtual_size
        );
        let disk_size = chain_member_disk_size(image, apparent);
        println!(
            "      disk size: {} ({} bytes)",
            format_size_human(disk_size, false),
            disk_size
        );
        let cluster_size = chain_member_cluster_size(image);
        if cluster_size > 0 {
            println!("      cluster size: {cluster_size} bytes");
        }
    }
}

/// Print the backing chain as a JSON array, one object per chain
/// member, matching the shape of `qemu-img info --backing-chain
/// --output json`.
///
/// Key names mirror the non-chain `--output json` path's object (see
/// the `filename`, `format`, `virtual-size`, `actual-size` and
/// `cluster-size` keys built above) so the two JSON forms of this tool
/// agree on what the same field means. `backing-filename` reuses that
/// same key from the non-chain path too, and carries the unresolved
/// reference exactly as the image's own header reports it -- the
/// resolved path, when the walk followed it, is the next element's
/// `filename` instead. That key on the *last* element means the
/// listing is truncated: the walk stopped before resolving it, and the
/// reason went to stderr. A chain that ran to its end finishes on a
/// member whose header names no parent, and that member has no such
/// key.
///
/// Every string goes through `json_escape`: this printer emits
/// attacker-controlled parent references taken from image headers, and
/// a name carrying a control character must not break the array it is
/// rendered into.
pub(crate) fn print_backing_chain_json(chain: &BackingChain, apparent: bool) {
    if chain.images().is_empty() {
        println!("[]");
        return;
    }
    let mut objects: Vec<String> = Vec::with_capacity(chain.images().len());
    for image in chain.images() {
        let mut fields = vec![
            format!(
                "        \"filename\": \"{}\"",
                json_escape(&image.path.display().to_string())
            ),
            format!("        \"format\": \"{}\"", image.format),
            format!("        \"virtual-size\": {}", image.virtual_size),
            format!(
                "        \"actual-size\": {}",
                chain_member_disk_size(image, apparent)
            ),
        ];
        let cluster_size = chain_member_cluster_size(image);
        if cluster_size > 0 {
            fields.push(format!("        \"cluster-size\": {cluster_size}"));
        }
        if let Some(backing) = &image.backing_file_raw {
            fields.push(format!(
                "        \"backing-filename\": \"{}\"",
                json_escape(backing)
            ));
        }
        objects.push(format!("    {{\n{}\n    }}", fields.join(",\n")));
    }
    println!("[");
    println!("{}", objects.join(",\n"));
    println!("]");
}

#[cfg(test)]
mod chain_member_disk_size_tests {
    //! What a chain member is reported as occupying: the descriptor
    //! plus every extent for a VMDK descriptor, `actual_size` as found
    //! for anything else.
    use super::*;
    use crate::chain::ExternalDataFile;
    use std::path::PathBuf;
    use tempfile::TempDir;

    fn member(format: ImageFormat, path: PathBuf, extents: Vec<(PathBuf, u64)>) -> ChainImage {
        ChainImage {
            path,
            format,
            virtual_size: 1 << 20,
            actual_size: 7,
            cluster_size: 0,
            backing_file_raw: None,
            flags: 0,
            external_data_files: extents
                .into_iter()
                .map(|(path, extent_size)| ExternalDataFile {
                    file_length: std::fs::metadata(&path)
                        .map(|m| m.len())
                        .map_err(|e| e.to_string()),
                    path,
                    extent_size,
                    vmdk_extent_kind: Some(crate::chain::VmdkExtentKind::Flat),
                    sparse_header: None,
                })
                .collect(),
        }
    }

    #[test]
    fn descriptor_counts_its_extents_by_length() {
        let dir = TempDir::new().unwrap();
        let descriptor = dir.path().join("d.vmdk");
        let first = dir.path().join("f1.vmdk");
        let second = dir.path().join("f2.vmdk");
        std::fs::write(&descriptor, vec![0u8; 100]).unwrap();
        std::fs::write(&first, vec![0u8; 1000]).unwrap();
        std::fs::write(&second, vec![0u8; 20000]).unwrap();
        let image = member(
            ImageFormat::VmdkDescriptor,
            descriptor,
            vec![(first, 1), (second, 2)],
        );
        assert_eq!(chain_member_disk_size(&image, true), 100 + 1000 + 20000);
    }

    #[test]
    fn descriptor_unstatable_extent_falls_back_to_declared_size() {
        let dir = TempDir::new().unwrap();
        let descriptor = dir.path().join("d.vmdk");
        std::fs::write(&descriptor, vec![0u8; 100]).unwrap();
        let image = member(
            ImageFormat::VmdkDescriptor,
            descriptor,
            vec![(dir.path().join("gone.vmdk"), 4096)],
        );
        assert_eq!(chain_member_disk_size(&image, true), 100 + 4096);
    }

    #[test]
    fn descriptor_allocation_is_blocks_unless_apparent() {
        let dir = TempDir::new().unwrap();
        let descriptor = dir.path().join("d.vmdk");
        let extent = dir.path().join("f1.vmdk");
        std::fs::write(&descriptor, b"x").unwrap();
        // A sparse file: a megabyte long, holding no blocks.
        std::fs::File::create(&extent)
            .unwrap()
            .set_len(1 << 20)
            .unwrap();
        let image = member(
            ImageFormat::VmdkDescriptor,
            descriptor.clone(),
            vec![(extent, 1)],
        );
        let apparent = chain_member_disk_size(&image, true);
        let blocks = chain_member_disk_size(&image, false);
        assert_eq!(apparent, 1 + (1 << 20));
        assert!(blocks < apparent, "{blocks} should be below {apparent}");
    }

    #[test]
    fn other_formats_report_their_discovered_size() {
        // The file is real and nothing like `actual_size` in length,
        // and a data file sits beside it: only the format check can
        // produce the discovered size from this. A member whose path
        // did not exist would report it either way, because the
        // descriptor's own stat would fail and fall back to exactly
        // that -- so such a test passes whether the format is checked
        // or not, and pins nothing.
        let dir = TempDir::new().unwrap();
        let data = dir.path().join("top.data");
        std::fs::write(&data, vec![0u8; 70000]).unwrap();
        for format in [ImageFormat::Qcow2, ImageFormat::Raw, ImageFormat::Vmdk4] {
            let top = dir.path().join("top.img");
            std::fs::write(&top, vec![0u8; 50000]).unwrap();
            let image = member(format, top, vec![(data.clone(), 1)]);
            assert_eq!(chain_member_disk_size(&image, true), 7, "{format:?}");
            assert_eq!(chain_member_disk_size(&image, false), 7, "{format:?}");
        }
    }

    #[test]
    fn a_descriptor_that_cannot_be_stat_counts_what_discovery_found() {
        // The descriptor has been read by the time a chain is printed,
        // so this is defensive -- but what it falls back to is the size
        // discovery recorded for it, not nothing, or the extents would
        // be reported without the descriptor they belong to.
        let dir = TempDir::new().unwrap();
        let extent = dir.path().join("f1.vmdk");
        std::fs::write(&extent, vec![0u8; 1000]).unwrap();
        let image = member(
            ImageFormat::VmdkDescriptor,
            dir.path().join("gone.vmdk"),
            vec![(extent, 1)],
        );
        assert_eq!(chain_member_disk_size(&image, true), 7 + 1000);
    }
}

#[cfg(test)]
pub(crate) mod chain_member_cluster_size_tests {
    //! The cluster size a chain member is reported with: from the extents'
    //! headers for a VMDK descriptor, and as discovery found it for any
    //! other format. `sparse_extent` is shared with `info`'s extent tests.
    use super::*;
    use crate::chain::ExternalDataFile;
    use std::path::PathBuf;
    use tempfile::TempDir;

    /// A sparse extent file `length` bytes long whose header declares
    /// `grain_size_sectors`.
    pub(crate) fn sparse_extent(
        dir: &TempDir,
        name: &str,
        grain_size_sectors: u64,
        length: usize,
    ) -> PathBuf {
        let path = dir.path().join(name);
        let mut bytes = vec![0u8; length];
        bytes[vmdk::MAGIC_OFFSET..vmdk::MAGIC_OFFSET + 4]
            .copy_from_slice(&vmdk::VMDK4_MAGIC.to_le_bytes());
        bytes[vmdk::GRAIN_SIZE_OFFSET..vmdk::GRAIN_SIZE_OFFSET + 8]
            .copy_from_slice(&grain_size_sectors.to_le_bytes());
        std::fs::write(&path, bytes).unwrap();
        path
    }

    fn descriptor_member(
        path: PathBuf,
        extents: Vec<(PathBuf, crate::chain::VmdkExtentKind)>,
    ) -> ChainImage {
        ChainImage {
            path,
            format: ImageFormat::VmdkDescriptor,
            virtual_size: 1 << 20,
            actual_size: 7,
            cluster_size: 0,
            backing_file_raw: None,
            flags: 0,
            external_data_files: extents
                .into_iter()
                .map(|(path, kind)| ExternalDataFile {
                    file_length: std::fs::metadata(&path)
                        .map(|m| m.len())
                        .map_err(|e| e.to_string()),
                    path,
                    extent_size: 1 << 20,
                    vmdk_extent_kind: Some(kind),
                    sparse_header: None,
                })
                .collect(),
        }
    }

    #[test]
    fn a_chain_members_cluster_size_reads_a_descriptors_extents() {
        // A descriptor arrives from chain discovery with cluster_size
        // 0, because the field is also the guest's, so the chain
        // printer works the figure out from the extents -- and reports
        // the same one `info` does for the same image.
        let dir = TempDir::new().unwrap();
        let descriptor = dir.path().join("d.vmdk");
        std::fs::write(&descriptor, b"# Disk DescriptorFile\n").unwrap();
        let first = sparse_extent(&dir, "s001.vmdk", 128, 512);
        let second = sparse_extent(&dir, "s002.vmdk", 128, 512);
        let image = descriptor_member(
            descriptor.clone(),
            vec![
                (first.clone(), crate::chain::VmdkExtentKind::Sparse),
                (second, crate::chain::VmdkExtentKind::Sparse),
            ],
        );
        assert_eq!(chain_member_cluster_size(&image), 65536);

        // A flat extent beside a sparse one takes the image-wide
        // figure away, as it does in `info`.
        let flat = sparse_extent(&dir, "f001.vmdk", 128, 512);
        let mixed = descriptor_member(
            descriptor,
            vec![
                (first, crate::chain::VmdkExtentKind::Sparse),
                (flat, crate::chain::VmdkExtentKind::Flat),
            ],
        );
        assert_eq!(chain_member_cluster_size(&mixed), 0);
    }

    #[test]
    fn another_format_reports_the_cluster_size_discovery_found() {
        // The file is a real sparse VMDK header naming a grain size, so
        // only the format check can keep that figure out of a member
        // that is not a descriptor.
        let dir = TempDir::new().unwrap();
        let path = sparse_extent(&dir, "top.vmdk", 128, 512);
        for format in [ImageFormat::Qcow2, ImageFormat::Raw, ImageFormat::Vmdk4] {
            let mut image = descriptor_member(
                path.clone(),
                vec![(path.clone(), crate::chain::VmdkExtentKind::Sparse)],
            );
            image.format = format;
            image.cluster_size = 4096;
            assert_eq!(chain_member_cluster_size(&image), 4096, "{format:?}");
        }
    }

    #[test]
    fn an_extent_with_no_kind_takes_the_image_cluster_size_away() {
        // A VMDK extent reaching the host without a kind is a bug, not
        // a default, so the figure is withheld rather than taken from
        // the extents that did arrive with one.
        let dir = TempDir::new().unwrap();
        let descriptor = dir.path().join("d.vmdk");
        std::fs::write(&descriptor, b"# Disk DescriptorFile\n").unwrap();
        let sparse = sparse_extent(&dir, "s001.vmdk", 128, 512);
        let mut image = descriptor_member(
            descriptor,
            vec![(sparse, crate::chain::VmdkExtentKind::Sparse)],
        );
        let kindless = sparse_extent(&dir, "s002.vmdk", 128, 512);
        image.external_data_files.push(ExternalDataFile {
            file_length: std::fs::metadata(&kindless)
                .map(|m| m.len())
                .map_err(|e| e.to_string()),
            path: kindless,
            extent_size: 1 << 20,
            vmdk_extent_kind: None,
            sparse_header: None,
        });
        assert_eq!(chain_member_cluster_size(&image), 0);
    }
}
