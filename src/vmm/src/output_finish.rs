//! Finishing a convert or create output: which files to flush, what the
//! reopened file turns out to be, and the message when it will not
//! flush.
//!
//! An output image is not done when the guest stops writing it. Three
//! passes run afterwards, and all three reopen the output by path
//! because the descriptor the guest wrote through has been moved into
//! the device set by then: a `--no-create` target is given back its own
//! length and its own bytes under the guest's zero-padded final sector,
//! a dynamic VHDX is extended to the end of the metadata region its own
//! region table declares (issue #883), and an output with metadata in
//! it is flushed before the process reports success (issue #946).
//!
//! They live here rather than in `main.rs` for the reason
//! [`created_files`](crate::created_files) does: they are a cohesive
//! group with a single caller, the rules they encode need stating at
//! length, and `main.rs` is already over the size the ratchet in
//! `tools/source-size-baseline` wants justified. The split was asked for
//! in review on #997, which had raised that entry three rounds running.
//! The one exception is [`check_structured_no_create_target`], which
//! refuses a `--no-create` target before the guest runs and so reads it
//! through the sandboxed `info` operation. It lives here beside its pure
//! rule, `structured_no_create_refusal`; the length-only
//! `no_create_short_target_error` stays in `main.rs` with the other
//! convert and create message builders.
//!
//! What is *not* here is the decision to run each pass, which stays with
//! `execute_convert`: these are the rules, and the caller is the one
//! place that knows which output it has.

use std::path::Path;

use crate::backing::PathOrigin;
use crate::escape::terminal_safe;
use crate::image_format::{
    IMAGE_FORMAT_QCOW2, IMAGE_FORMAT_VHD, IMAGE_FORMAT_VHDX, IMAGE_FORMAT_VMDK4,
};
use crate::info_probe::execute_info_operation;
use crate::sector_rounding::sector_rounded;

/// The output files a finished conversion must flush, in write order.
///
/// Every image instar writes that has metadata in it is made durable
/// before the process exits; a raw target is not. The rule is qemu-img's,
/// measured on 10.0.13 with `strace -f -e
/// trace=fsync,fdatasync,sync_file_range` over a 1 MiB source:
///
/// | target | qemu-img convert | instar before #946 |
/// |---|---|---|
/// | raw | 0 | 0 |
/// | qcow2 | 4 | 0 |
/// | vmdk (monolithicSparse) | 1 | 0 |
/// | vpc | 1 | 0 |
/// | vhdx | 3 | 0 |
/// | vmdk monolithicFlat | 2 | 0 |
///
/// The raw row is parity rather than an oversight, and is why this is
/// not a blanket "flush everything": neither tool makes a raw conversion
/// durable, so one that exits 0 has always been page-cache-only in both.
/// `instar copy`, whose output is always raw, is unchanged for the same
/// reason.
///
/// Two measurements are deliberately not acted on here. `qemu-img dd -O
/// raw` does issue one flush where `qemu-img convert -O raw` issues
/// none, and `instar create -f raw` already issues one where `qemu-img
/// create -f raw` issues none. Neither has been traced to the descriptor
/// it covers, and a flush added or removed on a guess is worse than a
/// recorded divergence; both are in docs/quirks/output.md.
///
/// monolithicFlat returns two paths because it is two files: the
/// descriptor the host wrote and the extent the guest filled. qemu-img
/// flushes two for the same output, and `create`'s own flat writer
/// already flushes both.
///
/// `output_file_path` is the file the guest's output device was opened
/// on, which for a flat output is the extent rather than the image the
/// user named; `descriptor_path` is `exec.output`, the image the user
/// named. They are the same path for every other output, and naming
/// both is what keeps the flat branch from flushing the extent twice
/// and the descriptor never -- which is what it did when it derived the
/// second path from `output_file_path`.
pub(crate) fn output_paths_to_flush(
    is_structured_output: bool,
    output_file_path: &Path,
    descriptor_path: &Path,
    flat_extent_path: &Option<(std::path::PathBuf, String)>,
) -> Vec<std::path::PathBuf> {
    if let Some((flat_path, _)) = flat_extent_path {
        // Extent first, as it was written first.
        debug_assert_ne!(
            flat_path.as_path(),
            descriptor_path,
            "a flat output's two files must be two paths"
        );
        return vec![flat_path.clone(), descriptor_path.to_path_buf()];
    }
    if is_structured_output {
        return vec![output_file_path.to_path_buf()];
    }
    Vec::new()
}

#[cfg(test)]
mod output_flush_path_tests {
    //! Which files a finished conversion flushes.
    //!
    //! The pure function is tested here because the mistake it can make
    //! is invisible end to end without decoding the file descriptors in
    //! a trace: flushing one file twice and the other never issues the
    //! same number of syscalls as flushing each once.
    use super::*;

    #[test]
    fn a_flat_output_flushes_the_extent_and_the_descriptor() {
        let flat = Some((
            std::path::PathBuf::from("/out/img-flat.vmdk"),
            "img-flat.vmdk".to_string(),
        ));
        let paths = output_paths_to_flush(
            false,
            Path::new("/out/img-flat.vmdk"),
            Path::new("/out/img.vmdk"),
            &flat,
        );
        assert_eq!(
            paths,
            vec![
                std::path::PathBuf::from("/out/img-flat.vmdk"),
                std::path::PathBuf::from("/out/img.vmdk"),
            ],
            "the extent is written first, and the descriptor is the second file"
        );
        assert_ne!(paths[0], paths[1], "one file was named twice");
    }

    #[test]
    fn a_structured_output_flushes_the_one_file_it_is() {
        let paths = output_paths_to_flush(
            true,
            Path::new("/out/img.qcow2"),
            Path::new("/out/img.qcow2"),
            &None,
        );
        assert_eq!(paths, vec![std::path::PathBuf::from("/out/img.qcow2")]);
    }

    #[test]
    fn a_raw_output_flushes_nothing() {
        assert!(
            output_paths_to_flush(
                false,
                Path::new("/out/img.raw"),
                Path::new("/out/img.raw"),
                &None
            )
            .is_empty(),
            "a raw conversion started flushing, which is a divergence from qemu-img"
        );
    }
}

/// The message for a failure to make a finished output durable.
///
/// `output` is the image as the user named it and `path` is the file
/// that failed, which differ for a monolithicFlat output: naming both
/// says which half of a two-file image could not be flushed.
/// `purpose` is the clause saying why the step was taken, for the step
/// whose own name does not say it: reopening an output is worth
/// explaining, flushing one is not. It is a parameter rather than
/// derived from `what`, so a new step states its own purpose instead of
/// matching a string here. It is passed without surrounding whitespace
/// -- `"to flush it"`, or `""` for a step that needs no clause -- and
/// spaced here: the leading space callers used to supply was invisible
/// at the call site, and one omitted it would have read
/// "out.raw,to flush it failed".
pub(crate) fn flush_error(
    op: &str,
    output: &str,
    what: &str,
    purpose: &str,
    path: &Path,
    e: &std::io::Error,
) -> String {
    let purpose = if purpose.is_empty() {
        String::new()
    } else {
        format!(" {purpose}")
    };
    if path.as_os_str() == output {
        format!("{op}: {what} the output image, {output},{purpose} failed: {e}")
    } else {
        format!(
            "{op}: {what} '{}', part of the output image {output},{purpose} failed: {e}",
            path.display()
        )
    }
}

#[cfg(test)]
mod flush_error_tests {
    //! The message, and the whitespace contract its `purpose` has.
    //!
    //! The clause used to be passed with a leading space, which is
    //! invisible at the call site: a caller that omitted it produced
    //! "out.raw,to flush it failed" and nothing would have said so. The
    //! spacing is the function's now, and these are the two shapes it
    //! has to get right.
    use super::*;

    fn io() -> std::io::Error {
        std::io::Error::from_raw_os_error(libc::EIO)
    }

    #[test]
    fn a_purpose_is_spaced_by_the_message_not_by_its_caller() {
        let m = flush_error(
            "convert",
            "out.raw",
            "reopening",
            "to flush it",
            Path::new("out.raw"),
            &io(),
        );
        assert!(
            m.starts_with("convert: reopening the output image, out.raw, to flush it failed: "),
            "{m}"
        );
    }

    #[test]
    fn a_step_with_no_purpose_adds_no_space() {
        let m = flush_error(
            "convert",
            "out.raw",
            "flushing",
            "",
            Path::new("out.raw"),
            &io(),
        );
        assert!(
            m.starts_with("convert: flushing the output image, out.raw, failed: "),
            "{m}"
        );
    }

    #[test]
    fn a_file_that_is_not_the_image_the_user_named_is_named_too() {
        // The monolithicFlat case: two files, one output.
        let m = flush_error(
            "convert",
            "out.vmdk",
            "flushing",
            "",
            Path::new("out-flat.vmdk"),
            &io(),
        );
        assert!(
            m.starts_with(
                "convert: flushing 'out-flat.vmdk', part of the output image out.vmdk, failed: "
            ),
            "{m}"
        );
    }
}

/// Whether a conversion's target is a structured image: one that carries
/// its own metadata, as opposed to raw or a VMDK flat extent.
///
/// This is the single derivation of a rule two separate decisions in
/// `convert` depend on, and they have to agree. `run_convert` uses it to
/// decide whether zero-skipping is safe under `--no-create` -- skipping
/// a hole in the source leaves the target's old bytes showing through on
/// a non-structured target, which is a different image rather than a
/// sparser one. `execute_convert` uses it to decide whether a `-n`
/// target is measured as a file and held to its original length.
///
/// They were two copies of the same expression. A format added to one
/// and not the other would re-open [#951] for that format -- the target
/// damaged rather than written into -- with nothing in the suite to show
/// it, because each copy on its own looks right.
///
/// A flat VMDK is excluded: its descriptor is structured but the bytes
/// the conversion writes go to the flat extent, which is raw. The
/// flat-insensitive variant inside the size calculation is a third,
/// deliberately different question -- what the output's length will be,
/// which the descriptor does not change -- so it is not this.
///
/// [#951]: https://github.com/shakenfist/instar/issues/951
pub(crate) fn structured_convert_target(target_format: u32, is_vmdk_flat_output: bool) -> bool {
    matches!(
        target_format,
        IMAGE_FORMAT_QCOW2 | IMAGE_FORMAT_VMDK4 | IMAGE_FORMAT_VHD | IMAGE_FORMAT_VHDX
    ) && !is_vmdk_flat_output
}

/// The window of the target's own bytes that the guest's final padded
/// sector lands on, as `(offset, length)`.
///
/// `target_end` is the end of the target as the user left it: the length
/// of a regular file, or the capacity of a device. The window is
/// `[out_vsize, min(sector_rounded(out_vsize, sector_size), target_end))`,
/// and `None` when that is empty.
///
/// Why there is a window at all: the guest addresses the output in whole
/// sectors, so when `out_vsize` is not a multiple of the output sector
/// size it writes a final sector zero-padded out to
/// [`sector_rounded`]. For an output this run created that padding is
/// discarded -- the file is truncated back to `out_vsize`. Under
/// `--no-create` the bytes it lands on are the user's, and `qemu-img
/// convert -n` writes only the image's bytes there, so they have to come
/// back. Measured against qemu-img 10.0.13: a 1 MiB + 512 byte source
/// converted into a 2 MiB pre-filled target left 65,024 bytes of the
/// target zeroed where qemu-img left them untouched.
///
/// The bound is `out_vsize`, the image's *virtual* size, and not the
/// source file's length. The two differ: both tools round a declared
/// virtual size up to 512 bytes -- measured on qemu-img 10.0.13, a
/// 1,048,676-byte raw file and a qcow2 created at that size both report
/// 1,049,088 -- so the bytes between the file's end and the virtual size
/// are part of the image, read as zeros, and writing them is what both
/// tools do. Preserving them would be a divergence from qemu-img in the
/// other direction. It also means `out_vsize` is a multiple of 512 for
/// every image either tool can make, which is why there is no sub-512
/// question here to answer.
///
/// Clipping at `target_end` is what makes this one rule for three
/// targets rather than three rules. A file longer than the rounded
/// capacity keeps the whole window and is never truncated, because it
/// never grew; a file between `out_vsize` and the rounded capacity keeps
/// `[out_vsize, target_end)` and the truncate-back discards the rest;
/// and a device has no length to truncate, so the window is the only
/// thing that puts its bytes back. The third is the canonical use of
/// `-n` and the one where the bytes cannot be had again.
pub(crate) fn padding_window(
    out_vsize: u64,
    sector_size: u32,
    target_end: u64,
) -> Option<(u64, usize)> {
    // A size with no rounded value has its padded sector ending past
    // anything a target can hold, so the target's own end is the bound.
    let end = sector_rounded(out_vsize, sector_size)
        .map_or(target_end, |rounded| rounded.min(target_end));
    if end <= out_vsize {
        return None;
    }
    // At most `sector_size - 1` bytes, so the cast cannot lose any: a
    // sector size is validated as a power of two no larger than 64 KiB.
    Some((out_vsize, (end - out_vsize) as usize))
}

/// Why a structured `--no-create` target cannot take this conversion,
/// or `None` when it can.
///
/// `qemu-img convert -n` opens the target as an image of the `-O`
/// format, so it refuses a file that is not one ("Image is not in qcow2
/// format") and a target whose declared virtual size is smaller than
/// the source's ("output file is smaller than input file"); measured on
/// qemu-img 10.0.13 for qcow2, vpc, vhdx and vmdk. instar writes a fresh
/// image over the target from offset zero, so it would otherwise do
/// neither check: it converted into a raw file named with `-O qcow2`,
/// and into a qcow2 declaring half the source's size (issue #995).
///
/// The comparison is against the *declared* virtual size, not the
/// file's length, which is what a raw target is held to: a structured
/// image's file is routinely much smaller than the disk it declares.
/// `probed_format` and `probed_virtual_size` are the sandboxed `info`
/// operation's report on the target -- the host does not parse the
/// target itself -- so the format string is untrusted when printed.
pub(crate) fn structured_no_create_refusal(
    output: &str,
    target_format: &str,
    probed_format: &str,
    probed_virtual_size: u64,
    needed: u64,
) -> Option<String> {
    if probed_format != target_format {
        return Some(format!(
            "convert: --no-create target {} is not a {target_format} image (it reads as {}); \
             convert without --no-create to replace it, or name its own format with -O",
            terminal_safe(output),
            terminal_safe(probed_format)
        ));
    }
    if probed_virtual_size < needed {
        return Some(format!(
            "convert: the output image, {}, declares a virtual size of {probed_virtual_size} \
             bytes, smaller than the {needed} bytes this conversion needs; --no-create will \
             not grow it",
            terminal_safe(output)
        ));
    }
    None
}

/// The sector size the target is probed at. A fixed VHD is found by its
/// footer in the last sector, and its length is a whole number of 512-byte
/// sectors only, so the output device's sector size (64 KiB by default)
/// would pad the footer into the middle of the last sector. It describes
/// reading the target, not sizing the output device.
const PROBE_SECTOR_SIZE: u32 = 512;

/// Refuse a structured `--no-create` target that
/// [`structured_no_create_refusal`] refuses, reading it through the
/// sandboxed `info` operation as chain discovery reads an input.
///
/// Only a regular file is read. A device's length is measured by
/// `stat` there, which says 0 for one (#1045), so a device is written
/// into unchecked; and a missing target is left to the open that
/// follows, which names it.
///
/// The probe and the later write open resolve the path separately, so the
/// check is advisory against accident, not against a writer racing the
/// conversion, as the length-only `-n` check already is.
///
/// The probe always reads in secure mode, as chain discovery does, so
/// `unknown` in the refusal means "no recognised header": a raw file with
/// no partition table reads that way even under `--unsafe-quirks`.
pub(crate) fn check_structured_no_create_target(
    output: &str,
    target_format: &str,
    needed: u64,
) -> Result<(), Box<dyn std::error::Error>> {
    let path = Path::new(output);
    if !path.is_file() {
        return Ok(());
    }
    let probed = execute_info_operation(path, PROBE_SECTOR_SIZE, false, PathOrigin::Argument)
        .map_err(|e| {
            format!(
                "convert: reading the --no-create target {}: {e}",
                terminal_safe(output)
            )
        })?;
    match structured_no_create_refusal(
        output,
        target_format,
        &probed.format,
        probed.virtual_size,
        needed,
    ) {
        Some(refusal) => Err(refusal.into()),
        None => Ok(()),
    }
}

#[cfg(test)]
mod no_create_refusal_tests {
    use super::*;

    #[test]
    fn a_structured_target_of_the_named_format_and_size_is_written_into() {
        let needed = 1024 * 1024;
        assert_eq!(
            structured_no_create_refusal("t", "qcow2", "qcow2", needed, needed),
            None
        );
        assert_eq!(
            structured_no_create_refusal("t", "vpc", "vpc", 2 * needed, needed),
            None
        );
    }

    #[test]
    fn a_structured_target_declaring_less_than_the_source_is_refused() {
        let needed = 1024 * 1024;
        let refusal =
            structured_no_create_refusal("t.qcow2", "qcow2", "qcow2", needed - 512, needed)
                .expect("a target one sector short is refused");
        assert!(
            refusal.contains(&format!("{} bytes", needed - 512)),
            "{refusal}"
        );
        assert!(refusal.contains(&format!("{needed} bytes")), "{refusal}");
    }

    #[test]
    fn a_target_in_another_format_is_refused_whatever_its_size() {
        let needed = 1024 * 1024;
        for probed in ["raw", "vpc", "unknown"] {
            let refusal = structured_no_create_refusal("t", "qcow2", probed, 4 * needed, needed)
                .unwrap_or_else(|| panic!("a {probed} target named qcow2 was written into"));
            assert!(refusal.contains("is not a qcow2 image"), "{refusal}");
        }
    }

    #[test]
    fn the_probed_format_is_escaped_when_printed() {
        // The format string is the guest's report on a file the user
        // named, so it is untrusted.
        let refusal =
            structured_no_create_refusal("t", "qcow2", "\x1b[2Jraw", 0, 1).expect("refused");
        assert!(!refusal.contains('\x1b'), "{refusal:?}");
    }
}

/// What a `--no-create` run has to give back to the target it was given,
/// measured before the guest runs.
///
/// Two promises, both of which `docs/convert.md` makes about a `-n`
/// target and both of which the guest's sector rounding breaks:
///
/// * its length is the user's, not the conversion's (issue #985's class,
///   arrived at by rounding rather than by truncation); and
/// * nothing past the image the conversion wrote is touched, which is
///   what `qemu-img convert -n` does.
///
/// Both are undone in one pass, through one descriptor, because both
/// depend on the reopened path still being the file that was measured.
pub(crate) struct NoCreateFinish {
    /// `st_dev`/`st_ino` of the target as it was measured, so the pass
    /// can tell that it is acting on that file and not on whatever
    /// replaced the path while the guest was writing.
    ///
    /// `open_finished_output` re-establishes the file *type* from its own
    /// descriptor, which is what keeps the pass off a FIFO or a device;
    /// it cannot tell one regular file from another. That is the gap this
    /// closes. The output path and its directory are the invoking user's
    /// own choice, so a replacement is not an attack this has to defend
    /// against -- `created_files::CreatedOutputFiles` argues the same
    /// party out of the threat model -- but the pass now *writes* bytes
    /// as well as shortening a file, and writing one file's trailing
    /// bytes into another is worth not doing by accident.
    identity: (u64, u64),
    /// The length the user left a regular-file target at, which the run
    /// must not leave it longer than. `None` for a device: its `st_size`
    /// is 0, `ftruncate` on one fails `EINVAL`, and `docs/convert.md`
    /// promises a device target is "written into, not measured as a
    /// file".
    original_len: Option<u64>,
    /// The target's own bytes under the guest's final padded sector, and
    /// where they go back. `None` when `out_vsize` is already a whole
    /// number of sectors, which is every source whose virtual size is a
    /// multiple of `--sector-size`.
    padding: Option<(u64, Vec<u8>)>,
}

impl NoCreateFinish {
    /// Measure a `--no-create` target through a descriptor of its own.
    ///
    /// `target_end` is the end of the target as the user left it, and
    /// `hold_length` says whether that end is a length this run may
    /// shorten the file back to -- true for a regular file, false for a
    /// device, whose capacity is not a length.
    ///
    /// The identity, the length and the bytes all come from one
    /// descriptor, not from the path: a stat of a path and a read of the
    /// same path are two different files if anything replaced it
    /// between them, which is the mistake `open_finished_output` and
    /// `device_capacity` each avoid the same way.
    ///
    /// A read that fails here fails the run, and nothing has been
    /// written yet when it does. The alternative -- carrying on without
    /// the bytes -- is a run that reports success having zeroed part of
    /// the user's file, which is the defect this exists to close.
    pub(crate) fn measure(
        path: &Path,
        out_vsize: u64,
        sector_size: u32,
        target_end: u64,
        hold_length: bool,
    ) -> std::io::Result<Self> {
        use std::os::unix::fs::{FileExt, MetadataExt};

        let f = std::fs::File::open(path)?;
        let meta = f.metadata()?;
        let padding = match padding_window(out_vsize, sector_size, target_end) {
            Some((offset, len)) => {
                let mut bytes = vec![0u8; len];
                f.read_exact_at(&mut bytes, offset)?;
                Some((offset, bytes))
            }
            None => None,
        };
        Ok(Self {
            identity: (meta.dev(), meta.ino()),
            original_len: hold_length.then_some(target_end),
            padding,
        })
    }

    /// Put the target back the way it was given, through a reopened
    /// descriptor.
    ///
    /// Answers `false` when there was nothing to act on: an output that
    /// is no longer finishable, or a path that is no longer the file that
    /// was measured. Neither is a failure of the conversion, which wrote
    /// the whole image either way.
    ///
    /// The bytes go back before the length is shortened. The window ends
    /// at or before `original_len`, so the order does not change the
    /// result; it is this way round because a write past the end of a
    /// file would extend it, and doing the truncate last means the file
    /// this pass leaves is the length it promised whatever the write did.
    pub(crate) fn apply(&self, out: &FinishedOutput) -> std::io::Result<bool> {
        use std::os::unix::fs::{FileExt, MetadataExt};

        let f = match out {
            FinishedOutput::File(f) | FinishedOutput::Device(f) => f,
            FinishedOutput::Unfinishable => return Ok(false),
        };
        let meta = f.metadata()?;
        if (meta.dev(), meta.ino()) != self.identity {
            return Ok(false);
        }
        if let Some((offset, bytes)) = &self.padding {
            f.write_all_at(bytes, *offset)?;
        }
        if let Some(original) = self.original_len {
            if f.metadata()?.len() > original {
                f.set_len(original)?;
            }
        }
        Ok(true)
    }
}

#[cfg(test)]
mod no_create_finish_tests {
    //! What a `--no-create` target is given back.
    //!
    //! The length pass had a test end to end; the padding window did
    //! not, and could not have: every `-n` integration case used a
    //! sector-aligned source, so no padded sector was ever written. The
    //! window's own arithmetic is pinned here, where a target end either
    //! side of the rounded capacity can be stated directly, and the
    //! byte-for-byte comparison against `qemu-img convert -n` is in
    //! `tests/test_convert.py`.
    use super::*;
    use std::os::unix::fs::{FileExt, MetadataExt};

    const SECTOR: u32 = 65536;

    #[test]
    fn a_sector_aligned_image_has_no_padding_to_preserve() {
        assert_eq!(padding_window(1024 * 1024, SECTOR, 2 * 1024 * 1024), None);
        assert_eq!(
            padding_window(SECTOR as u64, SECTOR, 10 * SECTOR as u64),
            None
        );
        // An empty output rounds to nothing, so there is no final
        // sector and no window.
        assert_eq!(padding_window(0, SECTOR, 4096), None);
    }

    #[test]
    fn a_target_past_the_rounded_capacity_keeps_the_whole_window() {
        // The measured case: 1 MiB + 512 into a 2 MiB target. The image
        // is a whole number of 512-byte units, so the window starts at
        // its end and runs to the 64 KiB boundary -- 65,024 bytes, the
        // figure qemu-img left untouched and instar zeroed.
        let out_vsize = 1024 * 1024 + 512;
        assert_eq!(
            padding_window(out_vsize, SECTOR, 2 * 1024 * 1024),
            Some((out_vsize, 65024))
        );
    }

    #[test]
    fn a_target_inside_the_rounded_capacity_is_clipped_to_its_own_end() {
        // The instance the truncate-back pass hid: the file grows to the
        // rounded capacity and is shortened again, so only the bytes
        // below its own end were ever the user's.
        let out_vsize = 1024 * 1024 + 512;
        assert_eq!(
            padding_window(out_vsize, SECTOR, out_vsize + 4096),
            Some((out_vsize, 4096))
        );
        // Exactly the source's size: the whole padded sector is past the
        // end of the target, so the truncate-back is the entire answer.
        assert_eq!(padding_window(out_vsize, SECTOR, out_vsize), None);
    }

    #[test]
    fn the_window_is_a_property_of_the_sector_size() {
        // --sector-size is not always 64 KiB, and the window is the gap
        // between the image and whatever rounding is in force. Every
        // out_vsize here is a multiple of 512, as every virtual size
        // either tool can declare is.
        let out_vsize = 1024 * 1024 + 512;
        assert_eq!(
            padding_window(out_vsize, 4096, 2 * 1024 * 1024),
            Some((out_vsize, 3584))
        );
        // At 512 the image is already a whole number of sectors, so
        // there is no padded write and no window.
        assert_eq!(padding_window(out_vsize, 512, 2 * 1024 * 1024), None);
        // The arithmetic for a virtual size that is not a multiple of
        // 512. No image either tool can make declares one, so this is
        // the function's rule rather than a case the suite can reach;
        // it is here because the rule is "everything past the image",
        // and a bound written as 512 rather than out_vsize would differ
        // only here.
        assert_eq!(padding_window(1000, 512, 4096), Some((1000, 24)));
    }

    /// A target pre-filled with recognisable bytes, as the integration
    /// cases build one.
    fn target(dir: &std::path::Path, len: usize) -> std::path::PathBuf {
        let path = dir.join("tgt.raw");
        std::fs::write(&path, vec![0xcdu8; len]).unwrap();
        path
    }

    #[test]
    fn the_targets_own_bytes_come_back_and_its_length_is_held() {
        let dir = tempfile::tempdir().unwrap();
        let out_vsize = 8192 + 512;
        let path = target(dir.path(), 32768);
        let finish = NoCreateFinish::measure(&path, out_vsize, 8192, 32768, true).unwrap();

        // What the guest does: writes the image, then a zero-padded
        // final sector that runs past it, leaving the file longer than
        // the user's.
        let w = std::fs::OpenOptions::new().write(true).open(&path).unwrap();
        w.write_all_at(&[0x11u8; 8192], 0).unwrap();
        w.write_all_at(&[0u8; 8192], 8192).unwrap();
        w.set_len(40960).unwrap();
        drop(w);

        assert!(finish.apply(&open_finished_output(&path).unwrap()).unwrap());
        let got = std::fs::read(&path).unwrap();
        assert_eq!(got.len(), 32768, "the target's own length was not held");
        assert_eq!(&got[..8192], &[0x11u8; 8192], "the image was damaged");
        assert_eq!(
            &got[8192..out_vsize as usize],
            &[0u8; 512],
            "the image's own final bytes were overwritten by the restore"
        );
        assert_eq!(
            padding_window(out_vsize, 8192, 32768),
            Some((out_vsize, 8192 - 512))
        );
        assert!(
            got[out_vsize as usize..].iter().all(|b| *b == 0xcd),
            "the user's bytes past the image were not put back"
        );
    }

    #[test]
    fn a_path_that_is_no_longer_the_measured_file_is_left_alone() {
        // The pass writes bytes now, not just a length, so acting on the
        // wrong file would put one file's tail into another. The
        // identity is what refuses that; the file type, which is all
        // `open_finished_output` can re-establish, is the same for both.
        let dir = tempfile::tempdir().unwrap();
        let path = target(dir.path(), 32768);
        let finish = NoCreateFinish::measure(&path, 8192 + 512, 8192, 32768, true).unwrap();

        // Replaced by rename rather than by unlink-and-recreate: the
        // two files exist at the same moment, so the new one cannot
        // have been given the old one's inode. Recreating at the path
        // can reuse it, and then the identity matches and the test
        // passes or fails depending on what else the filesystem did --
        // which is how this case first failed only in a full run.
        let other = dir.path().join("other.raw");
        std::fs::write(&other, vec![0xeeu8; 65536]).unwrap();
        assert_ne!(
            std::fs::metadata(&other).unwrap().ino(),
            std::fs::metadata(&path).unwrap().ino(),
            "two files that exist at once share an inode"
        );
        std::fs::rename(&other, &path).unwrap();

        assert!(
            !finish.apply(&open_finished_output(&path).unwrap()).unwrap(),
            "the pass acted on a file it had not measured"
        );
        let got = std::fs::read(&path).unwrap();
        assert_eq!(
            got.len(),
            65536,
            "a file this run never measured was resized"
        );
        assert!(
            got.iter().all(|b| *b == 0xee),
            "another file's trailing bytes were written into this one"
        );
    }

    #[test]
    fn a_device_is_given_its_bytes_back_but_not_a_length() {
        // A device has no length to be held to -- `ftruncate` on one
        // fails `EINVAL` -- but its bytes under the padded sector are
        // still the user's, and it is the one target whose bytes cannot
        // be had again. The same `hold_length: false` path a block
        // device takes, which the integration suite cannot reach
        // without a loop device.
        let dir = tempfile::tempdir().unwrap();
        let path = target(dir.path(), 32768);
        let finish = NoCreateFinish::measure(&path, 8192 + 512, 8192, 32768, false).unwrap();

        let w = std::fs::OpenOptions::new().write(true).open(&path).unwrap();
        w.write_all_at(&[0u8; 8192], 8192).unwrap();
        w.set_len(40960).unwrap();
        drop(w);

        assert!(finish.apply(&open_finished_output(&path).unwrap()).unwrap());
        let got = std::fs::read(&path).unwrap();
        assert_eq!(
            got.len(),
            40960,
            "a target with no length of its own was truncated"
        );
        assert!(
            got[8192 + 512..32768].iter().all(|b| *b == 0xcd),
            "the user's bytes past the image were not put back"
        );
    }

    #[test]
    fn an_unfinishable_output_is_not_a_failure() {
        let dir = tempfile::tempdir().unwrap();
        let path = target(dir.path(), 32768);
        let finish = NoCreateFinish::measure(&path, 8192 + 512, 8192, 32768, true).unwrap();
        assert!(!finish.apply(&FinishedOutput::Unfinishable).unwrap());
    }
}

/// What a reopened output turned out to be, with the descriptor to act
/// on it through.
///
/// The three post-passes that finish an output do different things with
/// the answer, which is why this is a classification rather than a
/// boolean: a length pass acts only on a regular file, and a flush acts
/// on a device too.
pub(crate) enum FinishedOutput {
    /// A regular file. Its length and its dirty pages are this run's, so
    /// every post-pass applies and a failure is the operation's failure.
    File(std::fs::File),
    /// A device node. docs/convert.md promises such a target is "written
    /// into, not measured as a file", so a length pass skips it -- its
    /// `st_size` is 0 and `ftruncate` on one fails `EINVAL`. A flush is
    /// still attempted where there is one to attempt: a block device can
    /// be made durable, unlike `/dev/null`. Which outputs have a flush
    /// at all is `output_paths_to_flush`'s answer and not this one -- a
    /// raw target is not flushed whatever it is written to, so
    /// `convert -n -O raw src /dev/sdX`, the canonical use of `-n`,
    /// reaches no flush; a structured `-O` into the same device does.
    Device(std::fs::File),
    /// A FIFO, a socket, or a path that could not be opened for writing
    /// without waiting: there is nothing a post-pass can do, and it is
    /// not a failure of the conversion that wrote the image.
    Unfinishable,
}

/// Reopen a finished output to measure, resize or flush it, and say what
/// it is.
///
/// Every post-pass that finishes an output reopens it by path, because
/// the descriptor the guest wrote through has been moved into the device
/// set by the time the guest finishes. Reopening by path is where two
/// classes of mistake live, and this is the single place they are
/// answered:
///
/// * **A path that is not a regular file.** These passes act on a length
///   this process chose and a page cache this process dirtied, and a
///   device node, a FIFO and a socket have neither: `ftruncate` on one
///   fails `EINVAL`, and so does `fsync` on `/dev/null`, whose
///   `null_fops` defines no `fsync`. Failing the conversion over it
///   would fail a run that wrote the whole image.
///
/// * **A FIFO, which blocks the open itself.** `open(O_WRONLY)` on a
///   FIFO waits for a reader, so a pass that opens before it classifies
///   hangs with the image already written and nothing said about it.
///   `O_NONBLOCK` is therefore always passed. It changes nothing for a
///   regular file or a device node, and it is what makes the
///   classification reachable at all: the alternative, testing the path
///   before opening it, leaves the hang one race away.
///
/// The type is read from the descriptor with `fstat` rather than from
/// the path, so the answer describes the file that was actually opened.
/// A stat of a path and an open of the same path are two different
/// files if anything replaced it between them, and the window here is
/// exactly the gap between the guest's last write and the post-pass.
///
/// Symlinks are followed, because the question is what the pass's own
/// open resolves to. `remove_output_file` deliberately does not follow
/// them -- a removal must act on the link, not its target -- so the two
/// differ on purpose.
pub(crate) fn open_finished_output(path: &Path) -> std::io::Result<FinishedOutput> {
    use std::os::unix::fs::{FileTypeExt, OpenOptionsExt};

    let f = match std::fs::OpenOptions::new()
        .write(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(path)
    {
        Ok(f) => f,
        // A FIFO with no reader refuses a non-blocking write open with
        // `ENXIO`. That is this function's own answer rather than an
        // error: without `O_NONBLOCK` the same open would have hung.
        Err(e) if e.raw_os_error() == Some(libc::ENXIO) => return Ok(FinishedOutput::Unfinishable),
        Err(e) => return Err(e),
    };
    let file_type = f.metadata()?.file_type();
    if file_type.is_file() {
        Ok(FinishedOutput::File(f))
    } else if file_type.is_block_device() || file_type.is_char_device() {
        Ok(FinishedOutput::Device(f))
    } else {
        Ok(FinishedOutput::Unfinishable)
    }
}

#[cfg(test)]
mod finished_output_tests {
    //! What a reopened output is, and that answering never waits.
    //!
    //! Not every file type can be reached end to end. A FIFO refuses the
    //! first non-sequential write any structured writer makes, with
    //! `ESPIPE`, so no conversion arrives at a post-pass holding one --
    //! which is why the integration suite's device-node class stops at
    //! `/dev/null`. The hang is still one open away: `no_create_target_len`
    //! is set from a stat taken before the guest ran, and a path replaced
    //! while the guest was writing is a different file by the time the
    //! post-pass opens it. That window is what the descriptor-side `fstat`
    //! and `O_NONBLOCK` are for, so the types are classified here, where
    //! every one of them can be made.
    use super::*;
    use std::os::unix::ffi::OsStrExt;

    fn fifo(dir: &std::path::Path, name: &str) -> std::path::PathBuf {
        let path = dir.join(name);
        let c = std::ffi::CString::new(path.as_os_str().as_bytes()).unwrap();
        assert_eq!(
            0,
            unsafe { libc::mkfifo(c.as_ptr(), 0o600) },
            "mkfifo {} failed: {}",
            path.display(),
            std::io::Error::last_os_error()
        );
        path
    }

    #[test]
    fn a_regular_file_is_this_runs_to_finish() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("out.qcow2");
        std::fs::write(&path, b"an image this run wrote").unwrap();
        assert!(
            matches!(open_finished_output(&path), Ok(FinishedOutput::File(_))),
            "a regular output must be measured, resized and flushed"
        );
    }

    #[test]
    fn a_symlink_is_answered_as_what_it_resolves_to() {
        // The post-pass's own open follows the link, so the answer has to
        // describe the file at the end of it rather than the link.
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("real.qcow2");
        std::fs::write(&target, b"an image this run wrote").unwrap();
        let link = dir.path().join("link.qcow2");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        assert!(
            matches!(open_finished_output(&link), Ok(FinishedOutput::File(_))),
            "a symlink to a regular file was not answered as a regular file"
        );
    }

    #[test]
    fn a_character_device_is_a_device() {
        // Measured as a file it would be 0 bytes long, which is why a
        // length pass must be able to tell it apart from an empty image.
        assert!(
            matches!(
                open_finished_output(Path::new("/dev/null")),
                Ok(FinishedOutput::Device(_))
            ),
            "/dev/null was not classified as a device"
        );
    }

    #[test]
    fn a_fifo_with_no_reader_is_unfinishable_without_waiting() {
        // This test does not fail on a wrong classification if
        // `O_NONBLOCK` is dropped: `open(O_WRONLY)` on a readerless FIFO
        // waits for a reader that never comes, so it hangs, and the
        // harness's timeout is what reports it. That is the failure mode
        // in production too -- the whole image written and nothing said.
        let dir = tempfile::tempdir().unwrap();
        let path = fifo(dir.path(), "out.fifo");
        assert!(
            matches!(
                open_finished_output(&path),
                Ok(FinishedOutput::Unfinishable)
            ),
            "a FIFO has no length to hold and no pages to flush"
        );
    }

    #[test]
    fn a_fifo_with_a_reader_is_unfinishable_too() {
        // The reader makes the open succeed, so this is the case that
        // reaches the type test rather than the `ENXIO` arm. A pipe is
        // unfinishable either way, and a classification that only
        // answered through `ENXIO` would call this one a regular file.
        let dir = tempfile::tempdir().unwrap();
        let path = fifo(dir.path(), "read.fifo");
        let c = std::ffi::CString::new(path.as_os_str().as_bytes()).unwrap();
        // The read end is opened non-blocking so this thread is the
        // reader without waiting for the writer below.
        // O_CLOEXEC because other threads of this process fork fetchers
        // whose descriptor set is asserted, and a FIFO held here without it
        // lands in one of them.
        let rfd = unsafe {
            libc::open(
                c.as_ptr(),
                libc::O_RDONLY | libc::O_NONBLOCK | libc::O_CLOEXEC,
            )
        };
        assert!(rfd >= 0, "{}", std::io::Error::last_os_error());
        let answer = open_finished_output(&path);
        unsafe { libc::close(rfd) };
        assert!(
            matches!(answer, Ok(FinishedOutput::Unfinishable)),
            "a FIFO that opened cleanly was treated as a file to resize and flush"
        );
    }
}

/// Flush one finished output file, or establish that it cannot be flushed.
///
/// `sync_all` is the durability the caller is promising, so a failure on
/// a regular file is a failure of the whole operation: the image was
/// reported written and is not on the disk yet. A target that is not a
/// regular file is different in kind. `/dev/null`'s `null_fops` defines
/// no `fsync`, so the VFS refuses the call with `EINVAL` for a reason
/// that has nothing to do with this run; a device that cannot be flushed
/// is not a conversion failure.
///
/// The refusal is tolerated only for a device node, and only for the two
/// errnos that mean "this file cannot do that" -- `EINVAL` and
/// `ENOTSUP`. A block device *can* be flushed and is flushed, so a `-n`
/// conversion into `/dev/sdX` with a structured `-O` keeps the
/// durability this code was added for; anything else from a regular file
/// is still reported. `-O raw` into that same device is flushed by
/// neither tool, so it never arrives here at all --
/// `output_paths_to_flush` returns nothing for a raw target, on
/// qemu-img parity, and that is the format the canonical `-n` into a
/// device uses.
///
/// What the target is comes from `open_finished_output`, which reads it
/// from the descriptor it opened rather than from a second stat of the
/// path, and which is what keeps a FIFO target from blocking the open
/// before anything has classified it.
pub(crate) fn flush_one_output(op: &str, output: &str, path: &Path) -> Result<(), String> {
    let (f, tolerate_refusal) = match open_finished_output(path)
        .map_err(|e| flush_error(op, output, "reopening", "to flush it", path, &e))?
    {
        FinishedOutput::File(f) => (f, false),
        FinishedOutput::Device(f) => (f, true),
        FinishedOutput::Unfinishable => return Ok(()),
    };
    match f.sync_all() {
        Ok(()) => Ok(()),
        Err(e)
            if tolerate_refusal
                && matches!(e.raw_os_error(), Some(libc::EINVAL) | Some(libc::ENOTSUP)) =>
        {
            Ok(())
        }
        Err(e) => Err(flush_error(op, output, "flushing", "", path, &e)),
    }
}
