//! Finishing a convert or create output: which files to flush, what the
//! reopened file turns out to be, and the message when it will not
//! flush.
//!
//! An output image is not done when the guest stops writing it. Three
//! passes run afterwards, and all three reopen the output by path
//! because the descriptor the guest wrote through has been moved into
//! the device set by then: a `--no-create` target is held to the length
//! the user set it to, a dynamic VHDX is extended to the end of the
//! metadata region its own region table declares (issue #883), and an
//! output with metadata in it is flushed before the process reports
//! success (issue #946).
//!
//! They live here rather than in `main.rs` for the reason
//! [`created_files`](crate::created_files) does: they are a cohesive
//! group with a single caller, the rules they encode need stating at
//! length, and `main.rs` is already over the size the ratchet in
//! `tools/source-size-baseline` wants justified. The split was asked for
//! in review on #997, which had raised that entry three rounds running.
//! `no_create_short_target_error` stays in `main.rs`, beside the other
//! convert and create message builders, because it refuses a target
//! before the guest runs rather than finishing one afterwards.
//!
//! What is *not* here is the decision to run each pass, which stays with
//! `execute_convert`: these are the rules, and the caller is the one
//! place that knows which output it has.

use std::path::Path;

use crate::{IMAGE_FORMAT_QCOW2, IMAGE_FORMAT_VHD, IMAGE_FORMAT_VHDX, IMAGE_FORMAT_VMDK4};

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
/// recorded divergence; both are in docs/quirks.md.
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
/// matching a string here.
pub(crate) fn flush_error(
    op: &str,
    output: &str,
    what: &str,
    purpose: &str,
    path: &Path,
    e: &std::io::Error,
) -> String {
    if path.as_os_str() == output {
        format!("{op}: {what} the output image, {output},{purpose} failed: {e}")
    } else {
        format!(
            "{op}: {what} '{}', part of the output image {output},{purpose} failed: {e}",
            path.display()
        )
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

/// A virtual size rounded up to a whole output sector.
///
/// The guest addresses the output in whole sectors and writes a
/// zero-padded final sector when `vsize` is not a multiple of
/// `sector_size`, so this is the capacity the virtio device advertises,
/// the length a windowed `dd` truncates its output to, and -- because
/// `docs/convert.md` promises a `--no-create` target gets "the capacity
/// a created target would get" -- the capacity a non-structured `-n`
/// target is opened with.
///
/// Those three had the expression written out three times. The first two
/// *must* agree, and nothing said so; this is the same hazard
/// [`structured_convert_target`] exists for, one derivation of a rule
/// several decisions depend on, rather than copies that a change can
/// reach one of.
pub(crate) fn sector_rounded(vsize: u64, sector_size: u32) -> u64 {
    vsize.div_ceil(sector_size as u64) * sector_size as u64
}

#[cfg(test)]
mod sector_rounding_tests {
    //! The one derivation of a sector-rounded capacity.
    //!
    //! Three sites wrote this expression out, two of which must agree,
    //! and nothing said so. The cases here are the properties those
    //! sites depend on, so a reimplementation that happens to compile
    //! cannot quietly change one of them.
    use super::*;

    #[test]
    fn a_size_already_on_a_sector_boundary_is_unchanged() {
        assert_eq!(sector_rounded(65536, 65536), 65536);
        assert_eq!(sector_rounded(1024 * 1024, 65536), 1024 * 1024);
    }

    #[test]
    fn a_partial_final_sector_rounds_up_to_a_whole_one() {
        assert_eq!(sector_rounded(1, 65536), 65536);
        assert_eq!(sector_rounded(65537, 65536), 131072);
        // The windowed `dd` case the round-up was added for: qemu-img dd
        // rounds a 1000-byte window up to a 512-byte boundary.
        assert_eq!(sector_rounded(1000, 512), 1024);
    }

    #[test]
    fn an_empty_output_rounds_to_nothing() {
        // An empty `dd` window yields a 0-byte file rather than one
        // padded sector.
        assert_eq!(sector_rounded(0, 65536), 0);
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
    /// still attempted, because a block device can be made durable and
    /// `convert -n -O raw src /dev/sdX` is the canonical use of `-n`.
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
        let rfd = unsafe { libc::open(c.as_ptr(), libc::O_RDONLY | libc::O_NONBLOCK) };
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
/// `ENOTSUP`. A block device *can* be flushed and is flushed, so a real
/// `-n` conversion into `/dev/sdX` keeps the durability this code was
/// added for; anything else from a regular file is still reported.
///
/// What the target is comes from `open_finished_output`, which reads it
/// from the descriptor it opened rather than from a second stat of the
/// path, and which is what keeps a FIFO target from blocking the open
/// before anything has classified it.
pub(crate) fn flush_one_output(op: &str, output: &str, path: &Path) -> Result<(), String> {
    let (f, tolerate_refusal) = match open_finished_output(path)
        .map_err(|e| flush_error(op, output, "reopening", " to flush it", path, &e))?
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
