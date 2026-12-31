//! An output file from the host's side: removing what a failed run left
//! behind, preallocating or zeroing its bytes, and which formats take
//! preallocation.
//!
//! Which files a create brought into existence, and so may remove, does not
//! belong here; `created_files.rs` keeps that and removes them through
//! [`remove_output_file`]. Nor do the bytes a format puts in its output.

use std::path::Path;

/// Remove an output file a failed run left empty, if it is this run's
/// to remove.
///
/// Where qemu-img and instar can differ at all is in what a *failed*
/// run leaves on disk, and the answer has two halves.
///
/// A partially written output stays. `qemu-img convert` keeps its own
/// after "Invalid cluster entry found", and matching that is
/// deliberate: the bytes are the only record of how far the run got,
/// and a caller that wants them gone can remove the file itself. An
/// instar that deleted them would be destroying data qemu-img keeps.
///
/// An *empty* output is removed. qemu-img never leaves one, because
/// the failures that produce it -- a source it refuses, a geometry it
/// will not write -- are diagnosed before it creates the target at
/// all. instar creates the output before launching the guest, so the
/// guest's refusals and a read that fails on the first sector leave a
/// zero-length file behind. It holds nothing, so removing it loses
/// nothing; leaving it behind gives a caller that tests for the
/// file's existence a reason to believe the operation ran (issue
/// #849).
///
/// Only a regular file is ever removed. A block device, a character
/// device such as `/dev/null`, or a FIFO reports a length of zero too,
/// and an output path naming one is a target the user supplied rather
/// than a file this run made: unlinking `/dev/sdb` as root destroys the
/// node. A symlink is not followed either, so the length tested is the
/// length of the thing `remove_file` would remove.
///
/// The test is advisory against anyone else who can write to the
/// output's directory: between the stat and the unlink they could put
/// a different file at the path, and it is that file which is removed.
/// The output path and its directory are the invoking user's choice,
/// which puts that party outside the untrusted-image threat model this
/// project defends; closing the window would take an `unlinkat`
/// against a directory descriptor opened with the output.
///
/// A failure to remove it is not reported. The run has already failed
/// and its own error is the one worth printing; a leftover empty file
/// is not worth replacing that message with a second one about the
/// cleanup.
fn remove_empty_output(path: &Path) {
    if matches!(std::fs::symlink_metadata(path), Ok(meta) if meta.is_file() && meta.len() == 0) {
        let _ = std::fs::remove_file(path);
    }
}

/// Remove an output file whatever it holds, if it is a regular file.
///
/// For a refusal that must leave nothing behind even when the output
/// was sized before the guest ran (a pre-allocated raw output, a fixed
/// VHDX). The regular-file test is the same one `remove_empty_output`
/// makes, for the same reason: a device node or a symlink named as the
/// output is never this run's to unlink.
///
/// Every cleanup in `create`'s error paths goes through here as well,
/// so that one rule covers `convert`, `dd`, `copy` and `create` alike.
/// `create -f raw /dev/sdX` run as root is the case that made it
/// necessary: a failed `ftruncate` on the node once removed it.
pub(crate) fn remove_output_file(path: &Path) {
    if matches!(std::fs::symlink_metadata(path), Ok(meta) if meta.is_file()) {
        let _ = std::fs::remove_file(path);
    }
}

/// Removes the output files a run left empty, unless the run succeeds.
///
/// Armed as soon as the output is opened and disarmed by
/// [`EmptyOutputCleanup::succeeded`] as the run's last act, so every
/// other way out -- an explicit `return Err`, a `?` from guest setup, a
/// `vm_error` exit, or a fatal I/O error out of `run_guest` -- removes
/// what was left empty. An explicit cleanup before the error returns
/// missed the `?` exits, which are exactly where a run the I/O thread
/// fails now leaves (issue #849).
///
/// Declared after the output's `BackingStore`, so it runs while that
/// file is still open, and after the I/O thread has been joined by its
/// own drop or `stop`.
pub(crate) struct EmptyOutputCleanup {
    paths: Vec<std::path::PathBuf>,
}

impl EmptyOutputCleanup {
    /// Arm the cleanup for `paths`; pass none for an output that is not
    /// this run's to remove (convert's `--no-create`).
    pub(crate) fn new(paths: Vec<std::path::PathBuf>) -> Self {
        Self { paths }
    }

    /// The run succeeded: keep every output, empty or not.
    pub(crate) fn succeeded(mut self) {
        self.paths.clear();
    }
}

impl Drop for EmptyOutputCleanup {
    fn drop(&mut self) {
        for path in &self.paths {
            remove_empty_output(path);
        }
    }
}

/// Zero a byte range in `fd` from `offset` for `length` bytes.
///
/// Tries `fallocate(FALLOC_FL_ZERO_RANGE)` first (fast on btrfs /
/// ext4 / xfs — no actual writes). On `EOPNOTSUPP` (or kernels /
/// filesystems that don't support it: tmpfs, NFS, some FUSE),
/// falls back to a `pwrite` loop with a 64 KiB stack-allocated
/// zero buffer.
pub(crate) fn fill_zeros(fd: libc::c_int, offset: u64, length: u64) -> std::io::Result<()> {
    fill_zeros_inner(fd, offset, length, |fd, off, len| {
        // SAFETY: fd is a valid open file descriptor owned by the
        // caller (passed in as `file.as_raw_fd()` on a still-live
        // File). FALLOC_FL_ZERO_RANGE is a kernel constant. offset
        // and length are non-negative u64 values cast to off_t; an
        // out-of-range cast surfaces as EINVAL from the syscall
        // rather than UB.
        let rc = unsafe {
            libc::fallocate(
                fd,
                libc::FALLOC_FL_ZERO_RANGE,
                off as libc::off_t,
                len as libc::off_t,
            )
        };
        if rc == 0 {
            Ok(())
        } else {
            Err(std::io::Error::last_os_error())
        }
    })
}

/// Inner implementation of [`fill_zeros`] with an injectable
/// `fallocate_fn` so tests can drive the `EOPNOTSUPP` fallback
/// path without depending on the host filesystem's
/// `FALLOC_FL_ZERO_RANGE` support.
///
/// `fallocate_fn(fd, offset, length)` is the operation the
/// production code maps to `libc::fallocate(FALLOC_FL_ZERO_RANGE)`.
/// When it returns `Ok(())`, `fill_zeros_inner` returns
/// immediately.  When it returns `EOPNOTSUPP` / `ENOSYS` /
/// `EINVAL`, the function falls through to the `pwrite` zero
/// loop.  Any other error propagates.
fn fill_zeros_inner<F>(
    fd: libc::c_int,
    offset: u64,
    length: u64,
    fallocate_fn: F,
) -> std::io::Result<()>
where
    F: FnOnce(libc::c_int, u64, u64) -> std::io::Result<()>,
{
    if length == 0 {
        return Ok(());
    }
    match fallocate_fn(fd, offset, length) {
        Ok(()) => return Ok(()),
        Err(err) => match err.raw_os_error() {
            Some(libc::EOPNOTSUPP) | Some(libc::ENOSYS) | Some(libc::EINVAL) => {
                // Fall through to the write loop.
            }
            _ => return Err(err),
        },
    }

    let zeros = [0u8; 65536];
    let mut written: u64 = 0;
    while written < length {
        let remaining = length - written;
        let chunk = remaining.min(zeros.len() as u64) as usize;
        // SAFETY: `zeros` is a stack-allocated [u8; 65536] live for
        // the duration of this call. `chunk` is bounded by
        // `zeros.len()` via the preceding .min(), so pwrite reads at
        // most that many bytes from the buffer. fd is caller-owned.
        let rc = unsafe {
            libc::pwrite(
                fd,
                zeros.as_ptr() as *const libc::c_void,
                chunk,
                (offset + written) as libc::off_t,
            )
        };
        if rc < 0 {
            return Err(std::io::Error::last_os_error());
        }
        if rc == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::WriteZero,
                "pwrite returned 0 during zero-fill",
            ));
        }
        written += rc as u64;
    }
    Ok(())
}

/// Apply the host-side portion of qcow2 preallocation, layered on
/// top of the metadata the guest already emitted.
///
/// - `off` / `metadata`: no-op (guest did all the work).
/// - `falloc`: `posix_fallocate` over the data region.
/// - `full`: zero-fill (via `fallocate(FALLOC_FL_ZERO_RANGE)`,
///   falling back to a `pwrite` loop).
///
/// Unknown modes are treated as no-ops; the validator rejects them
/// before reaching this function.
pub(crate) fn apply_preallocation(
    file: &std::fs::File,
    op_name: &str,
    mode: &str,
    data_offset: u64,
    data_len: u64,
) -> Result<(), Box<dyn std::error::Error>> {
    use std::os::fd::AsRawFd;

    if data_len == 0 {
        return Ok(());
    }
    let fd = file.as_raw_fd();
    match mode {
        "falloc" => {
            // SAFETY: fd is the raw fd of `file`, caller-owned for
            // the duration of this call. data_offset and data_len
            // are bounded by the caller: `run_create_nonraw`
            // clamps against the planned file size; `run_resize_nonraw`
            // rejects guest-reported file sizes above the virtio
            // capacity hint before calling here, and the
            // `data_offset` derives from `file_size_before` (read
            // from `stat()`). Out-of-range casts surface as EINVAL
            // from posix_fallocate rather than UB.
            let rc = unsafe {
                libc::posix_fallocate(fd, data_offset as libc::off_t, data_len as libc::off_t)
            };
            if rc != 0 {
                return Err(format!(
                    "{}: posix_fallocate failed: {}",
                    op_name,
                    std::io::Error::from_raw_os_error(rc)
                )
                .into());
            }
        }
        "full" => {
            fill_zeros(fd, data_offset, data_len)
                .map_err(|e| format!("{}: zero-fill failed: {}", op_name, e))?;
        }
        _ => {}
    }
    Ok(())
}

/// The refusal for `preallocation=metadata` on vmdk, vpc and vhdx.
///
/// qemu-img refuses metadata preallocation for these formats at every
/// version ("Unsupported preallocation mode: metadata"), and instar does
/// not plan to add it, so the text does not promise future support.
/// Create and measure both use it, whichever spelling (`-o` or
/// `--preallocation`) asked for the mode.
pub(crate) fn preallocation_metadata_refusal(op: &str, format: &str) -> String {
    format!(
        "{}: preallocation=metadata is not supported for {}",
        op, format
    )
}

/// Whether `format` takes preallocation only as a no-op: off, falloc and
/// full all write the image off does, as in qemu-img.
pub(crate) fn preallocation_is_noop_format(format: &str) -> bool {
    matches!(format, "vmdk" | "vpc" | "vhdx")
}

#[cfg(test)]
mod output_cleanup_tests {
    //! The rule `remove_empty_output` and `EmptyOutputCleanup` apply to
    //! a failed run's output. The integration tests in
    //! tests/test_failed_output_file.py prove the rule end to end for a
    //! failed write; these pin the cases no image can steer -- an
    //! output that is not a regular file, and an exit the guard has to
    //! catch without being called.
    use super::*;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::symlink;
    use tempfile::TempDir;

    fn empty_file(dir: &TempDir, name: &str) -> std::path::PathBuf {
        let path = dir.path().join(name);
        std::fs::File::create(&path).expect("create empty file");
        path
    }

    /// A failed run that drops the guard -- which is what every `?`
    /// and `return Err` does -- removes the output it left empty.
    #[test]
    fn a_dropped_guard_removes_an_empty_output() {
        let dir = TempDir::new().unwrap();
        let out = empty_file(&dir, "out.raw");
        drop(EmptyOutputCleanup::new(vec![out.clone()]));
        assert!(
            !out.exists(),
            "an output a failed run left empty survived the cleanup"
        );
    }

    /// Bytes are the record of how far a failed run got, and qemu-img
    /// keeps its own partial output, so a non-empty output stays.
    #[test]
    fn a_dropped_guard_keeps_an_output_holding_bytes() {
        let dir = TempDir::new().unwrap();
        let out = dir.path().join("out.raw");
        std::fs::write(&out, b"partial").unwrap();
        drop(EmptyOutputCleanup::new(vec![out.clone()]));
        assert!(out.exists(), "the cleanup removed an output holding bytes");
    }

    /// A successful run keeps its output even when it is empty: a dd of
    /// an empty window legitimately produces a zero-length file.
    #[test]
    fn a_successful_run_keeps_an_empty_output() {
        let dir = TempDir::new().unwrap();
        let out = empty_file(&dir, "out.raw");
        EmptyOutputCleanup::new(vec![out.clone()]).succeeded();
        assert!(out.exists(), "a successful run's empty output was removed");
    }

    /// A FIFO reports a length of zero, as a block device and
    /// `/dev/null` do. An output path naming one is a target the user
    /// supplied, never a file this run made, so it is not unlinked.
    #[test]
    fn a_non_regular_output_is_never_removed() {
        let dir = TempDir::new().unwrap();
        let fifo = dir.path().join("out.fifo");
        let c_path = std::ffi::CString::new(fifo.as_os_str().as_bytes()).unwrap();
        // SAFETY: c_path is a valid NUL-terminated path for the call.
        assert_eq!(unsafe { libc::mkfifo(c_path.as_ptr(), 0o600) }, 0);
        assert_eq!(std::fs::metadata(&fifo).unwrap().len(), 0);

        drop(EmptyOutputCleanup::new(vec![fifo.clone()]));
        remove_output_file(&fifo);
        assert!(
            std::fs::symlink_metadata(&fifo).is_ok(),
            "the cleanup unlinked a FIFO named as the output; as root the \
             same test unlinks a block device"
        );
    }

    /// A symlink to an empty file is not followed: the length judged
    /// must be the length of what `remove_file` would remove, which is
    /// the link. Neither the link nor its target goes.
    #[test]
    fn a_symlinked_output_is_never_removed() {
        let dir = TempDir::new().unwrap();
        let target = empty_file(&dir, "target.raw");
        let link = dir.path().join("out.raw");
        symlink(&target, &link).unwrap();

        drop(EmptyOutputCleanup::new(vec![link.clone()]));
        remove_output_file(&link);
        assert!(
            std::fs::symlink_metadata(&link).is_ok(),
            "the cleanup unlinked a symlink named as the output"
        );
        assert!(target.exists(), "the cleanup removed a symlink's target");
    }

    /// The differencing refusal removes its output whatever it holds,
    /// because a pre-allocated output is sized before the guest runs.
    #[test]
    fn remove_output_file_removes_a_sized_regular_file() {
        let dir = TempDir::new().unwrap();
        let out = dir.path().join("out.raw");
        std::fs::File::create(&out)
            .unwrap()
            .set_len(1 << 20)
            .unwrap();
        remove_output_file(&out);
        assert!(!out.exists(), "a refused run's pre-sized stub survived");
    }
}

#[cfg(test)]
mod preallocation_tests {
    //! Unit tests for `fill_zeros_inner`.
    //!
    //! The closure parameter lets us drive the EOPNOTSUPP fallback
    //! path without depending on the host filesystem's
    //! `FALLOC_FL_ZERO_RANGE` support, which is missing on tmpfs and
    //! some FUSE / NFS mounts where these tests might run.
    use super::*;
    use std::io::{Read, Seek, SeekFrom, Write};
    use std::os::fd::AsRawFd;

    #[test]
    fn fill_zeros_inner_fast_path() {
        // Closure returns Ok(()): the fallocate path "succeeds" and
        // we exit without falling through to the pwrite loop. The
        // file is never touched.
        let tmp = tempfile::NamedTempFile::new().unwrap();
        let fd = tmp.as_file().as_raw_fd();
        let called = std::cell::Cell::new(false);
        let result = fill_zeros_inner(fd, 0, 4096, |_fd, off, len| {
            called.set(true);
            assert_eq!(off, 0);
            assert_eq!(len, 4096);
            Ok(())
        });
        assert!(result.is_ok());
        assert!(called.get());
        // File is still empty: the closure didn't actually zero, and
        // the loop didn't fire.
        assert_eq!(tmp.as_file().metadata().unwrap().len(), 0);
    }

    #[test]
    fn fill_zeros_inner_eopnotsupp_falls_back_to_pwrite() {
        // Closure returns EOPNOTSUPP: we fall through to the pwrite
        // loop and verify the bytes are actually zeroed.
        let mut tmp = tempfile::NamedTempFile::new().unwrap();
        // Pre-fill with non-zero bytes so we can confirm the
        // fallback overwrites them with zeros.
        tmp.write_all(&[0xAAu8; 8192]).unwrap();
        tmp.flush().unwrap();
        let fd = tmp.as_file().as_raw_fd();
        let result = fill_zeros_inner(fd, 1024, 4096, |_fd, _off, _len| {
            Err(std::io::Error::from_raw_os_error(libc::EOPNOTSUPP))
        });
        assert!(result.is_ok());
        let mut buf = vec![0u8; 8192];
        tmp.as_file().seek(SeekFrom::Start(0)).unwrap();
        tmp.as_file().read_exact(&mut buf).unwrap();
        // First 1024 bytes unchanged (0xAA).
        assert!(buf[..1024].iter().all(|&b| b == 0xAA));
        // Middle 4096 bytes zeroed.
        assert!(buf[1024..5120].iter().all(|&b| b == 0));
        // Trailing bytes unchanged (0xAA).
        assert!(buf[5120..].iter().all(|&b| b == 0xAA));
    }

    #[test]
    fn fill_zeros_inner_unrelated_error_propagates() {
        // Closure returns EIO: not in the fallback whitelist, so the
        // error bubbles up unmodified and the pwrite loop never runs.
        let tmp = tempfile::NamedTempFile::new().unwrap();
        let fd = tmp.as_file().as_raw_fd();
        let result = fill_zeros_inner(fd, 0, 4096, |_fd, _off, _len| {
            Err(std::io::Error::from_raw_os_error(libc::EIO))
        });
        let err = result.expect_err("EIO should propagate");
        assert_eq!(err.raw_os_error(), Some(libc::EIO));
        // File untouched.
        assert_eq!(tmp.as_file().metadata().unwrap().len(), 0);
    }

    #[test]
    fn fill_zeros_inner_zero_length_is_noop() {
        let tmp = tempfile::NamedTempFile::new().unwrap();
        let fd = tmp.as_file().as_raw_fd();
        let called = std::cell::Cell::new(false);
        let result = fill_zeros_inner(fd, 0, 0, |_fd, _off, _len| {
            called.set(true);
            Ok(())
        });
        assert!(result.is_ok());
        assert!(!called.get(), "zero-length call must short-circuit");
    }
}

#[cfg(test)]
mod preallocation_rule_tests {
    //! Unit tests for `preallocation_metadata_refusal` and
    //! `preallocation_is_noop_format`.
    use super::*;

    #[test]
    fn metadata_refusal_names_the_operation_and_format() {
        assert_eq!(
            preallocation_metadata_refusal("measure", "vpc"),
            "measure: preallocation=metadata is not supported for vpc"
        );
        assert!(preallocation_is_noop_format("vhdx"));
        assert!(!preallocation_is_noop_format("qcow2"));
        assert!(!preallocation_is_noop_format("raw"));
    }
}
