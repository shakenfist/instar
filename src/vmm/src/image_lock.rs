//! The advisory write lock every mutating subcommand takes on its output.
//!
//! `qemu-img` takes an open-file-description lock on every image it
//! opens and refuses to write to one that another process holds. That is
//! what stops `qemu-img resize` running against the disk of a running
//! VM, and what stops two writers interleaving into one image. The lock
//! is advisory: it constrains only a process that also asks for it, so
//! this module protects an image from QEMU and from other instar runs,
//! not from an arbitrary `dd`.
//!
//! The lock is a write lock over the whole file, `[0, EOF)` and beyond
//! (`l_len == 0`), rather than qemu's per-permission byte ranges at
//! offsets 100 and 200. A whole-file write lock conflicts with any
//! read lock another open file description holds on any byte, so it
//! is refused while QEMU holds its permission bytes, and QEMU is
//! refused while this lock is held. It does not reproduce qemu's finer
//! distinction between a reader that tolerates a writer and one that
//! does not: only the refusal of a second writer is implemented.
//!
//! The non-blocking `F_OFD_SETLK` is used, as qemu does, so a held lock
//! is reported at once instead of leaving the command waiting.
//!
//! An open file description lock belongs to the [`File`] it was taken
//! on and is released when that `File` is dropped, so every caller must
//! keep the descriptor alive for as long as it writes. Two descriptors
//! opened on one path by the same process conflict with each other, so
//! only the descriptor a command writes through takes the lock; the
//! reopen-and-`fsync` and preallocation passes that follow do not.

use std::fs::File;
use std::io;
use std::os::fd::AsRawFd;
use std::path::Path;

/// Take the write lock on `file`, which must be open for writing.
///
/// A conflicting lock is refused with `ErrorKind::WouldBlock` and
/// qemu-img's wording, `Failed to get "write" lock`.
///
/// A filesystem or kernel that cannot lock at all (`ENOLCK`,
/// `EOPNOTSUPP`, `ENOSYS`, `EINVAL`) is not an error: refusing there
/// would make every output on that filesystem unwritable, and there is
/// no lock to have lost to. The image is then unprotected, which is the
/// state of every instar release before this lock existed.
pub fn lock_for_write(file: &File, path: &Path) -> io::Result<()> {
    // SAFETY: `flock` is plain data and all-zero is a valid value of it.
    let mut request: libc::flock = unsafe { std::mem::zeroed() };
    request.l_type = libc::F_WRLCK as _;
    request.l_whence = libc::SEEK_SET as _;
    request.l_start = 0;
    request.l_len = 0;
    // An OFD lock has no owning pid, and the kernel rejects a nonzero one.
    request.l_pid = 0;

    // SAFETY: the descriptor is open for the lifetime of `file`, and
    // `request` is a valid `flock` that outlives the call.
    let rc = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_OFD_SETLK, &request) };
    if rc == 0 {
        return Ok(());
    }

    let err = io::Error::last_os_error();
    match err.raw_os_error() {
        Some(libc::EAGAIN) | Some(libc::EACCES) => Err(io::Error::new(
            io::ErrorKind::WouldBlock,
            format!(
                "Failed to get \"write\" lock on {path:?}: is another process using the image?"
            ),
        )),
        Some(libc::ENOLCK) | Some(libc::EOPNOTSUPP) | Some(libc::ENOSYS) | Some(libc::EINVAL) => {
            log::debug!("{path:?}: the filesystem does not support locking ({err}); not locked");
            Ok(())
        }
        _ => Err(err),
    }
}

/// Take the write lock on a file just opened for creation, then empty
/// it if it is a regular file.
///
/// The open must not have used `O_TRUNC`: truncating is what destroys
/// an image another process is using, so it has to wait until the lock
/// says the file is ours. A regular-file test stands in for what
/// `O_TRUNC` does by itself, which is nothing on a device or a FIFO,
/// where `set_len` would fail instead.
pub fn lock_and_truncate(file: &File, path: &Path) -> io::Result<()> {
    lock_for_write(file, path)?;
    if file.metadata()?.is_file() {
        file.set_len(0)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::OpenOptions;
    use std::io::Write;
    use tempfile::NamedTempFile;

    fn open_rw(path: &Path) -> File {
        OpenOptions::new()
            .read(true)
            .write(true)
            .open(path)
            .unwrap()
    }

    #[test]
    fn a_second_descriptor_is_refused_while_the_first_holds_the_lock() {
        let tmp = NamedTempFile::new().unwrap();
        let first = open_rw(tmp.path());
        lock_for_write(&first, tmp.path()).expect("an unlocked file locks");

        let second = open_rw(tmp.path());
        let err = lock_for_write(&second, tmp.path()).expect_err("the lock is held");
        assert_eq!(err.kind(), io::ErrorKind::WouldBlock);
        assert!(
            err.to_string().contains("Failed to get \"write\" lock"),
            "{err}"
        );
    }

    #[test]
    fn dropping_the_descriptor_releases_the_lock() {
        let tmp = NamedTempFile::new().unwrap();
        let first = open_rw(tmp.path());
        lock_for_write(&first, tmp.path()).unwrap();
        drop(first);

        let second = open_rw(tmp.path());
        lock_for_write(&second, tmp.path()).expect("the lock went with the descriptor");
    }

    #[test]
    fn a_read_lock_held_elsewhere_refuses_the_write_lock() {
        // QEMU holds read locks on single bytes (its permission bytes),
        // not a lock over the whole file; the write lock must still
        // conflict with one.
        let tmp = NamedTempFile::new().unwrap();
        let holder = open_rw(tmp.path());
        let mut request: libc::flock = unsafe { std::mem::zeroed() };
        request.l_type = libc::F_RDLCK as _;
        request.l_whence = libc::SEEK_SET as _;
        request.l_start = 101;
        request.l_len = 1;
        let rc = unsafe { libc::fcntl(holder.as_raw_fd(), libc::F_OFD_SETLK, &request) };
        assert_eq!(rc, 0, "{}", io::Error::last_os_error());

        let writer = open_rw(tmp.path());
        let err = lock_for_write(&writer, tmp.path()).expect_err("a byte lock conflicts");
        assert_eq!(err.kind(), io::ErrorKind::WouldBlock);
    }

    #[test]
    fn a_refused_truncate_leaves_the_contents_alone() {
        let mut tmp = NamedTempFile::new().unwrap();
        tmp.write_all(b"somebody else's disk").unwrap();
        tmp.flush().unwrap();

        let holder = open_rw(tmp.path());
        lock_for_write(&holder, tmp.path()).unwrap();

        let contender = open_rw(tmp.path());
        let err = lock_and_truncate(&contender, tmp.path()).expect_err("the lock is held");
        assert_eq!(err.kind(), io::ErrorKind::WouldBlock);
        assert_eq!(std::fs::read(tmp.path()).unwrap(), b"somebody else's disk");
    }

    #[test]
    fn an_unlocked_file_is_emptied() {
        let mut tmp = NamedTempFile::new().unwrap();
        tmp.write_all(b"old contents").unwrap();
        tmp.flush().unwrap();

        let file = open_rw(tmp.path());
        lock_and_truncate(&file, tmp.path()).unwrap();
        assert_eq!(std::fs::metadata(tmp.path()).unwrap().len(), 0);
    }

    #[test]
    fn a_device_is_locked_without_being_truncated() {
        let file = OpenOptions::new().write(true).open("/dev/null").unwrap();
        lock_and_truncate(&file, Path::new("/dev/null")).expect("a device is not truncated");
    }
}
