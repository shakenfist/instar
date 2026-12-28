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
//! keep the descriptor alive for as long as it writes. A child forked
//! while the lock is held has a copy of the descriptor, and the lock
//! outlives the drop until the child closes it by execing (instar's
//! descriptors are close-on-exec) or exiting. Two descriptors opened
//! on one path by the same process conflict with each other, so only
//! the descriptor a command writes through takes the lock; the
//! reopen-and-`fsync` and preallocation passes that follow do not.

// `F_OFD_SETLK` needs the 64-bit `struct flock`; a 32-bit `off_t` build would
// get `EINVAL` on every file, which `lock_for_write` tolerates as "no OFD
// locks here" and would so write unlocked everywhere.
const _: () = assert!(core::mem::size_of::<libc::off_t>() == 8);

use std::fs::File;
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::fs::FileTypeExt;
use std::path::Path;

/// The first words of the refusal, which are qemu-img's own.
///
/// Public so that the renderers below can recognise the refusal among
/// other `WouldBlock` errors without matching on wording twice.
pub const REFUSAL: &str = "Failed to get \"write\" lock";

/// Whether `err` is this module's refusal of a lock someone else holds.
pub fn is_refusal(err: &io::Error) -> bool {
    err.kind() == io::ErrorKind::WouldBlock && err.to_string().starts_with(REFUSAL)
}

/// Render a failed open-for-write for the user.
///
/// `context` is the caller's own description of the open, such as
/// `convert: open '/x/disk.vmdk' for write failed`. A lock refusal
/// replaces it rather than being wrapped in it: the refusal already
/// names the path and says what to do about it, so the prefix would
/// name the path twice and read as two stacked failures. Every other
/// error keeps the prefix, which is the only thing saying which open
/// failed.
pub fn open_failure(context: impl FnOnce() -> String, err: &io::Error) -> String {
    if is_refusal(err) {
        err.to_string()
    } else {
        format!("{}: {err}", context())
    }
}

/// The sentence a lock refusal should reach the user as, if `err` is
/// one.
///
/// A refusal raised by an open that nothing wraps arrives at `main` as
/// an `io::Error`, whose `{:?}` is the `Custom { kind: .., error: .. }`
/// struct rather than the sentence inside it. Recognising it in the one
/// place that prints a fatal error, rather than at each of the opens
/// that can raise it, is what makes every subcommand refuse in the same
/// words.
pub fn refusal_message(err: &(dyn std::error::Error + 'static)) -> Option<String> {
    err.downcast_ref::<io::Error>()
        .filter(|e| is_refusal(e))
        .map(|e| e.to_string())
}

/// Take the write lock on `file`, which must be open for writing.
///
/// A conflicting lock is refused with `ErrorKind::WouldBlock` and
/// qemu-img's wording, [`REFUSAL`].
///
/// A filesystem or kernel that cannot lock at all (`ENOLCK`,
/// `EOPNOTSUPP`, `ENOSYS`, `EINVAL`) is not an error: refusing there
/// would make every output on that filesystem unwritable, and there is
/// no lock to have lost to. The image is then unprotected, which is the
/// state of every instar release before this lock existed, so it is
/// said at `warn!`: an operator who relies on the documented refusal
/// has no other way to learn it is not in force.
///
/// A character device or FIFO is not locked: there is no image in it to
/// protect, and a record lock is per inode, so every writer of
/// `/dev/null` would refuse every other. Regular files and block
/// devices are locked.
pub fn lock_for_write(file: &File, path: &Path) -> io::Result<()> {
    let file_type = file.metadata()?.file_type();
    if file_type.is_char_device() || file_type.is_fifo() {
        return Ok(());
    }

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
                "{REFUSAL} on '{}': is another process using the image?",
                crate::escape::terminal_safe_path(path)
            ),
        )),
        Some(libc::EINVAL) => {
            log::warn!(
                "'{}' could not be locked for writing: the kernel rejected the lock request \
                 ({err}), which is a bug in instar or a filesystem too old to take open file \
                 description locks; it is not protected from a second writer",
                crate::escape::terminal_safe_path(path)
            );
            Ok(())
        }
        Some(libc::ENOLCK) | Some(libc::EOPNOTSUPP) | Some(libc::ENOSYS) => {
            log::warn!(
                "'{}' could not be locked for writing ({err}); it is not protected from a \
                 second writer",
                crate::escape::terminal_safe_path(path)
            );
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
    truncate_if_regular(file)
}

/// Empty `file` if it is a regular file, having already locked it.
///
/// Separate from [`lock_and_truncate`] for the multi-file output,
/// which locks every member before emptying any of them: emptying as
/// it went would leave the earlier members destroyed by a command that
/// then refuses on a later one.
pub fn truncate_if_regular(file: &File) -> io::Result<()> {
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
    use std::time::{Duration, Instant};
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

        // Another test may have forked while `first` was open, and its child
        // holds the lock until it execs or exits, so a refusal is final
        // only once that has had ample time to happen.
        let second = open_rw(tmp.path());
        let deadline = Instant::now() + Duration::from_secs(10);
        while let Err(err) = lock_for_write(&second, tmp.path()) {
            assert!(is_refusal(&err), "{err}");
            assert!(
                Instant::now() < deadline,
                "the lock was still held 10s after its descriptor was dropped: either \
drop no longer releases it, or a child forked by another test still \
holds a copy: {err}"
            );
            std::thread::sleep(Duration::from_millis(1));
        }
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
    fn the_refusal_quotes_the_path_without_debug_escaping() {
        let tmp = NamedTempFile::new().unwrap();
        let first = open_rw(tmp.path());
        lock_for_write(&first, tmp.path()).unwrap();

        let second = open_rw(tmp.path());
        let err = lock_for_write(&second, tmp.path()).expect_err("the lock is held");
        assert!(
            err.to_string()
                .contains(&format!("on '{}'", tmp.path().display())),
            "{err}"
        );
    }

    #[test]
    fn open_failure_replaces_the_context_for_a_refusal_only() {
        let tmp = NamedTempFile::new().unwrap();
        let first = open_rw(tmp.path());
        lock_for_write(&first, tmp.path()).unwrap();
        let second = open_rw(tmp.path());
        let refusal = lock_for_write(&second, tmp.path()).expect_err("the lock is held");
        let rendered = open_failure(
            || "convert: open 'x' for write failed".to_string(),
            &refusal,
        );
        assert!(rendered.starts_with(REFUSAL), "{rendered}");

        let other = io::Error::from_raw_os_error(libc::EACCES);
        let rendered = open_failure(|| "convert: open 'x' for write failed".to_string(), &other);
        assert!(
            rendered.starts_with("convert: open 'x' for write failed: "),
            "{rendered}"
        );
    }

    #[test]
    fn refusal_message_recognises_only_the_refusal() {
        let tmp = NamedTempFile::new().unwrap();
        let first = open_rw(tmp.path());
        lock_for_write(&first, tmp.path()).unwrap();
        let second = open_rw(tmp.path());
        let refusal = lock_for_write(&second, tmp.path()).expect_err("the lock is held");

        let boxed: Box<dyn std::error::Error> = Box::new(refusal);
        let message = refusal_message(boxed.as_ref()).expect("a refusal is recognised");
        assert!(message.starts_with(REFUSAL), "{message}");

        // A `WouldBlock` from somewhere else is not this refusal, and
        // an unrelated error is not either.
        let elsewhere: Box<dyn std::error::Error> = Box::new(io::Error::new(
            io::ErrorKind::WouldBlock,
            "a socket timed out",
        ));
        assert!(refusal_message(elsewhere.as_ref()).is_none());
        let unrelated: Box<dyn std::error::Error> =
            Box::from("convert: something else".to_string());
        assert!(refusal_message(unrelated.as_ref()).is_none());
    }

    #[test]
    fn a_device_is_not_truncated() {
        let file = OpenOptions::new().write(true).open("/dev/null").unwrap();
        lock_and_truncate(&file, Path::new("/dev/null")).expect("a device is not truncated");
    }

    #[test]
    fn a_character_device_is_not_locked_so_two_writers_coexist() {
        let first = OpenOptions::new().write(true).open("/dev/null").unwrap();
        let second = OpenOptions::new().write(true).open("/dev/null").unwrap();
        lock_for_write(&first, Path::new("/dev/null")).expect("first writer");
        lock_for_write(&second, Path::new("/dev/null")).expect("second writer is not refused");
    }
}
