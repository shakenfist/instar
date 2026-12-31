//! Backing store implementation for virtio-block devices.
//!
//! Uses regular buffered file I/O with the kernel page cache, which provides
//! optimal performance for sequential workloads like file copying through
//! read-ahead and write coalescing.
//!
//! For output devices, supports "sparse" mode where the file is not
//! pre-allocated and grows on demand as sectors are written.
//!
//! An input need not be a local file at all: a store can instead read through
//! a fetcher, an unprivileged child process that holds the bytes and answers
//! one read at a time over a socket. Such a store is read-only, and its size
//! is the one the fetcher advertised rather than anything this side stats.
//!
//! One kind of remote input is a local file by the time a store is built over
//! it. A source that cannot serve byte ranges is read once into a copy before
//! the guest starts, and the store over that copy owns its removal, so the
//! copy lasts exactly as long as something is reading it.

use std::fs::{File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use crate::created_files::CreatedOutputFiles;
use crate::fetch::RemoteSource;
use crate::image_lock;

/// One member of a concatenated backing store.
///
/// A member's declared length is what it contributes to the store's
/// address space, and is not the length of its file. `readable_len` is
/// how much of that span the file actually holds, and the difference
/// belongs to this member: it reads as zeros rather than as the bytes
/// of whatever file follows.
///
/// The two are equal unless the file stops short of the span its
/// extent declares, which happens in exactly two places. A sparse VMDK
/// extent read from disk is one, and is why the field exists. A
/// finalised writable store is the other: every member of such a store
/// is extended to its declared length when the store is opened, so the
/// two are equal for every member for as long as it is being written
/// and nothing has to maintain the field as writes land, and
/// finalising then trims a member to the length the image really needs
/// while leaving its declared span where the extent table put it. A
/// finalised member is therefore the same short extent the read side
/// already knows how to read.
struct ConcatMember {
    file: File,
    /// Offset within the store where this member's declared span begins.
    start: u64,
    /// Bytes this member contributes to the store, whatever its file holds.
    declared_len: u64,
    /// Bytes actually readable from the file, never more than `declared_len`.
    readable_len: u64,
    /// One past the furthest byte of this member any write has reached,
    /// and zero while nothing has been written to it.
    ///
    /// Recorded because the length a sparse extent's file ends at is a
    /// function of how much the *guest* allocated, which the host cannot
    /// derive: the extent ends after its last allocated grain and only
    /// the guest counted them. The writer places an extent's metadata at
    /// the low offsets and writes it after the grains, so this mark is
    /// the end of the last grain -- and of the metadata region for an
    /// extent that allocated none -- which is the length the format
    /// asks for.
    high_water: u64,
}

/// Where a backing store's bytes come from.
///
/// The single-file case is every device in the VMM except a VMDK
/// descriptor attached together with its extents, so it keeps its own
/// variant and its own code path rather than being a concatenation of
/// one.
enum Storage {
    Single(File),
    /// Several files laid end to end, with what has become of writes to
    /// this particular store.
    ///
    /// That state lives on the variant rather than on each member for
    /// two reasons. It is a property of the store, not of a file -- a
    /// member that could be written while its neighbour could not
    /// describes nothing any caller wants -- and putting it here means a
    /// store built by any other constructor cannot carry anything but
    /// `Refused`, so the read-only path has no way to reach the write
    /// path even by passing the wrong value around.
    Concatenated {
        members: Vec<ConcatMember>,
        writes: ConcatWrites,
    },
    /// A fetcher holding the bytes, reached one read at a time over a
    /// socket. Owning the source here is what ties the child's lifetime to
    /// the device's: when the store goes, so does the process serving it.
    ///
    /// Boxed because a remote source is an order of magnitude larger than
    /// either variant above it -- it owns a protocol client with its own
    /// receive buffer, its reconnector and its progress counter -- and
    /// every `Storage` would otherwise be as large as the largest of them
    /// wherever one is moved. One allocation per remote input, of which a
    /// run has a handful, buys a three-word enum, and keeps the next field
    /// added to the protocol client from being a lint failure in this file.
    Remote(Box<RemoteSource>),
}

/// What has become of writes to a store spanning several files.
///
/// Three of the four states refuse a write, and each refuses it for its
/// own reason, which is why this is a state rather than a pair of
/// booleans: "may be written" and "has failed" cannot both be true of
/// the same store, and a reader of two flags has to work that out.
enum ConcatWrites {
    /// Opened by the read-only constructor, so a write is a bug in the
    /// caller rather than a request to service.
    Refused,
    /// Opened read-write and nothing has gone wrong: a write lands in
    /// the one member whose reserved run contains it.
    Open,
    /// Every member has been trimmed to its final length and synced,
    /// and a [`FinalisedExtents`] has been handed out. A write now
    /// would land behind a descriptor that is about to name these
    /// files, or has already named them, so it is refused.
    Finalised,
    /// A write or a finalise failed. Nothing more is written and no
    /// token is issued, so the files stay as they are and no descriptor
    /// is built to call them an image.
    Failed,
}

/// Proof that every extent of a multi-extent output was trimmed to its
/// final length and synced, and that nothing written to it failed.
///
/// The descriptor is the only part of a split image that says what the
/// other parts are, so one that exists must never name a set of extents
/// that is not on disk. That ordering is not a comment here: the field
/// is private to this module and the only thing that fills it is
/// [`BackingStore::finish_extents`] returning `Ok`, so a descriptor
/// writer that asks for one of these cannot be called before its
/// extents are finished, and cannot be called at all if a write or the
/// finalise failed. A failure therefore leaves extent files with no
/// descriptor, which is a set of files rather than an image, and
/// nothing reads those.
///
/// The limit of the guarantee is worth stating once, because a
/// half-understood one is worse than none. Rust can make the token
/// unforgeable; it cannot make a future function ask for one. A
/// descriptor writer that takes no token is a review matter rather than
/// a compile error.
#[must_use]
#[derive(Debug)]
pub struct FinalisedExtents {
    /// How many members were finalised. A descriptor names one extent
    /// per member, so a writer holding this token can check it is about
    /// to describe the same number of files that were finished, and
    /// refuse rather than emit a descriptor whose extent lines and
    /// extent files disagree.
    extent_count: usize,
}

impl FinalisedExtents {
    /// How many extents were finalised.
    pub fn extent_count(&self) -> usize {
        self.extent_count
    }
}

/// A file type that holds no image, with the noun naming it and the clause
/// saying what opening it for reading does.
///
/// A device node is not one: instar reads block and character devices, which
/// is why [`input_length`] exists. A FIFO has no bytes until a writer provides
/// them, so its read-only open waits with no timeout, and `O_NONBLOCK` turns
/// that wait into a store whose every read answers zeros -- a wrong answer
/// reported as a success, which is worse than the wait. A socket cannot be
/// opened at all (`ENXIO`), so it never waits; the clause differs for that
/// reason.
///
/// One predicate for the two places a path arrives from: `fetch::scope`
/// asks it of an argument before anything is opened, and
/// [`open_image_file`] asks it of the descriptor an image read opens, for a
/// reference no argument gate can see and for an argument the gate's stat is
/// now stale about. The refusals differ because what the user can do about
/// them differs; what counts as unreadable does not.
pub fn unreadable_file_type(metadata: &std::fs::Metadata) -> Option<(&'static str, &'static str)> {
    use std::os::unix::fs::FileTypeExt;

    let kind = metadata.file_type();
    if kind.is_fifo() {
        Some((
            "a named pipe",
            "opening one for reading waits for a writer with no timeout, so the command would \
             hang rather than fail",
        ))
    } else if kind.is_socket() {
        Some(("a socket", "it cannot be opened for reading at all"))
    } else {
        None
    }
}

/// Where a path handed to the host came from, which decides how it may be
/// opened.
///
/// A path the operator typed is theirs to spell as they like, symlinks
/// included: `instar info /var/images/latest.qcow2` must keep working when
/// `latest.qcow2` is a link. A path read out of an image is not, and
/// `chain::validate_backing_path` has already proved it symlink-free and
/// inside the allowlist -- so the open that follows must find the file that
/// proof was about, which means refusing to follow a symlink that was not
/// there when the walk looked (issue #660).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PathOrigin {
    /// An argument, as typed.
    Argument,
    /// Read out of an image and resolved by the allowlist walk.
    Walked,
}

/// Open an input the host is about to read, without waiting for a writer.
///
/// An argument opens as typed; a walked path is opened by
/// [`open_without_following`]. Both are `O_NONBLOCK | O_NOCTTY`, and the file
/// type is the caller's to test through the descriptor returned.
pub(crate) fn open_input(path: &Path, origin: PathOrigin) -> io::Result<File> {
    match origin {
        PathOrigin::Walked => open_without_following(path),
        PathOrigin::Argument => OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NONBLOCK | libc::O_NOCTTY | libc::O_CLOEXEC)
            .open(path),
    }
}

/// Open a path for reading, refusing to follow a symlink in any component.
///
/// For a path `chain::validate_backing_path` returned, and only for one.
/// That function proves every component of a backing path is symlink-free
/// and inside the allowlist, and hands back the physical path it proved;
/// the open that follows is a *second* resolution of the same name, so
/// whatever replaced a component in between is what the second resolution
/// finds, and the file read is not provably the file proved. The default
/// allowlist is the directory holding the image the user pointed at, which
/// in the "inspect an image someone sent me" case is attacker-writable.
///
/// `RESOLVE_NO_SYMLINKS` makes the kernel enforce the walk's own finding at
/// the moment of the open: any component that is a symlink now fails the
/// open rather than being followed. A component swapped for a different
/// *real* directory is not refused and does not need to be -- the path is
/// still the path the allowlist admitted.
///
/// `O_NONBLOCK` is set because the path is image-derived, and a FIFO would
/// otherwise wait here for a writer with no timeout. `O_NOCTTY` stops a
/// terminal device named by an image becoming the controlling terminal of a
/// session leader, as `fetch/spawn.rs` records. What is behind the path is
/// then tested through the descriptor just opened, never through a third
/// resolution of the name.
///
/// A kernel without `openat2` (Linux 5.6) fails the open rather than
/// falling back: the fallback is the unproved open this exists to replace.
///
/// The file type is the caller's to test, through the descriptor returned
/// and never through the path again. [`open_image_file`] applies the rule
/// for a whole image; `open_concatenated` applies a stricter one of its own
/// to a VMDK extent, which has a span to account for and so cannot be a
/// device node either.
fn open_without_following(path: &Path) -> io::Result<File> {
    openat2_no_symlinks(
        path,
        libc::O_RDONLY | libc::O_CLOEXEC | libc::O_NONBLOCK | libc::O_NOCTTY,
        OpenDirection::Read,
    )
}

/// Open a path the host is about to write, the way [`open_input`] opens one
/// it is about to read: an argument as typed, a walked path proved.
///
/// `commit`'s backing path is the overlay's recorded reference whenever
/// `-b` is absent. The descriptor returned is the one the commit writes
/// through ([`BackingStore::open_rw_file`]), so the writability it proves is
/// the writability of the file written. `O_NONBLOCK` is left out because a
/// read-write open of a FIFO returns without it, which is the whole reason
/// `fetch::scope` gates only the reading direction.
pub(crate) fn open_writable(path: &Path, origin: PathOrigin) -> io::Result<File> {
    match origin {
        PathOrigin::Walked => openat2_no_symlinks(
            path,
            libc::O_RDWR | libc::O_CLOEXEC | libc::O_NOCTTY,
            OpenDirection::Write,
        ),
        PathOrigin::Argument => OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(libc::O_NOCTTY | libc::O_CLOEXEC)
            .open(path),
    }
}

/// Which direction an `openat2` was made in, which decides what an `EPERM`
/// from it can mean.
///
/// Only a read-write open can be refused for an immutable or append-only
/// file, so naming that cause on a read-only open offers the operator a
/// reason that is impossible for the open they made.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OpenDirection {
    Read,
    Write,
}

impl OpenDirection {
    /// What an `EPERM` from an open in this direction can mean.
    fn eperm_causes(self) -> &'static str {
        match self {
            OpenDirection::Read => "A seccomp policy that blocks openat2 reports this",
            OpenDirection::Write => {
                "A read-write open of an immutable or append-only file reports this, and so \
                 does a seccomp policy that blocks openat2; which of the two it is, is not \
                 knowable from here"
            }
        }
    }
}

/// `openat2` with `RESOLVE_NO_SYMLINKS` and the given flags.
///
/// The three errnos whose answer needs more than the kernel's sentence are
/// named here, path included: the caller that reports one is several frames
/// above the name it was about; those three carry no `raw_os_error`. Every
/// other errno is returned as it came, so a caller with its own reading of
/// one gets it -- `open_image_file` recognises `ENXIO` that way.
fn openat2_no_symlinks(
    path: &Path,
    flags: libc::c_int,
    direction: OpenDirection,
) -> io::Result<File> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::io::FromRawFd;

    let as_c = CString::new(path.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "path contains a NUL byte"))?;
    // `open_how` is `#[non_exhaustive]` and the kernel reads it by the size
    // passed below, so it is zeroed and then filled: a field this build does
    // not know about has to be zero, which is what the ABI asks of it.
    let mut how: libc::open_how = unsafe { std::mem::zeroed() };
    how.flags = flags as u64;
    how.resolve = libc::RESOLVE_NO_SYMLINKS;
    // SAFETY: `as_c` is a NUL-terminated path that outlives the call, `how`
    // is a fully initialised `open_how` whose size is passed as the kernel
    // requires, and the descriptor returned is handed straight to `File`,
    // which owns it from here.
    let fd = unsafe {
        libc::syscall(
            libc::SYS_openat2,
            libc::AT_FDCWD,
            as_c.as_ptr(),
            &how as *const libc::open_how,
            std::mem::size_of::<libc::open_how>(),
        )
    };
    if fd < 0 {
        let err = io::Error::last_os_error();
        let cause = match err.raw_os_error() {
            Some(libc::ENOSYS) => {
                "The kernel does not provide openat2 (Linux 5.6), which instar requires to \
                 open a path named by an image without following a symlink"
            }
            Some(libc::EPERM) => direction.eperm_causes(),
            Some(libc::ELOOP) => {
                "A component of it is a symbolic link, which the allowlist walk proved it \
                 was not; following it would read a file the walk never admitted"
            }
            _ => return Err(err),
        };
        return Err(io::Error::new(
            err.kind(),
            format!(
                "'{}' could not be opened: {err}. {cause}",
                crate::escape::terminal_safe_path(path)
            ),
        ));
    }
    Ok(unsafe { File::from_raw_fd(fd as std::os::unix::io::RawFd) })
}

/// Open an image file for reading and refuse what holds no image.
///
/// The type test is an `fstat` of the descriptor just opened, so the file
/// examined is the file read.
///
/// One function for both origins. `fetch::scope`'s argument gate asks
/// [`unreadable_file_type`] of an argument's path before anything is opened,
/// which is where the operator gets a sentence naming the subcommand; a file
/// swapped for a FIFO between that stat and this open would otherwise reach
/// a blocking `File::open` with the gate's protection already spent (#1173).
/// Asking the same question of the descriptor closes that window for an
/// argument exactly as it does for a walked path, so neither origin has a
/// read of an image that is only type-tested by a path.
pub(crate) fn open_image_file(path: &Path, origin: PathOrigin) -> io::Result<File> {
    // A socket cannot be opened at all, so it never reaches the type test
    // below. `ENXIO` is the open's answer for that and also for a device node
    // with no device behind it, so the message does not claim which.
    let file = open_input(path, origin).map_err(|e| {
        if e.raw_os_error() == Some(libc::ENXIO) {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "'{}' could not be opened (no such device or address); a socket or \
                     an absent device node holds no image to read",
                    crate::escape::terminal_safe_path(path)
                ),
            )
        } else {
            e
        }
    })?;
    if let Some((kind, _)) = unreadable_file_type(&file.metadata()?) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "'{}' is {kind}, which holds no image to read",
                crate::escape::terminal_safe_path(path)
            ),
        ));
    }
    // `O_NONBLOCK` only made the open return. A device node passes the type
    // test above and is then read for as long as it is attached, where a
    // non-blocking read can fail with `EAGAIN` mid-transfer.
    clear_nonblock(&file)?;
    Ok(file)
}

fn clear_nonblock(file: &File) -> io::Result<()> {
    use std::os::unix::io::AsRawFd;
    let fd = file.as_raw_fd();
    // SAFETY: `fd` is owned by `file`, which outlives both calls.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags < 0 {
        return Err(io::Error::last_os_error());
    }
    if unsafe { libc::fcntl(fd, libc::F_SETFL, flags & !libc::O_NONBLOCK) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// The length of an opened input in bytes, for a file that may be a
/// device node.
///
/// `metadata().len()` is zero for every device node, so a device stat'ed
/// for its length is a source with no bytes (issue #1030). qemu-img takes
/// a block device's length from `BLKGETSIZE64` and a character device's
/// from `lseek`; a seek to the end answers both.
///
/// A character device with no length of its own -- `/dev/null`, or one
/// that cannot seek at all -- measures zero, which is what qemu-img
/// reports for it too (measured on `/dev/null` and `/dev/zero` against
/// qemu-img 10.0.13: `virtual size: 0 B`). A block device always has a
/// length, so a seek that fails on one is returned as an error, as
/// qemu-img reports a failed `BLKGETSIZE64`: zero would turn a disk whose
/// size could not be read into a valid answer of an empty image.
///
/// `BackingStore::seek_end_capacity` makes the same seek on a conversion
/// target and reads zero the other way, as no length at all, because
/// there it bounds what may be written.
///
/// The seek leaves the file position at the end, which no caller can
/// see: `read_at` seeks to an absolute offset before every read.
pub fn input_length(file: &File) -> io::Result<u64> {
    use std::os::unix::fs::FileTypeExt;

    let metadata = file.metadata()?;
    let file_type = metadata.file_type();
    if !(file_type.is_block_device() || file_type.is_char_device()) {
        return Ok(metadata.len());
    }
    let end = (&*file).seek(SeekFrom::End(0));
    if file_type.is_block_device() {
        return end;
    }
    Ok(end.unwrap_or(0))
}

/// The length of an input image in bytes, for a path that may name a
/// device node: `backing::input_length` of the file the path opens.
///
/// Every host path that sizes an image it reads calls this: `info`,
/// `map` and `measure`, the guest `info` probe that chain discovery and
/// `commit` run, and the devices, data files included, that a composed
/// chain attaches (#1030, #1045). An in-place operation's writable target
/// keeps the stat; see `BackingStore::open`.
///
/// The open is `backing::open_input`'s rather than a plain `File::open`, so
/// a file swapped for a FIFO between the argument gate's stat and this call
/// returns from the open instead of waiting for a writer (#1173). Nothing is
/// read through the descriptor -- only its length is asked for -- so
/// `O_NONBLOCK` is left set rather than cleared.
pub(crate) fn input_byte_length(path: &Path) -> std::io::Result<u64> {
    input_length(&open_input(path, PathOrigin::Argument)?)
}

/// Backing store for virtio-block devices using buffered file I/O.
pub struct BackingStore {
    storage: Storage,
    /// Capacity exposed to the device (may be larger than actual file size in sparse mode)
    capacity: u64,
    /// Current actual file size (tracked for sparse mode)
    current_size: u64,
    /// Whether the file grows on demand (sparse mode)
    sparse: bool,
    /// The spool file to remove when this store goes, for an input that was
    /// a remote source read whole into a local copy.
    ///
    /// `None` for every other store, which is every store over a file
    /// somebody else owns. It lives here because the store is what travels
    /// downstream: whichever device, operation or guest ends up holding the
    /// input holds this, so the copy lasts exactly as long as something is
    /// reading it and no caller has to remember to clean up on the paths
    /// nobody writes down.
    ///
    /// Declared last so it is dropped after the file above is closed.
    /// Its own `Drop` does the removal; `write_at` reads it only to know the
    /// store holds a spooled copy.
    spool: Option<crate::fetch::SpoolCleanup>,
}

impl BackingStore {
    /// Open a backing store.
    ///
    /// # Arguments
    ///
    /// * `path` - Path to the backing file
    /// * `read_only` - Whether the file is read-only
    /// * `capacity` - For write mode: the capacity to expose (may be larger than
    ///   actual file). For read mode: ignored, uses actual file size.
    /// * `sparse` - If true, don't pre-allocate the file; let it grow on demand.
    ///   Only applicable for writable files.
    pub fn open(
        path: &Path,
        read_only: bool,
        capacity: Option<u64>,
        sparse: bool,
    ) -> io::Result<Self> {
        let file = if read_only {
            // An argument, so the path opens as the operator spelled it --
            // symlinks included -- but the type behind it is still tested
            // through this descriptor rather than trusted from the argument
            // gate's earlier stat.
            open_image_file(path, PathOrigin::Argument)?
        } else {
            // Not `O_TRUNC`: the file is emptied only once the lock
            // says it is not in use, because truncating an image
            // another process has open is the damage the lock exists
            // to prevent.
            let file = OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(false)
                .open(path)?;
            image_lock::lock_and_truncate(&file, path)?;
            file
        };

        // An input is measured by `input_length`, because `read_at`
        // answers zeros past `current_size`: a device node measured by
        // its stat would read as zeros from its first byte while the
        // device advertised its real capacity. A writable target keeps
        // the stat, since a sparse output grows from what it holds.
        let actual_size = if read_only {
            input_length(&file)?
        } else {
            file.metadata()?.len()
        };
        let (capacity, current_size) = if let Some(cap) = capacity {
            if !read_only && !sparse {
                // Pre-allocate to full capacity
                file.set_len(cap)?;
                (cap, cap)
            } else {
                // Sparse mode or read-only: file grows on demand
                (cap, actual_size)
            }
        } else {
            (actual_size, actual_size)
        };

        Ok(Self {
            storage: Storage::Single(file),
            capacity,
            current_size,
            sparse,
            spool: None,
        })
    }

    /// Open a read-only store over a path `chain::validate_backing_path`
    /// proved, and measure it from the descriptor that was opened.
    ///
    /// One resolution of the name: the length comes from [`input_length`]
    /// of the descriptor opened, so the geometry describes the file read.
    ///
    /// Returns the store and its length, because every caller needs both
    /// and neither may come from a separate look at the path.
    pub fn open_proved(path: &Path) -> io::Result<(Self, u64)> {
        let file = open_image_file(path, PathOrigin::Walked)?;
        let length = input_length(&file)?;
        Ok((
            Self {
                storage: Storage::Single(file),
                capacity: length,
                current_size: length,
                sparse: false,
                spool: None,
            },
            length,
        ))
    }

    /// Open a read-only backing store spanning several files, read back
    /// to back as one address space.
    ///
    /// `extents` is ordered, and each entry gives a path and the number
    /// of bytes that file contributes. The declared length is deliberately
    /// not taken from the file: a sparse VMDK extent's file is shorter
    /// than the span its descriptor claims, and only the declared length
    /// puts the next member's base in the right place. Bytes inside a
    /// member's span but past the end of its file read as zeros, which is
    /// what the extent itself says is there; continuing into the next file
    /// would hand the caller the following extent's header instead.
    ///
    /// A member that is not a regular file is refused by name. Only a
    /// regular file has a length to compare against the declared span,
    /// and treating a lengthless node as a short file would read its
    /// whole extent as zeros and call that a success.
    ///
    /// Writing across members is not implemented. A writable request is
    /// refused here rather than accepted and then mishandled per request,
    /// because a write silently landing in the wrong file is worse than a
    /// device that will not open.
    pub fn open_concatenated(extents: &[(PathBuf, u64)], read_only: bool) -> io::Result<Self> {
        if !read_only {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "a backing store spanning several files cannot be opened for writing",
            ));
        }

        if extents.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "a concatenated backing store needs at least one file",
            ));
        }

        let mut members = Vec::with_capacity(extents.len());
        let mut start = 0u64;
        for (path, declared_len) in extents {
            // The members are image-named paths, so the open is
            // `open_without_following`, whose doc comment gives its
            // flags' reasons. The allowlist says where an extent may
            // point, not what it may be, hence the type test below.
            let file = open_without_following(path)?;
            // Only a regular file has a length. `metadata().len()` is 0
            // for a FIFO, a block device and a character device, so a
            // member that is any of those would contribute its whole
            // declared span as zero padding and the read would succeed
            // -- a wrong answer reported as a success, where qemu-img
            // cannot get the node's length and errors out. The check is
            // an `fstat` of the descriptor just opened rather than a
            // `stat` of the path, so there is no window in which the
            // file examined is not the file read.
            let metadata = file.metadata()?;
            if !metadata.is_file() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!(
                        "extent '{}' is not a regular file, so the span \
                         it contributes cannot be established",
                        crate::escape::terminal_safe_path(path)
                    ),
                ));
            }
            // A file longer than its declared span contributes only the
            // span: the bytes past it are outside this extent.
            let readable_len = metadata.len().min(*declared_len);
            members.push(ConcatMember {
                file,
                start,
                declared_len: *declared_len,
                readable_len,
                // Read-only, so nothing will ever be written to it.
                high_water: 0,
            });
            start = start.checked_add(*declared_len).ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "concatenated backing store exceeds the addressable range",
                )
            })?;
        }

        // The whole declared span is addressable, and padding happens per
        // member rather than at the end of the store, so there is no
        // shorter "current size" to track.
        Ok(Self {
            storage: Storage::Concatenated {
                members,
                writes: ConcatWrites::Refused,
            },
            capacity: start,
            current_size: start,
            sparse: false,
            spool: None,
        })
    }

    /// Open a read-write backing store spanning several files, written
    /// back to back as one address space.
    ///
    /// The write-side counterpart of [`Self::open_concatenated`], and a
    /// separate constructor rather than that one's `read_only` flag made
    /// live. A dozen read-side callers pass that flag, so honouring it
    /// would mean any of them could become writable by passing the wrong
    /// bool; two constructors means the read path cannot reach the write
    /// path at all.
    ///
    /// `extents` is ordered, and each entry gives a path and the number
    /// of bytes that file reserves in the store. Every member is opened
    /// read-write, created if it does not exist, and extended to the
    /// length it declares before this returns, so the device's address
    /// space is exactly the concatenation of the reserved runs from the
    /// first instant. That is what makes `readable_len == declared_len`
    /// for every member, and it removes the alternative's whole problem:
    /// a member grown on demand needs that field maintained on every
    /// write, and a read back of a just-written byte then depends on
    /// getting the bookkeeping right.
    ///
    /// A member that already exists is emptied: opened with `O_TRUNC`
    /// and then extended to its declared run, so every byte of the run
    /// reads zero until something writes it. This is therefore not a
    /// safe way to open a file whose contents matter -- refusing a
    /// target that already exists is the caller's rule rather than this
    /// one's, because only the caller knows whether it derived the path
    /// or was handed it -- but it is what makes the run mean the same
    /// thing whether the file was found or made, which every caller
    /// that skips writing a source's zero ranges depends on.
    ///
    /// A member that is not a regular file is refused by the extension:
    /// `set_len` fails with `EINVAL` on a FIFO or a device node, and
    /// there is no second check of the file type here, because a guard
    /// that can be removed with nothing failing is a guard that stops
    /// being checked. That is a claim about the kernel rather than
    /// about this code, so a test makes it on a FIFO rather than
    /// leaving it asserted
    /// (`test_concatenated_rw_refuses_a_fifo_member`); `ftruncate`
    /// answers `EINVAL` on a FIFO, on `/dev/null` and on `/dev/zero`,
    /// measured on this kernel.
    ///
    /// A reserved length that no sound extent table could describe is
    /// refused before anything is opened: zero, and a length that is
    /// not a whole number of `VMDK_SECTOR_SIZE` sectors. Those are the
    /// guest's own rules for the table published beside this store
    /// (`shared::OutputConfig::extents_are_sound`), and a store built
    /// outside them has an address space no table the guest accepts
    /// could name -- a zero-length member is never the target of a
    /// write at all, so it would sit in the store, and in the
    /// descriptor, shadowed by its successor.
    ///
    /// The host's own layout rounds to the output device's sector size,
    /// which is larger, so this is the floor rather than the rule: what
    /// is refused here is what the table could not describe whatever
    /// device it was written for.
    ///
    /// A member is created with mode 0644, as every output file opened
    /// through [`CreatedOutputFiles`] is, so an output's extents and
    /// the descriptor naming them get the same permissions rather than
    /// the extents taking whatever the umask allows.
    ///
    /// An `EFBIG` from a member's extension is returned exactly as it
    /// came, errno included, rather than rewrapped with the path: a
    /// caller that records what it created recognises that errno the way
    /// `open_fixed_vhdx_output` does and removes the files this run
    /// made, and wrapping the error in a message would drop the errno
    /// that recognition reads.
    ///
    /// `created` is told about each member immediately before that
    /// member is opened, never after, because the record is a stat and a
    /// stat taken after the open would call every member a file that was
    /// already there. A failure part-way through therefore leaves the
    /// record naming exactly the files this call made, which is what
    /// lets the caller remove them. Every refusal that needs no file --
    /// an empty list, an oversized one, and a reserved length the
    /// extent table could not describe -- returns before anything is
    /// recorded or opened, so an empty record means nothing was made.
    /// `open_vmdk_split_extents` reads it that way to tell a refusal
    /// from an I/O failure.
    pub fn open_concatenated_rw(
        extents: &[(PathBuf, u64)],
        created: &mut CreatedOutputFiles,
    ) -> io::Result<Self> {
        if extents.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "a concatenated backing store needs at least one file",
            ));
        }

        // The guest's extent table is a fixed array in a page of its
        // own, so a store with more members than it holds is refused
        // here rather than written as an image whose table describes
        // only part of it.
        if extents.len() > shared::MAX_OUTPUT_EXTENTS {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "a writable backing store of {} files has more than the {} the \
                     guest's output extent table holds",
                    extents.len(),
                    shared::MAX_OUTPUT_EXTENTS
                ),
            ));
        }

        // Every reserved length is checked before the first member is
        // opened, for the reason the derived-path refusals all run
        // first: opening a member creates or extends it, so a refusal
        // that has already made two files is not a refusal. The rules
        // are the guest's own, from `OutputConfig::extents_are_sound`,
        // because a store this constructor accepted and no extent
        // table could describe is an output nothing could finish.
        for (index, (_, declared_len)) in extents.iter().enumerate() {
            if *declared_len == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!(
                        "extent {index} of a writable backing store reserves no bytes, \
                         so nothing addresses it and no write could ever land in it"
                    ),
                ));
            }
            if !declared_len.is_multiple_of(shared::VMDK_SECTOR_SIZE) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!(
                        "extent {index} of a writable backing store reserves \
                         {declared_len} bytes, which is not a whole number of the \
                         {}-byte sectors an extent table states a run in",
                        shared::VMDK_SECTOR_SIZE
                    ),
                ));
            }
        }

        // Opened and locked in full before any member is emptied.
        // Emptying as each one is locked would leave a refusal on
        // member N having already destroyed members 1 to N-1 -- the
        // damage the lock exists to prevent, done by the command that
        // refuses. The addressable-range check runs here for the same
        // reason.
        let mut opened = Vec::with_capacity(extents.len());
        let mut start = 0u64;
        for (path, declared_len) in extents {
            // The same flags the read-only constructor uses, plus write
            // and create. `O_NONBLOCK` is kept for the reason it is
            // there: opening a FIFO without it blocks until a writer
            // appears, with no timeout, so the operation would hang
            // rather than fail. On a regular file the flag does nothing.
            //
            // Not `O_TRUNC`: emptying is the second pass's work.
            //
            // The mode is the one every output file opened through
            // `CreatedOutputFiles` gets, so an extent and the
            // descriptor that names it are not left with different
            // permissions under a permissive umask.
            created.record_open(path);
            let file = OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(false)
                .mode(0o644)
                .custom_flags(libc::O_NONBLOCK)
                .open(path)?;
            image_lock::lock_for_write(&file, path)?;
            // Whether the file can be given a length at all is settled
            // here, while this is still the only member opened. A FIFO
            // or a device cannot, and finding that out in the second
            // pass would mean the open of every later member -- which
            // creates it -- had already happened for a store that is
            // refused. Setting the file to the length it already has
            // is the only probe that fails exactly as the extend
            // below would, with the errno the kernel gives for that
            // file type, and does nothing to a file that can take it.
            let current_len = file.metadata()?.len();
            file.set_len(current_len)?;
            opened.push((file, start, *declared_len));
            start = start.checked_add(*declared_len).ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "concatenated backing store exceeds the addressable range",
                )
            })?;
        }

        // Emptied, so a member that was already there starts empty.
        // Extending a shorter file to its run would leave whatever it
        // held showing through every part of the run nothing writes --
        // and a writer that skips the source's zero ranges writes
        // nothing over most of a sparse image, so the result would be
        // somebody else's bytes inside an image that reads as complete.
        // Every caller writing through this store treats the run as
        // reading zero where it wrote nothing, which is true of a file
        // it created and only made true of one it found by truncating
        // it. The single-file output constructor truncates for the
        // same reason.
        let mut members = Vec::with_capacity(extents.len());
        for (file, start, declared_len) in opened {
            image_lock::truncate_if_regular(&file)?;
            file.set_len(declared_len)?;
            members.push(ConcatMember {
                file,
                start,
                declared_len,
                // Extended just above, so the whole declared span is on
                // disk and there is no zero-filled tail to account for.
                readable_len: declared_len,
                high_water: 0,
            });
        }

        // Every byte of every reserved run is addressable and already
        // on disk, so the store is not sparse and there is no shorter
        // current size to track.
        Ok(Self {
            storage: Storage::Concatenated {
                members,
                writes: ConcatWrites::Open,
            },
            capacity: start,
            current_size: start,
            sparse: false,
            spool: None,
        })
    }

    /// Open an existing file read-write *without* truncating
    /// it.  Used by `instar resize`, which mutates the file in
    /// place and must preserve every byte not explicitly
    /// rewritten by the planner.
    ///
    /// The capacity exposed to virtio defaults to the file's
    /// current size; pass `capacity` to expose a larger window
    /// when the resize will append.
    pub fn open_rw_existing(path: &Path, capacity: Option<u64>) -> io::Result<Self> {
        let file = OpenOptions::new().read(true).write(true).open(path)?;
        Self::open_rw_file(file, path, capacity)
    }

    /// As [`Self::open_rw_existing`], over a descriptor the caller already
    /// opened (see [`open_writable`]). `path` names the file in the lock's
    /// diagnostics only; it is not opened again.
    pub fn open_rw_file(file: File, path: &Path, capacity: Option<u64>) -> io::Result<Self> {
        image_lock::lock_for_write(&file, path)?;
        let actual_size = file.metadata()?.len();
        let exposed = capacity.unwrap_or(actual_size).max(actual_size);
        Ok(Self {
            storage: Storage::Single(file),
            capacity: exposed,
            current_size: actual_size,
            sparse: true,
            spool: None,
        })
    }

    /// Open a read-only backing store whose bytes come from a fetcher.
    ///
    /// The capacity is the one the fetcher advertised when the client
    /// completed its init exchange, not a length this side stat'ed. That is
    /// the only size a fetcher reading from somewhere other than a local file
    /// could report, so taking it from the protocol is what keeps this
    /// honest while there is still a local file to check it against.
    ///
    /// `current_size` is the capacity rather than anything smaller: the
    /// fetcher, not this side, decides what is past the end of the source,
    /// and the client already answers a read past it with zeros. Nothing
    /// grows, so the store is not sparse.
    ///
    /// Opening cannot fail, because everything that can has already
    /// happened: the file was opened and refused on this side, the child was
    /// started, and the init exchange completed, all before a source exists
    /// to be handed over.
    pub fn open_remote(source: RemoteSource) -> Self {
        let capacity = source.capacity();
        Self {
            storage: Storage::Remote(Box::new(source)),
            capacity,
            current_size: capacity,
            sparse: false,
            spool: None,
        }
    }

    /// Open the copy a remote source was read whole into, which is a local
    /// file from here on.
    ///
    /// `length` is the privileged side's own measurement of that file, which
    /// is the figure the copy was accepted against: the length the server
    /// declared and the count the fetcher reported have both been checked
    /// against it, and it is the one of the three that describes what the
    /// guest is about to read.
    ///
    /// The store takes over the removal of the file as well as the file, so
    /// the copy lasts exactly as long as something is reading it. Nothing
    /// grows and nothing writes through the store, so it is not sparse.
    pub fn open_spooled(spool: crate::fetch::SpoolFile, length: u64) -> Self {
        let (file, cleanup) = spool.into_parts();
        Self {
            storage: Storage::Single(file),
            capacity: length,
            current_size: length,
            sparse: false,
            spool: Some(cleanup),
        }
    }

    /// Compute `offset + buf.len()` with overflow checking.
    fn checked_end(offset: u64, len: usize) -> io::Result<u64> {
        offset
            .checked_add(len as u64)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "offset + length overflow"))
    }

    /// Read data from the backing store at the given offset.
    pub fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> io::Result<()> {
        let end = Self::checked_end(offset, buf.len())?;
        let current_size = self.current_size;

        let file = match &mut self.storage {
            Storage::Single(file) => file,
            Storage::Concatenated { members, .. } => {
                return Self::read_concatenated(members, offset, buf);
            }
            // Straight to the client, with no bounds logic of its own. The
            // client already answers a read wholly or partly past the
            // advertised capacity with zeros, which is the same rule the
            // single-file arm below applies past the end of its file; a
            // second implementation of it here could only differ from the
            // first.
            //
            // This is also where the bytes a remote input has served are
            // counted, because it is the only place that sees both a read and
            // the capacity it is a fraction of. The number is what the
            // privileged side handed the guest, not what came over the
            // network: the fetcher serves some of these reads out of its own
            // cache and fetches more than it is asked for around the others,
            // and nothing in the protocol reports what it actually received.
            // A failed read served nothing, so it is not counted.
            Storage::Remote(source) => {
                let read = source.client_mut().read_at(offset, buf);
                if read.is_ok() {
                    source.progress_mut().record(buf.len() as u64);
                }
                return read;
            }
        };

        // For sparse files, reading beyond current size returns zeros
        if end > current_size {
            if offset >= current_size {
                // Entire read is beyond file - return zeros
                buf.fill(0);
                return Ok(());
            }
            // Partial read: read what exists, zero the rest
            let existing_bytes = (current_size - offset) as usize;
            file.seek(SeekFrom::Start(offset))?;
            file.read_exact(&mut buf[..existing_bytes])?;
            buf[existing_bytes..].fill(0);
            return Ok(());
        }

        file.seek(SeekFrom::Start(offset))?;
        file.read_exact(buf)
    }

    /// Fill `buf` from a concatenated store, one member at a time.
    ///
    /// Each member owns the half-open span
    /// `[start, start + declared_len)`, and the read is cut at every
    /// boundary it crosses so each file is asked only for its own bytes.
    /// Zero padding is per member, not only at the end of the store:
    /// bytes inside a member's span but past the end of its file are that
    /// member's, and reading them from the next file would return the
    /// following extent's header where zeros belong. A read past the last
    /// member's span returns zeros, matching the single-file path's
    /// behaviour past the end of its file.
    fn read_concatenated(
        members: &mut [ConcatMember],
        offset: u64,
        buf: &mut [u8],
    ) -> io::Result<()> {
        let mut filled = 0usize;

        while filled < buf.len() {
            // `offset + buf.len()` was already checked for overflow.
            let want_at = offset + filled as u64;
            let member = members
                .iter_mut()
                .find(|m| want_at >= m.start && want_at - m.start < m.declared_len);
            let Some(member) = member else {
                // Past the last member's declared span.
                buf[filled..].fill(0);
                return Ok(());
            };

            let within = want_at - member.start;
            // Never read past this member's span, however much the caller
            // asked for: the rest of the buffer belongs to later members.
            let chunk = (member.declared_len - within).min((buf.len() - filled) as u64) as usize;
            let dest = &mut buf[filled..filled + chunk];

            if within >= member.readable_len {
                dest.fill(0);
            } else {
                let from_file = (member.readable_len - within).min(chunk as u64) as usize;
                member.file.seek(SeekFrom::Start(within))?;
                member.file.read_exact(&mut dest[..from_file])?;
                dest[from_file..].fill(0);
            }

            filled += chunk;
        }

        Ok(())
    }

    /// Write `buf` into a concatenated store, entirely within one member.
    ///
    /// The mirror of [`Self::read_concatenated`] in how it finds the
    /// member -- the same linear search over the same half-open spans --
    /// and deliberately not its mirror in what it does at a boundary. A
    /// read is cut at every boundary it crosses, because each file holds
    /// its own bytes and the caller asked for a range. A write that
    /// would leave its member's run is refused instead: never clamped to
    /// the run, never divided between two files.
    ///
    /// The reason is that the guest is the thing that knows where a
    /// grain boundary should fall. A host that silently divided a write
    /// would let the guest emit a layout that only worked because the
    /// host papered over it, and the image would then be wrong in a way
    /// no test on this side could see. Refusing makes the guest's
    /// mistake the guest's failure.
    ///
    /// So a refusal here is instar disagreeing with itself, not bad
    /// user input: the guest computed an offset and a length that its
    /// own extent table says belong to two different files. There is no
    /// input a user can supply that reaches it, which is why the message
    /// names the run rather than a path.
    fn write_concatenated(members: &mut [ConcatMember], offset: u64, buf: &[u8]) -> io::Result<()> {
        if buf.is_empty() {
            // Nothing to place, so nothing to refuse: there is no member
            // a zero-length write belongs to, and the read side treats
            // an empty buffer the same way.
            return Ok(());
        }
        let end = Self::checked_end(offset, buf.len())?;

        // The same linear search the read side makes, over the same
        // half-open spans: a write beginning exactly on a boundary
        // belongs to the member that starts there, not to the one that
        // ends there.
        let position = members
            .iter()
            .position(|m| offset >= m.start && offset - m.start < m.declared_len);
        let Some(index) = position else {
            let store_end = members
                .last()
                .map(|m| m.start.saturating_add(m.declared_len))
                .unwrap_or(0);
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "write at offset {} + {} bytes starts past the end of the last \
                     extent's reserved run, which ends at {}",
                    offset,
                    buf.len(),
                    store_end
                ),
            ));
        };

        let member = &mut members[index];
        let Some(run_end) = member.start.checked_add(member.declared_len) else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "concatenated backing store exceeds the addressable range",
            ));
        };
        if end > run_end {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "write at offset {} + {} bytes leaves extent {}'s reserved run \
                     [{}, {}); a write spanning two extents is refused rather than \
                     divided between their files",
                    offset,
                    buf.len(),
                    index,
                    member.start,
                    run_end
                ),
            ));
        }

        let within = offset - member.start;
        member.file.seek(SeekFrom::Start(within))?;
        member.file.write_all(buf)?;
        // After the write, so a member whose write failed does not claim
        // to hold bytes it does not. `end` is inside the run, which the
        // check above established, so this cannot overflow.
        member.high_water = member.high_water.max(within + buf.len() as u64);
        Ok(())
    }

    /// One past the furthest byte written to each member, in layout
    /// order, for a caller whose final extent lengths are a function of
    /// what the guest wrote rather than of what was planned.
    ///
    /// Only a writable concatenation has such a mark: every other store
    /// is one file, or is read-only, and a caller asking either for the
    /// marks of its extents has mistaken what it is holding.
    pub fn extent_high_water_marks(&self) -> io::Result<Vec<u64>> {
        match &self.storage {
            Storage::Concatenated { members, .. } => {
                Ok(members.iter().map(|member| member.high_water).collect())
            }
            _ => Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "only an output spanning several files has per-extent write marks",
            )),
        }
    }

    /// A spooled input is read-only, as the remote store it replaced was; its
    /// file is `O_APPEND`, so a write would land at the end whatever offset
    /// was asked for.
    fn refuse_if_spooled(&self) -> io::Result<()> {
        match self.spool {
            Some(_) => Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "a backing store holding a spooled copy of an input is read-only",
            )),
            None => Ok(()),
        }
    }

    /// Write data to the backing store at the given offset.
    ///
    /// The end of the write is computed inside each arm rather than
    /// once here, because on a concatenated store an overflowing end is
    /// a failed write like any other and has to be recorded as one. A
    /// check made before the match returned the error without passing
    /// through the arm that records it, so the store stayed writable
    /// and a token could still be issued for it.
    pub fn write_at(&mut self, offset: u64, buf: &[u8]) -> io::Result<()> {
        self.refuse_if_spooled()?;
        let file = match &mut self.storage {
            Storage::Single(file) => file,
            // A store spanning several files is writable only when it
            // was opened by the read-write constructor, has not been
            // finalised, and has not already failed. One opened for
            // reading still refuses outright, as it always has: a write
            // reaching that store is a bug in the caller rather than a
            // request to service, and the refusal is what keeps the two
            // constructors distinguishable here rather than only at
            // open time.
            //
            // A failure is sticky. A refused write means the guest
            // asked for something its own extent table says is
            // impossible, and a failed one means a member holds
            // something other than what was asked for; either way the
            // extents are no longer the ones a descriptor would be
            // describing, so no later write and no finalise can make
            // them so. Recording it here is what stops a descriptor
            // being written over the top of it, since the token the
            // writer needs is only issued for a store that never
            // failed.
            Storage::Concatenated { members, writes } => {
                match writes {
                    ConcatWrites::Open => {}
                    ConcatWrites::Refused => {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidInput,
                            "a backing store spanning several files is read-only",
                        ));
                    }
                    ConcatWrites::Finalised => {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidInput,
                            format!(
                                "the extents of this output have been finalised, so a \
                                 write at offset {offset} would land behind the \
                                 descriptor naming them"
                            ),
                        ));
                    }
                    ConcatWrites::Failed => {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidInput,
                            "an earlier write to this output's extents failed, so nothing \
                             more is written to them",
                        ));
                    }
                }
                let result = Self::write_concatenated(members, offset, buf);
                if result.is_err() {
                    *writes = ConcatWrites::Failed;
                }
                return result;
            }
            // Nothing can reach this today: a remote input is attached to a
            // read-only device. The refusal is here so that the day an
            // operation with an output is given one, the write fails loudly
            // rather than being accepted and dropped on the floor.
            Storage::Remote(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "a backing store served by a fetcher is read-only",
                ));
            }
        };

        // Reject writes beyond the device capacity
        let end = Self::checked_end(offset, buf.len())?;
        if end > self.capacity {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "write at offset {} + {} bytes exceeds capacity {}",
                    offset,
                    buf.len(),
                    self.capacity
                ),
            ));
        }

        // In sparse mode, track the growing file size
        if self.sparse && end > self.current_size {
            self.current_size = end;
        }

        // seek + write_all automatically extends the file on Linux
        file.seek(SeekFrom::Start(offset))?;
        file.write_all(buf)
    }

    /// Record that this output's extents can no longer be described,
    /// for a failure that happened after the state was last matched on.
    ///
    /// A store that is not a writable concatenation has no such state
    /// and nothing to record, which is not an error: the only failures
    /// routed here come from a path that has already established it is
    /// one.
    fn mark_concatenated_failed(&mut self) {
        if let Storage::Concatenated { writes, .. } = &mut self.storage {
            *writes = ConcatWrites::Failed;
        }
    }

    /// Finish a multi-extent output: trim each extent to its final
    /// length, sync every one of them, and hand back the proof that it
    /// happened.
    ///
    /// The descriptor of a split image is the only part that says what
    /// the other parts are, so it is written last and is not written at
    /// all if an extent write or this finalise failed. Then a failure
    /// leaves extent files with nothing naming them -- a set of files
    /// rather than an image -- which is why the two operations can keep
    /// their own opposite cleanup policies and both stay safe: `create`
    /// removes the files it made, `convert` keeps a partial output for
    /// parity with qemu-img, and neither leaves a descriptor pointing
    /// at a half-written set.
    ///
    /// [`FinalisedExtents`] is how that ordering is enforced rather
    /// than requested: a descriptor writer takes one, and only this
    /// function returning `Ok` produces one. A store that failed a
    /// write, or fails here, yields no token, and after a token is
    /// issued the store refuses every further write, so the extents a
    /// descriptor names cannot move under it afterwards either.
    ///
    /// `true_lengths` is one entry per member in layout order. `None`
    /// leaves a member at the reserved length it was opened with; a
    /// `Some` length shortens it to what the image really needs. The
    /// lengths are the caller's to decide, because what an extent
    /// finishes at is a property of the format being written and is
    /// measured against the formats' own writers rather than assumed
    /// here. Where that length is a function of what the guest wrote
    /// rather than of what was planned -- a sparse extent ends after its
    /// last allocated grain, and only the guest counted them -- the
    /// caller reads it from
    /// [`BackingStore::extent_high_water_marks`] instead of deriving
    /// it. A list of the wrong length is a caller bug, refused rather
    /// than padded or truncated, and so is a length past the member's
    /// reserved run: growing a member there would put bytes outside the
    /// span the output's extent table gave it.
    ///
    /// Every member's length is checked before any member is trimmed,
    /// for the same reason the derived-path refusals all run before the
    /// first file is opened: a refusal that has already shortened two
    /// of five extents is not a refusal.
    ///
    /// A guest `FLUSH` that fails mid-run is not recorded here. The
    /// device reports that to the guest and keeps the errno in
    /// `last_io_error`, where the operation's own failure comes from;
    /// this records what the host side did to the files. Every failure
    /// [`BackingStore::write_at`] answers *is* recorded, including a
    /// write whose end overflows `u64`, which is why that end is
    /// computed inside the concatenated arm rather than before it.
    pub fn finish_extents(&mut self, true_lengths: &[Option<u64>]) -> io::Result<FinalisedExtents> {
        let Storage::Concatenated { members, writes } = &mut self.storage else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "only an output spanning several files has extents to finalise",
            ));
        };

        match writes {
            ConcatWrites::Open => {}
            ConcatWrites::Refused => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "a backing store spanning several files is read-only",
                ));
            }
            // Refused rather than repeated: a second finalise could
            // shorten extents a descriptor has already been built to
            // name, which is the ordering this whole mechanism exists
            // to make impossible.
            ConcatWrites::Finalised => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "the extents of this output have already been finalised",
                ));
            }
            ConcatWrites::Failed => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "a write to this output's extents failed, so they are not the \
                     extents a descriptor would name and cannot be finalised",
                ));
            }
        }

        if true_lengths.len() != members.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "{} final lengths for an output of {} extents",
                    true_lengths.len(),
                    members.len()
                ),
            ));
        }

        for (index, (member, length)) in members.iter().zip(true_lengths).enumerate() {
            let Some(length) = length else { continue };
            if *length > member.declared_len {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!(
                        "final length {} for extent {} is longer than the {} bytes \
                         reserved for it, and an extent cannot grow past its run",
                        length, index, member.declared_len
                    ),
                ));
            }
        }

        let mut trimmed = Ok(());
        for (member, length) in members.iter_mut().zip(true_lengths) {
            let Some(length) = *length else { continue };
            if let Err(e) = member.file.set_len(length) {
                trimmed = Err(e);
                break;
            }
            // The member keeps its declared span, so the members after
            // it stay where the extent table put them, and the bytes
            // between the file's new end and that span read as zeros --
            // which is what a short extent means on the read side.
            member.readable_len = length;
        }
        let extent_count = members.len();

        if let Err(e) = trimmed {
            self.mark_concatenated_failed();
            return Err(e);
        }

        // Every member is at its final length, so one pass of the
        // store's own `sync` puts all of them on disk. Syncing before
        // the trim would have been a sync of lengths that are not the
        // ones the descriptor will name.
        if let Err(e) = self.sync() {
            self.mark_concatenated_failed();
            return Err(e);
        }

        if let Storage::Concatenated { writes, .. } = &mut self.storage {
            *writes = ConcatWrites::Finalised;
        }
        Ok(FinalisedExtents { extent_count })
    }

    /// Sync data to disk.
    pub fn sync(&self) -> io::Result<()> {
        match &self.storage {
            Storage::Single(file) => file.sync_all(),
            // Every member needs its own fsync: a writable store's
            // writes landed in whichever files they addressed, and a
            // read-only store has nothing dirty on any of them, which
            // is still the right answer to a guest's FLUSH.
            Storage::Concatenated { members, .. } => {
                for member in members {
                    member.file.sync_all()?;
                }
                Ok(())
            }
            // Nothing to sync, so this succeeds rather than refusing. A
            // guest's FLUSH reaches here whether or not its device is
            // read-only, and a read-only local store answers it by
            // fsync-ing a descriptor with nothing dirty on it, which
            // succeeds. Refusing instead would make a device fail a
            // request the same device backed by a local file satisfies,
            // and nothing on this side buffers a byte that a success
            // could be lying about: the protocol only reads.
            Storage::Remote(_) => Ok(()),
        }
    }

    /// How far the opened target reaches, by seeking to the end of it.
    ///
    /// `None` for every answer that is not a measurement: a store that
    /// is not one local file, a seek that fails (an unseekable character
    /// device), and a seek that answers 0. A zero is the absence of a
    /// length rather than a length of zero, which is what `/dev/null`
    /// and every other device with no size of its own answers.
    ///
    /// `input_length` makes the same seek on an input and takes the
    /// opposite reading of zero, because there a source of no bytes is a
    /// valid answer qemu-img gives too. A change to either convention
    /// should be weighed against the other.
    ///
    /// The seek leaves the file position at the end, which no caller can
    /// see: `read_at` and `write_at` both seek to an absolute offset
    /// before touching the file.
    fn seek_end_capacity(&mut self) -> Option<u64> {
        let Storage::Single(file) = &mut self.storage else {
            return None;
        };
        match file.seek(SeekFrom::End(0)) {
            Ok(0) | Err(_) => None,
            Ok(n) => Some(n),
        }
    }

    /// How many bytes the opened target can hold, when it is a device
    /// node, or `None` for anything else.
    ///
    /// A block or character device has an `st_size` of 0, so a device's
    /// capacity cannot be stat'ed at all; a seek to the end is the one
    /// way to have it without an ioctl. This is what lets `convert -n`
    /// refuse a device too small for the conversion -- the canonical use
    /// of `-n`, and the one where a part-way failure is unrecoverable,
    /// because the bytes overwritten were the user's.
    ///
    /// Only a device, because a regular file is measured by the stat
    /// taken before it is opened, and measuring it here as well would
    /// make this a second guard on the same property: the first one
    /// could then be removed with nothing failing, which is how a guard
    /// stops being checked.
    ///
    /// Both the classification and the measurement come from the
    /// descriptor this store holds, not from the path, for the reason
    /// `open_finished_output` reads the file type from its own
    /// descriptor: between a stat of a path and an open of it the path
    /// can be something else, and then the thing measured is not the
    /// thing written.
    ///
    /// `None` for a device with no capacity of its own, as
    /// `seek_end_capacity` answers `/dev/null`: there is nothing to hold
    /// the run to, and calling it 0 would refuse every `-n` conversion
    /// into `/dev/null` as "0 bytes" -- which is the mistake measuring a
    /// device as a file made, arriving by the other route.
    pub fn device_capacity(&mut self) -> Option<u64> {
        use std::os::unix::fs::FileTypeExt;

        let Storage::Single(file) = &self.storage else {
            return None;
        };
        let Ok(meta) = file.metadata() else {
            return None;
        };
        if !(meta.file_type().is_block_device() || meta.file_type().is_char_device()) {
            return None;
        }
        self.seek_end_capacity()
    }

    /// Cut the one local file this store writes through back to `len`.
    ///
    /// Through the held descriptor, not a reopen of the path, which could
    /// by then be a different file and would conflict with the write
    /// lock. The cached `capacity` and `current_size` follow it.
    ///
    /// Refused for a store that is not one local file: a concatenated
    /// store's length is its members' and a remote source has none.
    pub fn set_len(&mut self, len: u64) -> io::Result<()> {
        self.refuse_if_spooled()?;
        let Storage::Single(file) = &self.storage else {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "a backing store that is not one local file has no length to set",
            ));
        };
        file.set_len(len)?;
        self.capacity = len;
        self.current_size = len;
        Ok(())
    }

    /// Get the capacity of the backing store.
    #[allow(dead_code)]
    pub fn size(&self) -> u64 {
        self.capacity
    }

    /// Check if this backing store is in sparse mode.
    #[allow(dead_code)]
    pub fn is_sparse(&self) -> bool {
        self.sparse
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use tempfile::NamedTempFile;

    // Shared with the fetch module's own tests rather than copied: the
    // search for the freshly built fetcher fails loudly when it is missing
    // instead of skipping, and a second copy of it is how one of the two
    // would come to skip silently.
    use crate::fetch::test_support::{pattern, spawn_test_fetcher, write_fixture};
    use crate::output_extents::{layout_output_extents, OutputExtentRequest};

    /// A temporary directory whose own path holds no symlink.
    ///
    /// Every read-side open in this module now goes through
    /// `openat2(RESOLVE_NO_SYMLINKS)`, which refuses a symlink in any
    /// component -- including the components of `TMPDIR`. A host that
    /// reaches its temporary directory through a link would fail these
    /// tests with a refusal about the system's layout rather than about
    /// what the test put there, so there is one way to get a directory
    /// here and it is this one.
    struct PhysicalTempDir {
        /// Held so the directory outlives the test; read through `path`.
        _tmp: tempfile::TempDir,
        physical: PathBuf,
    }

    impl PhysicalTempDir {
        fn new() -> Self {
            let tmp = tempfile::tempdir().unwrap();
            let physical = tmp.path().canonicalize().unwrap();
            Self {
                _tmp: tmp,
                physical,
            }
        }

        fn path(&self) -> &Path {
            &self.physical
        }
    }

    #[test]
    fn a_proved_path_opens_and_is_measured_from_its_own_descriptor() {
        let tmp = PhysicalTempDir::new();
        let dir = tmp.path();
        let image = dir.join("backing.qcow2");
        std::fs::write(&image, vec![7u8; 8192]).unwrap();

        let (store, length) = BackingStore::open_proved(&image).expect("a proved path opens");
        assert_eq!(length, 8192);
        assert_eq!(store.capacity, 8192);
    }

    #[test]
    fn a_symlinked_component_fails_the_proved_open() {
        // The walk proves a backing path symlink-free and hands back the
        // physical path; anything that is a symlink by the time of the open
        // was not what the walk proved, whether it is the last component or
        // a directory on the way to it. Both are refused, which is the whole
        // of the TOCTOU this open closes.
        let tmp = PhysicalTempDir::new();
        let dir = tmp.path();
        let real_dir = dir.join("images");
        std::fs::create_dir(&real_dir).unwrap();
        let image = real_dir.join("backing.qcow2");
        std::fs::write(&image, vec![0u8; 512]).unwrap();

        let linked_file = dir.join("link.qcow2");
        std::os::unix::fs::symlink(&image, &linked_file).unwrap();
        let linked_dir = dir.join("link-dir");
        std::os::unix::fs::symlink(&real_dir, &linked_dir).unwrap();

        assert!(BackingStore::open_proved(&image).is_ok());
        for through_a_link in [linked_file, linked_dir.join("backing.qcow2")] {
            assert!(
                BackingStore::open_proved(&through_a_link).is_err(),
                "{} was opened through a symlink",
                through_a_link.display()
            );
        }
    }

    #[test]
    fn a_walked_write_target_is_opened_without_following_a_symlink() {
        // `commit` probes its backing file for writability, and with no `-b`
        // that path is the overlay's recorded reference. The probe has to
        // answer for the file the commit then writes, so the walked form
        // refuses a link where the operator's own `-b` still follows one.
        let tmp = PhysicalTempDir::new();
        let dir = tmp.path();
        let image = dir.join("base.qcow2");
        std::fs::write(&image, vec![0u8; 512]).unwrap();
        let linked = dir.join("link.qcow2");
        std::os::unix::fs::symlink(&image, &linked).unwrap();

        assert!(open_writable(&image, PathOrigin::Walked).is_ok());
        assert!(open_writable(&linked, PathOrigin::Walked).is_err());
        assert!(open_writable(&linked, PathOrigin::Argument).is_ok());
    }

    #[test]
    fn a_proved_path_naming_a_fifo_is_refused_without_a_writer() {
        // A backing reference may name any file type inside the allowlist.
        // `O_NONBLOCK` is what makes the open return at all, and the type
        // test is what stops the FIFO being served as a zero-length image.
        // The timeout is here because the failure this pins is a wait, so a
        // direct assertion would hang the run instead of failing it.
        let tmp = PhysicalTempDir::new();
        let dir = tmp.path();
        let fifo = dir.join("backing.qcow2");
        let as_c = std::ffi::CString::new(fifo.as_os_str().as_encoded_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(as_c.as_ptr(), 0o600) }, 0);

        let (done, answer) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = done.send(BackingStore::open_proved(&fifo).map(|_| ()));
        });
        let error = answer
            .recv_timeout(std::time::Duration::from_secs(10))
            .expect("the open returns without a writer")
            .expect_err("a FIFO holds no image");
        assert!(error.to_string().contains("a named pipe"), "{error}");
    }

    #[test]
    fn an_argument_naming_a_fifo_is_refused_through_its_own_descriptor() {
        // `fetch::scope`'s gate refuses a FIFO argument by a `stat` before
        // anything opens, which is where the operator gets a sentence naming
        // the subcommand. It cannot speak for the file as it is at the open:
        // a regular file swapped for a FIFO in between reached a blocking
        // `File::open` with the gate's protection already spent, which is
        // #1173 arriving by the back door. The descriptor answers for
        // itself. The timeout is the assertion, as above.
        let tmp = PhysicalTempDir::new();
        let fifo = tmp.path().join("input.qcow2");
        let as_c = std::ffi::CString::new(fifo.as_os_str().as_encoded_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(as_c.as_ptr(), 0o600) }, 0);

        let (done, answer) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = done.send(BackingStore::open(&fifo, true, None, false).map(|_| ()));
        });
        let error = answer
            .recv_timeout(std::time::Duration::from_secs(10))
            .expect("the open returns without a writer")
            .expect_err("a FIFO holds no image");
        assert!(error.to_string().contains("a named pipe"), "{error}");
    }

    #[test]
    fn an_argument_is_still_opened_through_a_symlink() {
        // The type test above is the only thing the argument side gained.
        // Which file the path names is still the operator's to spell, links
        // included, which is the whole distinction `PathOrigin` draws.
        let tmp = PhysicalTempDir::new();
        let image = tmp.path().join("base.qcow2");
        std::fs::write(&image, vec![3u8; 2048]).unwrap();
        let linked = tmp.path().join("link.qcow2");
        std::os::unix::fs::symlink(&image, &linked).unwrap();

        let store = BackingStore::open(&linked, true, None, false)
            .expect("an argument opens through a symlink");
        assert_eq!(store.capacity, 2048);
    }

    #[test]
    fn a_proved_device_node_is_measured_by_seeking_and_left_blocking() {
        // A device node is the one supported input whose length is not in
        // its stat, so it is the case `input_length`'s seek and
        // `clear_nonblock` both exist for: the open sets `O_NONBLOCK` so
        // that a FIFO cannot wait, and a device read with it still set can
        // fail `EAGAIN` part way through a transfer. `/dev/zero` is a
        // character device of length zero by either measure, so the
        // assertion that carries the weight is the flag.
        let (store, _length) =
            BackingStore::open_proved(Path::new("/dev/zero")).expect("a device node opens");
        let Storage::Single(file) = &store.storage else {
            panic!("a device node opens as a single file");
        };
        use std::os::unix::io::AsRawFd;
        let flags = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETFL) };
        assert!(flags >= 0, "F_GETFL failed");
        assert_eq!(
            flags & libc::O_NONBLOCK,
            0,
            "a device node was left non-blocking, so a read of it can fail EAGAIN"
        );
    }

    #[test]
    fn a_proved_path_naming_a_socket_is_refused_by_name() {
        // A socket is the one unreadable type that fails in the open rather
        // than the type test: `ENXIO` comes back before there is a
        // descriptor to fstat. Without the remap the operator reads "no such
        // device or address" about a file that is plainly there.
        let tmp = PhysicalTempDir::new();
        let dir = tmp.path();
        let socket = dir.join("backing.qcow2");
        let _listener = std::os::unix::net::UnixListener::bind(&socket).expect("the socket binds");

        let error = BackingStore::open_proved(&socket)
            .map(|_| ())
            .expect_err("a socket holds no image");
        let sentence = error.to_string();
        assert!(
            sentence.contains("no such device or address") && sentence.contains("socket"),
            "the refusal must name the cause and the file type: {sentence}"
        );
    }

    #[test]
    fn a_spooled_store_refuses_writes_rather_than_appending() {
        let dir = PhysicalTempDir::new();
        let spool = crate::fetch::SpoolFile::create(dir.path()).unwrap();
        let mut store = BackingStore::open_spooled(spool, 0);
        let err = store
            .write_at(0, b"x")
            .expect_err("a spooled store is read-only");
        assert!(
            err.to_string().contains("read-only"),
            "unexpected refusal: {err}"
        );
    }

    #[test]
    fn test_regular_backing() {
        let mut tmp = NamedTempFile::new().unwrap();
        tmp.write_all(&[0u8; 4096]).unwrap();
        tmp.flush().unwrap();

        let mut backing = BackingStore::open(tmp.path(), false, Some(4096), false).unwrap();
        assert_eq!(backing.size(), 4096);
        assert!(!backing.is_sparse());

        // Write and read back
        backing.write_at(0, &[1, 2, 3, 4]).unwrap();
        let mut buf = [0u8; 4];
        backing.read_at(0, &mut buf).unwrap();
        assert_eq!(buf, [1, 2, 3, 4]);
    }

    #[test]
    fn test_sparse_backing() {
        let tmp = NamedTempFile::new().unwrap();

        // Open with sparse mode - capacity 4096 but no pre-allocation
        let mut backing = BackingStore::open(tmp.path(), false, Some(4096), true).unwrap();
        assert_eq!(backing.size(), 4096); // Capacity is 4096
        assert!(backing.is_sparse());

        // Write at offset 100 - file should grow to include this
        backing.write_at(100, &[1, 2, 3, 4]).unwrap();

        // Read back what we wrote
        let mut buf = [0u8; 4];
        backing.read_at(100, &mut buf).unwrap();
        assert_eq!(buf, [1, 2, 3, 4]);

        // Read beyond what we've written (but within capacity) - should return zeros
        let mut buf2 = [0xFFu8; 4];
        backing.read_at(1000, &mut buf2).unwrap();
        assert_eq!(buf2, [0, 0, 0, 0]);
    }

    #[test]
    fn test_checked_end_normal() {
        assert_eq!(BackingStore::checked_end(0, 100).unwrap(), 100);
        assert_eq!(BackingStore::checked_end(500, 500).unwrap(), 1000);
    }

    #[test]
    fn test_checked_end_overflow() {
        let result = BackingStore::checked_end(u64::MAX, 1);
        assert!(result.is_err());
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::InvalidInput);
    }

    #[test]
    fn test_write_beyond_capacity_rejected() {
        let mut tmp = NamedTempFile::new().unwrap();
        tmp.write_all(&[0u8; 4096]).unwrap();
        tmp.flush().unwrap();

        let mut backing = BackingStore::open(tmp.path(), false, Some(4096), false).unwrap();

        // Write within capacity — should succeed
        backing.write_at(0, &[1, 2, 3, 4]).unwrap();

        // Write that ends exactly at capacity — should succeed
        backing.write_at(4092, &[1, 2, 3, 4]).unwrap();

        // Write that extends 1 byte past capacity — should fail
        let result = backing.write_at(4093, &[1, 2, 3, 4]);
        assert!(result.is_err());
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::InvalidInput);
    }

    #[test]
    fn test_write_beyond_capacity_sparse() {
        let tmp = NamedTempFile::new().unwrap();
        let mut backing = BackingStore::open(tmp.path(), false, Some(4096), true).unwrap();

        // Write within capacity in sparse mode — should succeed
        backing.write_at(4000, &[1, 2, 3, 4]).unwrap();

        // Write beyond capacity in sparse mode — should still be rejected
        let result = backing.write_at(4094, &[1, 2, 3, 4]);
        assert!(result.is_err());
    }

    /// Write `len` bytes of `byte` to a new file in `dir` and return its path.
    fn extent_file(dir: &Path, name: &str, byte: u8, len: usize) -> PathBuf {
        extent_file_with_header(dir, name, &[], byte, len)
    }

    /// As `extent_file`, but the file opens with `header` and is padded to
    /// `len` with `byte`. A real sparse extent opens with its own header,
    /// so this is what a read must *not* see where an earlier extent's
    /// zero padding belongs.
    fn extent_file_with_header(
        dir: &Path,
        name: &str,
        header: &[u8],
        byte: u8,
        len: usize,
    ) -> PathBuf {
        let path = dir.join(name);
        let mut contents = header.to_vec();
        contents.resize(len, byte);
        let mut file = File::create(&path).unwrap();
        file.write_all(&contents).unwrap();
        file.flush().unwrap();
        path
    }

    /// The error from a constructor that must refuse. `BackingStore` is
    /// not `Debug`, which `Result::unwrap_err` requires.
    fn expect_refusal(result: io::Result<BackingStore>, what: &str) -> io::Error {
        match result {
            Ok(_) => panic!("{what}"),
            Err(e) => e,
        }
    }

    #[test]
    fn test_concatenated_read_straddles_boundary() {
        let dir = PhysicalTempDir::new();
        let first = extent_file(dir.path(), "first", 0xAA, 4096);
        let second = extent_file(dir.path(), "second", 0xBB, 4096);

        let mut backing =
            BackingStore::open_concatenated(&[(first, 4096), (second, 4096)], true).unwrap();
        assert_eq!(backing.size(), 8192);

        // Six bytes either side of the boundary come from the two files
        // in order, so neither file is read for the other's bytes.
        let mut buf = [0u8; 12];
        backing.read_at(4090, &mut buf).unwrap();
        assert_eq!(buf[..6], [0xAAu8; 6]);
        assert_eq!(buf[6..], [0xBBu8; 6]);
    }

    #[test]
    fn test_concatenated_read_entirely_past_end() {
        let dir = PhysicalTempDir::new();
        let first = extent_file(dir.path(), "first", 0xAA, 2048);
        let second = extent_file(dir.path(), "second", 0xBB, 2048);

        let mut backing =
            BackingStore::open_concatenated(&[(first, 2048), (second, 2048)], true).unwrap();

        let mut buf = [0xFFu8; 16];
        backing.read_at(4096, &mut buf).unwrap();
        assert_eq!(buf, [0u8; 16]);

        // And a read starting inside the last member but running past the
        // whole store zero-fills only the part that is past it.
        let mut buf = [0xFFu8; 8];
        backing.read_at(4092, &mut buf).unwrap();
        assert_eq!(buf, [0xBB, 0xBB, 0xBB, 0xBB, 0, 0, 0, 0]);
    }

    #[test]
    fn test_concatenated_read_boundary_aligned() {
        let dir = PhysicalTempDir::new();
        let first = extent_file(dir.path(), "first", 0xAA, 512);
        let second = extent_file(dir.path(), "second", 0xBB, 512);
        let third = extent_file(dir.path(), "third", 0xCC, 512);

        let mut backing =
            BackingStore::open_concatenated(&[(first, 512), (second, 512), (third, 512)], true)
                .unwrap();

        // A read that begins exactly on a boundary belongs wholly to the
        // member that starts there, not to the one that ends there.
        let mut buf = [0u8; 512];
        backing.read_at(512, &mut buf).unwrap();
        assert!(buf.iter().all(|&b| b == 0xBB));

        let mut buf = [0u8; 512];
        backing.read_at(1024, &mut buf).unwrap();
        assert!(buf.iter().all(|&b| b == 0xCC));

        // A read ending exactly on a boundary stops there.
        let mut buf = [0u8; 512];
        backing.read_at(0, &mut buf).unwrap();
        assert!(buf.iter().all(|&b| b == 0xAA));
    }

    #[test]
    fn test_concatenated_second_file_shorter_than_declared() {
        let dir = PhysicalTempDir::new();
        let first = extent_file(dir.path(), "first", 0xAA, 1024);
        // The file holds 256 bytes but declares 1024, as a sparse VMDK
        // extent's file does against the span its descriptor claims.
        let second = extent_file(dir.path(), "second", 0xBB, 256);

        let mut backing =
            BackingStore::open_concatenated(&[(first, 1024), (second, 1024)], true).unwrap();

        // The store spans the declared lengths, not the files' lengths.
        assert_eq!(backing.size(), 2048);

        let mut buf = [0xFFu8; 1024];
        backing.read_at(1024, &mut buf).unwrap();
        assert!(buf[..256].iter().all(|&b| b == 0xBB));
        assert!(buf[256..].iter().all(|&b| b == 0));
    }

    #[test]
    fn test_concatenated_short_extent_pads_rather_than_bleeding() {
        let dir = PhysicalTempDir::new();
        // The first file is short against its declared span, so the bytes
        // between its end and the boundary are its own and must read as
        // zeros. Reading on into the second file would hand back the next
        // extent's leading bytes, which for a sparse VMDK is its header.
        let first = extent_file(dir.path(), "first", 0xAA, 256);
        // The second file opens with a header, as a sparse extent's does.
        let second = extent_file_with_header(dir.path(), "second", &[0xDEu8; 16], 0xBB, 1024);

        let mut backing =
            BackingStore::open_concatenated(&[(first, 1024), (second, 1024)], true).unwrap();

        // Entirely inside the first member's span but past its file.
        let mut buf = [0xFFu8; 64];
        backing.read_at(512, &mut buf).unwrap();
        assert_eq!(buf, [0u8; 64], "a short extent's tail must read as zeros");

        // A read that starts in the first member's padding and crosses into
        // the second gets zeros and then the second member's leading bytes,
        // in that order. The header appearing before the boundary would mean
        // the short file's tail had been filled from the next file.
        let mut buf = [0xFFu8; 32];
        backing.read_at(1008, &mut buf).unwrap();
        assert_eq!(buf[..16], [0u8; 16], "padding before the boundary");
        assert_eq!(
            buf[16..],
            [0xDEu8; 16],
            "the next member's first byte belongs at the boundary"
        );
    }

    // An extent path a descriptor named need not be a regular file, and
    // the backing-file allowlist does not say that it must be. Opening a
    // FIFO without `O_NONBLOCK` blocks until a writer appears, with no
    // timeout, so the operation would hang instead of failing. The open
    // runs on a thread and the answer is waited for, so a regression
    // fails this test rather than stopping the suite (issue #936).
    #[test]
    fn test_concatenated_fifo_member_does_not_block() {
        use std::ffi::CString;
        use std::sync::mpsc;
        use std::time::Duration;

        let dir = PhysicalTempDir::new();
        let fifo = dir.path().join("first");
        let as_c = CString::new(fifo.as_os_str().as_encoded_bytes()).unwrap();
        // SAFETY: a NUL-terminated path and a mode; its only effect is to
        // create the node, and the return value is checked.
        assert_eq!(
            unsafe { libc::mkfifo(as_c.as_ptr(), 0o600) },
            0,
            "mkfifo: {}",
            std::io::Error::last_os_error()
        );
        let second = extent_file(dir.path(), "second", 0xBB, 1024);

        let fifo_in_message = fifo.display().to_string();
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            let opened = BackingStore::open_concatenated(&[(fifo, 1024), (second, 1024)], true);
            let _ = tx.send(opened.map(|_| ()).map_err(|e| (e.kind(), e.to_string())));
        });
        // The timeout is the point of the thread: a regression that
        // drops `O_NONBLOCK` hangs in `open` rather than returning a
        // wrong answer, and this makes that a failure instead of a
        // suite that never finishes.
        match rx.recv_timeout(Duration::from_secs(20)) {
            Ok(Err((kind, message))) => {
                assert_eq!(kind, io::ErrorKind::InvalidInput);
                assert!(
                    message.contains("is not a regular file"),
                    "unexpected message: {message}"
                );
                assert!(
                    message.contains(&fifo_in_message),
                    "the refusal names the offending extent: {message}"
                );
            }
            Ok(Ok(())) => panic!(
                "a FIFO member was accepted; its whole span would read as zeros under success"
            ),
            Err(mpsc::RecvTimeoutError::Timeout) => {
                panic!("opening a FIFO extent blocked")
            }
            Err(other) => panic!("{other}"),
        }
    }

    #[test]
    fn test_concatenated_refuses_a_character_device_member() {
        // A FIFO is not the only lengthless node a descriptor may name:
        // `metadata().len()` is 0 for a character or block device too,
        // and the guard is on the file type rather than on FIFOs.
        // `/dev/null` is the one such node a test can rely on without
        // privilege.
        let dev_null = PathBuf::from("/dev/null");
        if !dev_null.exists() {
            return;
        }
        let dir = PhysicalTempDir::new();
        let second = extent_file(dir.path(), "second", 0xBB, 1024);

        let err = expect_refusal(
            BackingStore::open_concatenated(&[(dev_null, 1024), (second, 1024)], true),
            "a character-device member must be refused",
        );
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        assert!(
            err.to_string().contains("is not a regular file"),
            "unexpected message: {err}"
        );
    }

    #[test]
    fn test_concatenated_short_regular_member_still_pads() {
        // The refusal is about nodes with no length, not about short
        // files: a sparse VMDK extent's file is shorter than the span
        // its descriptor declares, and those bytes must still read as
        // zeros rather than as the next extent's header.
        let dir = PhysicalTempDir::new();
        let first = extent_file(dir.path(), "first", 0xAA, 512);
        let second = extent_file(dir.path(), "second", 0xBB, 1024);

        let mut store =
            BackingStore::open_concatenated(&[(first, 1024), (second, 1024)], true).unwrap();
        let mut buf = [0xFFu8; 16];
        store.read_at(512, &mut buf).unwrap();
        assert_eq!(
            buf, [0u8; 16],
            "a short member pads with zeros rather than reading the next extent"
        );
    }

    #[test]
    fn test_concatenated_refuses_writable() {
        let dir = PhysicalTempDir::new();
        let only = extent_file(dir.path(), "only", 0xAA, 512);

        let err = expect_refusal(
            BackingStore::open_concatenated(&[(only, 512)], false),
            "a writable multi-file store must be refused",
        );
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        assert!(
            err.to_string().contains("cannot be opened for writing"),
            "unexpected message: {err}"
        );
    }

    #[test]
    fn test_concatenated_write_rejected() {
        let dir = PhysicalTempDir::new();
        let first = extent_file(dir.path(), "first", 0xAA, 512);
        let second = extent_file(dir.path(), "second", 0xBB, 512);

        let mut backing =
            BackingStore::open_concatenated(&[(first, 512), (second, 512)], true).unwrap();

        let result = backing.write_at(0, &[1, 2, 3, 4]);
        assert!(result.is_err());
        assert!(
            result.unwrap_err().to_string().contains("read-only"),
            "a write to a concatenated store must say it is read-only"
        );
    }

    #[test]
    fn test_concatenated_rejects_empty() {
        let err = expect_refusal(
            BackingStore::open_concatenated(&[], true),
            "a store with no files must be refused",
        );
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
    }

    /// Three 512-byte members in `dir`, opened read-write. None of the
    /// files exists beforehand, so the constructor creates and extends
    /// all three, which is the case the write path is for.
    fn rw_three_members(dir: &Path) -> (BackingStore, [PathBuf; 3]) {
        let paths = [dir.join("first"), dir.join("second"), dir.join("third")];
        let store = BackingStore::open_concatenated_rw(
            &[
                (paths[0].clone(), 512),
                (paths[1].clone(), 512),
                (paths[2].clone(), 512),
            ],
            &mut CreatedOutputFiles::default(),
        )
        .expect("three extents open read-write");
        (store, paths)
    }

    #[test]
    fn test_concatenated_write_pre_extends_every_member() {
        let dir = PhysicalTempDir::new();
        let (store, paths) = rw_three_members(dir.path());

        assert_eq!(store.size(), 1536);
        assert!(!store.is_sparse(), "a pre-extended store does not grow");
        for path in &paths {
            assert_eq!(
                std::fs::metadata(path).unwrap().len(),
                512,
                "every member is its reserved length on disk before anything writes"
            );
        }
    }

    /// Each member's mark is the furthest byte written *to that member*,
    /// counted from the start of its own file rather than of the store,
    /// because the length a caller trims it to is a length of the file.
    ///
    /// A mark only ever rises, and a write that was refused does not
    /// raise it: the mark says what the file holds, and a caller
    /// trimming to a byte no write reached would publish an extent
    /// ending in whatever the run was extended with.
    #[test]
    fn test_concatenated_write_marks_each_member_separately() {
        let dir = PhysicalTempDir::new();
        let (mut store, _paths) = rw_three_members(dir.path());

        assert_eq!(vec![0, 0, 0], store.extent_high_water_marks().unwrap());

        store.write_at(1024, &[0x5a; 128]).expect("inside member 2");
        store.write_at(0, &[0x5a; 64]).expect("inside member 0");
        assert_eq!(vec![64, 0, 128], store.extent_high_water_marks().unwrap());

        store.write_at(16, &[0x5a; 16]).expect("inside member 0");
        assert_eq!(
            vec![64, 0, 128],
            store.extent_high_water_marks().unwrap(),
            "a write behind the mark does not lower it"
        );

        store
            .write_at(500, &[0x5a; 64])
            .expect_err("a write spanning two members is refused");
        assert_eq!(
            vec![64, 0, 128],
            store.extent_high_water_marks().unwrap(),
            "a refused write marked a member it never wrote to"
        );
    }

    /// Only a store spanning several files has per-extent marks. A
    /// single-file store has one length and a caller asking it for marks
    /// has mistaken what it is holding, so it is told rather than handed
    /// an empty list it would read as "nothing was written".
    #[test]
    fn test_single_file_store_has_no_extent_marks() {
        let dir = PhysicalTempDir::new();
        let path = dir.path().join("one.raw");
        std::fs::write(&path, [0u8; 512]).unwrap();
        let store = BackingStore::open(&path, false, None, false).expect("one file opens");

        let err = store
            .extent_high_water_marks()
            .expect_err("a single-file store has no extents")
            .to_string();
        assert!(err.contains("several files"), "{err}");
    }

    /// An extent and the descriptor that will name it are both files of
    /// one output, so they get one set of permissions. The assertion is
    /// that the two modes are equal rather than that either is 0644,
    /// because the umask narrows both and a test naming the number
    /// would be asserting the umask of whoever ran it.
    #[test]
    fn test_concatenated_rw_member_mode_matches_the_descriptor() {
        use std::os::unix::fs::PermissionsExt;

        let dir = PhysicalTempDir::new();
        let (_store, paths) = rw_three_members(dir.path());

        let descriptor = dir.path().join("image.vmdk");
        CreatedOutputFiles::default()
            .open(&descriptor, |p| p.display().to_string())
            .expect("a descriptor opens the way every output file does");
        let expected = std::fs::metadata(&descriptor).unwrap().permissions().mode() & 0o777;

        for path in &paths {
            let mode = std::fs::metadata(path).unwrap().permissions().mode() & 0o777;
            assert_eq!(
                mode,
                expected,
                "extent {} is mode {:o} where the descriptor is {:o}",
                path.display(),
                mode,
                expected
            );
        }
    }

    /// The constructor has no file-type check of its own, on the
    /// argument that `set_len` refuses anything that is not a regular
    /// file. That is a claim about the kernel, so it is measured here
    /// rather than asserted in a doc comment: without it the trade
    /// could stop holding and a write would land in a FIFO and be
    /// reported as a success.
    ///
    /// The open runs on a thread with the answer waited for, as the
    /// read-only constructor's FIFO test does, because a regression
    /// that drops `O_NONBLOCK` hangs in `open` rather than returning a
    /// wrong answer (issue #936).
    #[test]
    fn test_concatenated_rw_refuses_a_fifo_member() {
        use std::ffi::CString;
        use std::sync::mpsc;
        use std::time::Duration;

        let dir = PhysicalTempDir::new();
        let fifo = dir.path().join("first");
        let as_c = CString::new(fifo.as_os_str().as_encoded_bytes()).unwrap();
        // SAFETY: a NUL-terminated path and a mode; its only effect is
        // to create the node, and the return value is checked.
        assert_eq!(
            unsafe { libc::mkfifo(as_c.as_ptr(), 0o600) },
            0,
            "mkfifo: {}",
            std::io::Error::last_os_error()
        );
        let second = dir.path().join("second");

        let (tx, rx) = mpsc::channel();
        let on_the_thread = (fifo.clone(), second.clone());
        std::thread::spawn(move || {
            let (fifo, second) = on_the_thread;
            let mut created = CreatedOutputFiles::default();
            let opened =
                BackingStore::open_concatenated_rw(&[(fifo, 512), (second, 512)], &mut created);
            let _ = tx.send((
                opened.map(|_| ()).map_err(|e| (e.kind(), e.raw_os_error())),
                created,
            ));
        });

        let (result, created) = rx
            .recv_timeout(Duration::from_secs(20))
            .expect("a FIFO member must fail rather than block the open");
        let (kind, errno) = result.expect_err("a FIFO member cannot be extended");
        assert_eq!(kind, io::ErrorKind::InvalidInput);
        assert_eq!(
            errno,
            Some(libc::EINVAL),
            "the errno is returned as it came, which is what the doc claims"
        );

        assert!(
            !second.exists(),
            "the member after the FIFO was created anyway"
        );
        // The FIFO was there before this run, so the record says this
        // run did not make it and the cleanup leaves it alone.
        assert_eq!(created.opened, vec![(fifo.clone(), false)]);
        created.remove_created();
        assert!(
            fifo.exists(),
            "the cleanup removed a node this run did not create"
        );
    }

    /// Extending a member shortens a file that was longer, which is the
    /// hazard the whole refuse-before-any-open ordering exists for. The
    /// refusal tests in `vmdk_create` prove the open never happens; this
    /// proves the thing it is being kept away from is real, so a change
    /// that made the open non-truncating cannot quietly remove the
    /// reason for the ordering.
    #[test]
    fn test_concatenated_rw_shortens_a_longer_member() {
        let dir = PhysicalTempDir::new();
        let path = dir.path().join("was-longer");
        std::fs::write(&path, [0xABu8; 4096]).unwrap();

        let store = BackingStore::open_concatenated_rw(
            &[(path.clone(), 512)],
            &mut CreatedOutputFiles::default(),
        )
        .expect("a member that already exists opens");

        assert_eq!(store.size(), 512);
        assert_eq!(
            std::fs::metadata(&path).unwrap().len(),
            512,
            "the open left the file at its old length, so the derived-path \
             refusal would no longer be protecting anything"
        );
    }

    /// A lock held on a later member leaves every earlier member's
    /// bytes alone. The members are emptied in a pass of their own
    /// after every lock is held, so a refusal on the last one cannot
    /// arrive with the first already destroyed -- which is the damage
    /// the lock is there to prevent, done by the command that refuses.
    #[test]
    fn test_concatenated_rw_refused_on_a_later_member_empties_nothing() {
        let dir = PhysicalTempDir::new();
        let first = dir.path().join("first");
        let second = dir.path().join("second");
        std::fs::write(&first, [0xABu8; 512]).unwrap();
        std::fs::write(&second, [0xCDu8; 512]).unwrap();

        // Somebody else holds the second member, as a running VM would.
        let holder = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&second)
            .unwrap();
        image_lock::lock_for_write(&holder, &second).expect("an unlocked file locks");

        let mut created = CreatedOutputFiles::default();
        let err = expect_refusal(
            BackingStore::open_concatenated_rw(
                &[(first.clone(), 512), (second.clone(), 512)],
                &mut created,
            ),
            "a locked member must be refused",
        );
        assert_eq!(err.kind(), io::ErrorKind::WouldBlock);
        assert_eq!(
            std::fs::read(&first).unwrap(),
            [0xABu8; 512],
            "the first member was emptied before the second was refused"
        );
        assert_eq!(std::fs::read(&second).unwrap(), [0xCDu8; 512]);
    }

    /// A reserved length the guest's own extent table could not
    /// describe is refused before any file is opened. Both rules are
    /// `OutputConfig::extents_are_sound`'s: a run of zero bytes, which
    /// nothing could ever address, and one that is not whole sectors.
    #[test]
    fn test_concatenated_rw_refuses_a_run_no_extent_table_could_describe() {
        let dir = PhysicalTempDir::new();
        let first = dir.path().join("first");
        let second = dir.path().join("second");

        for (lengths, expected) in [
            ([512u64, 0u64], "reserves no bytes"),
            ([512, 768], "whole number"),
        ] {
            let mut created = CreatedOutputFiles::default();
            let err = expect_refusal(
                BackingStore::open_concatenated_rw(
                    &[(first.clone(), lengths[0]), (second.clone(), lengths[1])],
                    &mut created,
                ),
                "a run no extent table could describe must be refused",
            );
            assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
            let message = err.to_string();
            assert!(
                message.contains(expected) && message.contains("extent 1"),
                "the refusal names the rule and the index: {message}"
            );
            assert!(
                created.opened.is_empty() && !first.exists(),
                "a run was refused only after a member had been created"
            );
        }
    }

    /// An overflowing end is a failed write like any other, and has to
    /// be recorded as one: a store that stayed writable through it
    /// would still be handed a token, and a descriptor would then name
    /// extents one of whose writes failed.
    #[test]
    fn test_concatenated_overflowing_write_marks_the_store_failed() {
        let dir = PhysicalTempDir::new();
        let (mut store, _paths) = rw_three_members(dir.path());

        let err = store.write_at(u64::MAX - 1, &[0x01u8; 8]).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);

        let err = store.finish_extents(&[None, None, None]).unwrap_err();
        assert!(
            err.to_string().contains("failed"),
            "an overflowing write left the store finalisable: {err}"
        );
    }

    /// The store's boundaries and the table the guest is handed come
    /// from the same layout, which is the only thing that makes a write
    /// the host routed land where the guest resolved it.
    ///
    /// They used to be four independently supplied quantities -- the
    /// requests, a sector size, the member lengths and the device's
    /// capacity -- and this test's job was to pair them for one layout.
    /// It now has only one quantity to work from: the table carries the
    /// capacity and the sector size, and `OutputExtentTable::members` is
    /// the only thing that turns it into the store's members. So the
    /// test can no longer express a disagreement, and what it asserts is
    /// what remains to be shown -- that the one value really is the
    /// store's boundaries: every run the table names is one member's
    /// worth of one file, and every boundary it publishes is one the
    /// store refuses to write across.
    #[test]
    fn test_concatenated_rw_boundaries_match_the_published_table() {
        let dir = PhysicalTempDir::new();
        // A last span that is not a whole device sector, so its run is
        // rounded up and a store opened from the spans rather than the
        // runs would put the boundary in the wrong place.
        let requests = [
            OutputExtentRequest {
                virtual_span: 2048,
                kind: crate::chain::VmdkExtentKind::Flat,
                metadata_length: 0,
            },
            OutputExtentRequest {
                virtual_span: 2048,
                kind: crate::chain::VmdkExtentKind::Flat,
                metadata_length: 0,
            },
            OutputExtentRequest {
                virtual_span: 1024,
                kind: crate::chain::VmdkExtentKind::Flat,
                metadata_length: 0,
            },
        ];
        let table = layout_output_extents(&requests, 2048).expect("three extents lay out");
        let extents = table.extents();

        let paths: Vec<PathBuf> = (0..extents.len())
            .map(|i| dir.path().join(format!("extent{i}")))
            .collect();
        let members = table.members(&paths).expect("one file per extent");
        let mut store =
            BackingStore::open_concatenated_rw(&members, &mut CreatedOutputFiles::default())
                .expect("the laid-out runs open as a store");

        assert_eq!(
            store.size(),
            table.device_capacity(),
            "the store and the device the table was laid out in are different sizes"
        );

        // Each run, written whole at the offset the table publishes,
        // fills exactly its own file.
        for (index, extent) in extents.iter().enumerate() {
            let byte = 0xA0 | index as u8;
            store
                .write_at(
                    extent.device_offset,
                    &vec![byte; extent.reserved_length as usize],
                )
                .expect("a run's own bytes");
        }
        for (index, path) in paths.iter().enumerate() {
            let contents = std::fs::read(path).unwrap();
            assert_eq!(contents.len(), extents[index].reserved_length as usize);
            assert!(
                contents.iter().all(|&b| b == (0xA0 | index as u8)),
                "the write for extent {index} did not land in its own file"
            );
        }

        // And every boundary the table publishes is one the store will
        // not write across. A fresh store per boundary, because the
        // first refusal makes the store's failure stick and every
        // later write is then refused for that instead. Each has files
        // of its own: dropping a store does not free its locks while a
        // child another test forked still holds copies of them, until it
        // execs or exits.
        for extent in &extents[1..] {
            let dir = PhysicalTempDir::new();
            let paths: Vec<PathBuf> = (0..extents.len())
                .map(|i| dir.path().join(format!("extent{i}")))
                .collect();
            let members = table.members(&paths).expect("one file per extent");
            let mut fresh =
                BackingStore::open_concatenated_rw(&members, &mut CreatedOutputFiles::default())
                    .expect("the laid-out runs open as a store");
            let err = fresh
                .write_at(extent.device_offset - 1, &[0x5Au8; 2])
                .unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
            assert!(
                err.to_string().contains("divided"),
                "a write across the boundary at {} was not refused as spanning: {err}",
                extent.device_offset
            );
        }
    }

    #[test]
    fn test_concatenated_rw_rejects_empty() {
        let err = expect_refusal(
            BackingStore::open_concatenated_rw(&[], &mut CreatedOutputFiles::default()),
            "a writable store with no files must be refused",
        );
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
    }

    #[test]
    fn test_concatenated_rw_rejects_more_extents_than_the_table_holds() {
        let dir = PhysicalTempDir::new();
        let too_many: Vec<(PathBuf, u64)> = (0..shared::MAX_OUTPUT_EXTENTS + 1)
            .map(|i| (dir.path().join(format!("extent{i}")), 512))
            .collect();

        let err = expect_refusal(
            BackingStore::open_concatenated_rw(&too_many, &mut CreatedOutputFiles::default()),
            "more extents than the guest's table holds must be refused",
        );
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        let message = err.to_string();
        assert!(
            message.contains(&shared::MAX_OUTPUT_EXTENTS.to_string())
                && message.contains(&(shared::MAX_OUTPUT_EXTENTS + 1).to_string()),
            "the refusal names both counts: {message}"
        );
        assert!(
            !dir.path().join("extent0").exists(),
            "the count is refused before any member is created"
        );

        // Exactly the maximum opens, so the refusal is off by nothing.
        let at_the_limit = &too_many[..shared::MAX_OUTPUT_EXTENTS];
        let store =
            BackingStore::open_concatenated_rw(at_the_limit, &mut CreatedOutputFiles::default())
                .expect("the maximum extent count opens");
        assert_eq!(store.size(), 512 * shared::MAX_OUTPUT_EXTENTS as u64);
    }

    #[test]
    fn test_concatenated_rw_records_each_member_before_opening_it() {
        let dir = PhysicalTempDir::new();
        let first = dir.path().join("first");
        let second = dir.path().join("second");
        std::fs::write(&second, b"already here").unwrap();
        let mut created = CreatedOutputFiles::default();

        BackingStore::open_concatenated_rw(
            &[(first.clone(), 512), (second.clone(), 512)],
            &mut created,
        )
        .expect("two members open");

        assert_eq!(
            created.opened,
            vec![(first, true), (second, false)],
            "a member this call made is recorded as created, and one that was there is not"
        );
    }

    #[test]
    fn test_concatenated_rw_failure_part_way_leaves_a_record_of_what_it_made() {
        let dir = PhysicalTempDir::new();
        let first = dir.path().join("first");
        let unopenable = dir.path().join("no-such-directory").join("second");
        let mut created = CreatedOutputFiles::default();

        expect_refusal(
            BackingStore::open_concatenated_rw(
                &[(first.clone(), 512), (unopenable, 512)],
                &mut created,
            ),
            "a member that cannot be opened fails the whole open",
        );

        assert!(
            first.exists(),
            "the first member was made before the failure"
        );
        assert_eq!(created.opened[0], (first.clone(), true));
        created.remove_created();
        assert!(
            !first.exists(),
            "the record is enough to remove what was made"
        );
    }

    #[test]
    fn test_concatenated_write_lands_in_one_member_only() {
        let dir = PhysicalTempDir::new();
        let (mut store, paths) = rw_three_members(dir.path());

        store.write_at(16, &[0xA1u8; 8]).unwrap();
        store.write_at(512 + 16, &[0xB2u8; 8]).unwrap();
        store.write_at(1024 + 16, &[0xC3u8; 8]).unwrap();

        for (path, byte) in paths.iter().zip([0xA1u8, 0xB2, 0xC3]) {
            let contents = std::fs::read(path).unwrap();
            assert_eq!(contents.len(), 512, "a write changed a member's length");
            assert_eq!(
                contents[16..24],
                [byte; 8],
                "the write did not land in {}",
                path.display()
            );
            let mut untouched = contents[..16].iter().chain(&contents[24..]);
            assert!(
                untouched.all(|&b| b == 0),
                "a write reached beyond its own range in {}",
                path.display()
            );
        }
    }

    #[test]
    fn test_concatenated_write_on_either_side_of_a_boundary() {
        let dir = PhysicalTempDir::new();
        let (mut store, paths) = rw_three_members(dir.path());

        // The last byte of a member and the first byte of the next are
        // adjacent in the store and in different files, which is where
        // an off-by-one in the member search shows.
        store.write_at(511, &[0xEE]).unwrap();
        store.write_at(512, &[0xDD]).unwrap();

        let first = std::fs::read(&paths[0]).unwrap();
        assert_eq!(first[511], 0xEE, "the last byte of a member");
        assert!(first[..511].iter().all(|&b| b == 0));
        let second = std::fs::read(&paths[1]).unwrap();
        assert_eq!(second[0], 0xDD, "the first byte of the next member");
        assert!(second[1..].iter().all(|&b| b == 0));

        // A write filling a member exactly ends on the boundary and is
        // not treated as leaving the run.
        store.write_at(1024, &[0x7Fu8; 512]).unwrap();
        assert!(std::fs::read(&paths[2]).unwrap().iter().all(|&b| b == 0x7F));
    }

    #[test]
    fn test_concatenated_write_straddling_a_boundary_is_refused() {
        let dir = PhysicalTempDir::new();
        let (mut store, paths) = rw_three_members(dir.path());

        // Fill the two members the straddling write would touch, so that
        // "unmodified" afterwards means these bytes rather than the
        // zeros a freshly extended file holds anyway.
        store.write_at(0, &[0xAAu8; 512]).unwrap();
        store.write_at(512, &[0xBBu8; 512]).unwrap();

        let err = store.write_at(508, &[0x5Au8; 8]).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        let message = err.to_string();
        assert!(
            message.contains("508") && message.contains("512"),
            "the refusal names the offset and the run it would leave: {message}"
        );
        assert!(
            message.contains("divided"),
            "the refusal says the write was not split: {message}"
        );

        assert_eq!(
            std::fs::read(&paths[0]).unwrap(),
            [0xAAu8; 512],
            "a refused write put its leading bytes in the first member"
        );
        assert_eq!(
            std::fs::read(&paths[1]).unwrap(),
            [0xBBu8; 512],
            "a refused write put its trailing bytes in the second member"
        );
    }

    #[test]
    fn test_concatenated_write_past_the_end_is_refused() {
        let dir = PhysicalTempDir::new();
        let (mut store, paths) = rw_three_members(dir.path());

        let err = store.write_at(1536, &[0x11u8; 4]).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        assert!(
            err.to_string().contains("past the end"),
            "unexpected message: {err}"
        );

        // A write that starts inside the last member and runs past it is
        // refused too, and nothing of it lands: a clamp here would be a
        // short write reported as a success.
        let err = store.write_at(1532, &[0x22u8; 8]).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        assert!(
            std::fs::read(&paths[2]).unwrap().iter().all(|&b| b == 0),
            "a write running past the last extent was clamped rather than refused"
        );
    }

    #[test]
    fn test_concatenated_write_of_nothing_is_accepted() {
        let dir = PhysicalTempDir::new();
        let (mut store, paths) = rw_three_members(dir.path());

        store.write_at(0, &[]).unwrap();
        store.write_at(512, &[]).unwrap();
        // Past the end as well, because there is no member a zero-length
        // write belongs to and the read side answers an empty buffer the
        // same way.
        store.write_at(1536, &[]).unwrap();

        for path in &paths {
            let contents = std::fs::read(path).unwrap();
            assert_eq!(contents.len(), 512);
            assert!(contents.iter().all(|&b| b == 0));
        }
    }

    #[test]
    fn test_concatenated_write_reads_back_through_read_at() {
        let dir = PhysicalTempDir::new();
        let (mut store, _paths) = rw_three_members(dir.path());

        // A byte that is a function of its offset and never zero, so a
        // misplaced write cannot read back correctly by accident and a
        // member whose file stopped short of its declared length would
        // read as zeros here. That is what pre-extending the members
        // buys: there is no zero-filled tail for a just-written byte to
        // disappear into.
        let expected: Vec<u8> = (0..1536u64).map(|i| (i % 251 + 1) as u8).collect();
        for start in (0..1536usize).step_by(128) {
            store
                .write_at(start as u64, &expected[start..start + 128])
                .unwrap();
        }

        let mut whole = vec![0u8; 1536];
        store.read_at(0, &mut whole).unwrap();
        assert_eq!(whole, expected, "every byte written reads back");

        // And the first and last byte of each member on their own, which
        // a whole-store read would not distinguish from its neighbours.
        for offset in [0u64, 511, 512, 1023, 1024, 1535] {
            let mut one = [0u8; 1];
            store.read_at(offset, &mut one).unwrap();
            assert_eq!(one[0], expected[offset as usize], "offset {offset}");
        }
    }

    #[test]
    fn test_concatenated_finish_extents_syncs_every_member() {
        let dir = PhysicalTempDir::new();
        let (mut store, paths) = rw_three_members(dir.path());

        store.write_at(0, &[0xC1u8; 512]).unwrap();
        store.write_at(1024, &[0xC3u8; 512]).unwrap();

        // The `fsync` itself is not observable from a test, here or in
        // the store's own `sync` tests. What makes "every member" true
        // is that this reuses that one loop over the members rather
        // than keeping a second one, so the assertion is that the loop
        // reaches all three without error and that the token counts
        // them.
        assert!(store.sync().is_ok(), "the store's own sync loop");
        let finalised = store
            .finish_extents(&[None, None, None])
            .expect("three members with nothing to trim");
        assert_eq!(finalised.extent_count(), 3);

        for (index, path) in paths.iter().enumerate() {
            assert_eq!(
                std::fs::metadata(path).unwrap().len(),
                512,
                "member {index} kept its reserved length"
            );
        }
    }

    #[test]
    fn test_concatenated_finish_extents_trims_to_the_true_lengths() {
        let dir = PhysicalTempDir::new();
        let (mut store, paths) = rw_three_members(dir.path());

        // Fill every member, so a trim is a loss of bytes that were
        // there rather than of a freshly extended file's zeros.
        store.write_at(0, &[0xD1u8; 512]).unwrap();
        store.write_at(512, &[0xD2u8; 512]).unwrap();
        store.write_at(1024, &[0xD3u8; 512]).unwrap();

        let finalised = store
            .finish_extents(&[Some(64), None, Some(0)])
            .expect("two members trimmed and one left alone");
        assert_eq!(finalised.extent_count(), 3);

        assert_eq!(std::fs::metadata(&paths[0]).unwrap().len(), 64);
        assert_eq!(std::fs::metadata(&paths[1]).unwrap().len(), 512);
        assert_eq!(std::fs::metadata(&paths[2]).unwrap().len(), 0);

        // A trimmed member keeps its declared span, so the members
        // after it stay where the extent table put them and the bytes
        // past the trim read as zeros rather than as the next file's.
        let mut whole = vec![0u8; 1536];
        store.read_at(0, &mut whole).unwrap();
        assert!(whole[..64].iter().all(|&b| b == 0xD1));
        assert!(
            whole[64..512].iter().all(|&b| b == 0),
            "the trimmed tail read as something other than zeros"
        );
        assert!(whole[512..1024].iter().all(|&b| b == 0xD2));
        assert!(whole[1024..].iter().all(|&b| b == 0));
    }

    #[test]
    fn test_concatenated_finish_extents_refuses_a_length_past_the_run() {
        let dir = PhysicalTempDir::new();
        let (mut store, paths) = rw_three_members(dir.path());

        let err = store
            .finish_extents(&[Some(64), Some(513), None])
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        let message = err.to_string();
        assert!(
            message.contains("513") && message.contains("512"),
            "the refusal names the length and the run: {message}"
        );

        // Every length is checked before any member is trimmed: a
        // refusal that had already shortened the first extent would not
        // be a refusal.
        assert_eq!(
            std::fs::metadata(&paths[0]).unwrap().len(),
            512,
            "a refused finalise trimmed a member anyway"
        );
    }

    #[test]
    fn test_concatenated_finish_extents_refuses_the_wrong_number_of_lengths() {
        let dir = PhysicalTempDir::new();
        let (mut store, _paths) = rw_three_members(dir.path());

        let err = store.finish_extents(&[None, None]).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        let message = err.to_string();
        assert!(
            message.contains('2') && message.contains('3'),
            "the refusal names both counts: {message}"
        );
    }

    #[test]
    fn test_concatenated_finish_extents_refuses_after_a_failed_write() {
        let dir = PhysicalTempDir::new();
        let (mut store, paths) = rw_three_members(dir.path());

        store.write_at(0, &[0xE1u8; 512]).unwrap();
        // A write the store refuses, which is instar disagreeing with
        // itself about where an extent ends.
        store.write_at(508, &[0x5Au8; 8]).unwrap_err();

        let err = store.finish_extents(&[None, None, None]).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        assert!(
            err.to_string().contains("failed"),
            "unexpected message: {err}"
        );

        // The failure is sticky, so a later write that would have been
        // accepted is refused too: the extents are no longer the ones a
        // descriptor would name, and nothing can make them so.
        let err = store.write_at(512, &[0xE2u8; 512]).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        assert!(
            std::fs::read(&paths[1]).unwrap().iter().all(|&b| b == 0),
            "a write after a failure landed anyway"
        );
    }

    #[test]
    fn test_concatenated_write_after_finish_extents_is_refused() {
        let dir = PhysicalTempDir::new();
        let (mut store, paths) = rw_three_members(dir.path());

        let finalised = store
            .finish_extents(&[None, None, None])
            .expect("nothing has gone wrong");
        assert_eq!(finalised.extent_count(), 3);

        let err = store.write_at(0, &[0xF1u8; 512]).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        assert!(
            err.to_string().contains("finalised"),
            "unexpected message: {err}"
        );
        assert!(
            std::fs::read(&paths[0]).unwrap().iter().all(|&b| b == 0),
            "a write after the extents were finalised landed anyway"
        );

        // And a second finalise is refused, so extents a descriptor has
        // been built to name cannot be shortened under it.
        let err = store.finish_extents(&[Some(0), None, None]).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        assert!(
            err.to_string().contains("already"),
            "unexpected message: {err}"
        );
        assert_eq!(std::fs::metadata(&paths[0]).unwrap().len(), 512);
    }

    #[test]
    fn test_finish_extents_refuses_a_store_with_no_extents() {
        let dir = PhysicalTempDir::new();

        // A read-only concatenation has nothing to finalise, and keeps
        // the message its refused writes carry.
        let first = extent_file(dir.path(), "first", 0xAA, 512);
        let second = extent_file(dir.path(), "second", 0xBB, 512);
        let mut read_only =
            BackingStore::open_concatenated(&[(first, 512), (second, 512)], true).unwrap();
        let err = read_only.finish_extents(&[None, None]).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        assert!(err.to_string().contains("read-only"), "{err}");

        // Nor has a single-file store: there is no extent table behind
        // it and no descriptor waiting on one.
        let single = extent_file(dir.path(), "single", 0xCC, 512);
        let mut store = BackingStore::open(&single, false, Some(512), false).unwrap();
        let err = store.finish_extents(&[None]).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        assert!(err.to_string().contains("several files"), "{err}");
    }

    #[test]
    fn test_concatenated_rw_cleanup_keeps_a_member_it_found() {
        let dir = PhysicalTempDir::new();
        let first = dir.path().join("first");
        let second = dir.path().join("second");
        std::fs::write(&second, b"bytes this run did not write").unwrap();
        let third = dir.path().join("no-such-directory").join("third");
        let mut created = CreatedOutputFiles::default();

        expect_refusal(
            BackingStore::open_concatenated_rw(
                &[(first.clone(), 512), (second.clone(), 512), (third, 512)],
                &mut created,
            ),
            "a member that cannot be opened fails the whole open",
        );
        created.remove_created();

        assert!(
            !first.exists(),
            "a member this run made survived the cleanup"
        );
        assert!(
            second.exists(),
            "the cleanup removed a member that was already there"
        );
    }

    /// The length of the remote fixtures. Deliberately not a multiple of any
    /// sector or block size in play, so that the last read of the file is a
    /// partial one and a read of the final sector runs past the end.
    const REMOTE_FIXTURE_LEN: u64 = 70_001;

    /// A fixture, a store reading it through a fetcher, and a store reading
    /// the same file directly, for a test that compares the two.
    ///
    /// The directory is returned because dropping it removes the fixture
    /// from under both stores.
    fn remote_and_local(dir: &PhysicalTempDir) -> (PathBuf, BackingStore, BackingStore) {
        let path = dir.path().join("image.raw");
        write_fixture(&path, REMOTE_FIXTURE_LEN);
        let remote = BackingStore::open_remote(spawn_test_fetcher(&path));
        let local = BackingStore::open(&path, true, None, false).expect("open the fixture locally");
        (path, remote, local)
    }

    #[test]
    fn test_remote_agrees_with_a_local_store_at_every_offset() {
        let dir = PhysicalTempDir::new();
        let (_path, mut remote, mut local) = remote_and_local(&dir);

        // Inside the file, on and off a sector boundary; a read larger than
        // one protocol block, so the client's splitting is exercised; a read
        // that spans the end of the file; and reads wholly past it, one
        // starting exactly at the end. The first byte of each buffer is a
        // non-zero pattern byte wherever the file has one, so a store
        // answering with zeros would not agree by accident.
        for (offset, len) in [
            (0u64, 512usize),
            (512, 4096),
            (1, 1023),
            (0, REMOTE_FIXTURE_LEN as usize),
            (REMOTE_FIXTURE_LEN - 512, 512),
            (REMOTE_FIXTURE_LEN - 7, 512),
            (REMOTE_FIXTURE_LEN, 512),
            (REMOTE_FIXTURE_LEN + 4096, 64),
        ] {
            let mut through_the_fetcher = vec![0xFFu8; len];
            remote
                .read_at(offset, &mut through_the_fetcher)
                .expect("the fetcher answers a read");
            let mut from_the_file = vec![0xEEu8; len];
            local
                .read_at(offset, &mut from_the_file)
                .expect("the local store answers the same read");
            assert_eq!(
                through_the_fetcher, from_the_file,
                "the {len} bytes at offset {offset} differ between a remote store and a \
                 local one over the same file"
            );
        }
    }

    #[test]
    fn test_remote_read_past_the_end_is_zeros_not_an_error() {
        // The agreement test above would also pass if both stores failed the
        // same way, so the zero-filling itself is asserted separately: a
        // guest reading the last sector of a source that is not a sector
        // multiple is reading past the end of it legally.
        let dir = PhysicalTempDir::new();
        let (_path, mut remote, _local) = remote_and_local(&dir);

        let mut buf = [0xFFu8; 16];
        remote.read_at(REMOTE_FIXTURE_LEN - 8, &mut buf).unwrap();
        for (i, byte) in buf[..8].iter().enumerate() {
            assert_eq!(*byte, pattern(REMOTE_FIXTURE_LEN - 8 + i as u64));
        }
        assert_eq!(buf[8..], [0u8; 8], "the overhang past the source is zeros");

        let mut buf = [0xFFu8; 16];
        remote.read_at(REMOTE_FIXTURE_LEN * 2, &mut buf).unwrap();
        assert_eq!(buf, [0u8; 16], "a read wholly past the source is zeros");
    }

    #[test]
    fn test_remote_size_is_the_advertised_capacity() {
        let dir = PhysicalTempDir::new();
        let (path, remote, _local) = remote_and_local(&dir);

        assert_eq!(
            remote.size(),
            std::fs::metadata(&path).unwrap().len(),
            "the size came from somewhere other than the fetcher's init reply"
        );
        assert!(!remote.is_sparse(), "a remote store does not grow");
    }

    #[test]
    fn test_remote_write_rejected() {
        let dir = PhysicalTempDir::new();
        let (_path, mut remote, _local) = remote_and_local(&dir);

        let err = remote.write_at(0, &[1, 2, 3, 4]).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        assert!(
            err.to_string().contains("read-only"),
            "a write to a remote store must say it is read-only: {err}"
        );
    }

    #[test]
    fn test_remote_sync_agrees_with_a_local_store() {
        let dir = PhysicalTempDir::new();
        let (_path, remote, local) = remote_and_local(&dir);

        // The guest's FLUSH has no read-only guard on its way here, so a
        // remote store that refused it would fail a request the same
        // device backed by a local file satisfies.
        assert!(
            local.sync().is_ok(),
            "a read-only local store answers a flush, so the remote one must too"
        );
        assert!(remote.sync().is_ok(), "a remote store must answer a flush");
    }

    /// What a seek to the end measures, and what it refuses to call a
    /// measurement.
    ///
    /// This is the primitive `convert -n` refuses a too-small device on,
    /// and a too-small device is the one row of docs/convert.md's `-n`
    /// table the integration suite cannot build: a loop device needs
    /// privileges it does not have. A regular file stands in for the
    /// positive case, since `lseek` to the end of one answers its length
    /// the same way it answers a device's capacity.
    #[test]
    fn seek_end_capacity_measures_a_length_and_refuses_to_invent_one() {
        let mut tmp = NamedTempFile::new().unwrap();
        tmp.write_all(&[0u8; 4096]).unwrap();
        tmp.flush().unwrap();
        let mut backing = BackingStore::open_rw_existing(tmp.path(), Some(8192)).unwrap();
        assert_eq!(
            backing.seek_end_capacity(),
            Some(4096),
            "the measurement is the file's own length, not the capacity it was opened with"
        );
        // Asked twice, because the measurement moves the file position
        // and a second answer taken from where the first one left off
        // would be 0.
        assert_eq!(
            backing.seek_end_capacity(),
            Some(4096),
            "the measurement is not consumed by making it"
        );
        // And the store still works afterwards: every read and write
        // seeks to an absolute offset first, so the position the seek
        // left behind is nobody's.
        backing.write_at(0, &[7, 7, 7, 7]).unwrap();
        let mut buf = [0u8; 4];
        backing.read_at(0, &mut buf).unwrap();
        assert_eq!(
            buf,
            [7, 7, 7, 7],
            "measuring the target broke writing to it"
        );

        let empty = NamedTempFile::new().unwrap();
        let mut backing = BackingStore::open_rw_existing(empty.path(), Some(8192)).unwrap();
        assert_eq!(
            backing.seek_end_capacity(),
            None,
            "a zero answer is the absence of a length, not a length of zero"
        );
    }

    /// Only a device is measured here, and only one with a size.
    ///
    /// Both halves matter. A regular file must answer `None`, because it
    /// is measured by the stat taken before the open and a second guard
    /// on the same property lets the first be removed with nothing
    /// failing. `/dev/null` must answer `None` too, because it has no
    /// capacity to hold a conversion to, and calling its zero a capacity
    /// refuses every `-n` conversion into it as "0 bytes" -- the mistake
    /// measuring a device as a file made, reached by the other route.
    ///
    /// A device *with* a capacity is the case no test here can build:
    /// `/dev/null` is the only device a suite with no privileges can
    /// write to, and it has none. `seek_end_capacity`'s own test covers
    /// the measurement; what is left unmeasured is that `lseek` to the
    /// end of a block device reports its capacity, which is a kernel
    /// property rather than one of instar's. See the "Partly measured"
    /// note under `--no-create` in docs/convert.md.
    #[test]
    fn device_capacity_answers_only_for_a_device_with_a_size() {
        let mut tmp = NamedTempFile::new().unwrap();
        tmp.write_all(&[0u8; 4096]).unwrap();
        tmp.flush().unwrap();
        let mut backing = BackingStore::open_rw_existing(tmp.path(), Some(8192)).unwrap();
        assert_eq!(
            backing.device_capacity(),
            None,
            "a regular file is measured before it is opened, not here"
        );

        let mut backing =
            BackingStore::open_rw_existing(Path::new("/dev/null"), Some(8192)).unwrap();
        assert_eq!(
            backing.device_capacity(),
            None,
            "/dev/null has no capacity to hold a conversion to"
        );
    }

    #[test]
    fn test_read_with_overflow_offset() {
        let mut tmp = NamedTempFile::new().unwrap();
        tmp.write_all(&[0u8; 4096]).unwrap();
        tmp.flush().unwrap();

        let mut backing = BackingStore::open(tmp.path(), true, None, false).unwrap();

        // offset near u64::MAX + any length would overflow
        let result = backing.read_at(u64::MAX, &mut [0u8; 1]);
        assert!(result.is_err());
    }
}

#[cfg(test)]
mod input_length_tests {
    //! Tests for `input_byte_length`, which states an input's length
    //! for `info`, `map` and `measure`.
    //!
    //! The regular-file cases are the ones that can be asserted here.
    //! A character device is covered too -- it must measure zero
    //! rather than fail -- but zero is also what its stat says, so
    //! these cannot tell the seek from the stat for one. Only a block
    //! device can, and none is reachable from the test environment;
    //! `tools/verify-block-device-parity.sh` covers one by hand.
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn a_regular_file_measures_its_own_length() {
        let tmp = TempDir::new().unwrap();
        let path = tmp.path().join("some.raw");
        std::fs::write(&path, vec![0u8; 1536]).unwrap();
        assert_eq!(input_byte_length(&path).unwrap(), 1536);
    }

    #[test]
    fn an_empty_regular_file_measures_zero() {
        let tmp = TempDir::new().unwrap();
        let path = tmp.path().join("empty.raw");
        std::fs::write(&path, b"").unwrap();
        assert_eq!(input_byte_length(&path).unwrap(), 0);
    }

    #[test]
    fn a_character_device_measures_zero_rather_than_failing() {
        let path = Path::new("/dev/null");
        if !path.exists() {
            return;
        }
        assert_eq!(input_byte_length(path).unwrap(), 0);
    }

    #[test]
    fn a_missing_path_is_an_error_rather_than_a_zero() {
        let tmp = TempDir::new().unwrap();
        let path = tmp.path().join("nothing-here.raw");
        assert!(input_byte_length(&path).is_err());
    }
}
