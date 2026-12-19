//! The bytes being served, whatever they are served from.
//!
//! A source is the one thing that differs between a fetcher handed an open
//! file and a fetcher handed a connected socket. Everything a serving loop
//! needs from either is here: how many bytes there are, what makes them the
//! same bytes from one read to the next, how to read some of them, and what
//! to tell the privileged side when a read cannot be satisfied.
//!
//! # Why a failure is a status and not an error value
//!
//! The privileged side renders the sentence a user reads, and renders it from
//! a number. So a source does not hand back an error for somebody else to
//! describe: it decides which of the protocol's statuses the failure is, and
//! that number is the only part that crosses the socket. What it knows beyond
//! the number stays on this side, as a [`Class`] with a fixed sentence and a
//! [`Detail`] that is deliberately unable to hold text from a peer.

use std::fmt;
use std::fs::File;
use std::io;
use std::os::fd::{AsRawFd, BorrowedFd, OwnedFd, RawFd};
use std::os::unix::fs::FileExt;

use fetch_protocol::Status;

use crate::report::Class;

/// The bytes being served.
///
/// A trait rather than an enum of the two backends so that the status
/// decisions in the serving loop can be exercised against a source that is
/// short, or that fails on demand, without a filesystem or a server to
/// arrange it.
pub trait Source {
    /// How many bytes the source holds, as measured when it was opened.
    ///
    /// Measured once and never again: the privileged side reads it at the
    /// init exchange and sizes a device from it, so a source that later
    /// disagrees with this number is a source that changed, not a number to
    /// refresh.
    fn capacity(&self) -> u64;

    /// What makes two reads of this source reads of the same bytes.
    fn identity(&self) -> Identity;

    /// Read into `buf` starting at `offset`, returning the bytes read, which
    /// may be fewer than asked for and is zero at the end of the source.
    ///
    /// `&mut self` because a source reached over a connection has one, and
    /// reading moves it.
    fn read_at(&mut self, buf: &mut [u8], offset: u64) -> Result<usize, Failure>;

    /// The request now being answered has been answered.
    ///
    /// One request can take several calls to [`Source::read_at`]: a read
    /// crossing a cached block's boundary comes back short and the serving
    /// loop asks again, and so does a window the cache could not get in one
    /// attempt. A source that bounds how long it may spend, or how many
    /// attempts it may make, bounds the request rather than the call -- so it
    /// needs to be told where one request ends, which no number of bytes can
    /// tell it. The serving loop says so here, once, and only for a request
    /// it answered: a request that failed is the one whose budget must still
    /// be standing, because what the privileged side does with a failure is
    /// its own business.
    ///
    /// Nothing is required of a source with nothing to bound, which is why
    /// this does nothing by default: a file is read in one call and a read of
    /// it cannot time out.
    fn answered(&mut self) {}

    /// Write the whole source to `file`, in pieces of at most `block` bytes,
    /// and say how many bytes reached it.
    ///
    /// For the one source that cannot be read a window at a time: a server
    /// that serves no ranges can still be read once, from the first byte to
    /// the last, and the copy is then what everything downstream reads. The
    /// descriptor is the privileged side's -- it created the file, named it
    /// and bounded its size -- so this writes forward from wherever it starts
    /// and appends only. (A shared mapping could still rewrite bytes already
    /// written, which gains the process nothing.) There is no seek, no truncate and no way
    /// to learn what the file is called, because the process has no call that
    /// could do any of those.
    ///
    /// Every other source refuses, which is the default: a file is already
    /// local, and a source that serves ranges is read through
    /// [`Source::read_at`] without a copy. A refusal here is a statement
    /// about the privileged side's request rather than about the source.
    fn drain_to(&mut self, file: BorrowedFd<'_>, block: usize) -> Drained {
        let _ = (file, block);
        Drained::refused(Failure::new(Status::BadRequest, Class::NotDrainable))
    }
}

/// What a drain wrote, and whether the whole body got there.
///
/// The two are separate because a drain that failed part-way still wrote the
/// bytes it wrote. On success the privileged side compares that count with
/// its own measurement of the file; on a refusal the count is only for the
/// fetcher's own report, because the privileged side discards the file. A
/// refusal carrying a count is never a partial success.
#[derive(Debug)]
pub struct Drained {
    /// Bytes written to the descriptor, finished or not.
    pub written: u64,
    /// `Err` unless the whole body reached the file.
    pub outcome: Result<(), Failure>,
}

impl Drained {
    /// A drain that wrote `written` bytes and nothing was wrong with it.
    pub fn whole(written: u64) -> Self {
        Self {
            written,
            outcome: Ok(()),
        }
    }

    /// A drain that wrote nothing, because it was never going to.
    pub fn refused(failure: Failure) -> Self {
        Self {
            written: 0,
            outcome: Err(failure),
        }
    }

    /// A drain that wrote `written` bytes and then stopped short.
    pub fn broke_off(written: u64, failure: Failure) -> Self {
        Self {
            written,
            outcome: Err(failure),
        }
    }
}

/// What pins a source, so that the bytes read first and the bytes read last
/// are known to be from one image.
///
/// It names the kind of pin and never its value. The value of a validator is
/// text a server chose, and nothing a server chose is printed by this
/// process or sent to the privileged side.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Identity {
    /// An open descriptor. The kernel holds the file for as long as the
    /// descriptor is open, so there is nothing to compare between reads.
    Descriptor,
    /// An entity tag the source issued, which every later read is made
    /// conditional on.
    EntityTag,
    /// A modification date the source issued, used when it offered no entity
    /// tag that a conditional read can carry.
    LastModified,
    /// The copy made of the whole body. A source read once has nothing to
    /// compare between reads because there is no second read of it: what the
    /// guest goes on to read is the file the body was poured into, and the
    /// kernel holds that for as long as its descriptor is open.
    WholeBody,
}

impl fmt::Display for Identity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Descriptor => "an open descriptor",
            Self::EntityTag => "the source's entity tag",
            Self::LastModified => "the source's modification date",
            Self::WholeBody => "the copy taken of its whole body",
        })
    }
}

/// What this process knows about a failure beyond its class, for its own
/// stderr.
///
/// The variants are the whole of what a diagnostic may interpolate, and that
/// is the point of the type: there is no variant that holds a string, so a
/// reason phrase, a header value or a response body has nowhere to ride.
#[derive(Debug)]
pub enum Detail {
    /// Nothing beyond the class.
    None,
    /// An error from this machine's own kernel, in the kernel's words. Only a
    /// read of a local file produces one.
    Os(io::Error),
    /// The kind of I/O failure, as this process's own standard library
    /// classified it.
    Kind(io::ErrorKind),
    /// The three-digit status a server answered with.
    HttpStatus(u16),
}

impl fmt::Display for Detail {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::None => Ok(()),
            Self::Os(err) => write!(f, ": {err}"),
            Self::Kind(kind) => write!(f, " ({kind:?})"),
            Self::HttpStatus(status) => write!(f, " (HTTP status {status})"),
        }
    }
}

/// A read, or an open, that could not be satisfied.
#[derive(Debug)]
pub struct Failure {
    /// The number the privileged side is told, and the only part of this
    /// value that leaves the process.
    pub status: Status,
    /// Which of this process's own sentences describes it.
    pub class: Class,
    /// What else is known, for the same diagnostic.
    pub detail: Detail,
}

impl Failure {
    /// A failure with nothing to add to its class.
    pub fn new(status: Status, class: Class) -> Self {
        Self {
            status,
            class,
            detail: Detail::None,
        }
    }

    /// A failure whose diagnostic carries `detail`.
    pub fn with(status: Status, class: Class, detail: Detail) -> Self {
        Self {
            status,
            class,
            detail,
        }
    }
}

/// Append `bytes` to `file`, adding each piece that reaches it to `landed`.
///
/// `write` and nothing else. The descriptor arrived over the socket, so the
/// process does not know what it refers to, cannot seek it, cannot reopen it
/// and cannot shorten it -- it has no call for any of that -- and the offset a
/// write lands at is wherever the privileged side left the file. A short write
/// is written again from where it stopped, which is what a signal during a
/// large write produces.
///
/// Two failures are deliberately not handled. A write past the size limit the
/// privileged side set on this process fails with `EFBIG` and raises
/// `SIGXFSZ`, which by default ends the process: that limit working is not
/// something to catch, recover from or report as a smaller success. `landed`
/// is advanced as each write succeeds, so after an error it still holds what
/// reached the file; the caller compares it with the length the source
/// declared rather than assuming the two agree.
fn append(file: BorrowedFd<'_>, bytes: &[u8], landed: &mut u64) -> io::Result<()> {
    let mut written = 0;
    while written < bytes.len() {
        // SAFETY: the pointer and length describe the unwritten tail of
        // `bytes`, which outlives the call, and the descriptor is borrowed for
        // the duration of it. The return value is checked before it is used
        // as a length.
        let ret = unsafe {
            libc::write(
                file.as_raw_fd(),
                bytes[written..].as_ptr().cast(),
                bytes.len() - written,
            )
        };
        if ret < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
        let piece = usize::try_from(ret).unwrap_or(0);
        if piece == 0 {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "the file accepted none of a piece of the body",
            ));
        }
        written += piece;
        *landed += piece as u64;
    }
    Ok(())
}

/// Pour `body` into `file` in pieces of at most `block` bytes, until it ends.
///
/// The reader is the source's and the descriptor is the privileged side's, so
/// this is the seam between the two and the only place in the process that
/// writes anything but a diagnostic. It counts what reached the file and stops
/// at the first failure of either half.
///
/// A failure of the file is this module's to describe, because writing is what
/// it does. A failure of the reader is not -- what a stalled body or a lost
/// connection means belongs to whatever the body came from -- so `on_read`
/// is how the caller says. Whether a body that ended is a *complete* body is
/// the caller's as well, for the same reason: nothing here knows how long it
/// was supposed to be.
pub fn pour(
    body: &mut dyn io::Read,
    file: BorrowedFd<'_>,
    block: usize,
    on_read: &dyn Fn(io::Error) -> Failure,
) -> Drained {
    let mut buffer = vec![0u8; block.max(1)];
    let mut written: u64 = 0;
    loop {
        let read = match body.read(&mut buffer) {
            Ok(0) => return Drained::whole(written),
            Ok(read) => read,
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => return Drained::broke_off(written, on_read(err)),
        };
        match append(file, &buffer[..read], &mut written) {
            Ok(()) => {}
            Err(err) => {
                return Drained::broke_off(
                    written,
                    Failure::with(Status::IoError, Class::DrainWrite, Detail::Os(err)),
                )
            }
        }
    }
}

/// An open, regular file and the size it had when it was adopted.
///
/// The size is read here, once, before this process confines itself, because
/// reading it is a call the confined process is not left able to make.
#[derive(Debug)]
pub struct FileSource {
    file: File,
    capacity: u64,
}

impl FileSource {
    /// Take the file behind an adopted descriptor, refusing anything that is
    /// not a regular file.
    ///
    /// A pipe or a terminal has no size to advertise and cannot answer a
    /// positional read at all, so serving one would mean failing every
    /// request instead of the init. `number` is the descriptor's number as
    /// the parent named it, for the refusal.
    pub fn adopt(fd: OwnedFd, number: RawFd) -> io::Result<Self> {
        let file = File::from(fd);
        let metadata = file.metadata()?;
        if !metadata.is_file() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "descriptor {number} is not a regular file, so it has no capacity to serve"
                ),
            ));
        }
        Ok(Self {
            capacity: metadata.len(),
            file,
        })
    }
}

impl Source for FileSource {
    fn capacity(&self) -> u64 {
        self.capacity
    }

    fn identity(&self) -> Identity {
        Identity::Descriptor
    }

    fn read_at(&mut self, buf: &mut [u8], offset: u64) -> Result<usize, Failure> {
        loop {
            match FileExt::read_at(&self.file, buf, offset) {
                Ok(read) => return Ok(read),
                Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                Err(err) => {
                    return Err(Failure::with(
                        Status::IoError,
                        Class::FileRead,
                        Detail::Os(err),
                    ))
                }
            }
        }
    }
}
