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
use std::os::fd::{OwnedFd, RawFd};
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
}

impl fmt::Display for Identity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Descriptor => "an open descriptor",
            Self::EntityTag => "the source's entity tag",
            Self::LastModified => "the source's modification date",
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
