//! The one connection, and how the HTTP client is given it instead of making
//! it.
//!
//! This process holds no `socket` and no `connect`. The privileged side
//! resolves the name, applies its address policy, connects, and passes the
//! connected descriptor across; what is here is the seam that makes an HTTP
//! client use that descriptor and nothing else. Three pieces, each small:
//!
//! * a connector that opens nothing -- it takes the descriptor that is
//!   waiting, or fails;
//! * a transport over that descriptor that reads, writes, and puts each
//!   deadline on the socket;
//! * a resolver that resolves nothing, because there is no address here to
//!   find and no way to use one.
//!
//! # Why whether the connection is open is remembered and not asked
//!
//! The usual way to learn whether an idle connection is still usable is to
//! switch the socket to non-blocking and try to read a byte. That is an
//! `ioctl`, and this process's syscall policy has no `ioctl` to give. So the
//! transport remembers instead: it is open until a read returns end-of-stream
//! or any read or write fails. A connection the server closed while it sat
//! idle is therefore discovered by the next request failing, which the caller
//! treats exactly as it treats any other dropped connection: it asks the
//! privileged side for a replacement and tries again.

use std::io::{self, Read, Write};
use std::net::TcpStream;
use std::os::fd::OwnedFd;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use ureq::config::Config;
use ureq::http::Uri;
use ureq::unversioned::resolver::{ResolvedSocketAddrs, Resolver};
use ureq::unversioned::transport::{
    Buffers, ConnectionDetails, Connector, LazyBuffers, NextTimeout, Transport,
};

/// The connection this process has been handed, in whichever of its two
/// states it is in: waiting to be taken up by the HTTP client, or in use by
/// it.
///
/// Shared between the code that receives descriptors from the privileged side
/// and the connector the HTTP client calls, which is why it is behind an
/// `Arc` with interior mutability. There is one thread; the lock is never
/// contended and exists because the client's traits require `Sync`.
#[derive(Debug, Default)]
pub struct Link {
    /// A descriptor the privileged side passed that no request has used yet.
    waiting: Mutex<Option<OwnedFd>>,
    /// How many transports made from a descriptor are still alive, each
    /// either carrying a request or kept for the next one.
    ///
    /// A count rather than a flag because the flag's correctness rested on
    /// the HTTP client never holding two transports at once: a client that
    /// built a replacement before dropping the one it replaced would have had
    /// the older transport's `Drop` clear the flag while a live connection
    /// remained, and [`Link::has_connection`] would then have asked the
    /// privileged side for a connection it already had -- spending one of the
    /// four it will answer. The client is pinned to one version precisely
    /// because its internals are load-bearing here, and this is one of the
    /// places not to depend on them.
    live: AtomicUsize,
}

impl Link {
    /// A link with no connection at all.
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    /// Accept a connected descriptor from the privileged side.
    ///
    /// A descriptor already waiting is replaced, and closed by being dropped:
    /// there is one connection at a time, and one that was never used has no
    /// state worth keeping over a newer one.
    pub fn hand_over(&self, fd: OwnedFd) {
        *self.waiting.lock().unwrap_or_else(PoisonError::into_inner) = Some(fd);
    }

    /// Whether a request made now would have a connection to go over.
    ///
    /// True for a connection that is believed open, which is not the same as
    /// one that is; see the module documentation.
    pub fn has_connection(&self) -> bool {
        self.live.load(Ordering::Relaxed) > 0
            || self
                .waiting
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .is_some()
    }

    /// Take the waiting descriptor, if there is one.
    fn take(&self) -> Option<OwnedFd> {
        self.waiting
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
    }
}

/// A connector that opens nothing.
///
/// It is first in its chain and implemented only for that position, so there
/// is no earlier connector whose transport it could be asked to pass along.
#[derive(Debug)]
pub struct Adopter(pub Arc<Link>);

impl Connector<()> for Adopter {
    type Out = Handed;

    fn connect(
        &self,
        details: &ConnectionDetails,
        _chained: Option<()>,
    ) -> Result<Option<Self::Out>, ureq::Error> {
        // No descriptor waiting is an ordinary outcome: the last connection
        // was closed and its replacement has not been asked for. It is
        // reported as the connection failure it amounts to.
        let Some(fd) = self.0.take() else {
            return Err(ureq::Error::Io(io::Error::from(
                io::ErrorKind::NotConnected,
            )));
        };
        self.0.live.fetch_add(1, Ordering::Relaxed);
        Ok(Some(Handed {
            stream: TcpStream::from(fd),
            buffers: LazyBuffers::new(
                details.config.input_buffer_size(),
                details.config.output_buffer_size(),
            ),
            open: true,
            link: Arc::clone(&self.0),
        }))
    }
}

/// A transport over the descriptor this process was handed.
#[derive(Debug)]
pub struct Handed {
    stream: TcpStream,
    buffers: LazyBuffers,
    /// Whether the connection is believed usable. Remembered, not probed.
    open: bool,
    link: Arc<Link>,
}

impl Handed {
    /// Record that the connection is finished with, and turn the I/O error
    /// that says so into the HTTP client's own.
    ///
    /// A deadline that ran out is reported as the timeout it is, naming which
    /// of the client's deadlines it was; anything else is the connection
    /// failing.
    fn failed(&mut self, err: io::Error, reason: ureq::Timeout) -> ureq::Error {
        self.open = false;
        match err.kind() {
            io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut => ureq::Error::Timeout(reason),
            _ => ureq::Error::Io(err),
        }
    }
}

impl Transport for Handed {
    fn buffers(&mut self) -> &mut dyn Buffers {
        &mut self.buffers
    }

    fn transmit_output(&mut self, amount: usize, timeout: NextTimeout) -> Result<(), ureq::Error> {
        let timeout = timeout.for_write();
        if timeout.after.is_zero() {
            return Err(ureq::Error::Timeout(timeout.reason));
        }
        // The deadline goes on the socket, so that a server which stops
        // reading is a timeout here rather than a wait that only the
        // privileged side's own patience would end.
        let sent = self
            .stream
            .set_write_timeout(timeout.not_zero().map(|after| *after))
            .and_then(|()| (&self.stream).write_all(&self.buffers.output()[..amount]));
        sent.map_err(|err| self.failed(err, timeout.reason))
    }

    fn await_input(&mut self, timeout: NextTimeout) -> Result<bool, ureq::Error> {
        let timeout = timeout.for_read();
        if timeout.after.is_zero() {
            return Err(ureq::Error::Timeout(timeout.reason));
        }
        let received = self
            .stream
            .set_read_timeout(timeout.not_zero().map(|after| *after))
            .and_then(|()| {
                let input = self.buffers.input_append_buf();
                loop {
                    match (&self.stream).read(input) {
                        Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                        other => break other,
                    }
                }
            });
        match received {
            Ok(amount) => {
                self.buffers.input_appended(amount);
                if amount == 0 {
                    // End of stream: the server closed its side.
                    self.open = false;
                }
                Ok(amount > 0)
            }
            Err(err) => Err(self.failed(err, timeout.reason)),
        }
    }

    fn is_open(&mut self) -> bool {
        self.open
    }
}

impl Drop for Handed {
    fn drop(&mut self) {
        // Saturating, so that a count already at zero -- which would mean a
        // transport was dropped twice, and cannot happen while `connect` is
        // the only thing that builds one -- cannot wrap round to a link that
        // claims a connection forever.
        self.link
            .live
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |live| {
                Some(live.saturating_sub(1))
            })
            .ok();
    }
}

/// A resolver that resolves nothing.
///
/// The HTTP client asks for addresses before it asks for a connection. There
/// are none to give: this process was never told an address, and the
/// connector above would not use one. An empty answer is the truthful one.
#[derive(Debug)]
pub struct NoResolver;

impl Resolver for NoResolver {
    fn resolve(
        &self,
        _uri: &Uri,
        _config: &Config,
        _timeout: NextTimeout,
    ) -> Result<ResolvedSocketAddrs, ureq::Error> {
        Ok(self.empty())
    }
}
