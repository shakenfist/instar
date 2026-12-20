//! The privileged side's end of the fetch channel: a client that turns
//! offset-addressed reads into request and reply datagrams.
//!
//! [`FetchClient::read_at`] has the same signature and the same contract as
//! the VMM's local backing store -- fill the whole buffer or return an error
//! -- so that the two can be used interchangeably by whatever sits above
//! them. That contract includes what happens past the end of the source:
//! the block device's capacity is the source's length rounded up to a whole
//! sector, so the guest's last read legitimately reaches past it, and both
//! stores answer the overhang with zeros rather than an error.
//!
//! The capacity is what the fetcher advertised at init and is not re-read,
//! so a source that grows afterwards reads back as zeros past the advertised
//! size and one that shrinks fails with `UnexpectedEof`. That is also what
//! the local store does with a file that changes under it, which is what
//! keeps the two interchangeable.
//!
//! # Time
//!
//! The bound on a read is a deadline for the whole call, not for each
//! datagram. A read larger than the negotiated block is several round
//! trips, and a peer that answered each one just inside a per-datagram
//! timeout could hold the privileged process for as long as it liked while
//! never tripping it.
//!
//! The deadline covers both directions. A peer that stops answering blocks
//! the reply, and a peer that stops reading blocks the request in the
//! kernel once its receive buffer is full; both are the same hang from this
//! side, so both are bounded.
//!
//! # Trust
//!
//! The peer is assumed hostile, so nothing it sends is believed until it has
//! been checked against what this side asked for:
//!
//! * Only bytes from a reply whose status is [`Status::Ok`] are ever copied
//!   or counted. A reply may carry an error status and a non-zero length;
//!   those bytes are not data.
//! * A reply is matched to its request by id. A reply for an id that was not
//!   asked for is an error, not something to skip: with one request in flight
//!   there is never a legitimate reason to see one.
//! * A reply's payload must be exactly the length requested. A short answer
//!   to a read that was inside the advertised capacity means the source
//!   changed or the peer is wrong, and partially filling the caller's buffer
//!   would hide that.
//! * Every error message is written here, from a status value or a number.
//!   The peer sends no text and its bytes are never interpolated into one.
//! * One message from the peer is not a reply: a request for a replacement
//!   connection, which a fetcher reading over a network sends when its
//!   connection fails. It is answered only by a client that was given a
//!   [`Reconnector`] to answer it with, and is a protocol error to any other.
//!   Answering one never extends the deadline of the read it arrived during,
//!   and how many are answered is the reconnector's bound, not the peer's.
//!
//! # Status to error kind
//!
//! | Status             | `io::ErrorKind`     | Meaning to this side                         |
//! |--------------------|---------------------|----------------------------------------------|
//! | `BadRequest`       | `InvalidInput`      | the peer rejected a request this side built  |
//! | `Unsupported`      | `Unsupported`       | the peer does not implement what was asked   |
//! | `OutOfRange`       | `InvalidInput`      | the range lies outside the capacity          |
//! | `ShortRead`        | `UnexpectedEof`     | the source ended inside the advertised range |
//! | `IoError`          | `Other`             | reading the source failed                    |
//! | `NotFound`         | `NotFound`          | there is nothing at the target               |
//! | `Forbidden`        | `PermissionDenied`  | the source refused access                    |
//! | `RangeUnsupported` | `Unsupported`       | the source cannot serve a byte range         |
//! | `SourceChanged`    | `Other`             | the source changed while it was being read   |
//! | `Network`          | `ConnectionAborted` | reaching the source failed, and retrying did not help |
//! | `Timeout`          | `TimedOut`          | the source did not answer in time            |
//! | `NotPinnable`      | `Unsupported`       | the source offers nothing to detect a change by |
//! | `Redirected`       | `Unsupported`       | the source answered with a redirect, which is never followed |
//! | `Overloaded`       | `Other`             | the source asked to be asked again later       |
//! | `NoContentLength`  | `Unsupported`       | the source never said how large the object is |
//!
//! A reply that cannot be decoded, names an unknown status or id, or carries
//! the wrong amount of payload is `InvalidData`.
//!
//! The ten remote statuses render the same way as the five local ones, and
//! that is the property worth stating: each sentence is a literal from this
//! file, chosen by a number. A remote source answers with a status line, a
//! reason phrase, headers and a body, and none of them appears in any
//! sentence below -- not quoted, not summarised, not interpolated. What a
//! user reads about a `403` is this crate's sentence about access being
//! refused, written before any server was ever contacted.

use std::io;
use std::os::fd::BorrowedFd;
use std::time::{Duration, Instant};

use crate::reconnect::Reconnector;
use crate::socket::{SeqPacketSocket, MAX_PASSED_FDS};
use crate::wire::{
    expect_fd_count, DrainReply, DrainRequest, InitReply, InitRequest, ReadReply, ReadRequest,
    ReconnectRequest, Status, DRAIN_REPLY_LEN, INIT_REPLY_LEN, READ_REPLY_LEN,
};

/// How long a whole read may take before the client gives up on the peer.
///
/// Sixty seconds, and the number is derived rather than round. A fetcher
/// reading a remote source bounds one read of one block at forty-five
/// seconds, over all of that read's attempts, pauses and replacement
/// connections. It stops starting new work once that is spent, and the
/// longest thing it can still be waiting for at that moment is one
/// replacement connection, which the privileged side spends at most ten
/// seconds making. So the latest a well-behaved fetcher answers one block is
/// fifty-five seconds after it was asked, and the remaining five cover the
/// request reaching it and the reply coming back.
///
/// That arithmetic holds only because the fetcher's budget spans a whole
/// request rather than one call into its source. Answering one request can
/// take the fetcher several calls -- the block cache narrows a window it
/// could not get, and a request crossing a cached block's boundary comes back
/// short for its serving loop to finish -- and a budget per call would let
/// one block cost forty-five seconds as many times as it took calls, and
/// overrun this timeout with nothing wrong at either end. The relation is
/// what fixes this number: a timeout chosen to accommodate a hole bounds
/// nothing.
///
/// It bounds a whole call, which may be several blocks, and that is
/// deliberate even though several blocks could each take fifty-five seconds
/// legitimately. A peer that spends a whole block's budget is a peer that is
/// failing, and a read of sixteen blocks that is going to take a quarter of
/// an hour is one this side is right to give up on rather than wait out.
///
/// Public for the same reason [`crate::MAX_UNANSWERED_CONNECTIONS`] is: a
/// fetcher's own budget is chosen against this number, and a number chosen
/// against a comment is a number that drifts. The fetcher asserts the
/// relationship instead.
pub const DEFAULT_REPLY_TIMEOUT: Duration = Duration::from_secs(60);

/// The least time left on a read's deadline that is worth a round trip.
///
/// `SO_RCVTIMEO` is a `timeval`, so anything under a microsecond rounds to
/// zero, which the kernel reads as no timeout at all. Giving up a
/// millisecond early is cheaper than reasoning about that boundary.
const MIN_REPLY_WINDOW: Duration = Duration::from_millis(1);

/// The error kind and sentence for a status that is not [`Status::Ok`].
///
/// Returns `None` for `Ok`, which is not an error. The sentences are fixed
/// text from this crate; `what` names the operation, also from this crate.
fn status_error(status: Status, what: &str) -> Option<io::Error> {
    let (kind, sentence) = match status {
        Status::Ok => return None,
        Status::BadRequest => (
            io::ErrorKind::InvalidInput,
            "the fetcher rejected the request as malformed",
        ),
        Status::Unsupported => (
            io::ErrorKind::Unsupported,
            "the fetcher does not support the request",
        ),
        Status::OutOfRange => (
            io::ErrorKind::InvalidInput,
            "the requested range is outside the fetcher's capacity",
        ),
        Status::ShortRead => (
            io::ErrorKind::UnexpectedEof,
            "the fetcher's source ended before the requested range",
        ),
        Status::IoError => (
            io::ErrorKind::Other,
            "the fetcher failed to read its source",
        ),
        Status::NotFound => (
            io::ErrorKind::NotFound,
            "the source does not exist at the address it was asked for",
        ),
        Status::Forbidden => (
            io::ErrorKind::PermissionDenied,
            "the source refused access, and instar sends no credentials",
        ),
        // The sentence names the flag rather than describing the condition
        // twice, because a user who met this has one thing to do about it.
        // It names a directory as well, because the flag takes one and a user
        // who reaches for it without one is refused a second time.
        Status::RangeUnsupported => (
            io::ErrorKind::Unsupported,
            "the source cannot serve a byte range and offered its whole body instead; \
             pass --spool DIRECTORY to read it once into a copy in DIRECTORY and work from \
             that copy",
        ),
        Status::SourceChanged => (
            io::ErrorKind::Other,
            "the source changed while it was being read, so the bytes read so far and \
             the bytes still to come are not one image",
        ),
        Status::Network => (
            io::ErrorKind::ConnectionAborted,
            "the connection to the source failed and could not be re-established",
        ),
        Status::Timeout => (
            io::ErrorKind::TimedOut,
            "the source did not answer within the time the fetcher allows it",
        ),
        // Names what happened and the one thing to do about it. The address
        // the redirect pointed at is not in the sentence and is not in this
        // process: it reached the fetcher, which did not follow it and did
        // not pass it on.
        Status::Redirected => (
            io::ErrorKind::Unsupported,
            "the source answered with a redirect, and instar does not follow one -- the \
             address a redirect names was never resolved or screened -- so pass the URL the \
             redirect leads to instead",
        ),
        // Names the two headers, because the person reading this is the one
        // who can go and look at what their server sends.
        Status::NotPinnable => (
            io::ErrorKind::Unsupported,
            "the source offers nothing to pin it to -- no strong ETag and no Last-Modified -- \
             so a change to it part-way through a read could not be detected, and instar \
             will not read it",
        ),
        // Says who asked for what, because the thing to do about it is not
        // instar's to do: reading an image is tens of thousands of ranged
        // requests, so a source that is rate-limiting or overloaded is one to
        // read again later rather than one to wait out mid-read. The kind is
        // `Other` because nothing above this acts on it, and none of the
        // kinds that describe this side's own sockets would be true of a
        // reply the source sent promptly.
        Status::Overloaded => (
            io::ErrorKind::Other,
            "the source asked instar to slow down: it answered that it is rate-limiting \
             requests or is temporarily unavailable, rather than refusing the read, so this \
             is a source to read again when it is not",
        ),
        // Names the header, because the person reading this is the one who
        // can go and look at what their server sends. The kind is
        // `Unsupported` for the reason `RangeUnsupported`, `NotPinnable` and
        // `Redirected` are: the source answered, and it is instar that
        // declines to read what it answered with.
        Status::NoContentLength => (
            io::ErrorKind::Unsupported,
            "the source did not say how large the object is -- it sent no Content-Length -- \
             and instar will not read a body of unknown length, because a truncated one \
             could not be told from a complete one, so fetch the object yourself and give \
             instar the file, or serve it from somewhere that states its size",
        ),
    };
    Some(io::Error::new(kind, format!("fetch {what}: {sentence}")))
}

/// A connection to a fetcher, after a successful init exchange.
#[derive(Debug)]
pub struct FetchClient {
    socket: SeqPacketSocket,
    block_size: u32,
    capacity: u64,
    next_id: u64,
    /// How long one call to [`FetchClient::read_at`] may take in total.
    reply_timeout: Duration,
    /// Reused for every reply: a header plus at most one block.
    recv_buf: Vec<u8>,
    /// Why the first exchange that failed did, after which this client is
    /// done. `None` while it is still usable.
    ///
    /// The reason is kept and not just the fact, because a caller may swallow
    /// the failure that ends a client and the next caller is then the one who
    /// has to explain it. That is not hypothetical: the host side asks
    /// whether an input's first bytes are a VMDK descriptor, and a read that
    /// fails is not a descriptor, so the question is asked with the error
    /// discarded. Told only that the connection could not be reused, the next
    /// read would be correct and useless, the thing the user needed to know
    /// having already been thrown away. So every later read leads with the
    /// reason the connection died.
    ///
    /// A request that was sent but not answered -- a timeout, a socket
    /// error, a reply that did not decode -- leaves the stream with an
    /// answer still owed on it. The reply may yet arrive, and it would then
    /// be read as the answer to whatever was asked next. Request ids make
    /// that detectable rather than silent, because a stale reply carries an
    /// older id than the one in flight, but detecting it on every later read
    /// turns one failure into a run of misleading ones. There is also
    /// nothing useful to do with a half-finished conversation: the socket
    /// cannot be resynchronised without knowing how many answers are
    /// outstanding, which is exactly what has been lost. So the first
    /// failure ends the client, and the caller opens another one.
    failure: Option<String>,
    /// What answers the fetcher's requests for a replacement connection, and
    /// is told when a request has been answered. `None` for a source that
    /// has no connection to replace, to which such a request is an error.
    reconnector: Option<Box<dyn Reconnector>>,
}

impl FetchClient {
    /// Perform the init exchange over `socket` and return a ready client.
    ///
    /// Fails if the fetcher refuses, speaks a different version, or proposes
    /// a block size this side cannot carry.
    ///
    /// This is the client for a source with no connection to replace. A
    /// fetcher that asks it for one has sent something that is not a reply,
    /// and the exchange fails.
    pub fn new(socket: SeqPacketSocket) -> io::Result<Self> {
        Self::open(socket, None)
    }

    /// As [`FetchClient::new`], for a source the fetcher reaches over a
    /// connection the privileged side made.
    ///
    /// `reconnector` answers the fetcher when it asks for that connection to
    /// be replaced, during the init exchange -- which for such a source
    /// includes the fetcher's first request to it -- and during any read
    /// after it. It is told each time the fetcher answers with what was
    /// asked for, which is what lets it bound replacements by how many were
    /// made for nothing rather than by how many were made.
    pub fn with_reconnector(
        socket: SeqPacketSocket,
        reconnector: Box<dyn Reconnector>,
    ) -> io::Result<Self> {
        Self::open(socket, Some(reconnector))
    }

    fn open(
        socket: SeqPacketSocket,
        mut reconnector: Option<Box<dyn Reconnector>>,
    ) -> io::Result<Self> {
        socket.set_recv_timeout(DEFAULT_REPLY_TIMEOUT)?;
        // Both directions, because a peer that stops reading blocks a send
        // in the kernel just as a peer that stops answering blocks a recv.
        socket.set_send_timeout(DEFAULT_REPLY_TIMEOUT)?;
        // The socket arrives already sized by whoever created the pair, and
        // this measures what it was given rather than changing it: a caller
        // that deliberately chose a smaller buffer must not have it put
        // back.
        let max_datagram = socket.max_datagram()?;
        socket.send(&InitRequest::new(max_datagram).encode())?;

        let mut init = [0u8; INIT_REPLY_LEN];
        let deadline = Instant::now() + DEFAULT_REPLY_TIMEOUT;
        let len = recv_reply(
            &socket,
            &mut init,
            "init reply",
            deadline,
            reconnector.as_deref_mut(),
        )?;
        let reply = InitReply::decode(&init[..len])?;
        if let Some(err) = status_error(reply.status, "initialisation") {
            return Err(err);
        }
        let block_size = reply.accepted_block_size(max_datagram)?;
        // The size the child claims, bounded here because here is where it
        // becomes a size this process believes: it goes on to be a device's
        // capacity and the length of an output file, and the fetcher that
        // sent it is the untrusted half of the partition. The fetcher applies
        // the same bound to what a server told it, which is where the better
        // sentence comes from; this one holds whatever the child sends.
        let capacity = reply.accepted_capacity()?;
        // A remote source's init reply is `Ok` only once the source has
        // answered the request that sized it, so this is a request answered
        // in the sense the reconnector counts.
        if let Some(reconnector) = reconnector.as_deref_mut() {
            reconnector.progressed();
        }

        let buf_len = READ_REPLY_LEN
            .checked_add(block_size as usize)
            .ok_or_else(|| io::Error::other("fetch block size overflows the reply buffer"))?;
        Ok(Self {
            socket,
            block_size,
            capacity,
            next_id: 1,
            reply_timeout: DEFAULT_REPLY_TIMEOUT,
            failure: None,
            recv_buf: vec![0u8; buf_len],
            reconnector,
        })
    }

    /// The negotiated block size: the most payload one reply carries.
    pub fn block_size(&self) -> u32 {
        self.block_size
    }

    /// The size in bytes of the source, as the fetcher advertised it.
    pub fn capacity(&self) -> u64 {
        self.capacity
    }

    /// Change how long a whole [`FetchClient::read_at`] may take.
    ///
    /// The timeout bounds the call rather than each datagram, so a read that
    /// splits into several round trips gets this long for all of them
    /// together.
    pub fn set_reply_timeout(&mut self, timeout: Duration) -> io::Result<()> {
        // A deadline shorter than the window a round trip is given would
        // fail every read before sending anything, which is a stuck client
        // rather than a tight one. Refusing it here is the same guard the
        // socket applies to a timeout that would round away to none.
        if timeout < MIN_REPLY_WINDOW {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "a reply timeout of {timeout:?} is below the {MIN_REPLY_WINDOW:?} a round \
                     trip is given, so no read could ever be attempted"
                ),
            ));
        }
        self.socket.set_recv_timeout(timeout)?;
        self.socket.set_send_timeout(timeout)?;
        self.reply_timeout = timeout;
        Ok(())
    }

    /// Fill `buf` with the bytes at `offset`, or return an error.
    ///
    /// A read larger than the negotiated block is split into several
    /// requests, one in flight at a time, and the whole call shares one
    /// deadline. On error the contents of `buf` are unspecified, but no byte
    /// from a failed reply is ever written to it.
    ///
    /// Bytes past the advertised capacity are zeros, and are never asked of
    /// the peer. This is the local backing store's behaviour and the reason
    /// is the same: a block device's capacity is its source's length rounded
    /// up to a whole sector, so a guest reading the last sector of a source
    /// that is not a sector multiple is reading past the end of it legally.
    /// The zeros are this side's, not the peer's.
    pub fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> io::Result<()> {
        let len = u64::try_from(buf.len())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "read length too large"))?;
        let end = offset.checked_add(len).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("read of {len} bytes at offset {offset} overflows a 64-bit offset"),
            )
        })?;

        if end > self.capacity {
            if offset >= self.capacity {
                // Entirely past the source: all zeros, and no round trip.
                buf.fill(0);
                return Ok(());
            }
            // Partly past it: fetch what the source has, zero the overhang.
            // The subtraction is below `len`, so the cast cannot truncate.
            let present = (self.capacity - offset) as usize;
            let (wanted, past_end) = buf.split_at_mut(present);
            self.fetch(offset, wanted)?;
            past_end.fill(0);
            return Ok(());
        }

        self.fetch(offset, buf)
    }

    /// Fetch a range that lies wholly inside the advertised capacity.
    fn fetch(&mut self, offset: u64, buf: &mut [u8]) -> io::Result<()> {
        // One deadline for the whole call. A per-datagram bound would let a
        // peer answer each block just inside it and still hold this process
        // for as long as the read has blocks.
        let deadline = Instant::now() + self.reply_timeout;
        let mut position = offset;
        for chunk in buf.chunks_mut(self.block_size as usize) {
            self.read_block(deadline, position, chunk)?;
            position += chunk.len() as u64;
        }
        Ok(())
    }

    /// The error for a read whose deadline ran out at `offset`.
    ///
    /// `stage` says what the peer had not done, because the two ends of a
    /// round trip fail differently: a peer that has stopped reading blocks
    /// the request, and a peer that has stopped answering blocks the reply.
    fn timed_out(&self, offset: u64, stage: &str) -> io::Error {
        io::Error::new(
            io::ErrorKind::TimedOut,
            format!(
                "the fetcher did not finish this read within {:?}; it {stage} at offset {offset}",
                self.reply_timeout
            ),
        )
    }

    /// The error for an exchange asked of a client a previous one ended, or
    /// `None` while it is still usable.
    ///
    /// The cause comes first in the sentence, because the cause is what the
    /// reader needs: this is often the sentence an operation prints, and a
    /// user reading it wants to know why the source stopped answering rather
    /// than that a socket has been retired.
    fn already_failed(&self) -> Option<io::Error> {
        self.failure.as_ref().map(|reason| {
            io::Error::new(
                io::ErrorKind::BrokenPipe,
                format!("{reason}; the fetch connection could not be used again afterwards"),
            )
        })
    }

    /// One request and its reply, for at most one block, recording the reason
    /// if it is the exchange that ends this client.
    ///
    /// The recording is here rather than at each way out of [`Self::exchange`]
    /// because every way out that is not the last one ends the client: one
    /// place that captures whatever came back cannot be given a path it does
    /// not cover, and a path added later cannot forget to record itself.
    fn read_block(&mut self, deadline: Instant, offset: u64, chunk: &mut [u8]) -> io::Result<()> {
        if let Some(spent) = self.already_failed() {
            return Err(spent);
        }
        let outcome = self.exchange(deadline, offset, chunk);
        if let Err(err) = &outcome {
            self.failure = Some(err.to_string());
        }
        outcome
    }

    /// Send one read request and take its reply.
    ///
    /// Returning `Err` leaves an answer owed on the socket, which is why
    /// [`Self::read_block`] turns any error from here into the end of the
    /// client.
    fn exchange(&mut self, deadline: Instant, offset: u64, chunk: &mut [u8]) -> io::Result<()> {
        // What is left of the read's deadline is what this block gets.
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining < MIN_REPLY_WINDOW {
            return Err(self.timed_out(offset, "had run out of time before the request for"));
        }
        self.socket.set_recv_timeout(remaining)?;
        self.socket.set_send_timeout(remaining)?;
        // chunks_mut of a block-sized slice cannot exceed the block, which
        // is a u32, so this conversion cannot fail.
        let length = u32::try_from(chunk.len())
            .map_err(|_| io::Error::other("fetch block does not fit a 32-bit length"))?;
        let id = self.next_id;
        self.next_id = self.next_id.wrapping_add(1);
        if let Err(err) = self
            .socket
            .send(&ReadRequest::new(id, offset, length).encode())
        {
            // A full peer receive buffer blocks the send itself, and an
            // expired `SO_SNDTIMEO` surfaces the same way an expired
            // `SO_RCVTIMEO` does.
            if err.kind() == io::ErrorKind::WouldBlock || err.kind() == io::ErrorKind::TimedOut {
                return Err(self.timed_out(offset, "had not taken the request for"));
            }
            return Err(err);
        }

        let got = match recv_reply(
            &self.socket,
            &mut self.recv_buf,
            "read reply",
            deadline,
            self.reconnector.as_deref_mut(),
        ) {
            Ok(got) => got,
            // The kernel reports an expired `SO_RCVTIMEO` as `EAGAIN`, which
            // renders as "resource temporarily unavailable" and names
            // neither the peer nor the deadline it missed.
            Err(err)
                if err.kind() == io::ErrorKind::WouldBlock
                    || err.kind() == io::ErrorKind::TimedOut =>
            {
                return Err(self.timed_out(offset, "was still answering"));
            }
            Err(err) => return Err(err),
        };
        let (header, payload) = ReadReply::decode(&self.recv_buf[..got], self.block_size)?;
        if header.id != id {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "fetch reply is for request {} but request {id} is the one in flight",
                    header.id
                ),
            ));
        }
        // The status is judged before the payload is looked at: bytes that
        // arrive with an error status are not data.
        if let Some(err) = status_error(header.status, "read") {
            return Err(err);
        }
        if payload.len() != chunk.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "fetch reply carries {} bytes for a {}-byte read at offset {offset}",
                    payload.len(),
                    chunk.len()
                ),
            ));
        }
        chunk.copy_from_slice(payload);
        // Here and nowhere earlier: the status has been checked and the
        // payload is the length that was asked for. A fetcher cannot claim
        // progress with anything less than an answer.
        if let Some(reconnector) = self.reconnector.as_deref_mut() {
            reconnector.progressed();
        }
        Ok(())
    }

    /// Pour the whole source into `file`, and return the count the fetcher
    /// says reached it.
    ///
    /// For the one source [`FetchClient::read_at`] cannot serve: a server
    /// that serves no byte range answers any request with its whole body, so
    /// the body is written once, into a file the caller made, and everything
    /// after that reads the file instead of this client. The descriptor
    /// travels as `SCM_RIGHTS`, the way this protocol has always passed one.
    ///
    /// The count is what the fetcher believes it wrote, and is not a figure
    /// to act on by itself. The caller owns the file and can measure it; a
    /// count that disagrees with that measurement, or with the length the
    /// source declared, is a copy that is not the object. Returning it is
    /// what lets the caller say which of the three figures disagreed.
    ///
    /// The bound is this client's reply timeout, as for a read, and
    /// [`DEFAULT_REPLY_TIMEOUT`] is not a time a body of any size arrives
    /// in: the reply does not come until the last byte has been written, so a
    /// caller that pours one raises the timeout against how large the file is
    /// allowed to grow first.
    ///
    /// Like every other exchange, a failure here ends the client. The socket
    /// is left with an answer owed on it and there is nothing to resynchronise
    /// against, and a body poured out once cannot be poured again anyway.
    pub fn drain_to(&mut self, file: BorrowedFd<'_>) -> io::Result<u64> {
        if let Some(spent) = self.already_failed() {
            return Err(spent);
        }
        let outcome = self.drain_exchange(file);
        if let Err(err) = &outcome {
            self.failure = Some(err.to_string());
        }
        outcome
    }

    /// Send one drain request and take its reply.
    fn drain_exchange(&mut self, file: BorrowedFd<'_>) -> io::Result<u64> {
        let deadline = Instant::now() + self.reply_timeout;
        let id = self.next_id;
        self.next_id = self.next_id.wrapping_add(1);
        self.socket.set_recv_timeout(self.reply_timeout)?;
        self.socket.set_send_timeout(self.reply_timeout)?;
        self.socket
            .send_with_fds(&DrainRequest::new(id).encode(), &[file])?;

        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining < MIN_REPLY_WINDOW {
            return Err(self.ran_out_pouring());
        }
        self.socket.set_recv_timeout(remaining)?;
        // The bound is [`MAX_PASSED_FDS`] rather than the none a reply
        // carries, so that a fetcher attaching one is refused by the count it
        // sent instead of having it discarded by the kernel unseen. This is
        // the one message the untrusted half sends in an exchange where
        // descriptors travel. Whatever arrives is closed as this returns.
        let mut buf = [0u8; DRAIN_REPLY_LEN];
        let (len, fds) = match self.socket.recv_with_fds(&mut buf, MAX_PASSED_FDS) {
            Ok(got) => got,
            // The kernel reports an expired `SO_RCVTIMEO` as `EAGAIN`, which
            // names neither the peer nor the deadline it missed.
            Err(err)
                if err.kind() == io::ErrorKind::WouldBlock
                    || err.kind() == io::ErrorKind::TimedOut =>
            {
                return Err(self.ran_out_pouring());
            }
            Err(err) => return Err(err),
        };
        if len == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "the fetcher closed the connection before saying what it poured out",
            ));
        }
        // Named rather than left to fail as a reply of the wrong length. A
        // fetcher pouring a body never asks for a replacement connection --
        // resuming a body needs a range, and a source that served one would
        // never have been poured out -- so one arriving here is worth its own
        // sentence instead of a decoder's.
        if ReconnectRequest::decode(&buf[..len]).is_ok() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "the fetcher asked for a replacement connection instead of saying what it poured \
                 out, and a body read in one request cannot be continued on a second connection",
            ));
        }
        let reply = DrainReply::decode(&buf[..len])?;
        expect_fd_count("drain reply", reply.expected_fds(), fds.len())?;
        if reply.id != id {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "fetch reply is for request {} but request {id} is the one in flight",
                    reply.id
                ),
            ));
        }
        if let Some(err) = status_error(reply.status, "a whole-body read") {
            return Err(err);
        }
        Ok(reply.written)
    }

    /// The error for a pour whose deadline ran out.
    ///
    /// One sentence for both ends of the round trip, unlike a read's: a pour
    /// is one request and one reply, and the request is sixteen bytes, so a
    /// peer that has not taken it and a peer that has not answered it are not
    /// usefully different states to be in.
    fn ran_out_pouring(&self) -> io::Error {
        io::Error::new(
            io::ErrorKind::TimedOut,
            format!(
                "the fetcher did not finish writing the source into the file within {:?}",
                self.reply_timeout
            ),
        )
    }
}

/// Receive the reply to the request in flight, answering any request for a
/// replacement connection that arrives ahead of it.
///
/// `deadline` is the read's, and it does not move. Each wait is given what
/// is left of it, and so is the reconnector, so a peer that asks for one
/// connection after another is spending the read's own time and runs out of
/// it like any other peer that does not answer.
///
/// A datagram is a reconnection request only if it decodes as one, which
/// takes its exact length and its opcode. A reply to a read has a different
/// opcode and an init reply a different length, so nothing that is a reply
/// can be taken for a request, and anything that is neither is returned for
/// the caller's decoder to refuse.
fn recv_reply(
    socket: &SeqPacketSocket,
    buf: &mut [u8],
    what: &str,
    deadline: Instant,
    mut reconnector: Option<&mut (dyn Reconnector + 'static)>,
) -> io::Result<usize> {
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining < MIN_REPLY_WINDOW {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                format!("the fetcher did not send its {what} in time"),
            ));
        }
        socket.set_recv_timeout(remaining)?;
        socket.set_send_timeout(remaining)?;
        let len = recv_nonempty(socket, buf, what)?;
        let Ok(request) = ReconnectRequest::decode(&buf[..len]) else {
            return Ok(len);
        };
        let Some(reconnector) = reconnector.as_deref_mut() else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "the fetcher asked for a replacement connection instead of sending its \
                     {what}, and this source has no connection to replace"
                ),
            ));
        };
        reconnector.reconnect(socket, &request, remaining)?;
    }
}

/// Receive one datagram, treating an empty one as the peer having gone.
fn recv_nonempty(socket: &SeqPacketSocket, buf: &mut [u8], what: &str) -> io::Result<usize> {
    let len = socket.recv(buf)?;
    if len == 0 {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            format!("the fetcher closed the connection before sending its {what}"),
        ));
    }
    Ok(len)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::{ReadReply, ReadRequest, MAX_SOURCE_CAPACITY};
    use std::os::fd::{AsFd, FromRawFd};
    use std::thread::JoinHandle;

    const BLOCK: u32 = 4096;
    const CAPACITY: u64 = 64 * 1024;

    /// The byte at an offset of the pretend source.
    fn pattern(offset: u64) -> u8 {
        (offset.wrapping_mul(7).wrapping_add(offset >> 8) & 0xff) as u8
    }

    /// Run a hand-rolled peer: answer the init exchange with `init`, then
    /// hand the socket to `script`. The peer thread owns its end, so when it
    /// finishes the client sees a closed connection rather than a hang.
    fn spawn_peer<F>(init: InitReply, script: F) -> io::Result<(FetchClientResult, JoinHandle<()>)>
    where
        F: FnOnce(&SeqPacketSocket) + Send + 'static,
    {
        let (ours, theirs) = SeqPacketSocket::pair()?;
        let handle = std::thread::spawn(move || {
            let mut buf = [0u8; 64];
            let len = theirs.recv(&mut buf).expect("peer: init request");
            InitRequest::decode(&buf[..len]).expect("peer: decode init");
            theirs.send(&init.encode()).expect("peer: init reply");
            script(&theirs);
        });
        let client = FetchClient::new(ours);
        Ok((client, handle))
    }

    type FetchClientResult = io::Result<FetchClient>;

    /// Receive and decode one request.
    fn next_request(sock: &SeqPacketSocket) -> ReadRequest {
        let mut buf = [0u8; 64];
        let len = sock.recv(&mut buf).expect("peer: request");
        ReadRequest::decode(&buf[..len], BLOCK).expect("peer: decode request")
    }

    /// Answer requests faithfully until the client hangs up.
    fn serve_pattern(sock: &SeqPacketSocket) {
        let mut buf = [0u8; 64];
        while let Ok(len) = sock.recv(&mut buf) {
            if len == 0 {
                return;
            }
            let req = ReadRequest::decode(&buf[..len], BLOCK).expect("peer: decode request");
            let payload: Vec<u8> = (0..u64::from(req.length))
                .map(|i| pattern(req.offset + i))
                .collect();
            let reply = ReadReply::new(req.id, Status::Ok, req.length);
            sock.send(&reply.encode_datagram(&payload).expect("peer: encode"))
                .expect("peer: reply");
        }
    }

    fn good_init() -> InitReply {
        InitReply::new(Status::Ok, BLOCK, CAPACITY)
    }

    fn client_for<F>(script: F) -> io::Result<(FetchClient, JoinHandle<()>)>
    where
        F: FnOnce(&SeqPacketSocket) + Send + 'static,
    {
        let (client, handle) = spawn_peer(good_init(), script)?;
        let mut client = client?;
        client.set_reply_timeout(Duration::from_secs(10))?;
        Ok((client, handle))
    }

    #[test]
    fn init_records_block_size_and_capacity() -> io::Result<()> {
        let (client, handle) = client_for(serve_pattern)?;
        assert_eq!(client.block_size(), BLOCK);
        assert_eq!(client.capacity(), CAPACITY);
        drop(client);
        handle.join().expect("peer thread");
        Ok(())
    }

    /// A fetcher is the untrusted half of the partition, so the size it
    /// advertises is checked here and not only where it came from. The
    /// figure is the one a rounding to a whole sector wraps to zero on.
    #[test]
    fn a_capacity_no_source_can_have_is_refused_at_init() -> io::Result<()> {
        let init = InitReply::new(Status::Ok, BLOCK, u64::MAX);
        let (client, handle) = spawn_peer(init, |_| ())?;
        let err = client.err().expect("an impossible capacity is refused");
        assert!(
            err.to_string().contains("past the"),
            "the refusal does not name the bound: {err}"
        );
        handle.join().expect("peer thread");
        Ok(())
    }

    /// The boundary is a size, not a refusal: an object of exactly this many
    /// bytes is addressable, so a device may be built from it.
    #[test]
    fn the_largest_nameable_capacity_is_accepted_at_init() -> io::Result<()> {
        let init = InitReply::new(Status::Ok, BLOCK, MAX_SOURCE_CAPACITY);
        let (client, handle) = spawn_peer(init, |_| ())?;
        let client = client.expect("the largest nameable capacity opens");
        assert_eq!(client.capacity(), MAX_SOURCE_CAPACITY);
        drop(client);
        handle.join().expect("peer thread");
        Ok(())
    }

    #[test]
    fn normal_read_fills_the_buffer() -> io::Result<()> {
        let (mut client, handle) = client_for(serve_pattern)?;
        let mut buf = [0u8; 100];
        client.read_at(10, &mut buf)?;
        for (i, b) in buf.iter().enumerate() {
            assert_eq!(*b, pattern(10 + i as u64));
        }
        drop(client);
        handle.join().expect("peer thread");
        Ok(())
    }

    #[test]
    fn read_larger_than_a_block_splits_and_handles_a_ragged_tail() -> io::Result<()> {
        let (mut client, handle) = client_for(serve_pattern)?;
        // Two and a bit blocks, starting off a block boundary.
        let mut buf = vec![0u8; 2 * BLOCK as usize + 123];
        client.read_at(77, &mut buf)?;
        for (i, b) in buf.iter().enumerate() {
            assert_eq!(*b, pattern(77 + i as u64), "byte {i}");
        }
        drop(client);
        handle.join().expect("peer thread");
        Ok(())
    }

    #[test]
    fn split_read_uses_distinct_increasing_ids() -> io::Result<()> {
        let (tx, rx) = std::sync::mpsc::channel();
        let (mut client, handle) = client_for(move |sock| {
            let mut buf = [0u8; 64];
            while let Ok(len) = sock.recv(&mut buf) {
                if len == 0 {
                    return;
                }
                let req = ReadRequest::decode(&buf[..len], BLOCK).expect("peer: decode");
                tx.send((req.id, req.offset, req.length))
                    .expect("peer: report");
                let payload = vec![0u8; req.length as usize];
                let reply = ReadReply::new(req.id, Status::Ok, req.length);
                sock.send(&reply.encode_datagram(&payload).expect("peer: encode"))
                    .expect("peer: reply");
            }
        })?;
        let mut buf = vec![0u8; 3 * BLOCK as usize];
        client.read_at(0, &mut buf)?;
        drop(client);
        handle.join().expect("peer thread");
        let seen: Vec<_> = rx.try_iter().collect();
        assert_eq!(seen.len(), 3);
        assert!(seen[0].0 < seen[1].0 && seen[1].0 < seen[2].0);
        assert_eq!(seen[1].1, u64::from(BLOCK));
        assert_eq!(seen[2].2, BLOCK);
        Ok(())
    }

    #[test]
    fn empty_read_succeeds_without_traffic() -> io::Result<()> {
        let (mut client, handle) = client_for(serve_pattern)?;
        client.read_at(CAPACITY, &mut [])?;
        drop(client);
        handle.join().expect("peer thread");
        Ok(())
    }

    #[test]
    fn a_read_overhanging_the_source_is_zero_filled_not_refused() -> io::Result<()> {
        // What the local backing store does, and what the block device's
        // rounded-up capacity makes the guest's last read look like.
        let (mut client, handle) = client_for(serve_pattern)?;
        let mut buf = [0xA5u8; 16];
        client.read_at(CAPACITY - 8, &mut buf)?;
        for (i, byte) in buf[..8].iter().enumerate() {
            assert_eq!(*byte, pattern(CAPACITY - 8 + i as u64), "byte {i}");
        }
        assert_eq!(&buf[8..], &[0u8; 8], "the overhang is this side's zeros");
        drop(client);
        handle.join().expect("peer thread");
        Ok(())
    }

    #[test]
    fn a_read_wholly_past_the_source_asks_the_peer_for_nothing() -> io::Result<()> {
        // The peer fails the test if it is asked: zeros for bytes that do
        // not exist are this side's to produce, and a request for them
        // would be answered `OutOfRange` anyway.
        let (mut client, handle) = client_for(|sock| {
            let mut buf = [0u8; 64];
            let len = sock.recv(&mut buf).expect("peer: recv");
            assert_eq!(len, 0, "the client asked for bytes past the capacity");
        })?;
        let mut buf = [0xA5u8; 32];
        client.read_at(CAPACITY, &mut buf)?;
        assert_eq!(&buf[..], &[0u8; 32]);
        let mut buf = [0xA5u8; 32];
        client.read_at(CAPACITY + 4096, &mut buf)?;
        assert_eq!(&buf[..], &[0u8; 32]);
        drop(client);
        handle.join().expect("peer thread");
        Ok(())
    }

    #[test]
    fn a_read_that_overflows_the_offset_space_is_refused() -> io::Result<()> {
        let (mut client, handle) = client_for(serve_pattern)?;
        let mut buf = [0u8; 16];
        let err = client
            .read_at(u64::MAX - 4, &mut buf)
            .expect_err("overflow");
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        assert!(err.to_string().contains("overflows"), "{err}");
        drop(client);
        handle.join().expect("peer thread");
        Ok(())
    }

    #[test]
    fn a_deadline_too_short_for_a_round_trip_is_refused_not_accepted() -> io::Result<()> {
        // Accepting one would leave a client that fails every read without
        // sending anything, which looks like a dead peer rather than a
        // deadline the caller chose.
        let (client, handle) = spawn_peer(good_init(), |_sock| {})?;
        let mut client = client?;
        for timeout in [Duration::ZERO, Duration::from_micros(999)] {
            let err = client.set_reply_timeout(timeout).expect_err("refused");
            assert_eq!(err.kind(), io::ErrorKind::InvalidInput, "{err}");
            assert!(err.to_string().contains("round trip"), "{err}");
        }
        // The floor itself is accepted: the guard is a floor, not a minimum
        // anyone has to guess at.
        client.set_reply_timeout(MIN_REPLY_WINDOW)?;
        drop(client);
        handle.join().expect("peer thread");
        Ok(())
    }

    #[test]
    fn the_deadline_bounds_the_whole_read_not_each_reply() -> io::Result<()> {
        // Every reply arrives well inside the timeout; together they do not.
        // A per-datagram bound passes this and a per-read bound fails it,
        // which is the whole difference being tested.
        let (client, handle) = spawn_peer(good_init(), |sock| {
            let mut buf = [0u8; 64];
            while let Ok(len) = sock.recv(&mut buf) {
                if len == 0 {
                    return;
                }
                let Ok(req) = ReadRequest::decode(&buf[..len], BLOCK) else {
                    return;
                };
                std::thread::sleep(Duration::from_millis(200));
                let payload = vec![0u8; req.length as usize];
                let reply = ReadReply::new(req.id, Status::Ok, req.length);
                if sock
                    .send(&reply.encode_datagram(&payload).expect("peer: encode"))
                    .is_err()
                {
                    return;
                }
            }
        })?;
        let mut client = client?;
        client.set_reply_timeout(Duration::from_secs(1))?;
        // Eight blocks at 200 ms each is 1.6 s of answers, none of which is
        // itself late.
        let mut buf = vec![0u8; 8 * BLOCK as usize];
        let started = Instant::now();
        let err = client.read_at(0, &mut buf).expect_err("deadline");
        assert_eq!(err.kind(), io::ErrorKind::TimedOut, "{err}");
        assert!(err.to_string().contains("did not finish"), "{err}");
        assert!(
            started.elapsed() < Duration::from_millis(1600),
            "gave up after {:?}, which is the whole read",
            started.elapsed()
        );
        drop(client);
        handle.join().expect("peer thread");
        Ok(())
    }

    #[test]
    fn reply_with_an_unrequested_id_is_an_error() -> io::Result<()> {
        let (mut client, handle) = client_for(|sock| {
            let req = next_request(sock);
            let wrong = req.id + 1000;
            let payload = vec![0xaau8; req.length as usize];
            let reply = ReadReply::new(wrong, Status::Ok, req.length);
            sock.send(&reply.encode_datagram(&payload).expect("peer: encode"))
                .expect("peer: reply");
        })?;
        let mut buf = [0u8; 32];
        let err = client.read_at(0, &mut buf).expect_err("wrong id");
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert!(err.to_string().contains("in flight"), "{err}");
        assert_eq!(buf, [0u8; 32], "payload of a rejected reply was copied");
        handle.join().expect("peer thread");
        Ok(())
    }

    /// For each error status, the peer answers with that status and a full
    /// payload of 0xee. The client must report the mapped kind and leave the
    /// buffer untouched.
    fn error_status_case(status: Status, kind: io::ErrorKind, fragment: &str) -> io::Result<()> {
        let (mut client, handle) = client_for(move |sock| {
            let req = next_request(sock);
            let payload = vec![0xeeu8; req.length as usize];
            let reply = ReadReply::new(req.id, status, req.length);
            sock.send(&reply.encode_datagram(&payload).expect("peer: encode"))
                .expect("peer: reply");
        })?;
        let mut buf = [0u8; 64];
        let err = client.read_at(0, &mut buf).expect_err("error status");
        assert_eq!(err.kind(), kind, "{status:?}: {err}");
        assert!(err.to_string().contains(fragment), "{status:?}: {err}");
        assert_eq!(buf, [0u8; 64], "{status:?}: error payload was copied");
        handle.join().expect("peer thread");
        Ok(())
    }

    #[test]
    fn bad_request_status() -> io::Result<()> {
        error_status_case(Status::BadRequest, io::ErrorKind::InvalidInput, "malformed")
    }

    #[test]
    fn unsupported_status() -> io::Result<()> {
        error_status_case(
            Status::Unsupported,
            io::ErrorKind::Unsupported,
            "does not support",
        )
    }

    #[test]
    fn out_of_range_status() -> io::Result<()> {
        error_status_case(Status::OutOfRange, io::ErrorKind::InvalidInput, "outside")
    }

    #[test]
    fn short_read_status_is_an_error_not_a_partial_fill() -> io::Result<()> {
        error_status_case(
            Status::ShortRead,
            io::ErrorKind::UnexpectedEof,
            "ended before",
        )
    }

    #[test]
    fn io_error_status() -> io::Result<()> {
        error_status_case(Status::IoError, io::ErrorKind::Other, "failed to read")
    }

    #[test]
    fn not_found_status() -> io::Result<()> {
        error_status_case(Status::NotFound, io::ErrorKind::NotFound, "does not exist")
    }

    #[test]
    fn forbidden_status() -> io::Result<()> {
        error_status_case(
            Status::Forbidden,
            io::ErrorKind::PermissionDenied,
            "refused access",
        )
    }

    /// The refusal names `--spool`, because that is the one thing a user who
    /// met a server that cannot range can do about it.
    #[test]
    fn range_unsupported_status_names_the_opt_in() -> io::Result<()> {
        error_status_case(
            Status::RangeUnsupported,
            io::ErrorKind::Unsupported,
            "--spool",
        )
    }

    #[test]
    fn source_changed_status() -> io::Result<()> {
        error_status_case(Status::SourceChanged, io::ErrorKind::Other, "changed while")
    }

    #[test]
    fn network_status() -> io::Result<()> {
        error_status_case(
            Status::Network,
            io::ErrorKind::ConnectionAborted,
            "could not be re-established",
        )
    }

    #[test]
    fn timeout_status() -> io::Result<()> {
        error_status_case(Status::Timeout, io::ErrorKind::TimedOut, "did not answer")
    }

    /// A source that cannot be pinned is refused by name: the sentence says
    /// what the source lacks, and is not the sentence a redirect gets.
    #[test]
    fn not_pinnable_status_names_what_the_source_lacks() -> io::Result<()> {
        error_status_case(
            Status::NotPinnable,
            io::ErrorKind::Unsupported,
            "no strong ETag and no Last-Modified",
        )?;
        let unpinnable = status_error(Status::NotPinnable, "read").expect("an error");
        let redirected = status_error(Status::Redirected, "read").expect("an error");
        assert_ne!(unpinnable.to_string(), redirected.to_string());
        Ok(())
    }

    /// A redirect's sentence names a redirect and says what to do about it.
    ///
    /// Three statuses render `ErrorKind::Unsupported`, so the kind is not
    /// what tells them apart: the sentence is. This asserts the two things
    /// the sentence is for -- that the word a user would search for is in it,
    /// and that it names the remedy -- and that it is not the sentence a
    /// fetcher declining an opcode gets, which is what it used to be.
    #[test]
    fn redirected_status_names_a_redirect_and_the_remedy() -> io::Result<()> {
        error_status_case(Status::Redirected, io::ErrorKind::Unsupported, "redirect")?;
        let redirected = status_error(Status::Redirected, "read")
            .expect("an error")
            .to_string();
        assert!(
            redirected.contains("pass the URL"),
            "the sentence does not say what to do about a redirect: {redirected}"
        );
        let unsupported = status_error(Status::Unsupported, "read")
            .expect("an error")
            .to_string();
        assert_ne!(redirected, unsupported);
        assert!(
            !unsupported.contains("redirect"),
            "the generic sentence still claims to be about a redirect: {unsupported}"
        );
        Ok(())
    }

    /// A source asking to be asked again later gets a sentence that says so,
    /// and gets it instead of the three sentences it could have been given
    /// and would have been wrong in.
    ///
    /// The one that matters is `SourceChanged`, which is what a `429` or a
    /// `503` arriving part-way through a read used to be reported as: a
    /// statement that the user's image had been replaced underneath them,
    /// made because a server rate-limited one request. The other two are the
    /// statuses that look adjacent and are not -- the source did answer, and
    /// the connection to it did not fail.
    #[test]
    fn overloaded_status_says_the_source_asked_instar_to_slow_down() -> io::Result<()> {
        error_status_case(Status::Overloaded, io::ErrorKind::Other, "slow down")?;
        let overloaded = status_error(Status::Overloaded, "read")
            .expect("an error")
            .to_string();
        assert!(
            overloaded.contains("rate-limiting") && overloaded.contains("unavailable"),
            "the sentence does not say which answer the server gave: {overloaded}"
        );
        assert!(
            !overloaded.contains("changed"),
            "the sentence still claims the source changed: {overloaded}"
        );
        for other in [Status::SourceChanged, Status::Timeout, Status::Network] {
            let sentence = status_error(other, "read").expect("an error").to_string();
            assert_ne!(overloaded, sentence, "{other:?} renders the same sentence");
        }
        Ok(())
    }

    /// A source that never said how large the object is gets a sentence
    /// naming the header it left out, and does not get the one written for a
    /// source that cannot serve a range: `--spool` lifts that refusal and
    /// does not lift this one, so offering it here would send a user to a
    /// flag that will refuse them again.
    #[test]
    fn no_content_length_status_names_the_header_it_needs() -> io::Result<()> {
        error_status_case(
            Status::NoContentLength,
            io::ErrorKind::Unsupported,
            "no Content-Length",
        )?;
        let sentence = status_error(Status::NoContentLength, "read")
            .expect("an error")
            .to_string();
        assert!(
            sentence.contains("unknown length"),
            "the sentence does not say what instar will not read: {sentence}"
        );
        assert!(
            !sentence.contains("--spool"),
            "the sentence names a flag that does not lift this refusal: {sentence}"
        );
        Ok(())
    }

    /// An anonymous file for a pour to land in, which needs no directory and
    /// leaves nothing behind.
    fn scratch_file() -> std::fs::File {
        // SAFETY: the name is a NUL-terminated string that outlives the call,
        // and the result is checked before it is adopted.
        let raw = unsafe {
            libc::memfd_create(
                b"fetch-client-pour\0".as_ptr().cast::<libc::c_char>(),
                libc::MFD_CLOEXEC,
            )
        };
        assert!(raw >= 0, "memfd_create: {}", io::Error::last_os_error());
        // SAFETY: memfd_create reported success, so this is a fresh
        // descriptor nothing else holds a copy of.
        unsafe { std::fs::File::from_raw_fd(raw) }
    }

    /// Answer a drain request by writing `body` to the descriptor it carried,
    /// and claiming `claim` bytes.
    ///
    /// The two are separate arguments so that a peer can claim a count it did
    /// not write, which is the disagreement the privileged side's own
    /// measurement exists to catch.
    fn pour_and_claim(sock: &SeqPacketSocket, body: &[u8], claim: u64) {
        let mut buf = [0u8; 64];
        let (len, mut fds) = sock
            .recv_with_fds(&mut buf, 1)
            .expect("peer: the drain request");
        let request = DrainRequest::decode(&buf[..len]).expect("peer: decode the drain request");
        let file = fds.pop().expect("peer: the drain request carried its file");
        let mut file = std::fs::File::from(file);
        std::io::Write::write_all(&mut file, body).expect("peer: write through the passed file");
        sock.send(&DrainReply::new(request.id, Status::Ok, claim).encode())
            .expect("peer: the drain reply");
    }

    /// A pour writes through the descriptor the request carried, and the
    /// client hands back the count the fetcher claimed.
    ///
    /// The bytes are read back out of the file this side owns, because a
    /// client that passed the wrong descriptor -- or none -- would still get
    /// a count back from a peer that invented one.
    #[test]
    fn a_pour_passes_the_file_and_returns_what_the_peer_claimed() -> io::Result<()> {
        let body = vec![0x5au8; 777];
        let expected = body.clone();
        let (client, handle) = spawn_peer(InitReply::new(Status::Ok, BLOCK, CAPACITY), move |s| {
            pour_and_claim(s, &body, 777)
        })?;
        let mut client = client?;
        let scratch = scratch_file();
        assert_eq!(client.drain_to(scratch.as_fd())?, 777);
        let mut arrived = vec![0u8; 777];
        std::os::unix::fs::FileExt::read_exact_at(&scratch, &mut arrived, 0)?;
        assert_eq!(arrived, expected, "the peer wrote to some other file");
        handle.join().expect("the peer thread");
        Ok(())
    }

    /// A count the peer invented is handed back as it stands, for the caller
    /// to compare with the file it owns.
    ///
    /// The client does not measure the file and must not: it does not own it
    /// and cannot be sure the descriptor it passed is still the only writer.
    /// What it owes the caller is the fetcher's own figure, unaltered.
    #[test]
    fn a_pour_hands_back_a_count_the_file_contradicts() -> io::Result<()> {
        let (client, handle) = spawn_peer(InitReply::new(Status::Ok, BLOCK, CAPACITY), |s| {
            pour_and_claim(s, &[0u8; 8], 4096)
        })?;
        let mut client = client?;
        let scratch = scratch_file();
        assert_eq!(client.drain_to(scratch.as_fd())?, 4096);
        assert_eq!(scratch.metadata()?.len(), 8);
        handle.join().expect("the peer thread");
        Ok(())
    }

    /// A refused pour is the sentence for its status, and ends the client.
    #[test]
    fn a_refused_pour_renders_its_status_and_ends_the_client() -> io::Result<()> {
        let (client, handle) = spawn_peer(InitReply::new(Status::Ok, BLOCK, CAPACITY), |sock| {
            let mut buf = [0u8; 64];
            let (len, _fds) = sock.recv_with_fds(&mut buf, 1).expect("peer: the request");
            let request = DrainRequest::decode(&buf[..len]).expect("peer: decode");
            sock.send(&DrainReply::new(request.id, Status::NoContentLength, 0).encode())
                .expect("peer: the refusal");
        })?;
        let mut client = client?;
        let scratch = scratch_file();
        let err = client
            .drain_to(scratch.as_fd())
            .expect_err("a source of unknown length is refused");
        assert_eq!(err.kind(), io::ErrorKind::Unsupported);
        assert!(err.to_string().contains("no Content-Length"), "{err}");

        // The exchange that failed is the last one: a read afterwards leads
        // with why, rather than reporting a retired socket.
        let later = client
            .read_at(0, &mut [0u8; 512])
            .expect_err("the client is finished");
        assert_eq!(later.kind(), io::ErrorKind::BrokenPipe);
        assert!(later.to_string().contains("no Content-Length"), "{later}");
        handle.join().expect("the peer thread");
        Ok(())
    }

    /// A descriptor attached to a drain reply is refused by its count.
    ///
    /// The reply is the one message the untrusted half sends in an exchange
    /// where descriptors travel, so what it arrives with is checked rather
    /// than discarded unlooked-at.
    #[test]
    fn a_drain_reply_carrying_a_descriptor_is_refused() -> io::Result<()> {
        let (client, handle) = spawn_peer(InitReply::new(Status::Ok, BLOCK, CAPACITY), |sock| {
            let mut buf = [0u8; 64];
            let (len, _fds) = sock.recv_with_fds(&mut buf, 1).expect("peer: the request");
            let request = DrainRequest::decode(&buf[..len]).expect("peer: decode");
            let spare = scratch_file();
            sock.send_with_fds(
                &DrainReply::new(request.id, Status::Ok, 0).encode(),
                &[spare.as_fd()],
            )
            .expect("peer: a reply with a descriptor on it");
        })?;
        let mut client = client?;
        let scratch = scratch_file();
        let err = client
            .drain_to(scratch.as_fd())
            .expect_err("a reply carrying a descriptor is not a reply");
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert!(err.to_string().contains("drain reply"), "{err}");
        handle.join().expect("the peer thread");
        Ok(())
    }

    /// A reply addressed to another request is refused rather than believed.
    #[test]
    fn a_drain_reply_for_another_request_is_refused() -> io::Result<()> {
        let (client, handle) = spawn_peer(InitReply::new(Status::Ok, BLOCK, CAPACITY), |sock| {
            let mut buf = [0u8; 64];
            let (len, _fds) = sock.recv_with_fds(&mut buf, 1).expect("peer: the request");
            let request = DrainRequest::decode(&buf[..len]).expect("peer: decode");
            sock.send(&DrainReply::new(request.id ^ 1, Status::Ok, 99).encode())
                .expect("peer: a misaddressed reply");
        })?;
        let mut client = client?;
        let scratch = scratch_file();
        let err = client
            .drain_to(scratch.as_fd())
            .expect_err("a reply for another request is not an answer");
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert!(err.to_string().contains("in flight"), "{err}");
        handle.join().expect("the peer thread");
        Ok(())
    }

    /// Every status renders a sentence, and the sentence is this crate's.
    ///
    /// The status vocabulary exists so that a user reading about a failure is
    /// reading text written here from a number. A fetcher speaking to a
    /// remote source has a status line, a reason phrase, headers and a body
    /// in hand, and none of them can reach this sentence -- there is no field
    /// in which to send one. This walks the whole vocabulary rather than the
    /// six statuses that were added, because the property is the vocabulary's
    /// and not any one status's.
    #[test]
    fn every_status_renders_a_sentence_this_crate_wrote() {
        let every = [
            Status::Ok,
            Status::BadRequest,
            Status::Unsupported,
            Status::OutOfRange,
            Status::ShortRead,
            Status::IoError,
            Status::NotFound,
            Status::Forbidden,
            Status::RangeUnsupported,
            Status::SourceChanged,
            Status::Network,
            Status::Timeout,
            Status::NotPinnable,
            Status::Redirected,
            Status::Overloaded,
            Status::NoContentLength,
        ];
        let mut sentences = Vec::new();
        for status in every {
            let Some(err) = status_error(status, "read") else {
                assert_eq!(status, Status::Ok, "only Ok is not an error");
                continue;
            };
            let sentence = err.to_string();
            assert!(
                sentence.starts_with("fetch read: "),
                "{status:?}: {sentence}"
            );
            assert!(sentence.is_ascii(), "{status:?}: {sentence}");
            sentences.push(sentence);
        }
        assert_eq!(sentences.len(), every.len() - 1, "one sentence per status");
        // Distinct, because a status that rendered as another's sentence
        // would be a status nobody can act on.
        let mut unique = sentences.clone();
        unique.sort();
        unique.dedup();
        assert_eq!(unique.len(), sentences.len(), "{sentences:?}");
    }

    #[test]
    fn ok_reply_with_the_wrong_length_is_an_error() -> io::Result<()> {
        let (mut client, handle) = client_for(|sock| {
            let req = next_request(sock);
            let short = req.length - 1;
            let payload = vec![0x55u8; short as usize];
            let reply = ReadReply::new(req.id, Status::Ok, short);
            sock.send(&reply.encode_datagram(&payload).expect("peer: encode"))
                .expect("peer: reply");
        })?;
        let mut buf = [0u8; 32];
        let err = client.read_at(0, &mut buf).expect_err("short payload");
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert!(err.to_string().contains("31 bytes for a 32-byte"), "{err}");
        assert_eq!(buf, [0u8; 32]);
        handle.join().expect("peer thread");
        Ok(())
    }

    #[test]
    fn reply_with_a_status_outside_the_enum_is_an_error() -> io::Result<()> {
        let (mut client, handle) = client_for(|sock| {
            let req = next_request(sock);
            let mut datagram = ReadReply::new(req.id, Status::Ok, 0).encode().to_vec();
            // Status lives at bytes 4..8; 0x4242 is not defined.
            datagram[4..8].copy_from_slice(&0x4242u32.to_le_bytes());
            sock.send(&datagram).expect("peer: reply");
        })?;
        let mut buf = [0u8; 32];
        let err = client.read_at(0, &mut buf).expect_err("unknown status");
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert!(err.to_string().contains("unknown status"), "{err}");
        handle.join().expect("peer thread");
        Ok(())
    }

    #[test]
    fn garbage_reply_is_an_error() -> io::Result<()> {
        let (mut client, handle) = client_for(|sock| {
            let _ = next_request(sock);
            sock.send(&[1, 2, 3]).expect("peer: reply");
        })?;
        let mut buf = [0u8; 32];
        let err = client.read_at(0, &mut buf).expect_err("garbage");
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert!(err.to_string().contains("short of its"), "{err}");
        handle.join().expect("peer thread");
        Ok(())
    }

    #[test]
    fn peer_that_hangs_up_is_an_error() -> io::Result<()> {
        let (mut client, handle) = client_for(|sock| {
            let _ = next_request(sock);
        })?;
        let mut buf = [0u8; 32];
        let err = client.read_at(0, &mut buf).expect_err("hangup");
        assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);
        handle.join().expect("peer thread");
        Ok(())
    }

    #[test]
    fn silent_peer_times_out() -> io::Result<()> {
        let (mut client, handle) = client_for(|sock| {
            let _ = next_request(sock);
            std::thread::sleep(Duration::from_millis(800));
        })?;
        client.set_reply_timeout(Duration::from_millis(100))?;
        let mut buf = [0u8; 32];
        let err = client.read_at(0, &mut buf).expect_err("timeout");
        assert!(
            matches!(
                err.kind(),
                io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
            ),
            "{err}"
        );
        handle.join().expect("peer thread");
        Ok(())
    }

    #[test]
    fn refused_init_is_an_error_for_each_status() -> io::Result<()> {
        let cases = [
            (Status::BadRequest, io::ErrorKind::InvalidInput),
            (Status::Unsupported, io::ErrorKind::Unsupported),
            (Status::OutOfRange, io::ErrorKind::InvalidInput),
            (Status::ShortRead, io::ErrorKind::UnexpectedEof),
            (Status::IoError, io::ErrorKind::Other),
            (Status::NotFound, io::ErrorKind::NotFound),
            (Status::Forbidden, io::ErrorKind::PermissionDenied),
            (Status::RangeUnsupported, io::ErrorKind::Unsupported),
            (Status::SourceChanged, io::ErrorKind::Other),
            (Status::Network, io::ErrorKind::ConnectionAborted),
            (Status::Timeout, io::ErrorKind::TimedOut),
            (Status::NotPinnable, io::ErrorKind::Unsupported),
            (Status::Redirected, io::ErrorKind::Unsupported),
            (Status::Overloaded, io::ErrorKind::Other),
            (Status::NoContentLength, io::ErrorKind::Unsupported),
        ];
        for (status, kind) in cases {
            let (client, handle) = spawn_peer(InitReply::new(status, 0, 0), |_| {})?;
            let err = client.expect_err("refused init");
            assert_eq!(err.kind(), kind, "{status:?}: {err}");
            assert!(err.to_string().contains("initialisation"), "{err}");
            handle.join().expect("peer thread");
        }
        Ok(())
    }

    #[test]
    fn init_with_an_unusable_block_size_is_an_error() -> io::Result<()> {
        for block in [0, 100, crate::wire::MAX_BLOCK_SIZE + 512] {
            let (client, handle) = spawn_peer(InitReply::new(Status::Ok, block, CAPACITY), |_| {})?;
            let err = client.expect_err("bad block size");
            assert_eq!(
                err.kind(),
                io::ErrorKind::InvalidData,
                "block {block}: {err}"
            );
            handle.join().expect("peer thread");
        }
        Ok(())
    }

    #[test]
    fn init_with_a_bad_magic_is_an_error() -> io::Result<()> {
        let mut reply = InitReply::new(Status::Ok, BLOCK, CAPACITY);
        reply.magic = 0xdead_beef;
        let (ours, theirs) = SeqPacketSocket::pair()?;
        let handle = std::thread::spawn(move || {
            let mut buf = [0u8; 64];
            theirs.recv(&mut buf).expect("peer: init request");
            // encode() writes the field as given, so this is a forged magic.
            theirs.send(&reply.encode()).expect("peer: init reply");
        });
        let err = FetchClient::new(ours).expect_err("bad magic");
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        handle.join().expect("peer thread");
        Ok(())
    }
    /// A failed exchange ends the client rather than leaving it usable, and
    /// every read after it still names the failure that ended it.
    ///
    /// The request that failed is still owed an answer, so a later read on
    /// the same connection could be handed the stale reply. The first
    /// failure is reported as itself; every attempt after it leads with that
    /// same reason and then says the connection is finished.
    ///
    /// Carrying the reason forward is not decoration. A caller may swallow
    /// the failure that ends a client -- the host side asks whether an
    /// input's first bytes are a VMDK descriptor with the error discarded --
    /// and whatever reads next is then the only thing left to explain what
    /// went wrong. Told only that a connection could not be reused, it
    /// reports something true and useless.
    #[test]
    fn a_failed_exchange_ends_the_connection() {
        let (client, handle) = spawn_peer(InitReply::new(Status::Ok, BLOCK, CAPACITY), |sock| {
            // Answer the first request with someone else's id, then say
            // nothing more. A client that kept going would send a second
            // request and read this reply as its answer.
            let request = next_request(sock);
            let reply = ReadReply::new(request.id.wrapping_add(7), Status::Ok, request.length);
            let payload = vec![0u8; request.length as usize];
            sock.send(&reply.encode_datagram(&payload).expect("peer: datagram"))
                .expect("peer: reply");
            // Hold the socket open so a second request would not see EOF.
            std::thread::sleep(std::time::Duration::from_millis(250));
        })
        .expect("pair");
        let mut client = client.expect("init");

        let mut buf = [0u8; 512];
        let first = client.read_at(0, &mut buf).expect_err("wrong id must fail");
        assert_eq!(first.kind(), io::ErrorKind::InvalidData);
        assert!(
            first.to_string().contains("is the one in flight"),
            "unexpected first error: {first}"
        );

        let second = client
            .read_at(0, &mut buf)
            .expect_err("a failed client must refuse further reads");
        assert_eq!(second.kind(), io::ErrorKind::BrokenPipe);
        assert!(
            second.to_string().contains("could not be used again"),
            "unexpected second error: {second}"
        );
        // The real cause, repeated, and ahead of the sentence about the
        // connection: this is the message an operation prints.
        assert!(
            second.to_string().starts_with(&first.to_string()),
            "the second error does not lead with the first failure's reason: {second}"
        );

        drop(client);
        handle.join().expect("peer thread");
    }
}
