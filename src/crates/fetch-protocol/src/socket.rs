//! The one socket the two sides share.
//!
//! `SOCK_SEQPACKET` is the point of this module: it keeps message boundaries
//! in the kernel, so the privileged side never has to reassemble a stream or
//! recover from a framing desynchronisation. One `recv` is one message, or an
//! error.
//!
//! Rust's standard library cannot create one. `std::os::unix::net` offers
//! `UnixStream`, whose constructors hardcode `SOCK_STREAM`, and
//! `UnixDatagram`, whose constructors hardcode `SOCK_DGRAM`, and nothing that
//! takes a socket type -- confirmed against the standard library source the
//! toolchain ships, and asserted by a test below. So the choice is a
//! third-party socket crate in the process that holds `/dev/kvm`, or a
//! handful of `libc` calls behind a type that owns its descriptor. This is
//! the second, in the same shape as the VMM's ioeventfd wrapper: a raw call,
//! its return value checked, and the descriptor owned by something that
//! closes it.
//!
//! It is a socketpair rather than a socket bound to a path because the
//! privileged side is the fetcher's parent. There is no name for anything
//! else to connect to, no directory to choose, no mode to get wrong, and
//! nothing for a filesystem sandbox to have to permit.

use crate::wire::{MAX_BLOCK_SIZE, READ_REPLY_LEN};
use std::io;
use std::mem::size_of;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd, RawFd};
use std::time::Duration;

/// Bytes the kernel charges against the socket buffer for each datagram, on
/// top of its payload.
///
/// A socket whose granted buffer is `n` bytes carries a single datagram of at
/// most `n - 32`, which is where the largest datagram either side can manage
/// comes from. The figure is not derivable from any sysctl by inspection:
/// `SO_SNDBUF` as granted is already not the value that was asked for, since
/// the kernel clamps the request to `wmem_max` and then doubles it. So both
/// sides read back what they were actually granted and derive the ceiling
/// from that, which is what [`SeqPacketSocket::max_datagram`] does.
pub const DATAGRAM_OVERHEAD: u32 = 32;

/// The socket buffer each side asks for, so that the negotiation can reach
/// the largest block the protocol permits.
///
/// A full payload, its reply header, and the per-datagram overhead the kernel
/// charges on top. What a side can actually offer is the buffer it was
/// granted, not this figure, so it is only ever a request.
pub const WANTED_SOCKET_BUFFER: u32 = MAX_BLOCK_SIZE + READ_REPLY_LEN as u32 + DATAGRAM_OVERHEAD;

/// Most descriptors one datagram of this protocol may carry.
///
/// Every message that passes a descriptor passes exactly one -- a connected
/// socket, at open or as a replacement, or the file a whole body is poured
/// into -- so this is a bound and not a capacity to grow into. It is stated
/// as a constant because the receiving side has to size a control buffer
/// before it knows what arrived, and a bound chosen by the sender is not a
/// bound.
pub const MAX_PASSED_FDS: usize = 1;

/// Words of control-message buffer a receive offers the kernel.
///
/// `u64` rather than `u8` because a `cmsghdr` has an alignment and a byte
/// array has none worth relying on. The size is one descriptor past
/// [`MAX_PASSED_FDS`], deliberately: a sender passing one too many then
/// *fits* in the buffer and is refused by count, with a sentence saying so,
/// instead of being truncated by the kernel into a case that looks like a
/// short control message. Sized generously -- a `cmsghdr` is 16 bytes and the
/// descriptors are 4 each -- and checked against `CMSG_SPACE` at runtime
/// rather than trusted.
const CONTROL_WORDS: usize = 8;

/// What one `recv` delivered.
///
/// A `SOCK_SEQPACKET` socket keeps message boundaries, so a datagram larger
/// than the buffer offered for it is not a short read to be continued: the
/// kernel copies what fits, discards the rest, and the message is gone. The
/// two cases are distinguished rather than merged because the only side that
/// meets the second one is the fetcher, which still owes the peer an answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Datagram {
    /// The whole datagram, of this length, is in the buffer.
    Whole(usize),
    /// The datagram was longer than the buffer: `kept` bytes of its `len`
    /// are in the buffer and the remainder has been discarded.
    Overlong { len: usize, kept: usize },
}

/// One end of an `AF_UNIX`/`SOCK_SEQPACKET` socketpair.
///
/// The descriptor is owned: it is closed when the socket is dropped, and
/// nothing else holds a copy unless it was deliberately duplicated.
#[derive(Debug)]
pub struct SeqPacketSocket {
    fd: OwnedFd,
}

impl SeqPacketSocket {
    /// Create a connected pair of `SOCK_SEQPACKET` sockets.
    ///
    /// Both ends are created with `SOCK_CLOEXEC`, so neither leaks into an
    /// unrelated child; the end handed to a fetcher is duplicated onto a
    /// known descriptor number deliberately, which clears the flag for that
    /// copy alone.
    pub fn pair() -> io::Result<(Self, Self)> {
        let mut fds = [-1 as libc::c_int; 2];
        // SAFETY: fds is a two-element array of c_int, which is exactly what
        // socketpair writes on success. The return value is checked before
        // either descriptor is looked at.
        let ret = unsafe {
            libc::socketpair(
                libc::AF_UNIX,
                libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC,
                0,
                fds.as_mut_ptr(),
            )
        };
        if ret < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: socketpair reported success, so both entries are fresh
        // descriptors this process owns and nothing else holds.
        let first = unsafe { OwnedFd::from_raw_fd(fds[0]) };
        // SAFETY: as above, for the other end of the same pair.
        let second = unsafe { OwnedFd::from_raw_fd(fds[1]) };
        let (first, second) = (Self { fd: first }, Self { fd: second });
        // Size both ends here, because what a side can offer in the
        // negotiation is the buffer it was granted and the default grant is
        // below the largest block this protocol defines. Doing it at
        // creation keeps it the owner's decision: a caller that wants
        // something smaller -- a test proving the negotiation really does
        // follow the grant, for instance -- shrinks it afterwards and
        // nothing silently puts it back. A refusal is not fatal; the
        // negotiation settles lower.
        let _ = first.request_largest_buffers();
        let _ = second.request_largest_buffers();
        Ok((first, second))
    }

    /// Adopt a descriptor that is already a `SOCK_SEQPACKET` socket, such as
    /// one inherited from a parent process.
    ///
    /// The type is verified rather than assumed: a fetcher handed the wrong
    /// descriptor number should fail immediately and say so, not read a
    /// header out of whatever that descriptor happens to be.
    pub fn from_fd(fd: OwnedFd) -> io::Result<Self> {
        let actual = socket_type_of(fd.as_raw_fd())?;
        if actual != libc::SOCK_SEQPACKET {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("descriptor is socket type {actual}, not SOCK_SEQPACKET"),
            ));
        }
        Ok(Self { fd })
    }

    /// Send one datagram.
    ///
    /// A `SOCK_SEQPACKET` send is all or nothing, so a short send is treated
    /// as a protocol failure rather than something to retry from. `send` is
    /// made with `MSG_NOSIGNAL`: a peer that has died must become an error
    /// this side can report, never a `SIGPIPE` that takes the process down
    /// mid-operation.
    pub fn send(&self, datagram: &[u8]) -> io::Result<()> {
        // SAFETY: the pointer and length describe `datagram`, which outlives
        // the call, and the result is checked before it is used.
        let ret = unsafe {
            libc::send(
                self.fd.as_raw_fd(),
                datagram.as_ptr().cast(),
                datagram.len(),
                libc::MSG_NOSIGNAL,
            )
        };
        if ret < 0 {
            return Err(io::Error::last_os_error());
        }
        let sent = usize::try_from(ret).unwrap_or(0);
        if sent != datagram.len() {
            return Err(io::Error::other(format!(
                "sent {sent} of {} bytes of one datagram",
                datagram.len()
            )));
        }
        Ok(())
    }

    /// Receive one datagram, returning its length.
    ///
    /// A return of zero means the peer closed its end: nothing in this
    /// protocol sends an empty datagram.
    ///
    /// `MSG_TRUNC` is what makes an oversized datagram detectable. Without
    /// it, a peer sending more than the buffer holds looks exactly like a
    /// peer sending a short message, because the kernel discards the
    /// remainder either way; with it, the real length comes back and the
    /// mismatch becomes an error instead of a silently truncated header.
    pub fn recv(&self, buf: &mut [u8]) -> io::Result<usize> {
        match self.recv_allowing_overlong(buf)? {
            Datagram::Whole(len) => Ok(len),
            Datagram::Overlong { len, .. } => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "peer sent a {len}-byte datagram into a {}-byte buffer",
                    buf.len()
                ),
            )),
        }
    }

    /// Receive one datagram, reporting an oversized one instead of refusing
    /// it.
    ///
    /// [`SeqPacketSocket::recv`] is the right call for a side that has
    /// nothing to say to a peer that overran the buffer. A fetcher does: it
    /// owes an answer, and the bytes that fit still carry the request id at
    /// its fixed offset, so the datagram can be refused by id rather than
    /// dropped in silence. The remainder is gone either way -- the kernel
    /// discarded it as the datagram was delivered -- so this reports the
    /// prefix it kept and the length that was really sent.
    pub fn recv_allowing_overlong(&self, buf: &mut [u8]) -> io::Result<Datagram> {
        // SAFETY: the pointer and length describe `buf`, which outlives the
        // call and is only read from after the length is validated below.
        let ret = unsafe {
            libc::recv(
                self.fd.as_raw_fd(),
                buf.as_mut_ptr().cast(),
                buf.len(),
                libc::MSG_TRUNC,
            )
        };
        if ret < 0 {
            return Err(io::Error::last_os_error());
        }
        let len = usize::try_from(ret).unwrap_or(usize::MAX);
        if len > buf.len() {
            return Ok(Datagram::Overlong {
                len,
                kept: buf.len(),
            });
        }
        Ok(Datagram::Whole(len))
    }

    /// Send one datagram together with the descriptors it carries.
    ///
    /// The descriptors ride in a single `SCM_RIGHTS` control message, which
    /// is what makes them descriptors in the receiver rather than numbers:
    /// the kernel installs them in the receiving process, so nothing here
    /// depends on the two sides sharing a descriptor table. The datagram
    /// itself is sent exactly as [`SeqPacketSocket::send`] would, all or
    /// nothing and with `MSG_NOSIGNAL`.
    ///
    /// Use [`SeqPacketSocket::send`] for a message that carries none; this
    /// refuses an empty descriptor list rather than quietly sending a
    /// datagram with no control message, because a caller that reached for
    /// this call and passed nothing has made a mistake worth hearing about.
    pub fn send_with_fds(&self, datagram: &[u8], fds: &[BorrowedFd<'_>]) -> io::Result<()> {
        if fds.is_empty() || fds.len() > MAX_PASSED_FDS {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "a datagram carrying descriptors carries 1 to {MAX_PASSED_FDS} of them, \
                     not {}",
                    fds.len()
                ),
            ));
        }
        if datagram.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "an empty datagram reads as the peer having closed its end",
            ));
        }
        let payload = u32::try_from(size_of::<RawFd>() * fds.len())
            .map_err(|_| io::Error::other("descriptor list does not fit a control message"))?;
        // SAFETY: CMSG_SPACE is arithmetic on its argument and touches no
        // memory.
        let space = unsafe { libc::CMSG_SPACE(payload) } as usize;
        let mut control = [0u64; CONTROL_WORDS];
        if space > size_of::<[u64; CONTROL_WORDS]>() {
            return Err(io::Error::other(format!(
                "{} descriptors need {space} bytes of control message, past the {} reserved",
                fds.len(),
                size_of::<[u64; CONTROL_WORDS]>()
            )));
        }
        let mut iov = libc::iovec {
            iov_base: datagram.as_ptr().cast::<libc::c_void>().cast_mut(),
            iov_len: datagram.len(),
        };
        // SAFETY: a zeroed msghdr is a valid one with no name, no control
        // message and no flags; every field this call uses is set below.
        let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
        msg.msg_iov = std::ptr::addr_of_mut!(iov);
        msg.msg_iovlen = 1;
        msg.msg_control = control.as_mut_ptr().cast();
        msg.msg_controllen = space as _;
        // SAFETY: msg_control points at `control`, which is 8-byte aligned
        // and at least `space` bytes, and msg_controllen is that space, so
        // the header CMSG_FIRSTHDR returns lies inside the buffer. The
        // descriptors are copied into CMSG_DATA, which CMSG_LEN has already
        // accounted for, one RawFd at a time.
        unsafe {
            let cmsg = libc::CMSG_FIRSTHDR(std::ptr::addr_of!(msg));
            if cmsg.is_null() {
                return Err(io::Error::other(
                    "the kernel's control message header did not fit a buffer sized for it",
                ));
            }
            (*cmsg).cmsg_level = libc::SOL_SOCKET;
            (*cmsg).cmsg_type = libc::SCM_RIGHTS;
            (*cmsg).cmsg_len = libc::CMSG_LEN(payload) as _;
            let data = libc::CMSG_DATA(cmsg);
            for (index, fd) in fds.iter().enumerate() {
                let raw = fd.as_raw_fd();
                std::ptr::copy_nonoverlapping(
                    std::ptr::addr_of!(raw).cast::<u8>(),
                    data.add(index * size_of::<RawFd>()),
                    size_of::<RawFd>(),
                );
            }
        }
        // SAFETY: msg describes the datagram and the control message built
        // above, both of which outlive the call, and the result is checked
        // before it is used.
        let ret = unsafe {
            libc::sendmsg(
                self.fd.as_raw_fd(),
                std::ptr::addr_of!(msg),
                libc::MSG_NOSIGNAL,
            )
        };
        if ret < 0 {
            return Err(io::Error::last_os_error());
        }
        let sent = usize::try_from(ret).unwrap_or(0);
        if sent != datagram.len() {
            return Err(io::Error::other(format!(
                "sent {sent} of {} bytes of one datagram",
                datagram.len()
            )));
        }
        Ok(())
    }

    /// Receive one datagram and the descriptors it carried, up to `max_fds`.
    ///
    /// This is the most security-sensitive call in the crate, because the
    /// privileged side runs it on ancillary data chosen by the untrusted
    /// peer. Four things are therefore not taken on trust:
    ///
    /// * **The count.** At most `max_fds` are accepted, and the control
    ///   buffer has room for one more than that, so a peer sending a
    ///   descriptor too many is refused by count rather than silently
    ///   truncated. The exact number a given message is defined to carry is
    ///   checked by the message, with [`crate::wire::expect_fd_count`];
    ///   this call enforces only the bound.
    /// * **Close-on-exec.** `MSG_CMSG_CLOEXEC` sets the flag as the kernel
    ///   installs each descriptor, so there is no window in which a
    ///   descriptor the peer chose could survive an `exec` of this process.
    ///   Setting it afterwards with `fcntl` would leave exactly that window.
    /// * **The kind of control message.** Anything that is not
    ///   `SOL_SOCKET`/`SCM_RIGHTS` is refused rather than skipped: a peer
    ///   that attached credentials or an unknown message has sent something
    ///   this protocol does not define, and ignoring it would be a decision
    ///   made for the peer's benefit.
    /// * **Truncation.** `MSG_CTRUNC` means the kernel dropped part of the
    ///   control data, and any descriptor it dropped was closed as it went.
    ///   That is refused, because the message that arrived is not the message
    ///   that was sent.
    ///
    /// Descriptors that arrive on a datagram this call goes on to refuse are
    /// owned the moment they are collected, so they are closed as the error
    /// returns rather than leaked.
    ///
    /// An oversized datagram is refused here. A side that owes the peer an
    /// answer wants [`SeqPacketSocket::recv_allowing_overlong_with_fds`]
    /// instead, which makes the same four checks and reports that case rather
    /// than ending on it.
    pub fn recv_with_fds(
        &self,
        buf: &mut [u8],
        max_fds: usize,
    ) -> io::Result<(usize, Vec<OwnedFd>)> {
        if max_fds == 0 || max_fds > MAX_PASSED_FDS {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "a receive expecting descriptors expects 1 to {MAX_PASSED_FDS}, not {max_fds}"
                ),
            ));
        }
        match self.receive_with_fds(buf, max_fds)? {
            (Datagram::Whole(len), fds) => Ok((len, fds)),
            (Datagram::Overlong { len, .. }, _) => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "peer sent a {len}-byte datagram into a {}-byte buffer",
                    buf.len()
                ),
            )),
        }
    }

    /// Receive one datagram and its descriptors, reporting an oversized one
    /// instead of refusing it.
    ///
    /// The descriptor-carrying counterpart of
    /// [`SeqPacketSocket::recv_allowing_overlong`], and the receive a serving
    /// loop uses for every datagram once any message it may be sent carries a
    /// descriptor. The plain receive has no control buffer, so the kernel
    /// closes and discards descriptors it was sent as it delivers the
    /// datagram: a loop that uses it cannot refuse an unexpected descriptor,
    /// because by the time it could look there is nothing left to refuse.
    ///
    /// Every check [`SeqPacketSocket::recv_with_fds`] documents is made here,
    /// and the bound is [`MAX_PASSED_FDS`] because a serving loop does not
    /// know which message arrived until it has read the opcode. How many a
    /// given message is defined to carry -- which for most of them is none --
    /// is the caller's check, with [`crate::wire::expect_fd_count`].
    pub fn recv_allowing_overlong_with_fds(
        &self,
        buf: &mut [u8],
    ) -> io::Result<(Datagram, Vec<OwnedFd>)> {
        self.receive_with_fds(buf, MAX_PASSED_FDS)
    }

    /// The one `recvmsg` both of the calls above are made of.
    ///
    /// It makes every check that is about the control message and leaves the
    /// one that is about the datagram's length to the caller, which is the
    /// only thing the two differ in. The order matters and is preserved for
    /// both: a datagram that is oversized *and* carried a descriptor too many
    /// is refused for the descriptor, because that is the check whose failure
    /// says something about the peer's intentions.
    ///
    /// `max_fds` is bounded by the caller. This is private, and the two
    /// callers pass [`MAX_PASSED_FDS`] or a value they have already measured
    /// against it.
    fn receive_with_fds(
        &self,
        buf: &mut [u8],
        max_fds: usize,
    ) -> io::Result<(Datagram, Vec<OwnedFd>)> {
        // One descriptor past what is accepted, so that one too many is a
        // refusal by count instead of a truncated control message.
        let room = u32::try_from(size_of::<RawFd>() * (max_fds + 1))
            .map_err(|_| io::Error::other("descriptor bound does not fit a control message"))?;
        // SAFETY: CMSG_SPACE is arithmetic on its argument.
        let space = unsafe { libc::CMSG_SPACE(room) } as usize;
        let mut control = [0u64; CONTROL_WORDS];
        if space > size_of::<[u64; CONTROL_WORDS]>() {
            return Err(io::Error::other(format!(
                "a bound of {max_fds} descriptors needs {space} bytes of control message, past \
                 the {} reserved",
                size_of::<[u64; CONTROL_WORDS]>()
            )));
        }
        let mut iov = libc::iovec {
            iov_base: buf.as_mut_ptr().cast(),
            iov_len: buf.len(),
        };
        // SAFETY: as in send_with_fds, a zeroed msghdr is a valid one.
        let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
        msg.msg_iov = std::ptr::addr_of_mut!(iov);
        msg.msg_iovlen = 1;
        msg.msg_control = control.as_mut_ptr().cast();
        msg.msg_controllen = space as _;
        // SAFETY: msg describes `buf` and `control`, both of which outlive
        // the call. `MSG_TRUNC` makes an oversized datagram's real length
        // visible, as it does for the plain receive; `MSG_CMSG_CLOEXEC` sets
        // the flag on each descriptor as it is installed.
        let ret = unsafe {
            libc::recvmsg(
                self.fd.as_raw_fd(),
                std::ptr::addr_of_mut!(msg),
                libc::MSG_TRUNC | libc::MSG_CMSG_CLOEXEC,
            )
        };
        if ret < 0 {
            return Err(io::Error::last_os_error());
        }
        let len = usize::try_from(ret).unwrap_or(usize::MAX);

        // Collect first, so every descriptor the kernel installed is owned
        // by something that closes it before any check below returns.
        let mut fds = Vec::new();
        let mut wrong_kind = None;
        // SAFETY: the iteration is the documented CMSG_FIRSTHDR/CMSG_NXTHDR
        // walk over the control buffer the kernel just filled, and
        // msg_controllen is what it reported writing, which bounds the walk.
        // A cmsg_len smaller than its own header saturates the payload to
        // zero rather than wrapping, so the copy loop does not run at all on
        // a length the kernel did not produce.
        unsafe {
            let mut cmsg = libc::CMSG_FIRSTHDR(std::ptr::addr_of!(msg));
            while !cmsg.is_null() {
                if (*cmsg).cmsg_level != libc::SOL_SOCKET || (*cmsg).cmsg_type != libc::SCM_RIGHTS {
                    wrong_kind = Some(((*cmsg).cmsg_level, (*cmsg).cmsg_type));
                } else {
                    let header = libc::CMSG_LEN(0) as usize;
                    let total = (*cmsg).cmsg_len as usize;
                    let payload = total.saturating_sub(header);
                    let data = libc::CMSG_DATA(cmsg);
                    for index in 0..payload / size_of::<RawFd>() {
                        let mut raw: RawFd = -1;
                        std::ptr::copy_nonoverlapping(
                            data.add(index * size_of::<RawFd>()),
                            std::ptr::addr_of_mut!(raw).cast::<u8>(),
                            size_of::<RawFd>(),
                        );
                        fds.push(OwnedFd::from_raw_fd(raw));
                    }
                }
                cmsg = libc::CMSG_NXTHDR(std::ptr::addr_of_mut!(msg), cmsg);
            }
        }

        if msg.msg_flags & libc::MSG_CTRUNC != 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "the peer's control message was truncated, so descriptors it sent were discarded",
            ));
        }
        if let Some((level, kind)) = wrong_kind {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("the peer attached a control message of level {level} and type {kind}"),
            ));
        }
        if fds.len() > max_fds {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "the peer attached {} descriptors to one datagram, past the {max_fds} \
                     this message may carry",
                    fds.len()
                ),
            ));
        }
        if len > buf.len() {
            return Ok((
                Datagram::Overlong {
                    len,
                    kept: buf.len(),
                },
                fds,
            ));
        }
        Ok((Datagram::Whole(len), fds))
    }

    /// The granted send buffer, as the kernel reports it.
    pub fn send_buffer_size(&self) -> io::Result<u32> {
        option_as_u32(self.int_option(libc::SO_SNDBUF)?)
    }

    /// The granted receive buffer, as the kernel reports it.
    pub fn recv_buffer_size(&self) -> io::Result<u32> {
        option_as_u32(self.int_option(libc::SO_RCVBUF)?)
    }

    /// Ask for a send buffer of `bytes`. The kernel grants what it likes;
    /// read it back with [`SeqPacketSocket::send_buffer_size`].
    pub fn set_send_buffer_size(&self, bytes: u32) -> io::Result<()> {
        self.set_int_option(libc::SO_SNDBUF, bytes)
    }

    /// Ask for a receive buffer of `bytes`. The kernel grants what it likes;
    /// read it back with [`SeqPacketSocket::recv_buffer_size`].
    pub fn set_recv_buffer_size(&self, bytes: u32) -> io::Result<()> {
        self.set_int_option(libc::SO_RCVBUF, bytes)
    }

    /// Give up on a `recv` that has waited this long.
    ///
    /// A privileged process that waits forever on an untrusted peer is a
    /// hang, so the side that can afford to time out should.
    ///
    /// A timeout under a microsecond is refused rather than rounded. The
    /// option is a `timeval`, and `{0, 0}` means *no* timeout to the kernel,
    /// so rounding down would quietly remove the bound a caller was asking
    /// to tighten -- the one failure this setting exists to prevent.
    pub fn set_recv_timeout(&self, timeout: Duration) -> io::Result<()> {
        self.set_timeout(libc::SO_RCVTIMEO, "receive", timeout)
    }

    /// Give up on a `send` that has waited this long.
    ///
    /// The receive side is the obvious one to bound, but it is not the only
    /// unbounded wait on the socket. `SOCK_SEQPACKET` blocks a `send` whose
    /// datagram will not fit in the peer's receive buffer, so a peer that
    /// stops reading holds the sender in the kernel for as long as it likes
    /// -- the same hang as a peer that stops answering, reached from the
    /// other direction. A privileged process must bound both.
    pub fn set_send_timeout(&self, timeout: Duration) -> io::Result<()> {
        self.set_timeout(libc::SO_SNDTIMEO, "send", timeout)
    }

    /// Set one of the two `timeval` timeouts.
    ///
    /// A timeout under a microsecond is refused rather than rounded, for the
    /// reason given on [`SeqPacketSocket::set_recv_timeout`].
    fn set_timeout(&self, option: libc::c_int, what: &str, timeout: Duration) -> io::Result<()> {
        if timeout.as_micros() == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("a {what} timeout below one microsecond would mean no timeout at all"),
            ));
        }
        let timeval = libc::timeval {
            tv_sec: libc::time_t::try_from(timeout.as_secs())
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "timeout too large"))?,
            tv_usec: libc::suseconds_t::from(timeout.subsec_micros()),
        };
        let len = u32::try_from(std::mem::size_of::<libc::timeval>())
            .map_err(|_| io::Error::other("timeval size does not fit a socklen_t"))?;
        // SAFETY: the pointer and length describe one timeval, which is what
        // both timeout options expect, and the result is checked.
        let ret = unsafe {
            libc::setsockopt(
                self.fd.as_raw_fd(),
                libc::SOL_SOCKET,
                option,
                std::ptr::addr_of!(timeval).cast(),
                len,
            )
        };
        if ret < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    /// Ask the kernel for buffers large enough to carry the largest block
    /// the protocol permits.
    ///
    /// Both ends have to do this, and the reason is not symmetry for its own
    /// sake. The ceiling a side can offer is the buffer it was *granted*,
    /// and the default grant is smaller than the largest block this protocol
    /// defines -- so a side that never asks silently caps the negotiation
    /// below the protocol's own maximum, whatever the other side can manage.
    /// The cap is invisible in a default configuration, where the block is
    /// far below either figure, and would surface much later as a ceiling
    /// nobody chose.
    ///
    /// The kernel grants what it likes: it clamps the request to `wmem_max`
    /// and then doubles it, so the figure that matters is always the one
    /// read back afterwards and never the one asked for. A refusal is not
    /// fatal either -- the negotiation simply settles lower -- so a caller
    /// that has nowhere to report the error may ignore it.
    pub fn request_largest_buffers(&self) -> io::Result<()> {
        self.set_send_buffer_size(WANTED_SOCKET_BUFFER)?;
        self.set_recv_buffer_size(WANTED_SOCKET_BUFFER)
    }

    /// The largest single datagram this end can send or receive.
    ///
    /// Both directions are accounted for by taking the smaller of the two
    /// granted buffers, so the figure means the same thing whichever way a
    /// datagram is travelling, and the init exchange can settle on the
    /// smaller of the two sides' figures without further qualification.
    pub fn max_datagram(&self) -> io::Result<u32> {
        let send = self.send_buffer_size()?;
        let recv = self.recv_buffer_size()?;
        Ok(send.min(recv).saturating_sub(DATAGRAM_OVERHEAD))
    }

    /// Read an integer socket option at `SOL_SOCKET`.
    fn int_option(&self, name: libc::c_int) -> io::Result<libc::c_int> {
        let mut value: libc::c_int = 0;
        let mut len = u32::try_from(std::mem::size_of::<libc::c_int>())
            .map_err(|_| io::Error::other("c_int size does not fit a socklen_t"))?;
        // SAFETY: value is a c_int and len is its size, which is what an
        // integer socket option expects; both outlive the call, and the
        // result is checked before value is read.
        let ret = unsafe {
            libc::getsockopt(
                self.fd.as_raw_fd(),
                libc::SOL_SOCKET,
                name,
                std::ptr::addr_of_mut!(value).cast(),
                std::ptr::addr_of_mut!(len),
            )
        };
        if ret < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(value)
    }

    /// Set an integer socket option at `SOL_SOCKET`.
    fn set_int_option(&self, name: libc::c_int, value: u32) -> io::Result<()> {
        let value = libc::c_int::try_from(value)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "option value too large"))?;
        let len = u32::try_from(std::mem::size_of::<libc::c_int>())
            .map_err(|_| io::Error::other("c_int size does not fit a socklen_t"))?;
        // SAFETY: value is a c_int and len is its size, which is what an
        // integer socket option expects; both outlive the call, and the
        // result is checked.
        let ret = unsafe {
            libc::setsockopt(
                self.fd.as_raw_fd(),
                libc::SOL_SOCKET,
                name,
                std::ptr::addr_of!(value).cast(),
                len,
            )
        };
        if ret < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
}

impl AsRawFd for SeqPacketSocket {
    fn as_raw_fd(&self) -> RawFd {
        self.fd.as_raw_fd()
    }
}

impl AsFd for SeqPacketSocket {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.fd.as_fd()
    }
}

impl From<SeqPacketSocket> for OwnedFd {
    fn from(socket: SeqPacketSocket) -> Self {
        socket.fd
    }
}

/// Convert a socket option's `c_int` to the unsigned size it represents.
fn option_as_u32(value: libc::c_int) -> io::Result<u32> {
    u32::try_from(value).map_err(|_| io::Error::other("socket option is negative"))
}

/// The `SO_TYPE` of a descriptor, which is an error if it is not a socket.
fn socket_type_of(fd: RawFd) -> io::Result<libc::c_int> {
    let mut value: libc::c_int = 0;
    let mut len = u32::try_from(std::mem::size_of::<libc::c_int>())
        .map_err(|_| io::Error::other("c_int size does not fit a socklen_t"))?;
    // SAFETY: value is a c_int and len is its size, which is what SO_TYPE
    // expects; both outlive the call, and the result is checked before value
    // is read.
    let ret = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_TYPE,
            std::ptr::addr_of_mut!(value).cast(),
            std::ptr::addr_of_mut!(len),
        )
    };
    if ret < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(value)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::net::{UnixDatagram, UnixStream};

    #[test]
    fn a_pair_is_seqpacket_and_close_on_exec() {
        let (a, b) = SeqPacketSocket::pair().expect("socketpair");
        assert_eq!(
            socket_type_of(a.as_raw_fd()).expect("SO_TYPE"),
            libc::SOCK_SEQPACKET
        );
        assert_eq!(
            socket_type_of(b.as_raw_fd()).expect("SO_TYPE"),
            libc::SOCK_SEQPACKET
        );
        // SAFETY: a owns a live descriptor and F_GETFD only reads its flags.
        let flags = unsafe { libc::fcntl(a.as_raw_fd(), libc::F_GETFD) };
        assert!(flags >= 0, "fcntl failed: {}", io::Error::last_os_error());
        assert_eq!(flags & libc::FD_CLOEXEC, libc::FD_CLOEXEC);
    }

    /// The reason this module exists at all: neither of the standard
    /// library's socket pair constructors can be asked for SEQPACKET, so if
    /// one of them ever grows the ability this test is where it will show up.
    #[test]
    fn the_standard_library_offers_only_stream_and_datagram() {
        let (stream, _other) = UnixStream::pair().expect("UnixStream::pair");
        assert_eq!(
            socket_type_of(stream.as_raw_fd()).expect("SO_TYPE"),
            libc::SOCK_STREAM
        );
        let (datagram, _other) = UnixDatagram::pair().expect("UnixDatagram::pair");
        assert_eq!(
            socket_type_of(datagram.as_raw_fd()).expect("SO_TYPE"),
            libc::SOCK_DGRAM
        );
    }

    #[test]
    fn from_fd_refuses_a_descriptor_that_is_not_seqpacket() {
        let (stream, _other) = UnixStream::pair().expect("UnixStream::pair");
        let err = SeqPacketSocket::from_fd(OwnedFd::from(stream)).expect_err("not seqpacket");
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
    }

    #[test]
    fn from_fd_accepts_an_inherited_seqpacket_descriptor() {
        let (a, _b) = SeqPacketSocket::pair().expect("socketpair");
        let adopted = SeqPacketSocket::from_fd(OwnedFd::from(a)).expect("adopts");
        assert_eq!(
            socket_type_of(adopted.as_raw_fd()).expect("SO_TYPE"),
            libc::SOCK_SEQPACKET
        );
    }

    #[test]
    fn message_boundaries_survive() {
        let (a, b) = SeqPacketSocket::pair().expect("socketpair");
        a.send(&[1u8; 100]).expect("send");
        a.send(&[2u8; 7]).expect("send");
        let mut buf = [0u8; 4096];
        assert_eq!(b.recv(&mut buf).expect("recv"), 100);
        assert_eq!(buf[0], 1);
        assert_eq!(b.recv(&mut buf).expect("recv"), 7);
        assert_eq!(buf[0], 2);
    }

    #[test]
    fn an_oversized_datagram_is_an_error_not_a_truncation() {
        let (a, b) = SeqPacketSocket::pair().expect("socketpair");
        a.send(&[0u8; 100]).expect("send");
        let mut buf = [0u8; 10];
        let err = b.recv(&mut buf).expect_err("oversized datagram");
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    }

    /// Send `datagram` and receive it back, or return `None` if the kernel
    /// could not find the memory for it.
    ///
    /// A datagram of the default ceiling is several hundred kilobytes, which
    /// the kernel must allocate as one physically contiguous `skb` -- an
    /// order-7 allocation at 416 KiB. On a host whose free memory is
    /// fragmented that allocation fails with `ENOBUFS`, which says nothing
    /// about the size being derived correctly and is not a property this
    /// crate can assert. The protocol never asks for it either: the
    /// negotiation caps a block at 64 KiB, two orders of magnitude below the
    /// sizes that need a high-order allocation.
    fn round_trip(a: &SeqPacketSocket, b: &SeqPacketSocket, datagram: &[u8]) -> Option<Vec<u8>> {
        match a.send(datagram) {
            Ok(()) => {}
            Err(err) if err.raw_os_error() == Some(libc::ENOBUFS) => return None,
            Err(err) => panic!("send of {} bytes failed: {err:?}", datagram.len()),
        }
        let mut buf = vec![0u8; datagram.len()];
        assert_eq!(b.recv(&mut buf).expect("recv"), datagram.len());
        Some(buf)
    }

    #[test]
    fn a_datagram_of_the_derived_maximum_really_sends() {
        let (a, b) = SeqPacketSocket::pair().expect("socketpair");
        let max = a.max_datagram().expect("max datagram") as usize;
        assert!(
            max >= 4096,
            "default socket buffer is unexpectedly small: {max}"
        );
        match round_trip(&a, &b, &vec![0xC3u8; max]) {
            Some(got) => assert_eq!(got[max - 1], 0xC3),
            None => {
                // The host could not allocate a datagram that size. What the
                // protocol will actually ask of this socket still has to go
                // through, and that is the assertion worth keeping here.
                let block = crate::wire::DEFAULT_BLOCK_SIZE as usize + READ_REPLY_LEN;
                let got = round_trip(&a, &b, &vec![0xC3u8; block])
                    .expect("a full negotiated block sends");
                assert_eq!(got[block - 1], 0xC3);
            }
        }
    }

    #[test]
    fn the_derived_maximum_tracks_a_smaller_buffer() {
        let (a, b) = SeqPacketSocket::pair().expect("socketpair");
        a.set_send_buffer_size(2048).expect("set SO_SNDBUF");
        b.set_recv_buffer_size(2048).expect("set SO_RCVBUF");
        let max = a.max_datagram().expect("max datagram");
        assert!(max < 65536, "a 2 KiB request granted a large buffer: {max}");
        // The block this buffer settles on is what a read reply will actually
        // carry, so that is the size worth proving still fits.
        let block = crate::wire::negotiate_block_size(max, max).expect("usable block");
        let datagram = crate::wire::READ_REPLY_LEN + block as usize;
        a.send(&vec![0x5Au8; datagram])
            .expect("a negotiated block still sends");
        let mut buf = vec![0u8; datagram];
        assert_eq!(b.recv(&mut buf).expect("recv"), datagram);
    }

    #[test]
    fn a_closed_peer_is_an_error_not_a_signal() {
        let (a, b) = SeqPacketSocket::pair().expect("socketpair");
        drop(b);
        let err = a.send(&[0u8; 16]).expect_err("the peer is gone");
        assert_eq!(err.raw_os_error(), Some(libc::EPIPE));
    }

    #[test]
    fn a_closed_peer_reads_as_end_of_stream() {
        let (a, b) = SeqPacketSocket::pair().expect("socketpair");
        drop(a);
        let mut buf = [0u8; 64];
        assert_eq!(b.recv(&mut buf).expect("recv"), 0);
    }

    #[test]
    fn a_recv_timeout_expires_rather_than_waiting() {
        let (a, _b) = SeqPacketSocket::pair().expect("socketpair");
        a.set_recv_timeout(Duration::from_millis(50))
            .expect("set SO_RCVTIMEO");
        let mut buf = [0u8; 64];
        let err = a.recv(&mut buf).expect_err("nothing was sent");
        assert!(
            matches!(
                err.kind(),
                io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
            ),
            "unexpected kind: {err:?}"
        );
    }

    #[test]
    fn a_send_timeout_expires_rather_than_blocking_on_a_peer_that_stopped_reading() {
        // The sending runs on its own thread with a watchdog, because the
        // failure this guards against is an unbounded block: without the
        // timeout the send never returns, and a test that waits for it
        // would hang the suite instead of failing it. A hung run says far
        // less than a failed one, and costs whatever the CI timeout is.
        let (done, waiting) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let (a, b) = SeqPacketSocket::pair().expect("socketpair");
            a.set_send_buffer_size(2048).expect("set SO_SNDBUF");
            b.set_recv_buffer_size(2048).expect("set SO_RCVBUF");
            a.set_send_timeout(Duration::from_millis(50))
                .expect("set SO_SNDTIMEO");
            // `b` never reads, so its receive buffer fills and the send
            // blocks. The loop is bounded so that a kernel which never
            // blocks is a failure rather than a spin.
            let datagram = vec![0u8; 512];
            for _ in 0..1000 {
                match a.send(&datagram) {
                    Ok(()) => continue,
                    Err(err) => {
                        let _ = done.send(Some(err.kind()));
                        return;
                    }
                }
            }
            let _ = done.send(None);
        });
        match waiting.recv_timeout(Duration::from_secs(10)) {
            Ok(Some(kind)) => assert!(
                matches!(kind, io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut),
                "unexpected kind: {kind:?}"
            ),
            Ok(None) => panic!("a 2 KiB receive buffer accepted 1000 datagrams without blocking"),
            // The thread is still blocked in `send` and stays that way
            // until the process ends, which is what the bound is supposed
            // to make impossible.
            Err(_) => panic!("the send did not give up: SO_SNDTIMEO is not bounding it"),
        }
    }

    #[test]
    fn a_timeout_that_would_round_to_no_timeout_is_refused() {
        // `{0, 0}` means wait forever, so accepting these would turn the
        // tightest possible bound into none at all.
        let (a, _b) = SeqPacketSocket::pair().expect("socketpair");
        for timeout in [Duration::ZERO, Duration::from_nanos(999)] {
            // Both directions: the option and the trap are the same.
            let err = a.set_recv_timeout(timeout).expect_err("refused");
            assert_eq!(err.kind(), io::ErrorKind::InvalidInput, "{err}");
            let err = a.set_send_timeout(timeout).expect_err("refused");
            assert_eq!(err.kind(), io::ErrorKind::InvalidInput, "{err}");
        }
        // One microsecond is representable, so it is accepted and the
        // socket really does stop waiting.
        a.set_recv_timeout(Duration::from_micros(1))
            .expect("one microsecond");
        a.set_send_timeout(Duration::from_micros(1))
            .expect("one microsecond");
        let mut buf = [0u8; 64];
        assert!(a.recv(&mut buf).is_err(), "a 1 us timeout should expire");
    }

    #[test]
    fn an_overlong_datagram_keeps_its_head_for_the_side_that_must_answer() {
        let (a, b) = SeqPacketSocket::pair().expect("socketpair");
        let sent: Vec<u8> = (0..300u32).map(|i| (i % 251) as u8).collect();
        a.send(&sent).expect("send");
        let mut buf = [0u8; 64];
        match b
            .recv_allowing_overlong(&mut buf)
            .expect("the datagram arrived")
        {
            Datagram::Overlong { len, kept } => {
                assert_eq!(len, sent.len(), "the real length is reported");
                assert_eq!(kept, buf.len(), "the buffer was filled");
                assert_eq!(&buf[..], &sent[..buf.len()], "the head is the head");
            }
            other => panic!("expected an overlong datagram, got {other:?}"),
        }
        // The strict call, which the privileged side uses, still refuses it.
        a.send(&sent).expect("send");
        let err = b.recv(&mut buf).expect_err("oversized datagram");
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    }
    /// The buffer each side asks for has to be able to carry the largest
    /// block the protocol permits.
    ///
    /// The negotiation aims for the smaller default rather than this
    /// ceiling, so nothing today depends on the figure being this large.
    /// That is the point: raising the default later should be a change to
    /// one constant, not a discovery that the sockets were never sized for
    /// it.
    #[test]
    fn the_wanted_buffer_covers_the_largest_block() {
        let ceiling = WANTED_SOCKET_BUFFER - DATAGRAM_OVERHEAD;
        assert!(
            ceiling - READ_REPLY_LEN as u32 >= MAX_BLOCK_SIZE,
            "the requested buffer cannot carry the protocol's largest block"
        );
    }
    /// Asking for the largest buffers grows a socket that was made smaller.
    #[test]
    fn requesting_the_largest_buffers_grows_a_small_socket() {
        let (socket, _peer) = SeqPacketSocket::pair().expect("pair");
        socket.set_send_buffer_size(4096).expect("shrink send");
        socket.set_recv_buffer_size(4096).expect("shrink recv");
        let small = socket.max_datagram().expect("small");
        socket.request_largest_buffers().expect("ask");
        let asked = socket.max_datagram().expect("asked");
        assert!(
            asked > small,
            "asking did not grow the buffers: {small} then {asked}"
        );
    }

    /// Whether a descriptor has close-on-exec set.
    fn is_cloexec(fd: RawFd) -> bool {
        // SAFETY: fd is live for the duration of the call and F_GETFD only
        // reads its flags.
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
        assert!(flags >= 0, "fcntl failed: {}", io::Error::last_os_error());
        flags & libc::FD_CLOEXEC == libc::FD_CLOEXEC
    }

    /// A descriptor worth passing: one end of a stream whose other end the
    /// test keeps, so what arrives can be proved to be the same object
    /// rather than merely a number.
    fn passable_pair() -> (UnixStream, OwnedFd) {
        let (keep, give) = UnixStream::pair().expect("UnixStream::pair");
        (keep, OwnedFd::from(give))
    }

    #[test]
    fn a_passed_descriptor_arrives_as_the_same_object_and_close_on_exec() {
        use std::io::{Read, Write};

        let (a, b) = SeqPacketSocket::pair().expect("socketpair");
        let (mut keep, give) = passable_pair();
        a.send_with_fds(b"hello", &[give.as_fd()])
            .expect("send with a descriptor");

        let mut buf = [0u8; 64];
        let (len, fds) = b
            .recv_with_fds(&mut buf, 1)
            .expect("recv with a descriptor");
        assert_eq!(&buf[..len], b"hello", "the datagram arrived beside the fd");
        assert_eq!(fds.len(), 1);
        assert!(
            is_cloexec(fds[0].as_raw_fd()),
            "a received descriptor must not survive an exec"
        );

        // The same object: a write on the end the test kept is readable on
        // the end that crossed the socket.
        let mut received = UnixStream::from(fds.into_iter().next().expect("one fd"));
        keep.write_all(b"ping").expect("write on the kept end");
        let mut got = [0u8; 4];
        received
            .read_exact(&mut got)
            .expect("read on the passed end");
        assert_eq!(&got, b"ping");
    }

    #[test]
    fn a_datagram_carrying_too_many_descriptors_is_refused() {
        // The count is the sender's, so a receiver expecting one must refuse
        // two rather than adopt the first and leak the second. The control
        // buffer has room for the extra one precisely so this is a refusal
        // by count and not a truncation.
        let (a, b) = SeqPacketSocket::pair().expect("socketpair");
        let (_keep_one, one) = passable_pair();
        let (_keep_two, two) = passable_pair();
        send_raw_fds(&a, b"two", &[one.as_raw_fd(), two.as_raw_fd()]);

        let mut buf = [0u8; 64];
        let err = b
            .recv_with_fds(&mut buf, 1)
            .expect_err("two descriptors where one was expected");
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert!(err.to_string().contains("2 descriptors"), "{err}");
    }

    #[test]
    fn a_datagram_carrying_no_descriptor_is_received_and_then_refused_by_its_message() {
        // A peer can always send a datagram with no control message at all,
        // so the bound cannot refuse it: what refuses it is the message's own
        // expected count. The receive reports zero rather than inventing one.
        let (a, b) = SeqPacketSocket::pair().expect("socketpair");
        a.send(b"bare").expect("plain send");
        let mut buf = [0u8; 64];
        let (len, fds) = b.recv_with_fds(&mut buf, 1).expect("the datagram arrived");
        assert_eq!(&buf[..len], b"bare");
        assert!(fds.is_empty());
        assert_eq!(
            crate::wire::expect_fd_count("open request", 1, fds.len()),
            Err(crate::wire::ProtocolError::DescriptorCount {
                message: "open request",
                expected: 1,
                got: 0
            })
        );
    }

    #[test]
    fn send_with_fds_refuses_a_list_that_is_empty_or_past_the_bound() {
        let (a, _b) = SeqPacketSocket::pair().expect("socketpair");
        let err = a.send_with_fds(b"x", &[]).expect_err("no descriptors");
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        let (_keep_one, one) = passable_pair();
        let (_keep_two, two) = passable_pair();
        let err = a
            .send_with_fds(b"x", &[one.as_fd(), two.as_fd()])
            .expect_err("past the bound");
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        // An empty datagram is indistinguishable from a closed peer, so it
        // is refused whatever it carries.
        let err = a
            .send_with_fds(b"", &[one.as_fd()])
            .expect_err("empty datagram");
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
    }

    #[test]
    fn recv_with_fds_refuses_a_bound_it_cannot_honour() {
        let (a, _b) = SeqPacketSocket::pair().expect("socketpair");
        let mut buf = [0u8; 16];
        for max in [0, MAX_PASSED_FDS + 1] {
            let err = a
                .recv_with_fds(&mut buf, max)
                .expect_err("an unusable bound");
            assert_eq!(err.kind(), io::ErrorKind::InvalidInput, "{err}");
        }
    }

    #[test]
    fn a_datagram_overrunning_the_buffer_is_refused_even_with_a_descriptor() {
        let (a, b) = SeqPacketSocket::pair().expect("socketpair");
        let (_keep, give) = passable_pair();
        a.send_with_fds(&[0u8; 200], &[give.as_fd()])
            .expect("send with a descriptor");
        let mut buf = [0u8; 10];
        let err = b
            .recv_with_fds(&mut buf, 1)
            .expect_err("oversized datagram");
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert!(err.to_string().contains("200-byte datagram"), "{err}");
    }

    /// A serving loop takes every datagram with the same receive, so that one
    /// receive has to be right about all four cases: a plain message, a
    /// message with a descriptor, a message with a descriptor it should not
    /// have, and a message too long for the buffer.
    #[test]
    fn the_overlong_reporting_receive_also_collects_descriptors() {
        let (a, b) = SeqPacketSocket::pair().expect("socketpair");
        let mut buf = [0u8; 32];

        a.send(b"plain").expect("plain send");
        let (received, fds) = b
            .recv_allowing_overlong_with_fds(&mut buf)
            .expect("a plain datagram");
        assert_eq!(received, Datagram::Whole(5));
        assert!(fds.is_empty());

        let (mut keep, give) = passable_pair();
        a.send_with_fds(b"carrying", &[give.as_fd()])
            .expect("send with a descriptor");
        let (received, fds) = b
            .recv_allowing_overlong_with_fds(&mut buf)
            .expect("a datagram with a descriptor");
        assert_eq!(received, Datagram::Whole(8));
        assert_eq!(fds.len(), 1);
        assert!(
            is_cloexec(fds[0].as_raw_fd()),
            "a received descriptor must not survive an exec"
        );
        // The same object, so what arrived is the file the sender chose and
        // not a number that happened to be free.
        let mut arrived = UnixStream::from(fds.into_iter().next().expect("one descriptor"));
        std::io::Write::write_all(&mut keep, b"through").expect("write on the kept end");
        let mut echo = [0u8; 7];
        std::io::Read::read_exact(&mut arrived, &mut echo).expect("read on the passed end");
        assert_eq!(&echo, b"through");

        // An oversized datagram is reported rather than refused, which is the
        // whole reason the serving loop cannot use `recv_with_fds`: it owes
        // the peer a refusal addressed by the id in the prefix it kept.
        a.send(&[7u8; 200]).expect("an oversized datagram");
        let (received, fds) = b
            .recv_allowing_overlong_with_fds(&mut buf)
            .expect("an oversized datagram is reported");
        assert_eq!(
            received,
            Datagram::Overlong {
                len: 200,
                kept: buf.len()
            }
        );
        assert!(fds.is_empty());
    }

    /// A descriptor too many is refused by both receives, and by the same
    /// check: the bound belongs to the socket, and only the datagram's length
    /// is decided differently.
    #[test]
    fn the_overlong_reporting_receive_still_refuses_a_descriptor_too_many() {
        let (a, b) = SeqPacketSocket::pair().expect("socketpair");
        let (_keep_one, one) = passable_pair();
        let (_keep_two, two) = passable_pair();
        send_raw_fds(&a, b"two", &[one.as_raw_fd(), two.as_raw_fd()]);
        let mut buf = [0u8; 32];
        let err = b
            .recv_allowing_overlong_with_fds(&mut buf)
            .expect_err("two descriptors where at most one may arrive");
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert!(err.to_string().contains("2 descriptors"), "{err}");
    }

    /// Send `fds` as `SCM_RIGHTS` without the bound `send_with_fds` applies.
    ///
    /// A hostile peer is under no obligation to use this crate, so a test for
    /// what the receiver does with a message the sender would refuse to build
    /// has to build it the way the kernel would accept it.
    fn send_raw_fds(socket: &SeqPacketSocket, datagram: &[u8], fds: &[RawFd]) {
        let payload = (size_of::<RawFd>() * fds.len()) as u32;
        // SAFETY: CMSG_SPACE is arithmetic on its argument.
        let space = unsafe { libc::CMSG_SPACE(payload) } as usize;
        let mut control = vec![0u64; space.div_ceil(8)];
        let mut iov = libc::iovec {
            iov_base: datagram.as_ptr().cast::<libc::c_void>().cast_mut(),
            iov_len: datagram.len(),
        };
        // SAFETY: a zeroed msghdr is valid; every field used is set below.
        let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
        msg.msg_iov = std::ptr::addr_of_mut!(iov);
        msg.msg_iovlen = 1;
        msg.msg_control = control.as_mut_ptr().cast();
        msg.msg_controllen = space as _;
        // SAFETY: the control buffer is 8-byte aligned and at least `space`
        // bytes, which is what msg_controllen says, so the header and its
        // data lie inside it.
        let ret = unsafe {
            let cmsg = libc::CMSG_FIRSTHDR(std::ptr::addr_of!(msg));
            (*cmsg).cmsg_level = libc::SOL_SOCKET;
            (*cmsg).cmsg_type = libc::SCM_RIGHTS;
            (*cmsg).cmsg_len = libc::CMSG_LEN(payload) as _;
            let data = libc::CMSG_DATA(cmsg);
            for (index, fd) in fds.iter().enumerate() {
                std::ptr::copy_nonoverlapping(
                    std::ptr::addr_of!(*fd).cast::<u8>(),
                    data.add(index * size_of::<RawFd>()),
                    size_of::<RawFd>(),
                );
            }
            libc::sendmsg(
                socket.as_raw_fd(),
                std::ptr::addr_of!(msg),
                libc::MSG_NOSIGNAL,
            )
        };
        assert!(ret >= 0, "sendmsg failed: {}", io::Error::last_os_error());
    }

    /// A pair has already asked, so asking again changes nothing.
    ///
    /// The ceiling a side can offer in the negotiation is the buffer it was
    /// granted, and the default grant is below the largest block this
    /// protocol defines -- so a pair that did not ask would leave the
    /// negotiation unable to reach that block however small the request.
    /// Comparing a fresh pair against the same pair after an explicit ask
    /// says whether the constructor did it, without naming a figure that
    /// depends on the host's own limits.
    #[test]
    fn a_pair_has_already_asked_for_the_largest_buffers() {
        let (socket, _peer) = SeqPacketSocket::pair().expect("pair");
        let fresh = socket.max_datagram().expect("fresh");
        socket.request_largest_buffers().expect("ask again");
        assert_eq!(
            socket.max_datagram().expect("asked"),
            fresh,
            "a fresh pair was not already sized: asking again changed it"
        );
    }
}
