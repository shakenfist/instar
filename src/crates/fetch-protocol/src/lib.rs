//! The channel between instar's privileged host process and an untrusted
//! fetcher that serves image bytes to it.
//!
//! The host process holds `/dev/kvm` and the user's credentials; the fetcher
//! holds whatever it takes to produce bytes, and is assumed hostile. The two
//! are joined by one `AF_UNIX`/`SOCK_SEQPACKET` socket and nothing else: no
//! shared memory, no filesystem path, no serialisation library. Everything
//! the privileged side parses is a fixed-size `#[repr(C)]` header followed by
//! opaque bytes, and every decode bounds-checks the datagram against the
//! header's own size before it reads a single field. The one variable-length
//! message, [`OpenRequest`], travels the other way: the privileged side
//! builds it and the fetcher parses it.
//!
//! The model is borrowed from virtio-blk and NBD -- capacity discovered at
//! init, offset-addressed reads, a typed status rather than a bare errno,
//! request ids with replies that need not arrive in order -- but neither
//! mechanism is: a virtqueue would hand the untrusted side a writable
//! mapping the privileged side dereferences, and speaking real NBD would
//! mean parsing a negotiated, extensible protocol from a hostile peer. The
//! shape is worth stealing; the implementations are not.
//!
//! # What is deliberately absent
//!
//! There is no free-form text anywhere on the wire. A failure is a value
//! from [`Status`], and the sentence a user eventually reads is written by
//! the privileged side from that value. A reason string from the fetcher
//! would be attacker-influenced text heading for a terminal, and would need
//! sanitising, length bounds and encoding validation in the one process that
//! can least afford a parsing mistake. The fetcher's own stderr remains
//! available for diagnostics that never become part of the protocol.
//!
//! # Layout
//!
//! * [`wire`] -- the message headers, their encode and decode, the status
//!   vocabulary, and the block-size negotiation.
//! * [`client`] -- the privileged side's reader: init exchange, then
//!   `read_at` over request and reply datagrams.
//! * [`reconnect`] -- how a remote source's connection is replaced, and the
//!   one bound both ends put on replacing it.
//! * [`socket`] -- the `SOCK_SEQPACKET` socketpair, descriptor passing, and
//!   the handful of `libc` calls it takes to own one safely.
//!
//! # Descriptors, not paths or addresses
//!
//! A source further away than a file is opened with [`OpenRequest`], which
//! carries the scheme, the `Host` value and the request target the privileged
//! side built, and an already-connected socket as `SCM_RIGHTS`. A fetcher
//! therefore never learns an address and never makes a socket: when a
//! connection fails it sends a [`ReconnectRequest`] and the privileged side
//! connects again, to the address it pinned. The descriptor count of each such
//! message is part of its definition and is checked against it, because the
//! count is chosen by the sender.

pub mod client;
pub mod reconnect;
pub mod socket;
pub mod wire;

pub use client::{FetchClient, DEFAULT_REPLY_TIMEOUT};
pub use reconnect::{Reconnector, CONNECT_TIMEOUT, MAX_UNANSWERED_CONNECTIONS};
pub use socket::{Datagram, SeqPacketSocket, DATAGRAM_OVERHEAD, MAX_PASSED_FDS};
pub use wire::{
    expect_fd_count, negotiate_block_size, peek_opcode, DrainReply, DrainRequest, InitReply,
    InitRequest, OpenRequest, ProtocolError, ReadReply, ReadRequest, ReconnectReply,
    ReconnectRequest, Scheme, Status, BLOCK_SIZE_GRANULARITY, DEFAULT_BLOCK_SIZE,
    DRAIN_REPLY_FD_COUNT, DRAIN_REPLY_LEN, DRAIN_REQUEST_FD_COUNT, DRAIN_REQUEST_LEN,
    INIT_REPLY_LEN, INIT_REQUEST_LEN, MAGIC, MAX_BLOCK_SIZE, MAX_HOST_LEN, MAX_OPEN_REQUEST_LEN,
    MAX_REQUEST_TARGET_LEN, MAX_SOURCE_CAPACITY, MAX_TRUST_ANCHOR_LEN, MIN_BLOCK_SIZE,
    OPCODE_DRAIN, OPCODE_READ, OPCODE_RECONNECT, OPEN_FLAG_DRAIN, OPEN_REQUEST_FD_COUNT,
    OPEN_REQUEST_HEADER_LEN, READ_REPLY_LEN, READ_REQUEST_FD_COUNT, READ_REQUEST_LEN,
    RECONNECT_REPLY_FD_COUNT, RECONNECT_REPLY_LEN, RECONNECT_REQUEST_LEN, VERSION,
};
