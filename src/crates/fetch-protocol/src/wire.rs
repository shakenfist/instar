//! The wire format: the message headers, a typed status, and the block-size
//! negotiation.
//!
//! # Endianness
//!
//! Every multi-byte field is little-endian on the wire, written with
//! `to_le_bytes` and read with `from_le_bytes`. The socket never leaves the
//! machine, so native order would work on every host instar supports, but
//! being explicit makes the layout below a documented fact rather than a
//! property of whichever machine did the build, and it keeps a captured
//! datagram -- a fuzz corpus entry, say -- meaningful on any host.
//!
//! # Layout
//!
//! Each header is `#[repr(C)]` with no implicit padding: the structs are
//! laid out so that every field is naturally aligned and the total size is a
//! multiple of the alignment without the compiler inserting anything. The
//! unit tests assert `size_of` and the offset of every field, so a reordering
//! that would have changed the wire format breaks a test instead.
//!
//! No datagram is ever reinterpreted as one of these structs. Decoding reads
//! one field at a time from the bytes and validates as it goes, which is what
//! lets a status field be a real enum: a value outside the enum becomes an
//! error rather than an invalid discriminant sitting in a live struct. The
//! layout is `#[repr(C)]` so that the offsets are a stated contract and the
//! tests can hold the encoder to them, not so that anything can be cast.
//!
//! ```text
//! InitRequest      16 bytes   magic 0   version 4   max_datagram 8   flags 12
//! InitReply        32 bytes   magic 0   version 4   status 8   block_size 12
//!                             capacity 16   flags 24
//! ReadRequest      32 bytes   opcode 0   length 4   id 8   offset 16   flags 24
//! ReadReply        24 bytes   opcode 0   status 4   id 8   length 16   flags 20
//! OpenRequest      24 + body  magic 0   version 4   scheme 8   host_len 12
//!                             target_len 14   anchor_len 16   flags 20
//! ReconnectRequest 24 bytes   opcode 0   attempt 4   id 8   flags 16
//! ReconnectReply   24 bytes   opcode 0   status 4   id 8   flags 16
//! DrainRequest     16 bytes   opcode 0   flags 4   id 8
//! DrainReply       32 bytes   opcode 0   status 4   id 8   written 16
//!                             flags 24
//! ```
//!
//! A read reply's payload follows its header in the same datagram, so the
//! datagram is exactly `READ_REPLY_LEN + length` bytes long. An open
//! request's three variable-length fields follow its header in the same
//! datagram, in the order the header declares their lengths. Every other
//! message is exactly its header length; trailing bytes are a protocol error
//! rather than something to ignore, because nothing this crate sends produces
//! them.
//!
//! # Descriptors
//!
//! Three messages carry a descriptor as `SCM_RIGHTS` ancillary data rather
//! than in their payload: an [`OpenRequest`] carries the connected socket the
//! fetcher is to speak over, a successful [`ReconnectReply`] carries its
//! replacement, and a [`DrainRequest`] carries the file a whole body is to be
//! appended to. The descriptor count is part of each message's definition and
//! is checked against it -- see [`expect_fd_count`] -- because the count is
//! chosen by the sender and a privileged receiver must not adopt whatever
//! arrived. A [`DrainReply`] carries none, and that zero is checked the same
//! way rather than assumed: it is the one message the fetcher sends in an
//! exchange where descriptors travel. [`crate::socket`] owns the
//! `sendmsg`/`recvmsg` half of it.
//!
//! # Where the messages live
//!
//! The four messages that read an already-open source are here, with the
//! status vocabulary, the error type and the negotiation. The five that a
//! source further away than a file needs -- [`OpenRequest`],
//! [`ReconnectRequest`], [`ReconnectReply`], [`DrainRequest`] and
//! [`DrainReply`] -- are in the `remote` submodule and re-exported. What puts
//! them together is not that they open something, because draining a body
//! does not: each belongs to an exchange that passes a descriptor or carries
//! a variable-length field, which is where the invariants the fixed headers
//! do not have come from. The layout table above covers all of them, since a
//! reader wanting the format wants one table.
//!
//! A `flags` field exists so that a later flag bit needs neither a new
//! message nor a version bump, and a peer that sets a bit this build does not
//! know is refused rather than guessed at. One bit has since been spent:
//! [`OPEN_FLAG_DRAIN`] on an open request says the source will be poured into
//! a file whole. Every other bit of every `flags` field is reserved and must
//! be zero.

use std::fmt;
use std::io;
use std::mem::size_of;

mod remote;

pub use remote::{
    expect_fd_count, DrainReply, DrainRequest, OpenRequest, ReconnectReply, ReconnectRequest,
    Scheme, DRAIN_REPLY_FD_COUNT, DRAIN_REPLY_LEN, DRAIN_REQUEST_FD_COUNT, DRAIN_REQUEST_LEN,
    MAX_HOST_LEN, MAX_OPEN_REQUEST_LEN, MAX_REQUEST_TARGET_LEN, MAX_TRUST_ANCHOR_LEN, OPCODE_DRAIN,
    OPCODE_RECONNECT, OPEN_FLAG_DRAIN, OPEN_REQUEST_FD_COUNT, OPEN_REQUEST_HEADER_LEN,
    RECONNECT_REPLY_FD_COUNT, RECONNECT_REPLY_LEN, RECONNECT_REQUEST_LEN,
};

/// Magic at the head of both init messages.
///
/// Chosen so that the little-endian encoding reads as `INFT` in a hexdump of
/// the datagram, which is the form a person debugging a desynchronised
/// channel actually sees.
pub const MAGIC: u32 = u32::from_le_bytes(*b"INFT");

/// Version of this wire format.
///
/// A mismatch is fatal and names both versions: the fetcher is found by
/// probing the executable's own directory and then the packaged library
/// directory, so a development build talking to a packaged fetcher (or the
/// reverse) is a mistake that will happen, and it is far cheaper to detect
/// here than to debug as a stream of nonsense headers.
pub const VERSION: u32 = 2;

/// Opcode of a read request.
///
/// Values 2 and 3 are reserved for the flush and capacity-requery messages
/// the model this protocol borrows from has; a request carrying either is
/// refused today, which is what lets a fetcher answer with
/// [`Status::Unsupported`] rather than guessing.
pub const OPCODE_READ: u32 = 1;

/// The opcode of a datagram that has not been decoded yet, or `None` if it is
/// too short to carry one.
///
/// Every message of this protocol begins with its opcode, which is what lets a
/// serving loop route a datagram to the decoder that can read it. Routing on
/// the opcode is not a convenience: the messages differ in length and in what
/// they carry, so decoding a datagram as the wrong one refuses it for the
/// wrong reason -- a drain request read as a read request is a request with an
/// unknown opcode, and a peer told that would be told this build does not
/// speak a message it speaks.
///
/// It says nothing about whether the opcode is one this build defines. That
/// is the decoder's answer, and a value nothing defines still has to reach a
/// decoder so that the refusal carries the request's id.
pub fn peek_opcode(datagram: &[u8]) -> Option<u32> {
    if datagram.len() < size_of::<u32>() {
        return None;
    }
    Some(get_u32(datagram, 0))
}

/// Block size both ends can carry without asking the kernel for a larger
/// socket buffer, and the size the guest's own reads actually are.
///
/// It is the fallback when no negotiated size is available. The negotiated
/// ceiling is usually larger; see [`negotiate_block_size`].
pub const DEFAULT_BLOCK_SIZE: u32 = 65536;

/// Largest block size the negotiation will settle on, however much socket
/// buffer the kernel grants.
///
/// A larger datagram buys less than it costs: the payload has to be copied
/// either way, and a block this size already amortises a round trip over
/// four of the guest's reads.
pub const MAX_BLOCK_SIZE: u32 = 262_144;

/// Smallest usable block size: one traditional sector.
///
/// A negotiation that cannot reach this is refused outright rather than
/// settling on something that would split every read into hundreds of round
/// trips.
pub const MIN_BLOCK_SIZE: u32 = 512;

/// The negotiated block size is rounded down to a multiple of this, so that
/// a split read stays sector-aligned whatever the socket buffer happened to
/// allow.
pub const BLOCK_SIZE_GRANULARITY: u32 = 512;

/// The largest capacity a source may be said to have: the largest file
/// offset, `i64::MAX`.
///
/// Nothing else in instar bounds an image's size, so this is the one place a
/// size chosen elsewhere is checked before it becomes a device size. It is
/// not a policy about how big an image may be: no object has more bytes than
/// a signed offset can name, so a larger figure is not a large image but a
/// malformed answer. Unrefused, a capacity near `u64::MAX` wraps to zero when
/// the privileged side rounds a length up to a whole sector, and the image is
/// then reported as empty rather than refused.
///
/// It lives in the wire crate because both ends measure against it: the
/// fetcher refuses a server that states such a size in a `Content-Range`,
/// which is where the better message comes from, and the privileged side
/// refuses an init reply carrying one, which is where the invariant is
/// actually held. The fetcher is the untrusted half of the partition, so a
/// bound it alone applied would bound only a hostile server and not a hostile
/// fetcher.
pub const MAX_SOURCE_CAPACITY: u64 = i64::MAX as u64;

/// First status value reserved for later use and refused today.
///
/// **The reserved range is empty.** Values 6 to 11 were reserved for a
/// fetcher that speaks to something further away than a file, and all six are
/// now defined on [`Status`]; 12 to 15 were defined after them, without
/// having been reserved first, because four further things a remote source
/// can do turned out to need a sentence each. So there is nothing between the
/// last defined status and the first value a peer may not send. The two
/// constants are kept rather than deleted because the range is the mechanism
/// -- reserving the next batch is a change to these numbers and to the enum,
/// and the test that walks the range keeps working whether it is empty or
/// not.
pub const RESERVED_STATUS_FIRST: u32 = 16;

/// Last status value reserved for later use and refused today.
///
/// Below [`RESERVED_STATUS_FIRST`], which is what an empty range looks like.
/// See that constant.
pub const RESERVED_STATUS_LAST: u32 = 15;

/// Size of an encoded [`InitRequest`].
pub const INIT_REQUEST_LEN: usize = 16;

/// Size of an encoded [`InitReply`].
pub const INIT_REPLY_LEN: usize = 32;

/// Size of an encoded [`ReadRequest`].
pub const READ_REQUEST_LEN: usize = 32;

/// Descriptors a ReadRequest carries: none.
pub const READ_REQUEST_FD_COUNT: usize = 0;

/// Size of an encoded [`ReadReply`] header, before its payload.
pub const READ_REPLY_LEN: usize = 24;

/// How a request ended.
///
/// The vocabulary is a closed set owned by the privileged side. It is rich
/// enough to be acted on -- a range error is the host's own bug, an I/O error
/// is the source's -- and it cannot carry a payload, which is the point: the
/// sentence a user reads is written here, from a number, never by the peer.
///
/// Values 6 to 11 were reserved for a fetcher that speaks to something
/// further away than a file, in the order `NOT_FOUND`, `FORBIDDEN`,
/// `RANGE_UNSUPPORTED`, `SOURCE_CHANGED`, `NETWORK`, `TIMEOUT`. All six are
/// now defined, in that order, with `NOT_PINNABLE` following them at 12,
/// `REDIRECTED` at 13, `OVERLOADED` at 14 and `NO_CONTENT_LENGTH` at 15, so
/// the reserved range is empty; see [`RESERVED_STATUS_FIRST`]. Adding the next
/// one is the same deliberate change it always was: this enum,
/// [`Status::from_u32`], and the sentence the privileged side renders from the
/// number.
///
/// Ten of these describe a remote source, and none of them carries anything
/// the source said. A server's status line, its reason phrase, its headers
/// and its body all stop at the fetcher; what crosses the socket is one of
/// these numbers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum Status {
    /// The request was satisfied in full.
    Ok = 0,
    /// The request was malformed: a reserved field set, a length past the
    /// negotiated maximum, an offset and length that overflow.
    BadRequest = 1,
    /// The request was well formed but asks for something this fetcher does
    /// not implement, such as an opcode from a later version.
    Unsupported = 2,
    /// The requested range lies outside the capacity the fetcher advertised.
    OutOfRange = 3,
    /// The source ended before the requested length; the reply carries the
    /// bytes that did exist, and the privileged side decides whether a short
    /// read is survivable.
    ShortRead = 4,
    /// Reading the source failed.
    IoError = 5,
    /// The source does not exist: the remote end answered that there is
    /// nothing at the target that was asked for.
    NotFound = 6,
    /// The source exists but access to it was refused.
    Forbidden = 7,
    /// The source cannot serve a byte range, and answered a ranged request
    /// with its whole body instead.
    ///
    /// Distinct from [`Self::Unsupported`], which is this fetcher declining
    /// something: here the fetcher works and the *source* cannot do what
    /// reading an image a block at a time requires.
    RangeUnsupported = 8,
    /// The source changed while it was being read, so the bytes already read
    /// and the bytes still to come are not from one image.
    SourceChanged = 9,
    /// Reaching the source failed, and retrying did not fix it.
    Network = 10,
    /// The source did not answer inside the time it was given.
    ///
    /// Distinct from the privileged side's own read deadline: this is the
    /// fetcher reporting that it gave up on the source, which is a failure it
    /// can name, rather than the privileged side giving up on the fetcher,
    /// which is a silence it can only time.
    Timeout = 11,
    /// The source offers nothing to pin it to, so it is refused when it is
    /// opened.
    ///
    /// Every read after the first is made conditional on a validator the
    /// source issued, which is how a source changing part-way through is
    /// noticed. A source that issues none cannot be watched that way, and
    /// reading it would mean trusting that thousands of round trips all saw
    /// one image.
    ///
    /// Distinct from [`Self::Redirected`]: the two have nothing in common but
    /// being refused at open, and one status would give them one sentence.
    NotPinnable = 12,
    /// The source answered with a redirect, which is never followed, so it is
    /// refused when it is opened.
    ///
    /// Following one would mean requesting from a host the privileged side
    /// never resolved, never screened against the address policy and never
    /// connected to -- which is the whole of what the policy is for. So the
    /// redirect is a refusal, and the sentence rendered for it tells the user
    /// to pass the URL it leads to.
    ///
    /// It had been [`Self::Unsupported`], which is this fetcher declining
    /// something it does not implement -- a later version's opcode, a
    /// protocol version it does not speak. A redirect is a thing the *source*
    /// did, and sharing a number with those meant sharing their sentence,
    /// which named no redirect and offered nothing to do about one.
    Redirected = 13,
    /// The source asked to be asked again later: it is rate-limiting
    /// requests, or is temporarily unable to serve them.
    ///
    /// Its own number for the reason the two above have theirs, and the
    /// reason is sharper here. Every read after the open is conditional on
    /// the validator the open pinned, so without a number of its own this
    /// answer mid-read is indistinguishable from the object having been
    /// replaced, and a user is told their image changed underneath a read
    /// when all that happened was a server declining to be read this fast. A
    /// statement about the request rate is not a statement about the object,
    /// so it cannot share a number with one.
    ///
    /// Distinct from [`Self::Timeout`], which is the source not answering,
    /// and from [`Self::Network`], which is the connection to it failing:
    /// here the source answered promptly, and what it said was "not now".
    Overloaded = 14,
    /// The source did not say how large the object is, so it is refused when
    /// it is opened.
    ///
    /// A body whose length is known only once it ends cannot be checked
    /// against anything: the size the privileged side capped the copy at, the
    /// size it measures afterwards and the count the fetcher reports have no
    /// declared figure to agree with, and a truncated object is then
    /// indistinguishable from a complete one. Reading one would also mean
    /// decoding a chunked transfer inside the confined process, which is new
    /// network parsing in the half of instar that faces the network.
    ///
    /// Distinct from [`Self::RangeUnsupported`], which is a source that
    /// declines to serve a window of a body whose size it did state. A source
    /// can be either, both or neither, and the two are answered differently.
    NoContentLength = 15,
}

impl Status {
    /// The wire value of this status.
    pub const fn as_u32(self) -> u32 {
        self as u32
    }

    /// Decode a wire value, refusing anything this version does not define.
    pub fn from_u32(raw: u32) -> Result<Self, ProtocolError> {
        match raw {
            0 => Ok(Self::Ok),
            1 => Ok(Self::BadRequest),
            2 => Ok(Self::Unsupported),
            3 => Ok(Self::OutOfRange),
            4 => Ok(Self::ShortRead),
            5 => Ok(Self::IoError),
            6 => Ok(Self::NotFound),
            7 => Ok(Self::Forbidden),
            8 => Ok(Self::RangeUnsupported),
            9 => Ok(Self::SourceChanged),
            10 => Ok(Self::Network),
            11 => Ok(Self::Timeout),
            12 => Ok(Self::NotPinnable),
            13 => Ok(Self::Redirected),
            14 => Ok(Self::Overloaded),
            15 => Ok(Self::NoContentLength),
            _ => Err(ProtocolError::UnknownStatus { status: raw }),
        }
    }
}

/// Everything that can be wrong with a datagram, or with a negotiation.
///
/// Each variant carries numbers this side computed or read, never text from
/// the peer, so rendering one cannot put a peer's bytes on a terminal.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProtocolError {
    /// The datagram is shorter than the header it claims to be.
    ShortDatagram {
        /// Which message was expected, as a literal from this crate.
        message: &'static str,
        /// Bytes the header needs.
        need: usize,
        /// Bytes the datagram actually carried.
        got: usize,
    },
    /// The datagram is longer than the message it claims to be.
    TrailingBytes {
        /// Which message was expected, as a literal from this crate.
        message: &'static str,
        /// Bytes beyond the end of the message.
        extra: usize,
    },
    /// An init message did not start with [`MAGIC`].
    BadMagic {
        /// The magic that was there instead.
        found: u32,
    },
    /// The peer speaks a different version of this protocol.
    ///
    /// Both ends link this crate, so the versions differ only when the two
    /// binaries came from different builds. The rendered sentence names the
    /// two sides as "this build" and "the peer" so that it reads correctly
    /// whichever end of the socket produced it.
    VersionMismatch {
        /// The version this build speaks.
        ours: u32,
        /// The version the peer claims.
        theirs: u32,
    },
    /// A request carried an opcode this version does not define.
    UnknownOpcode {
        /// The opcode that was asked for.
        opcode: u32,
        /// The request id, so that a fetcher can refuse the request by id
        /// rather than dropping it and leaving the peer waiting.
        id: u64,
    },
    /// A reply carried a status value this version does not define.
    UnknownStatus {
        /// The status that was claimed.
        status: u32,
    },
    /// A field reserved for later use was not zero.
    ReservedNotZero {
        /// Which field, as a literal from this crate.
        field: &'static str,
    },
    /// A length exceeds the negotiated maximum.
    LengthTooLarge {
        /// The length that was asked for or claimed.
        length: u32,
        /// The maximum in force.
        max: u32,
    },
    /// An offset and length together overflow a 64-bit offset.
    OffsetOverflow {
        /// The offset asked for.
        offset: u64,
        /// The length asked for.
        length: u32,
    },
    /// A read reply claims more payload than its datagram carries.
    PayloadTruncated {
        /// Payload bytes the header claims.
        claimed: u32,
        /// Payload bytes present after the header.
        available: usize,
    },
    /// The socket buffers on the two sides cannot carry a usable block.
    BlockSizeUnusable {
        /// The largest datagram the smaller side can manage.
        max_datagram: u32,
    },
    /// The peer proposed a block smaller than [`MIN_BLOCK_SIZE`].
    ///
    /// Distinct from [`Self::BlockSizeUnusable`], which is a socket buffer
    /// too small to carry the minimum: here the buffers are irrelevant and
    /// the peer simply named a figure below the floor.
    BlockSizeTooSmall {
        /// The block size the peer proposed.
        block_size: u32,
    },
    /// An open request named a scheme this version does not define.
    UnknownScheme {
        /// The scheme that was claimed.
        scheme: u32,
    },
    /// A variable-length field is longer than this protocol allows.
    ///
    /// Separate from [`Self::LengthTooLarge`], which is a transfer measured
    /// against a negotiated block: these bounds are constants, because the
    /// open exchange happens before anything is negotiated.
    FieldTooLong {
        /// Which field, as a literal from this crate.
        field: &'static str,
        /// The length the header claimed.
        len: usize,
        /// The bound in force.
        max: usize,
    },
    /// A peer claimed a capacity above [`MAX_SOURCE_CAPACITY`].
    ///
    /// Separate from [`Self::LengthTooLarge`], which measures one transfer
    /// against the negotiated block: this is the size of the whole source,
    /// measured against a constant, and a figure that fails it is one no
    /// object can have.
    CapacityTooLarge {
        /// The capacity the peer claimed.
        capacity: u64,
        /// The bound in force.
        max: u64,
    },
    /// A field that cannot be meaningfully empty was empty.
    FieldEmpty {
        /// Which field, as a literal from this crate.
        field: &'static str,
    },
    /// A text field carried a byte outside printable ASCII.
    ///
    /// The fetcher puts the host and the request target into a `Host` header
    /// and a request line, so a control byte in either is a request-smuggling
    /// attempt rather than an unusual name. Refusing the whole range is
    /// cheaper to reason about than enumerating what each field permits, and
    /// nothing instar can legitimately address needs more.
    FieldNotPrintableAscii {
        /// Which field, as a literal from this crate.
        field: &'static str,
        /// Where in the field the byte was, so the complaint is locatable
        /// without quoting the byte itself.
        offset: usize,
    },
    /// A request target did not begin with `/`.
    ///
    /// The privileged side builds the target, so an origin-form path is the
    /// only shape it can produce; anything else would be an absolute URI or
    /// an authority, which is a different request than the one that was
    /// policed.
    TargetNotAbsolute,
    /// A message arrived with a number of descriptors that is not the number
    /// its definition carries.
    ///
    /// Including none, and including more than one. The count comes from the
    /// sender, so a receiver that adopted whatever arrived would be letting
    /// the sender choose how many descriptors it installs.
    DescriptorCount {
        /// Which message, as a literal from this crate.
        message: &'static str,
        /// Descriptors the message is defined to carry.
        expected: usize,
        /// Descriptors that arrived.
        got: usize,
    },
    /// The peer proposed a block that is not a whole number of sectors.
    ///
    /// The negotiation rounds its own answer down to
    /// [`BLOCK_SIZE_GRANULARITY`] so that a split read stays sector
    /// aligned. A peer's proposal has to satisfy the same rule to be
    /// accepted, because the alignment is a property this side relies on
    /// rather than one it can assume the peer honoured.
    BlockSizeMisaligned {
        /// The block size the peer proposed.
        block_size: u32,
    },
}

impl fmt::Display for ProtocolError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ShortDatagram { message, need, got } => write!(
                f,
                "fetch {message} datagram is {got} bytes, short of its {need}-byte header"
            ),
            Self::TrailingBytes { message, extra } => {
                write!(
                    f,
                    "fetch {message} datagram has {extra} unexpected trailing bytes"
                )
            }
            Self::BadMagic { found } => {
                write!(
                    f,
                    "fetch init datagram has magic {found:#010x}, expected {MAGIC:#010x}"
                )
            }
            Self::VersionMismatch { ours, theirs } => write!(
                f,
                "fetch protocol version mismatch: this build speaks version {ours}, \
                 the peer speaks version {theirs}"
            ),
            Self::UnknownOpcode { opcode, id } => {
                write!(f, "fetch request {id} carries unknown opcode {opcode}")
            }
            Self::UnknownStatus { status } => {
                write!(f, "fetch reply carries unknown status {status}")
            }
            Self::ReservedNotZero { field } => {
                write!(f, "fetch {field} is reserved and must be zero")
            }
            Self::LengthTooLarge { length, max } => write!(
                f,
                "fetch transfer of {length} bytes exceeds the negotiated maximum of {max}"
            ),
            Self::OffsetOverflow { offset, length } => write!(
                f,
                "fetch read of {length} bytes at offset {offset} overflows a 64-bit offset"
            ),
            Self::PayloadTruncated { claimed, available } => write!(
                f,
                "fetch read reply claims {claimed} payload bytes but carries {available}"
            ),
            Self::BlockSizeUnusable { max_datagram } => write!(
                f,
                "a socket buffer allowing only {max_datagram}-byte datagrams cannot carry a \
                 {MIN_BLOCK_SIZE}-byte block"
            ),
            Self::BlockSizeTooSmall { block_size } => write!(
                f,
                "the peer proposed a {block_size}-byte block, below the \
                 {MIN_BLOCK_SIZE}-byte minimum"
            ),
            Self::CapacityTooLarge { capacity, max } => write!(
                f,
                "the peer claims a source of {capacity} bytes, past the {max} a file offset \
                 can name"
            ),
            Self::UnknownScheme { scheme } => {
                write!(f, "fetch open request names unknown scheme {scheme}")
            }
            Self::FieldTooLong { field, len, max } => write!(
                f,
                "fetch {field} is {len} bytes, past the {max}-byte maximum this protocol carries"
            ),
            Self::FieldEmpty { field } => {
                write!(f, "fetch {field} is empty")
            }
            Self::FieldNotPrintableAscii { field, offset } => write!(
                f,
                "fetch {field} has a byte at offset {offset} that is not printable ASCII"
            ),
            Self::TargetNotAbsolute => {
                write!(f, "fetch open request target does not begin with a slash")
            }
            Self::DescriptorCount {
                message,
                expected,
                got,
            } => write!(
                f,
                "fetch {message} carries {got} descriptors, not the {expected} it is defined to"
            ),
            Self::BlockSizeMisaligned { block_size } => write!(
                f,
                "the peer proposed a {block_size}-byte block, which is not a multiple of \
                 {BLOCK_SIZE_GRANULARITY}"
            ),
        }
    }
}

impl std::error::Error for ProtocolError {}

impl From<ProtocolError> for io::Error {
    fn from(err: ProtocolError) -> Self {
        io::Error::new(io::ErrorKind::InvalidData, err.to_string())
    }
}

/// Settle on a block size from what each side can actually carry.
///
/// Both arguments are the largest single datagram that side can send or
/// receive, which each side reads back from the kernel rather than deriving
/// from a sysctl: the granted socket buffer is not the value that was asked
/// for, and the ceiling it implies is not derivable from the sysctl by
/// inspection. The smaller side wins, the read reply's header is deducted,
/// the result is rounded down to [`BLOCK_SIZE_GRANULARITY`], and anything
/// below [`MIN_BLOCK_SIZE`] is refused rather than used.
///
/// The result is capped at [`DEFAULT_BLOCK_SIZE`] rather than at
/// [`MAX_BLOCK_SIZE`], so a well-provisioned pair settles on the default
/// instead of the largest block the protocol permits. A block above 64 KiB
/// buys nothing while the guest's own request is at most that size: it only
/// changes how a larger read is divided, and it would hold a receive buffer
/// four times the size for payloads that never arrive. Reading ahead
/// happens below the protocol, inside the fetcher, by fetching more over
/// HTTP than the block being answered; it cannot be several requests in
/// flight, because the fetcher has one connection it does not open itself,
/// no thread and no multiplexing syscall. [`MAX_BLOCK_SIZE`] remains the
/// ceiling the wire format and the socket buffers are built to reach, so
/// raising the default later is a change to this one constant and not to
/// the protocol.
pub fn negotiate_block_size(ours: u32, theirs: u32) -> Result<u32, ProtocolError> {
    let datagram = ours.min(theirs);
    let payload = datagram.saturating_sub(READ_REPLY_LEN as u32);
    let capped = payload.min(DEFAULT_BLOCK_SIZE);
    let aligned = capped - (capped % BLOCK_SIZE_GRANULARITY);
    if aligned < MIN_BLOCK_SIZE {
        return Err(ProtocolError::BlockSizeUnusable {
            max_datagram: datagram,
        });
    }
    Ok(aligned)
}

/// Read a little-endian `u32` at a constant offset.
///
/// Callers length-check the datagram against the whole header before reading
/// any field, and every call site uses a constant offset inside that header,
/// so the slicing cannot be out of range. The layout tests pin those
/// constants to the struct they describe.
fn get_u32(buf: &[u8], off: usize) -> u32 {
    let mut raw = [0u8; 4];
    raw.copy_from_slice(&buf[off..off + 4]);
    u32::from_le_bytes(raw)
}

/// Read a little-endian `u16` at a constant offset. See [`get_u32`].
fn get_u16(buf: &[u8], off: usize) -> u16 {
    let mut raw = [0u8; 2];
    raw.copy_from_slice(&buf[off..off + 2]);
    u16::from_le_bytes(raw)
}

/// Read a little-endian `u64` at a constant offset. See [`get_u32`].
fn get_u64(buf: &[u8], off: usize) -> u64 {
    let mut raw = [0u8; 8];
    raw.copy_from_slice(&buf[off..off + 8]);
    u64::from_le_bytes(raw)
}

/// Write a little-endian `u32` at a constant offset into a fixed-size buffer.
fn put_u32(buf: &mut [u8], off: usize, value: u32) {
    buf[off..off + 4].copy_from_slice(&value.to_le_bytes());
}

/// Write a little-endian `u16` at a constant offset into a fixed-size buffer.
fn put_u16(buf: &mut [u8], off: usize, value: u16) {
    buf[off..off + 2].copy_from_slice(&value.to_le_bytes());
}

/// Write a little-endian `u64` at a constant offset into a fixed-size buffer.
fn put_u64(buf: &mut [u8], off: usize, value: u64) {
    buf[off..off + 8].copy_from_slice(&value.to_le_bytes());
}

/// Check a payload-free message's length exactly.
fn check_exact(message: &'static str, need: usize, got: usize) -> Result<(), ProtocolError> {
    if got < need {
        return Err(ProtocolError::ShortDatagram { message, need, got });
    }
    if got > need {
        return Err(ProtocolError::TrailingBytes {
            message,
            extra: got - need,
        });
    }
    Ok(())
}

/// The first datagram: what the privileged side can carry, and who it is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(C)]
pub struct InitRequest {
    /// Always [`MAGIC`].
    pub magic: u32,
    /// Always [`VERSION`] on a message this build sends.
    pub version: u32,
    /// Largest single datagram this side can send or receive.
    pub max_datagram: u32,
    /// Reserved; must be zero.
    pub flags: u32,
}

impl InitRequest {
    const MAGIC_OFF: usize = 0;
    const VERSION_OFF: usize = 4;
    const MAX_DATAGRAM_OFF: usize = 8;
    const FLAGS_OFF: usize = 12;

    /// A well-formed init request advertising what this side can carry.
    pub fn new(max_datagram: u32) -> Self {
        Self {
            magic: MAGIC,
            version: VERSION,
            max_datagram,
            flags: 0,
        }
    }

    /// Encode to its datagram.
    pub fn encode(&self) -> [u8; INIT_REQUEST_LEN] {
        let mut out = [0u8; INIT_REQUEST_LEN];
        put_u32(&mut out, Self::MAGIC_OFF, self.magic);
        put_u32(&mut out, Self::VERSION_OFF, self.version);
        put_u32(&mut out, Self::MAX_DATAGRAM_OFF, self.max_datagram);
        put_u32(&mut out, Self::FLAGS_OFF, self.flags);
        out
    }

    /// Decode a datagram received from the privileged side.
    pub fn decode(datagram: &[u8]) -> Result<Self, ProtocolError> {
        check_exact("init request", INIT_REQUEST_LEN, datagram.len())?;
        let magic = get_u32(datagram, Self::MAGIC_OFF);
        if magic != MAGIC {
            return Err(ProtocolError::BadMagic { found: magic });
        }
        let version = get_u32(datagram, Self::VERSION_OFF);
        if version != VERSION {
            return Err(ProtocolError::VersionMismatch {
                ours: VERSION,
                theirs: version,
            });
        }
        let flags = get_u32(datagram, Self::FLAGS_OFF);
        if flags != 0 {
            return Err(ProtocolError::ReservedNotZero {
                field: "init request flags",
            });
        }
        Ok(Self {
            magic,
            version,
            max_datagram: get_u32(datagram, Self::MAX_DATAGRAM_OFF),
            flags,
        })
    }
}

/// The answer to an [`InitRequest`]: the settled block size and the capacity.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(C)]
pub struct InitReply {
    /// Always [`MAGIC`].
    pub magic: u32,
    /// The version the fetcher speaks.
    pub version: u32,
    /// Whether the fetcher accepted the init at all.
    pub status: Status,
    /// Largest payload a single read reply may carry, as settled by
    /// [`negotiate_block_size`] on the fetcher's side.
    pub block_size: u32,
    /// Size of the source in bytes.
    pub capacity: u64,
    /// Reserved; must be zero.
    pub flags: u64,
}

impl InitReply {
    const MAGIC_OFF: usize = 0;
    const VERSION_OFF: usize = 4;
    const STATUS_OFF: usize = 8;
    const BLOCK_SIZE_OFF: usize = 12;
    const CAPACITY_OFF: usize = 16;
    const FLAGS_OFF: usize = 24;

    /// A well-formed init reply.
    pub fn new(status: Status, block_size: u32, capacity: u64) -> Self {
        Self {
            magic: MAGIC,
            version: VERSION,
            status,
            block_size,
            capacity,
            flags: 0,
        }
    }

    /// Encode to its datagram.
    pub fn encode(&self) -> [u8; INIT_REPLY_LEN] {
        let mut out = [0u8; INIT_REPLY_LEN];
        put_u32(&mut out, Self::MAGIC_OFF, self.magic);
        put_u32(&mut out, Self::VERSION_OFF, self.version);
        put_u32(&mut out, Self::STATUS_OFF, self.status.as_u32());
        put_u32(&mut out, Self::BLOCK_SIZE_OFF, self.block_size);
        put_u64(&mut out, Self::CAPACITY_OFF, self.capacity);
        put_u64(&mut out, Self::FLAGS_OFF, self.flags);
        out
    }

    /// Decode a datagram received from the fetcher.
    ///
    /// The block size is read but not judged here: a reply whose status is an
    /// error carries no meaningful block size, and the privileged side wants
    /// to report the status rather than a size complaint. Once the status is
    /// known to be [`Status::Ok`], [`InitReply::accepted_block_size`] is what
    /// decides whether the proposal is one this side can live with.
    pub fn decode(datagram: &[u8]) -> Result<Self, ProtocolError> {
        check_exact("init reply", INIT_REPLY_LEN, datagram.len())?;
        let magic = get_u32(datagram, Self::MAGIC_OFF);
        if magic != MAGIC {
            return Err(ProtocolError::BadMagic { found: magic });
        }
        let version = get_u32(datagram, Self::VERSION_OFF);
        if version != VERSION {
            return Err(ProtocolError::VersionMismatch {
                ours: VERSION,
                theirs: version,
            });
        }
        let flags = get_u64(datagram, Self::FLAGS_OFF);
        if flags != 0 {
            return Err(ProtocolError::ReservedNotZero {
                field: "init reply flags",
            });
        }
        Ok(Self {
            magic,
            version,
            status: Status::from_u32(get_u32(datagram, Self::STATUS_OFF))?,
            block_size: get_u32(datagram, Self::BLOCK_SIZE_OFF),
            capacity: get_u64(datagram, Self::CAPACITY_OFF),
            flags,
        })
    }

    /// The capacity this reply advertises, if it is one a source can have.
    ///
    /// Judged here rather than in [`InitReply::decode`] for the reason the
    /// block size is: a reply whose status is an error carries no meaningful
    /// capacity, and the privileged side wants to report that status rather
    /// than a size complaint. Once the status is `Ok`, this is what decides
    /// whether the figure is one to size a device from.
    pub fn accepted_capacity(&self) -> Result<u64, ProtocolError> {
        if self.capacity > MAX_SOURCE_CAPACITY {
            return Err(ProtocolError::CapacityTooLarge {
                capacity: self.capacity,
                max: MAX_SOURCE_CAPACITY,
            });
        }
        Ok(self.capacity)
    }

    /// Clamp the fetcher's proposed block size to what this side can carry.
    ///
    /// `our_max_datagram` is the largest datagram this side's own socket can
    /// manage, read back from the kernel. A fetcher proposing more than that
    /// is refused rather than trusted, because the datagram it implies would
    /// arrive truncated or not at all. A proposal below [`MIN_BLOCK_SIZE`],
    /// above [`MAX_BLOCK_SIZE`], or not a multiple of
    /// [`BLOCK_SIZE_GRANULARITY`] is refused for the same reason the
    /// negotiation would not have produced one: every property the
    /// negotiation gives its own answer is required of the peer's, so that
    /// accepting a proposal is not a way to lose one.
    pub fn accepted_block_size(&self, our_max_datagram: u32) -> Result<u32, ProtocolError> {
        let ours = negotiate_block_size(our_max_datagram, our_max_datagram)?;
        // One ceiling, so that the refusal names the limit that was
        // actually applied: a peer told "the maximum is 262144" would be
        // told a figure no proposal is ever measured against. There is no
        // second limit to take the smaller of, because the negotiation
        // already caps its answer at `DEFAULT_BLOCK_SIZE`, which is below
        // the protocol's own maximum; the test below pins that rather than
        // leaving a `min` here that can never bind.
        let ceiling = ours;
        if self.block_size < MIN_BLOCK_SIZE {
            return Err(ProtocolError::BlockSizeTooSmall {
                block_size: self.block_size,
            });
        }
        // Checked rather than assumed: the alignment is what keeps a split
        // read on sector boundaries, and the peer is the untrusted side.
        if !self.block_size.is_multiple_of(BLOCK_SIZE_GRANULARITY) {
            return Err(ProtocolError::BlockSizeMisaligned {
                block_size: self.block_size,
            });
        }
        if self.block_size > ceiling {
            return Err(ProtocolError::LengthTooLarge {
                length: self.block_size,
                max: ceiling,
            });
        }
        Ok(self.block_size)
    }
}

/// A request for `length` bytes at `offset`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(C)]
pub struct ReadRequest {
    /// Always [`OPCODE_READ`] on a message this build sends.
    pub opcode: u32,
    /// Payload bytes wanted; at most the negotiated block size.
    pub length: u32,
    /// Chosen by the requesting side; the reply carries it back.
    pub id: u64,
    /// Byte offset into the source.
    pub offset: u64,
    /// Reserved; must be zero.
    pub flags: u64,
}

impl ReadRequest {
    const OPCODE_OFF: usize = 0;
    const LENGTH_OFF: usize = 4;
    const ID_OFF: usize = 8;
    const OFFSET_OFF: usize = 16;
    const FLAGS_OFF: usize = 24;

    /// A well-formed read request.
    pub fn new(id: u64, offset: u64, length: u32) -> Self {
        Self {
            opcode: OPCODE_READ,
            length,
            id,
            offset,
            flags: 0,
        }
    }

    /// Encode to its datagram.
    pub fn encode(&self) -> [u8; READ_REQUEST_LEN] {
        let mut out = [0u8; READ_REQUEST_LEN];
        put_u32(&mut out, Self::OPCODE_OFF, self.opcode);
        put_u32(&mut out, Self::LENGTH_OFF, self.length);
        put_u64(&mut out, Self::ID_OFF, self.id);
        put_u64(&mut out, Self::OFFSET_OFF, self.offset);
        put_u64(&mut out, Self::FLAGS_OFF, self.flags);
        out
    }

    /// The id of a request this side could not otherwise decode.
    ///
    /// A fetcher that refuses a request still wants to answer it by id, so
    /// that the peer learns the outcome instead of waiting for a reply that
    /// never comes. The id sits at a fixed offset inside the header, so it
    /// can be recovered from any datagram long enough to hold the header,
    /// whatever is wrong with the rest of it.
    pub fn peek_id(datagram: &[u8]) -> Option<u64> {
        if datagram.len() < READ_REQUEST_LEN {
            return None;
        }
        Some(get_u64(datagram, Self::ID_OFF))
    }

    /// Decode a datagram received from the privileged side.
    ///
    /// `max_block` is the negotiated block size. The length is checked
    /// against it before the request is accepted, and the offset and length
    /// are checked for overflow, so a fetcher never has to reason about
    /// either.
    pub fn decode(datagram: &[u8], max_block: u32) -> Result<Self, ProtocolError> {
        check_exact("read request", READ_REQUEST_LEN, datagram.len())?;
        let opcode = get_u32(datagram, Self::OPCODE_OFF);
        let id = get_u64(datagram, Self::ID_OFF);
        if opcode != OPCODE_READ {
            return Err(ProtocolError::UnknownOpcode { opcode, id });
        }
        let flags = get_u64(datagram, Self::FLAGS_OFF);
        if flags != 0 {
            return Err(ProtocolError::ReservedNotZero {
                field: "read request flags",
            });
        }
        let length = get_u32(datagram, Self::LENGTH_OFF);
        if length > max_block {
            return Err(ProtocolError::LengthTooLarge {
                length,
                max: max_block,
            });
        }
        let offset = get_u64(datagram, Self::OFFSET_OFF);
        if offset.checked_add(u64::from(length)).is_none() {
            return Err(ProtocolError::OffsetOverflow { offset, length });
        }
        Ok(Self {
            opcode,
            length,
            id,
            offset,
            flags,
        })
    }
}

/// The answer to a [`ReadRequest`], followed by its payload.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(C)]
pub struct ReadReply {
    /// Always [`OPCODE_READ`] on a message this build sends.
    pub opcode: u32,
    /// How the read ended.
    pub status: Status,
    /// The id of the request being answered.
    pub id: u64,
    /// Payload bytes following this header in the same datagram.
    pub length: u32,
    /// Reserved; must be zero.
    pub flags: u32,
}

impl ReadReply {
    const OPCODE_OFF: usize = 0;
    const STATUS_OFF: usize = 4;
    const ID_OFF: usize = 8;
    const LENGTH_OFF: usize = 16;
    const FLAGS_OFF: usize = 20;

    /// A well-formed read reply header for a payload of `length` bytes.
    pub fn new(id: u64, status: Status, length: u32) -> Self {
        Self {
            opcode: OPCODE_READ,
            status,
            id,
            length,
            flags: 0,
        }
    }

    /// Encode the header. The payload follows it in the same datagram.
    pub fn encode(&self) -> [u8; READ_REPLY_LEN] {
        let mut out = [0u8; READ_REPLY_LEN];
        put_u32(&mut out, Self::OPCODE_OFF, self.opcode);
        put_u32(&mut out, Self::STATUS_OFF, self.status.as_u32());
        put_u64(&mut out, Self::ID_OFF, self.id);
        put_u32(&mut out, Self::LENGTH_OFF, self.length);
        put_u32(&mut out, Self::FLAGS_OFF, self.flags);
        out
    }

    /// Encode the whole datagram, header and payload together.
    ///
    /// The payload has to be the length the header claims; a mismatch is a
    /// bug on this side, and catching it here is cheaper than shipping a
    /// datagram the peer will refuse.
    pub fn encode_datagram(&self, payload: &[u8]) -> Result<Vec<u8>, ProtocolError> {
        if payload.len() != self.length as usize {
            return Err(ProtocolError::PayloadTruncated {
                claimed: self.length,
                available: payload.len(),
            });
        }
        let mut out = Vec::with_capacity(READ_REPLY_LEN + payload.len());
        out.extend_from_slice(&self.encode());
        out.extend_from_slice(payload);
        Ok(out)
    }

    /// Decode a datagram received from the fetcher, returning the header and
    /// a borrow of its payload.
    ///
    /// `max_block` is the negotiated block size. The claimed length is
    /// checked against it, and then against the datagram's own size, before
    /// the payload is borrowed -- so a reply claiming more than it carries,
    /// or more than was ever agreed, cannot become an out-of-bounds read.
    pub fn decode(datagram: &[u8], max_block: u32) -> Result<(Self, &[u8]), ProtocolError> {
        if datagram.len() < READ_REPLY_LEN {
            return Err(ProtocolError::ShortDatagram {
                message: "read reply",
                need: READ_REPLY_LEN,
                got: datagram.len(),
            });
        }
        let opcode = get_u32(datagram, Self::OPCODE_OFF);
        if opcode != OPCODE_READ {
            return Err(ProtocolError::UnknownOpcode {
                opcode,
                id: get_u64(datagram, Self::ID_OFF),
            });
        }
        let flags = get_u32(datagram, Self::FLAGS_OFF);
        if flags != 0 {
            return Err(ProtocolError::ReservedNotZero {
                field: "read reply flags",
            });
        }
        let length = get_u32(datagram, Self::LENGTH_OFF);
        if length > max_block {
            return Err(ProtocolError::LengthTooLarge {
                length,
                max: max_block,
            });
        }
        let available = datagram.len() - READ_REPLY_LEN;
        let claimed = length as usize;
        if claimed > available {
            return Err(ProtocolError::PayloadTruncated {
                claimed: length,
                available,
            });
        }
        if claimed < available {
            return Err(ProtocolError::TrailingBytes {
                message: "read reply",
                extra: available - claimed,
            });
        }
        let header = Self {
            opcode,
            status: Status::from_u32(get_u32(datagram, Self::STATUS_OFF))?,
            id: get_u64(datagram, Self::ID_OFF),
            length,
            flags,
        };
        Ok((header, &datagram[READ_REPLY_LEN..]))
    }
}

#[cfg(test)]
mod tests;
