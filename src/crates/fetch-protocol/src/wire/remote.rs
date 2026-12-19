//! The messages a source further away than a file needs.
//!
//! Kept apart from the rest of the wire format because they are a different
//! conversation. The four messages beside this one are a finished, fixed-size
//! format for reading a source that is already open; these are what it takes
//! to reach a source over a network at all -- what to ask for and the
//! already-connected socket to ask over, the request for a replacement socket
//! when one fails, and the instruction to pour a whole body into a file the
//! privileged side created. They carry the only variable-length message in
//! the protocol and the only descriptors, so they carry invariants the fixed
//! headers do not have, and the validation those need lives here with them.
//! The layout table in the parent module covers all of them together, because
//! a reader wanting the format wants one table.

use super::*;

/// Opcode of a reconnection request and its reply.
///
/// It is 4 rather than 2 because 2 and 3 were already reserved for flush and
/// capacity re-query, and a number that was documented as meaning something
/// else is worse than a gap.
pub const OPCODE_RECONNECT: u32 = 4;

/// Opcode of a drain request and its reply.
///
/// Five is the next value nothing has been promised to: 2 and 3 are reserved
/// for flush and capacity re-query, and 4 is the reconnection exchange.
pub const OPCODE_DRAIN: u32 = 5;

/// Size of an [`OpenRequest`] header, before its variable-length fields.
pub const OPEN_REQUEST_HEADER_LEN: usize = 24;

/// Size of an encoded [`ReconnectRequest`].
pub const RECONNECT_REQUEST_LEN: usize = 24;

/// Size of an encoded [`ReconnectReply`].
pub const RECONNECT_REPLY_LEN: usize = 24;

/// Size of an encoded [`DrainRequest`].
pub const DRAIN_REQUEST_LEN: usize = 16;

/// Size of an encoded [`DrainReply`].
pub const DRAIN_REPLY_LEN: usize = 32;

/// The [`OpenRequest`] flag that says the source will be drained whole.
///
/// It changes what the fetcher asks the server for and what it will accept
/// back. Without it the source is read a window at a time, so the opening
/// request carries a range and the reply has to be a `206` offering something
/// a later read can be pinned to; with it the opening request carries no
/// range at all, the whole body is what comes back, and that body is poured
/// into a file as it arrives.
///
/// So the two refusals a range-less source meets -- a server that answered
/// `200` where a range was asked for, and a source with no entity tag or
/// modification date -- are not exceptions this flag makes. They are answers
/// to a question it stops the fetcher asking. A source read once needs
/// nothing to pin it to, because the copy is what later reads read.
///
/// The bit lives in the field the message reserved for exactly this, so no
/// version bump and no new message was needed to add it. The rest of that
/// field is still reserved and still must be zero.
pub const OPEN_FLAG_DRAIN: u32 = 1;

/// Longest `Host` value an [`OpenRequest`] may carry.
///
/// A DNS name is at most 255 octets in its presentation form, so a host
/// longer than this cannot be one; a longer value could only be something
/// else wearing the field.
pub const MAX_HOST_LEN: usize = 255;

/// Longest request target an [`OpenRequest`] may carry.
///
/// Chosen to match what a real HTTP server will accept in a request line --
/// 8 KiB is the common limit -- so the refusal happens here, where it is a
/// sentence, rather than at a server, where it is a status code this protocol
/// would have to map.
pub const MAX_REQUEST_TARGET_LEN: usize = 8192;

/// Longest extra TLS trust anchor an [`OpenRequest`] may carry, as DER.
///
/// One certificate, generously. A DER certificate with a 4096-bit key and a
/// full extension set is a few kilobytes; the field exists so that a test or
/// an operator can supply an anchor the fetcher cannot open for itself, not
/// so that a whole trust store can be shipped through it.
pub const MAX_TRUST_ANCHOR_LEN: usize = 16384;

/// Longest datagram a well-formed [`OpenRequest`] can be.
///
/// The open exchange happens *before* the init exchange -- the capacity it
/// reports is only knowable after the fetcher's first round trip -- so there
/// is no negotiated block size to bound this message against. The bound is
/// therefore these constants, and the compile-time assertion below keeps the
/// total inside [`DEFAULT_BLOCK_SIZE`], which is the datagram the socket
/// buffers on both ends are already sized to carry.
pub const MAX_OPEN_REQUEST_LEN: usize =
    OPEN_REQUEST_HEADER_LEN + MAX_HOST_LEN + MAX_REQUEST_TARGET_LEN + MAX_TRUST_ANCHOR_LEN;

const _: () = assert!(
    MAX_OPEN_REQUEST_LEN <= DEFAULT_BLOCK_SIZE as usize,
    "an open request must fit a datagram the sockets are sized for"
);

/// Descriptors an [`OpenRequest`] carries: the connected socket, and nothing
/// else.
pub const OPEN_REQUEST_FD_COUNT: usize = 1;

/// Descriptors a successful [`ReconnectReply`] carries. A refusal carries
/// none; [`ReconnectReply::expected_fds`] is the one to ask.
pub const RECONNECT_REPLY_FD_COUNT: usize = 1;

/// Descriptors a [`DrainRequest`] carries: the file the body is appended to,
/// and nothing else.
pub const DRAIN_REQUEST_FD_COUNT: usize = 1;

/// Descriptors a [`DrainReply`] carries: none.
///
/// Zero is stated as a constant, and checked, rather than left as the absence
/// of a descriptor. This is the one message the untrusted half sends in an
/// exchange where descriptors travel, so the count it arrives with is a count
/// the privileged side must refuse rather than ignore.
pub const DRAIN_REPLY_FD_COUNT: usize = 0;

/// Which protocol an [`OpenRequest`] names.
///
/// A number, not a string: the fetcher builds its request line and its TLS
/// decision from this, and there is nothing a scheme name could carry that
/// the two ends do not already agree on. Zero is deliberately not a scheme,
/// so a zero-filled datagram is refused rather than read as `http`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum Scheme {
    /// Cleartext HTTP.
    Http = 1,
    /// HTTP over TLS.
    Https = 2,
}

impl Scheme {
    /// The wire value of this scheme.
    pub const fn as_u32(self) -> u32 {
        self as u32
    }

    /// Decode a wire value, refusing anything this version does not define.
    pub fn from_u32(raw: u32) -> Result<Self, ProtocolError> {
        match raw {
            1 => Ok(Self::Http),
            2 => Ok(Self::Https),
            _ => Err(ProtocolError::UnknownScheme { scheme: raw }),
        }
    }
}

/// Check a message's descriptor count against the number it is defined to
/// carry.
///
/// The count arrives from the sender, so a receiver that simply adopted what
/// turned up would be letting the sender decide how many descriptors it
/// installs -- including none, which would leave a field of the message
/// missing, and including several, which would leak every one that was not
/// used. Both are refused here, by the message rather than by the socket, so
/// that the expected number is stated once beside the message it belongs to.
pub fn expect_fd_count(
    message: &'static str,
    expected: usize,
    got: usize,
) -> Result<(), ProtocolError> {
    if got != expected {
        return Err(ProtocolError::DescriptorCount {
            message,
            expected,
            got,
        });
    }
    Ok(())
}

/// Validate one of an open request's text fields and return it as a `String`.
///
/// Printable ASCII only, and never empty. The field is about to be written
/// into a request line or a `Host` header, so a byte that could end a line or
/// a header is refused here rather than escaped later. The check is on bytes
/// and not on a decoded string, because the question is what the field may
/// contain and not whether it happens to be valid UTF-8.
fn printable_ascii_field(field: &'static str, bytes: &[u8]) -> Result<String, ProtocolError> {
    if bytes.is_empty() {
        return Err(ProtocolError::FieldEmpty { field });
    }
    for (offset, byte) in bytes.iter().enumerate() {
        if !byte.is_ascii_graphic() {
            return Err(ProtocolError::FieldNotPrintableAscii { field, offset });
        }
    }
    // Every byte is ASCII graphic, so the bytes are valid UTF-8 and this
    // cannot fail; the conversion is checked anyway rather than asserted,
    // because an unwrap in the privileged side's parser is a panic waiting
    // for the one case the loop above did not cover.
    String::from_utf8(bytes.to_vec()).map_err(|err| ProtocolError::FieldNotPrintableAscii {
        field,
        offset: err.utf8_error().valid_up_to(),
    })
}

/// Open a source that is further away than a file: what to ask for, and the
/// already-connected socket to ask over.
///
/// It is the privileged side's first datagram when the source is remote, sent
/// before the init exchange, because the capacity the init reply carries is
/// only knowable after the fetcher has made a round trip of its own. The
/// connected descriptor rides along as `SCM_RIGHTS`; see
/// [`OPEN_REQUEST_FD_COUNT`] and [`crate::socket::SeqPacketSocket::send_with_fds`].
///
/// # What it deliberately cannot say
///
/// Nothing in this message lets the fetcher reach anything on its own. There
/// is no address, no port and no resolver hint: the privileged side resolved
/// the name, applied its address policy, pinned one address and connected,
/// and what arrives here is the socket that came out of that plus the three
/// things needed to write one request line. A fetcher that wanted to dial
/// somewhere else would have to be handed somewhere else to dial.
///
/// The extra trust anchor is here for the same reason. The fetcher can open
/// no path, so an anchor it is to trust beyond its compiled-in roots has to
/// be read by the privileged side and passed over the wire; that is what
/// makes an HTTPS source testable without reaching a public certificate
/// authority.
///
/// # Why its fields are private
///
/// Every other message in this module is a fixed-size header with public
/// fields, because there is nothing to maintain beyond the field values. This
/// one has invariants that span its fields -- each length is bounded, the
/// host and target are printable ASCII and non-empty, the target begins with
/// a slash, and the flags name no bit this build does not define -- so they
/// are checked once, in the one path building and decoding share, and after
/// that an `OpenRequest` that exists is one that is well formed. Encoding one
/// cannot fail, which is the property public fields would cost.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OpenRequest {
    scheme: Scheme,
    host: String,
    target: String,
    trust_anchor: Vec<u8>,
    /// [`OPEN_FLAG_DRAIN`], or nothing at all. Every other bit is reserved
    /// and checked to be zero, so this field can only hold a combination this
    /// build understands.
    flags: u32,
}

impl OpenRequest {
    pub(super) const MAGIC_OFF: usize = 0;
    pub(super) const VERSION_OFF: usize = 4;
    pub(super) const SCHEME_OFF: usize = 8;
    pub(super) const HOST_LEN_OFF: usize = 12;
    pub(super) const TARGET_LEN_OFF: usize = 14;
    pub(super) const ANCHOR_LEN_OFF: usize = 16;
    pub(super) const FLAGS_OFF: usize = 20;

    /// Build an open request for a source read a window at a time.
    ///
    /// `trust_anchor` is DER, and empty when there is no extra anchor. The
    /// checks are the decoder's own, so a request this side builds and a
    /// request this side accepts are the same set.
    pub fn new(
        scheme: Scheme,
        host: &str,
        target: &str,
        trust_anchor: &[u8],
    ) -> Result<Self, ProtocolError> {
        Self::from_parts(
            scheme,
            host.as_bytes(),
            target.as_bytes(),
            trust_anchor.to_vec(),
            0,
        )
    }

    /// Build an open request for a source that will be poured into a file
    /// whole, which is the only way to read one that cannot serve ranges.
    ///
    /// A second constructor rather than an argument on the first, because
    /// every other caller is asking for the windowed source and an argument
    /// would make all of them say so.
    pub fn new_to_drain(
        scheme: Scheme,
        host: &str,
        target: &str,
        trust_anchor: &[u8],
    ) -> Result<Self, ProtocolError> {
        Self::from_parts(
            scheme,
            host.as_bytes(),
            target.as_bytes(),
            trust_anchor.to_vec(),
            OPEN_FLAG_DRAIN,
        )
    }

    /// The shared path for building and decoding, so the two cannot drift.
    fn from_parts(
        scheme: Scheme,
        host: &[u8],
        target: &[u8],
        trust_anchor: Vec<u8>,
        flags: u32,
    ) -> Result<Self, ProtocolError> {
        if flags & !OPEN_FLAG_DRAIN != 0 {
            return Err(ProtocolError::ReservedNotZero {
                field: "open request flags",
            });
        }
        check_field_len("open request host", host.len(), MAX_HOST_LEN)?;
        check_field_len("open request target", target.len(), MAX_REQUEST_TARGET_LEN)?;
        check_field_len(
            "open request trust anchor",
            trust_anchor.len(),
            MAX_TRUST_ANCHOR_LEN,
        )?;
        let host = printable_ascii_field("open request host", host)?;
        let target = printable_ascii_field("open request target", target)?;
        if !target.starts_with('/') {
            return Err(ProtocolError::TargetNotAbsolute);
        }
        Ok(Self {
            scheme,
            host,
            target,
            trust_anchor,
            flags,
        })
    }

    /// Which protocol to speak over the descriptor.
    pub fn scheme(&self) -> Scheme {
        self.scheme
    }

    /// The `Host` header's value, as the privileged side normalised it.
    pub fn host(&self) -> &str {
        &self.host
    }

    /// The request target, in origin form, as the privileged side built it.
    pub fn target(&self) -> &str {
        &self.target
    }

    /// Whether this source is to be read once, whole, into a file rather than
    /// a window at a time. See [`OPEN_FLAG_DRAIN`].
    pub fn drains(&self) -> bool {
        self.flags & OPEN_FLAG_DRAIN != 0
    }

    /// An extra TLS trust anchor as DER, or `None` when there is none.
    pub fn trust_anchor(&self) -> Option<&[u8]> {
        if self.trust_anchor.is_empty() {
            None
        } else {
            Some(&self.trust_anchor)
        }
    }

    /// The length the encoded datagram will be.
    pub fn encoded_len(&self) -> usize {
        OPEN_REQUEST_HEADER_LEN + self.host.len() + self.target.len() + self.trust_anchor.len()
    }

    /// Encode to its datagram: the header, then host, target and anchor in
    /// the order the header declares their lengths.
    ///
    /// Infallible, because the invariants were checked when this value was
    /// made. The lengths cast without checking for the same reason: each was
    /// measured against a bound that fits the field it is written to.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = vec![0u8; OPEN_REQUEST_HEADER_LEN];
        put_u32(&mut out, Self::MAGIC_OFF, MAGIC);
        put_u32(&mut out, Self::VERSION_OFF, VERSION);
        put_u32(&mut out, Self::SCHEME_OFF, self.scheme.as_u32());
        put_u16(&mut out, Self::HOST_LEN_OFF, self.host.len() as u16);
        put_u16(&mut out, Self::TARGET_LEN_OFF, self.target.len() as u16);
        put_u32(
            &mut out,
            Self::ANCHOR_LEN_OFF,
            self.trust_anchor.len() as u32,
        );
        put_u32(&mut out, Self::FLAGS_OFF, self.flags);
        out.extend_from_slice(self.host.as_bytes());
        out.extend_from_slice(self.target.as_bytes());
        out.extend_from_slice(&self.trust_anchor);
        out
    }

    /// Decode a datagram received from the privileged side.
    ///
    /// The three declared lengths are each checked against their own bound
    /// before the datagram's own size is checked against their total, so a
    /// header claiming absurd lengths is refused by the bound it broke rather
    /// than by arithmetic on numbers that were never plausible. No field is
    /// borrowed until the datagram is known to be exactly as long as the
    /// header says it is.
    pub fn decode(datagram: &[u8]) -> Result<Self, ProtocolError> {
        if datagram.len() < OPEN_REQUEST_HEADER_LEN {
            return Err(ProtocolError::ShortDatagram {
                message: "open request",
                need: OPEN_REQUEST_HEADER_LEN,
                got: datagram.len(),
            });
        }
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
        let scheme = Scheme::from_u32(get_u32(datagram, Self::SCHEME_OFF))?;
        let host_len = usize::from(get_u16(datagram, Self::HOST_LEN_OFF));
        let target_len = usize::from(get_u16(datagram, Self::TARGET_LEN_OFF));
        let anchor_len = get_u32(datagram, Self::ANCHOR_LEN_OFF) as usize;
        check_field_len("open request host", host_len, MAX_HOST_LEN)?;
        check_field_len("open request target", target_len, MAX_REQUEST_TARGET_LEN)?;
        check_field_len(
            "open request trust anchor",
            anchor_len,
            MAX_TRUST_ANCHOR_LEN,
        )?;
        // Each addend is bounded above by a constant and the three bounds
        // together are MAX_OPEN_REQUEST_LEN, so the sum cannot overflow.
        let need = OPEN_REQUEST_HEADER_LEN + host_len + target_len + anchor_len;
        check_exact("open request", need, datagram.len())?;
        let host_at = OPEN_REQUEST_HEADER_LEN;
        let target_at = host_at + host_len;
        let anchor_at = target_at + target_len;
        Self::from_parts(
            scheme,
            &datagram[host_at..target_at],
            &datagram[target_at..anchor_at],
            datagram[anchor_at..].to_vec(),
            flags,
        )
    }
}

/// The fetcher asking for a replacement connection.
///
/// The fetcher holds no `socket` and no `connect`, so a connection that fails
/// mid-read is not something it can repair; it asks, and the privileged side
/// connects again to the address it pinned when the source was opened. The
/// request carries no address of its own, which is the point: there is no
/// field in which a compromised fetcher could name somewhere else to go.
///
/// `attempt` is the fetcher's own count of the replacements it has asked
/// for. It is advisory in the direction that matters -- how many connections
/// a source may be given without answering anything is enforced by the side
/// doing the connecting, which keeps its own count -- and is carried so that
/// a diagnostic can say which replacement failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(C)]
pub struct ReconnectRequest {
    /// Always [`OPCODE_RECONNECT`] on a message this build sends.
    pub opcode: u32,
    /// Which replacement this is, counted by the fetcher from 1.
    pub attempt: u32,
    /// Chosen by the fetcher; the reply carries it back.
    pub id: u64,
    /// Reserved; must be zero.
    pub flags: u64,
}

impl ReconnectRequest {
    pub(super) const OPCODE_OFF: usize = 0;
    pub(super) const ATTEMPT_OFF: usize = 4;
    pub(super) const ID_OFF: usize = 8;
    pub(super) const FLAGS_OFF: usize = 16;

    /// A well-formed reconnection request.
    pub fn new(id: u64, attempt: u32) -> Self {
        Self {
            opcode: OPCODE_RECONNECT,
            attempt,
            id,
            flags: 0,
        }
    }

    /// Encode to its datagram.
    pub fn encode(&self) -> [u8; RECONNECT_REQUEST_LEN] {
        let mut out = [0u8; RECONNECT_REQUEST_LEN];
        put_u32(&mut out, Self::OPCODE_OFF, self.opcode);
        put_u32(&mut out, Self::ATTEMPT_OFF, self.attempt);
        put_u64(&mut out, Self::ID_OFF, self.id);
        put_u64(&mut out, Self::FLAGS_OFF, self.flags);
        out
    }

    /// Decode a datagram received from the fetcher.
    pub fn decode(datagram: &[u8]) -> Result<Self, ProtocolError> {
        check_exact("reconnect request", RECONNECT_REQUEST_LEN, datagram.len())?;
        let opcode = get_u32(datagram, Self::OPCODE_OFF);
        let id = get_u64(datagram, Self::ID_OFF);
        if opcode != OPCODE_RECONNECT {
            return Err(ProtocolError::UnknownOpcode { opcode, id });
        }
        let flags = get_u64(datagram, Self::FLAGS_OFF);
        if flags != 0 {
            return Err(ProtocolError::ReservedNotZero {
                field: "reconnect request flags",
            });
        }
        Ok(Self {
            opcode,
            attempt: get_u32(datagram, Self::ATTEMPT_OFF),
            id,
            flags,
        })
    }
}

/// The answer to a [`ReconnectRequest`], carrying the new socket when it
/// succeeded.
///
/// A [`Status::Ok`] reply carries exactly one descriptor and a refusal
/// carries none, so the number expected is a function of the status rather
/// than a constant; [`ReconnectReply::expected_fds`] is what to check
/// against. Nothing else varies: a refusal says only which status it was, and
/// the privileged side's reason for refusing -- the bound was reached, the
/// pinned address stopped answering -- stays on its own side.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(C)]
pub struct ReconnectReply {
    /// Always [`OPCODE_RECONNECT`] on a message this build sends.
    pub opcode: u32,
    /// Whether a replacement connection was made.
    pub status: Status,
    /// The id of the request being answered.
    pub id: u64,
    /// Reserved; must be zero.
    pub flags: u64,
}

impl ReconnectReply {
    pub(super) const OPCODE_OFF: usize = 0;
    pub(super) const STATUS_OFF: usize = 4;
    pub(super) const ID_OFF: usize = 8;
    pub(super) const FLAGS_OFF: usize = 16;

    /// A well-formed reconnection reply.
    pub fn new(id: u64, status: Status) -> Self {
        Self {
            opcode: OPCODE_RECONNECT,
            status,
            id,
            flags: 0,
        }
    }

    /// How many descriptors a reply with this status carries.
    ///
    /// One when the connection was made, none when it was not. Checking
    /// against this rather than against a constant is what lets a refusal be
    /// a message instead of a closed socket, while still refusing a reply
    /// whose descriptor count does not match what it claims to be.
    pub fn expected_fds(&self) -> usize {
        match self.status {
            Status::Ok => RECONNECT_REPLY_FD_COUNT,
            _ => 0,
        }
    }

    /// Encode to its datagram.
    pub fn encode(&self) -> [u8; RECONNECT_REPLY_LEN] {
        let mut out = [0u8; RECONNECT_REPLY_LEN];
        put_u32(&mut out, Self::OPCODE_OFF, self.opcode);
        put_u32(&mut out, Self::STATUS_OFF, self.status.as_u32());
        put_u64(&mut out, Self::ID_OFF, self.id);
        put_u64(&mut out, Self::FLAGS_OFF, self.flags);
        out
    }

    /// Decode a datagram received from the privileged side.
    pub fn decode(datagram: &[u8]) -> Result<Self, ProtocolError> {
        check_exact("reconnect reply", RECONNECT_REPLY_LEN, datagram.len())?;
        let opcode = get_u32(datagram, Self::OPCODE_OFF);
        let id = get_u64(datagram, Self::ID_OFF);
        if opcode != OPCODE_RECONNECT {
            return Err(ProtocolError::UnknownOpcode { opcode, id });
        }
        let flags = get_u64(datagram, Self::FLAGS_OFF);
        if flags != 0 {
            return Err(ProtocolError::ReservedNotZero {
                field: "reconnect reply flags",
            });
        }
        Ok(Self {
            opcode,
            status: Status::from_u32(get_u32(datagram, Self::STATUS_OFF))?,
            id,
            flags,
        })
    }
}

/// Read the whole of an already-open source into the file this message
/// carries a descriptor for.
///
/// A source that cannot serve byte ranges can still be read, once, from the
/// first byte to the last; what cannot be done is reading it the way the
/// guest reads an image, which is a window at a time in whatever order the
/// format leads. So the body is poured into a file before the guest starts,
/// and everything downstream of that reads a local file.
///
/// The descriptor rides along as `SCM_RIGHTS`; see [`DRAIN_REQUEST_FD_COUNT`].
/// Nothing in this message says where that file is, how large it may become
/// or what it is called, because the fetcher is not the side that decides
/// any of those: the privileged side created the file, holds its name and
/// bounds its size with `RLIMIT_FSIZE`, and what arrives here is an
/// append-only descriptor. The fetcher cannot name a file of its own, cannot
/// seek the one it is given, and cannot learn from this message that any
/// other file exists. It can still rewrite bytes already in the file through
/// a shared mapping, which gains it nothing: they are its own remote body.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(C)]
pub struct DrainRequest {
    /// Always [`OPCODE_DRAIN`] on a message this build sends.
    pub opcode: u32,
    /// Reserved; must be zero.
    ///
    /// It takes the word beside the opcode rather than one of its own after
    /// the id, because a drain request has nothing else to say: putting it
    /// last would mean a 24-byte header with four bytes of filler in it.
    pub flags: u32,
    /// Chosen by the privileged side; the reply carries it back.
    pub id: u64,
}

impl DrainRequest {
    pub(super) const OPCODE_OFF: usize = 0;
    pub(super) const FLAGS_OFF: usize = 4;
    pub(super) const ID_OFF: usize = 8;

    /// A well-formed drain request.
    pub fn new(id: u64) -> Self {
        Self {
            opcode: OPCODE_DRAIN,
            flags: 0,
            id,
        }
    }

    /// The id of a drain request this side could not otherwise decode.
    ///
    /// The fetcher's own [`crate::wire::ReadRequest::peek_id`] cannot stand in
    /// for this: it refuses a datagram shorter than a read request's header,
    /// and a drain request is half that length, so every drain request would
    /// come back unaddressable and be answered with silence.
    pub fn peek_id(datagram: &[u8]) -> Option<u64> {
        if datagram.len() < DRAIN_REQUEST_LEN {
            return None;
        }
        Some(get_u64(datagram, Self::ID_OFF))
    }

    /// Encode to its datagram.
    pub fn encode(&self) -> [u8; DRAIN_REQUEST_LEN] {
        let mut out = [0u8; DRAIN_REQUEST_LEN];
        put_u32(&mut out, Self::OPCODE_OFF, self.opcode);
        put_u32(&mut out, Self::FLAGS_OFF, self.flags);
        put_u64(&mut out, Self::ID_OFF, self.id);
        out
    }

    /// Decode a datagram received from the privileged side.
    pub fn decode(datagram: &[u8]) -> Result<Self, ProtocolError> {
        check_exact("drain request", DRAIN_REQUEST_LEN, datagram.len())?;
        let opcode = get_u32(datagram, Self::OPCODE_OFF);
        let id = get_u64(datagram, Self::ID_OFF);
        if opcode != OPCODE_DRAIN {
            return Err(ProtocolError::UnknownOpcode { opcode, id });
        }
        let flags = get_u32(datagram, Self::FLAGS_OFF);
        if flags != 0 {
            return Err(ProtocolError::ReservedNotZero {
                field: "drain request flags",
            });
        }
        Ok(Self { opcode, flags, id })
    }
}

/// The answer to a [`DrainRequest`]: whether the body was poured out, and how
/// much of it the fetcher believes it wrote.
///
/// `written` is what the fetcher claims, which is why the privileged side
/// does not act on it alone. It owns the file, so it measures the file; on
/// success the count here is the third figure in a comparison -- against that
/// measurement and against the length the source declared -- and its value is that a
/// fetcher which wrote a different number of bytes than it says it did is a
/// disagreement somebody can be told about rather than a short image nobody
/// notices. Decoding does not bound it, unlike the capacity in an
/// [`InitReply`]: nothing is sized from this number, so a figure no object
/// could have fails the comparison with the file rather than needing a bound
/// of its own.
///
/// A refusal may carry a non-zero count, because a drain that failed part-way
/// did write those bytes. That count is diagnostic for the fetcher's own
/// report: the client turns a refusal into an error without returning it, and
/// the privileged side removes the file from a drain that did not finish, so
/// nothing compares it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(C)]
pub struct DrainReply {
    /// Always [`OPCODE_DRAIN`] on a message this build sends.
    pub opcode: u32,
    /// Whether the whole body reached the file.
    pub status: Status,
    /// The id of the request being answered.
    pub id: u64,
    /// Bytes the fetcher wrote to the descriptor, as the fetcher counted
    /// them.
    pub written: u64,
    /// Reserved; must be zero.
    pub flags: u64,
}

impl DrainReply {
    pub(super) const OPCODE_OFF: usize = 0;
    pub(super) const STATUS_OFF: usize = 4;
    pub(super) const ID_OFF: usize = 8;
    pub(super) const WRITTEN_OFF: usize = 16;
    pub(super) const FLAGS_OFF: usize = 24;

    /// A well-formed drain reply.
    pub fn new(id: u64, status: Status, written: u64) -> Self {
        Self {
            opcode: OPCODE_DRAIN,
            status,
            id,
            written,
            flags: 0,
        }
    }

    /// How many descriptors a reply carries: none, whatever its status.
    ///
    /// Stated as a method as well as a constant so that the privileged side
    /// checks a drain reply's count the way it checks a reconnection's,
    /// rather than the zero case being the one that is left unchecked.
    pub fn expected_fds(&self) -> usize {
        DRAIN_REPLY_FD_COUNT
    }

    /// Encode to its datagram.
    pub fn encode(&self) -> [u8; DRAIN_REPLY_LEN] {
        let mut out = [0u8; DRAIN_REPLY_LEN];
        put_u32(&mut out, Self::OPCODE_OFF, self.opcode);
        put_u32(&mut out, Self::STATUS_OFF, self.status.as_u32());
        put_u64(&mut out, Self::ID_OFF, self.id);
        put_u64(&mut out, Self::WRITTEN_OFF, self.written);
        put_u64(&mut out, Self::FLAGS_OFF, self.flags);
        out
    }

    /// Decode a datagram received from the fetcher.
    pub fn decode(datagram: &[u8]) -> Result<Self, ProtocolError> {
        check_exact("drain reply", DRAIN_REPLY_LEN, datagram.len())?;
        let opcode = get_u32(datagram, Self::OPCODE_OFF);
        let id = get_u64(datagram, Self::ID_OFF);
        if opcode != OPCODE_DRAIN {
            return Err(ProtocolError::UnknownOpcode { opcode, id });
        }
        let flags = get_u64(datagram, Self::FLAGS_OFF);
        if flags != 0 {
            return Err(ProtocolError::ReservedNotZero {
                field: "drain reply flags",
            });
        }
        Ok(Self {
            opcode,
            status: Status::from_u32(get_u32(datagram, Self::STATUS_OFF))?,
            id,
            written: get_u64(datagram, Self::WRITTEN_OFF),
            flags,
        })
    }
}

/// Check one variable-length field against its own bound.
fn check_field_len(field: &'static str, len: usize, max: usize) -> Result<(), ProtocolError> {
    if len > max {
        return Err(ProtocolError::FieldTooLong { field, len, max });
    }
    Ok(())
}
