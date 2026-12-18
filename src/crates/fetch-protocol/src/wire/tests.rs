//! The wire format's tests: layout, round trips, and every malformed shape.
//!
//! Kept apart from the format they test so that `wire.rs` is the review unit
//! for the format itself. These are most of the lines: every header's size
//! and field offsets, every message's round trip, and one case per way a
//! datagram can be wrong, which is the parse surface the privileged side is
//! exposed to.

use super::*;
use std::mem::{align_of, offset_of, size_of};

// The magic has to be legible in a hexdump of the datagram, which is the
// whole reason for choosing it over an arbitrary number.
#[test]
fn magic_reads_as_text_on_the_wire() {
    assert_eq!(MAGIC.to_le_bytes(), *b"INFT");
}

#[test]
fn init_request_layout() {
    assert_eq!(size_of::<InitRequest>(), INIT_REQUEST_LEN);
    assert_eq!(align_of::<InitRequest>(), 4);
    assert_eq!(offset_of!(InitRequest, magic), InitRequest::MAGIC_OFF);
    assert_eq!(offset_of!(InitRequest, version), InitRequest::VERSION_OFF);
    assert_eq!(
        offset_of!(InitRequest, max_datagram),
        InitRequest::MAX_DATAGRAM_OFF
    );
    assert_eq!(offset_of!(InitRequest, flags), InitRequest::FLAGS_OFF);
    assert_eq!(InitRequest::MAGIC_OFF, 0);
    assert_eq!(InitRequest::VERSION_OFF, 4);
    assert_eq!(InitRequest::MAX_DATAGRAM_OFF, 8);
    assert_eq!(InitRequest::FLAGS_OFF, 12);
}

#[test]
fn init_reply_layout() {
    assert_eq!(size_of::<InitReply>(), INIT_REPLY_LEN);
    assert_eq!(align_of::<InitReply>(), 8);
    assert_eq!(offset_of!(InitReply, magic), InitReply::MAGIC_OFF);
    assert_eq!(offset_of!(InitReply, version), InitReply::VERSION_OFF);
    assert_eq!(offset_of!(InitReply, status), InitReply::STATUS_OFF);
    assert_eq!(offset_of!(InitReply, block_size), InitReply::BLOCK_SIZE_OFF);
    assert_eq!(offset_of!(InitReply, capacity), InitReply::CAPACITY_OFF);
    assert_eq!(offset_of!(InitReply, flags), InitReply::FLAGS_OFF);
    assert_eq!(InitReply::MAGIC_OFF, 0);
    assert_eq!(InitReply::VERSION_OFF, 4);
    assert_eq!(InitReply::STATUS_OFF, 8);
    assert_eq!(InitReply::BLOCK_SIZE_OFF, 12);
    assert_eq!(InitReply::CAPACITY_OFF, 16);
    assert_eq!(InitReply::FLAGS_OFF, 24);
}

#[test]
fn read_request_layout() {
    assert_eq!(size_of::<ReadRequest>(), READ_REQUEST_LEN);
    assert_eq!(align_of::<ReadRequest>(), 8);
    assert_eq!(offset_of!(ReadRequest, opcode), ReadRequest::OPCODE_OFF);
    assert_eq!(offset_of!(ReadRequest, length), ReadRequest::LENGTH_OFF);
    assert_eq!(offset_of!(ReadRequest, id), ReadRequest::ID_OFF);
    assert_eq!(offset_of!(ReadRequest, offset), ReadRequest::OFFSET_OFF);
    assert_eq!(offset_of!(ReadRequest, flags), ReadRequest::FLAGS_OFF);
    assert_eq!(ReadRequest::OPCODE_OFF, 0);
    assert_eq!(ReadRequest::LENGTH_OFF, 4);
    assert_eq!(ReadRequest::ID_OFF, 8);
    assert_eq!(ReadRequest::OFFSET_OFF, 16);
    assert_eq!(ReadRequest::FLAGS_OFF, 24);
}

#[test]
fn read_reply_layout() {
    assert_eq!(size_of::<ReadReply>(), READ_REPLY_LEN);
    assert_eq!(align_of::<ReadReply>(), 8);
    assert_eq!(offset_of!(ReadReply, opcode), ReadReply::OPCODE_OFF);
    assert_eq!(offset_of!(ReadReply, status), ReadReply::STATUS_OFF);
    assert_eq!(offset_of!(ReadReply, id), ReadReply::ID_OFF);
    assert_eq!(offset_of!(ReadReply, length), ReadReply::LENGTH_OFF);
    assert_eq!(offset_of!(ReadReply, flags), ReadReply::FLAGS_OFF);
    assert_eq!(ReadReply::OPCODE_OFF, 0);
    assert_eq!(ReadReply::STATUS_OFF, 4);
    assert_eq!(ReadReply::ID_OFF, 8);
    assert_eq!(ReadReply::LENGTH_OFF, 16);
    assert_eq!(ReadReply::FLAGS_OFF, 20);
}

#[test]
fn init_request_round_trip() {
    let msg = InitRequest::new(212_960);
    let bytes = msg.encode();
    assert_eq!(bytes.len(), INIT_REQUEST_LEN);
    assert_eq!(InitRequest::decode(&bytes), Ok(msg));
}

#[test]
fn init_reply_round_trip() {
    let msg = InitReply::new(Status::Ok, 65536, 8 * 1024 * 1024);
    let bytes = msg.encode();
    assert_eq!(bytes.len(), INIT_REPLY_LEN);
    assert_eq!(InitReply::decode(&bytes), Ok(msg));
}

#[test]
fn read_request_round_trip() {
    let msg = ReadRequest::new(7, 65536, 4096);
    let bytes = msg.encode();
    assert_eq!(bytes.len(), READ_REQUEST_LEN);
    assert_eq!(ReadRequest::decode(&bytes, 65536), Ok(msg));
}

#[test]
fn read_reply_round_trip() {
    let payload = [0xABu8; 512];
    let msg = ReadReply::new(9, Status::Ok, payload.len() as u32);
    let datagram = msg
        .encode_datagram(&payload)
        .expect("payload matches header");
    assert_eq!(datagram.len(), READ_REPLY_LEN + payload.len());
    let (header, body) = ReadReply::decode(&datagram, 65536).expect("decodes");
    assert_eq!(header, msg);
    assert_eq!(body, &payload[..]);
}

#[test]
fn fields_are_little_endian_on_the_wire() {
    let request = ReadRequest::new(0x0102_0304_0506_0708, 0x1122_3344_5566_7788, 0x9ABC_DEF0);
    let bytes = request.encode();
    assert_eq!(
        &bytes[ReadRequest::ID_OFF..ReadRequest::ID_OFF + 8],
        &[8, 7, 6, 5, 4, 3, 2, 1]
    );
    assert_eq!(
        &bytes[ReadRequest::OFFSET_OFF..ReadRequest::OFFSET_OFF + 8],
        &[0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11]
    );
    assert_eq!(
        &bytes[ReadRequest::LENGTH_OFF..ReadRequest::LENGTH_OFF + 4],
        &[0xF0, 0xDE, 0xBC, 0x9A]
    );
}

#[test]
fn every_status_round_trips() {
    for status in [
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
    ] {
        assert_eq!(Status::from_u32(status.as_u32()), Ok(status));
    }
}

/// The six statuses a remote source needs are defined at the values the
/// protocol reserved for them, in the documented order.
///
/// The numbers are the wire format, and they were published as a
/// reservation before they were defined, so a build that renumbered them
/// would be speaking a different protocol while claiming this version.
#[test]
fn the_remote_statuses_are_at_the_values_that_were_reserved() {
    assert_eq!(Status::NotFound.as_u32(), 6);
    assert_eq!(Status::Forbidden.as_u32(), 7);
    assert_eq!(Status::RangeUnsupported.as_u32(), 8);
    assert_eq!(Status::SourceChanged.as_u32(), 9);
    assert_eq!(Status::Network.as_u32(), 10);
    assert_eq!(Status::Timeout.as_u32(), 11);
}

/// The statuses added after the reserved six follow them in the order they
/// were added, and each is its own number rather than a second meaning for
/// one of theirs.
///
/// A number is all the privileged side has to choose a sentence by, so two
/// different refusals sharing one would be two different things a user is
/// told the same thing about. The first two were `Unsupported` once and the
/// third was `SourceChanged` mid-read, which is exactly that defect, and this
/// is what stops any of them going back.
#[test]
fn the_statuses_added_after_the_reserved_six_follow_them() {
    assert_eq!(Status::NotPinnable.as_u32(), 12);
    assert_eq!(Status::Redirected.as_u32(), 13);
    assert_eq!(Status::Overloaded.as_u32(), 14);
    assert_eq!(Status::NoContentLength.as_u32(), 15);
    assert_eq!(Status::NoContentLength.as_u32(), RESERVED_STATUS_LAST);
    assert_ne!(Status::NotPinnable, Status::Unsupported);
    assert_ne!(Status::Redirected, Status::Unsupported);
    assert_ne!(Status::Redirected, Status::NotPinnable);
    assert_ne!(Status::Overloaded, Status::SourceChanged);
    assert_ne!(Status::Overloaded, Status::Timeout);
    assert_ne!(Status::Overloaded, Status::Network);
    assert_ne!(Status::NoContentLength, Status::RangeUnsupported);
    assert_ne!(Status::NoContentLength, Status::Unsupported);
}

/// Every value the enum defines decodes back to itself, so a status added to
/// the enum without an arm in [`Status::from_u32`] -- which would make a
/// reply carrying it undecodable at the other end -- fails here.
///
/// The list is written out rather than iterated, because there is nothing to
/// iterate: the point of the closed set is that the enum has no reflection
/// over its own variants, and a new status is added by hand in both places.
#[test]
fn every_defined_status_decodes_from_its_own_wire_value() {
    for status in [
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
    ] {
        assert_eq!(Status::from_u32(status.as_u32()), Ok(status));
        assert!(
            status.as_u32() < RESERVED_STATUS_FIRST,
            "{status:?} is at or past the first value a peer may not send"
        );
    }
}

#[test]
fn datagram_shorter_than_the_header_is_refused() {
    for n in 0..INIT_REQUEST_LEN {
        let short = vec![0u8; n];
        assert_eq!(
            InitRequest::decode(&short),
            Err(ProtocolError::ShortDatagram {
                message: "init request",
                need: INIT_REQUEST_LEN,
                got: n
            })
        );
    }
    assert!(matches!(
        InitReply::decode(&[0u8; INIT_REPLY_LEN - 1]),
        Err(ProtocolError::ShortDatagram { .. })
    ));
    assert!(matches!(
        ReadRequest::decode(&[0u8; READ_REQUEST_LEN - 1], 65536),
        Err(ProtocolError::ShortDatagram { .. })
    ));
    assert!(matches!(
        ReadReply::decode(&[0u8; READ_REPLY_LEN - 1], 65536),
        Err(ProtocolError::ShortDatagram { .. })
    ));
}

#[test]
fn datagram_longer_than_the_message_is_refused() {
    let mut bytes = InitRequest::new(65536).encode().to_vec();
    bytes.push(0);
    assert_eq!(
        InitRequest::decode(&bytes),
        Err(ProtocolError::TrailingBytes {
            message: "init request",
            extra: 1
        })
    );

    let payload = [0u8; 16];
    let mut datagram = ReadReply::new(1, Status::Ok, payload.len() as u32)
        .encode_datagram(&payload)
        .expect("payload matches header");
    datagram.push(0);
    assert_eq!(
        ReadReply::decode(&datagram, 65536),
        Err(ProtocolError::TrailingBytes {
            message: "read reply",
            extra: 1
        })
    );
}

#[test]
fn bad_magic_is_refused() {
    let found: u32 = 0xDEAD_BEEF;
    let mut bytes = InitRequest::new(65536).encode();
    put_u32(&mut bytes, InitRequest::MAGIC_OFF, found);
    assert_eq!(
        InitRequest::decode(&bytes),
        Err(ProtocolError::BadMagic { found })
    );

    let mut bytes = InitReply::new(Status::Ok, 65536, 1).encode();
    put_u32(&mut bytes, InitReply::MAGIC_OFF, 0);
    assert_eq!(
        InitReply::decode(&bytes),
        Err(ProtocolError::BadMagic { found: 0 })
    );
}

#[test]
fn version_mismatch_names_both_versions() {
    let mut bytes = InitReply::new(Status::Ok, 65536, 1).encode();
    put_u32(&mut bytes, InitReply::VERSION_OFF, VERSION + 1);
    let err = InitReply::decode(&bytes).expect_err("a version mismatch is fatal");
    assert_eq!(
        err,
        ProtocolError::VersionMismatch {
            ours: VERSION,
            theirs: VERSION + 1
        }
    );
    let rendered = err.to_string();
    assert!(
        rendered.contains(&format!("version {VERSION}")),
        "{rendered}"
    );
    assert!(
        rendered.contains(&format!("version {}", VERSION + 1)),
        "{rendered}"
    );

    let mut bytes = InitRequest::new(65536).encode();
    put_u32(&mut bytes, InitRequest::VERSION_OFF, 99);
    assert_eq!(
        InitRequest::decode(&bytes),
        Err(ProtocolError::VersionMismatch {
            ours: VERSION,
            theirs: 99
        })
    );
}

#[test]
fn unknown_opcode_is_refused_with_its_id() {
    let mut bytes = ReadRequest::new(42, 0, 512).encode();
    put_u32(&mut bytes, ReadRequest::OPCODE_OFF, 2);
    assert_eq!(
        ReadRequest::decode(&bytes, 65536),
        Err(ProtocolError::UnknownOpcode { opcode: 2, id: 42 })
    );
    assert_eq!(ReadRequest::peek_id(&bytes), Some(42));
    assert_eq!(ReadRequest::peek_id(&bytes[..READ_REQUEST_LEN - 1]), None);
}

#[test]
fn unknown_status_is_refused() {
    let mut bytes = InitReply::new(Status::Ok, 65536, 1).encode();
    put_u32(&mut bytes, InitReply::STATUS_OFF, 4096);
    assert_eq!(
        InitReply::decode(&bytes),
        Err(ProtocolError::UnknownStatus { status: 4096 })
    );

    let mut datagram = ReadReply::new(1, Status::Ok, 0)
        .encode_datagram(&[])
        .expect("payload matches header");
    put_u32(&mut datagram, ReadReply::STATUS_OFF, u32::MAX);
    assert_eq!(
        ReadReply::decode(&datagram, 65536),
        Err(ProtocolError::UnknownStatus { status: u32::MAX })
    );
}

/// Whatever is reserved is refused, and the fact that nothing is
/// reserved today is asserted rather than left implicit.
///
/// The loop is the machinery and is kept: reserving the next batch moves
/// the two constants and this test starts covering them again. The
/// assertion above it says out loud that the range is empty, so an empty
/// loop is a stated fact instead of a test that silently checks nothing.
#[test]
fn reserved_status_values_are_not_yet_accepted() {
    assert!(
        RESERVED_STATUS_FIRST > RESERVED_STATUS_LAST,
        "the reserved range is not empty, so the loop below must cover it"
    );
    for raw in RESERVED_STATUS_FIRST..=RESERVED_STATUS_LAST {
        assert_eq!(
            Status::from_u32(raw),
            Err(ProtocolError::UnknownStatus { status: raw })
        );
    }
    // The first value past everything defined is still refused, which is
    // the property the reserved range existed to protect.
    let undefined = RESERVED_STATUS_LAST + 1;
    assert_eq!(
        Status::from_u32(undefined),
        Err(ProtocolError::UnknownStatus { status: undefined })
    );
}

#[test]
fn reserved_flags_must_be_zero() {
    let mut bytes = InitRequest::new(65536).encode();
    put_u32(&mut bytes, InitRequest::FLAGS_OFF, 1);
    assert_eq!(
        InitRequest::decode(&bytes),
        Err(ProtocolError::ReservedNotZero {
            field: "init request flags"
        })
    );

    let mut bytes = InitReply::new(Status::Ok, 65536, 1).encode();
    put_u64(&mut bytes, InitReply::FLAGS_OFF, 1 << 40);
    assert_eq!(
        InitReply::decode(&bytes),
        Err(ProtocolError::ReservedNotZero {
            field: "init reply flags"
        })
    );

    let mut bytes = ReadRequest::new(1, 0, 512).encode();
    put_u64(&mut bytes, ReadRequest::FLAGS_OFF, 1);
    assert_eq!(
        ReadRequest::decode(&bytes, 65536),
        Err(ProtocolError::ReservedNotZero {
            field: "read request flags"
        })
    );

    let mut datagram = ReadReply::new(1, Status::Ok, 0)
        .encode_datagram(&[])
        .expect("payload matches header");
    put_u32(&mut datagram, ReadReply::FLAGS_OFF, 1);
    assert_eq!(
        ReadReply::decode(&datagram, 65536),
        Err(ProtocolError::ReservedNotZero {
            field: "read reply flags"
        })
    );
}

#[test]
fn length_past_the_negotiated_maximum_is_refused() {
    let bytes = ReadRequest::new(1, 0, 65537).encode();
    assert_eq!(
        ReadRequest::decode(&bytes, 65536),
        Err(ProtocolError::LengthTooLarge {
            length: 65537,
            max: 65536
        })
    );

    // A reply is refused on its claimed length alone, before anything
    // tries to borrow a payload that size.
    let payload = [0u8; 64];
    let mut datagram = ReadReply::new(1, Status::Ok, payload.len() as u32)
        .encode_datagram(&payload)
        .expect("payload matches header");
    put_u32(&mut datagram, ReadReply::LENGTH_OFF, u32::MAX);
    assert_eq!(
        ReadReply::decode(&datagram, 512),
        Err(ProtocolError::LengthTooLarge {
            length: u32::MAX,
            max: 512
        })
    );
}

#[test]
fn offset_plus_length_overflow_is_refused() {
    let bytes = ReadRequest::new(1, u64::MAX - 7, 512).encode();
    assert_eq!(
        ReadRequest::decode(&bytes, 65536),
        Err(ProtocolError::OffsetOverflow {
            offset: u64::MAX - 7,
            length: 512
        })
    );
}

#[test]
fn reply_claiming_more_payload_than_it_carries_is_refused() {
    let payload = [0u8; 64];
    let mut datagram = ReadReply::new(1, Status::Ok, payload.len() as u32)
        .encode_datagram(&payload)
        .expect("payload matches header");
    put_u32(&mut datagram, ReadReply::LENGTH_OFF, 4096);
    assert_eq!(
        ReadReply::decode(&datagram, 65536),
        Err(ProtocolError::PayloadTruncated {
            claimed: 4096,
            available: 64
        })
    );
}

#[test]
fn encode_datagram_refuses_a_payload_that_does_not_match_its_header() {
    let header = ReadReply::new(1, Status::Ok, 512);
    assert_eq!(
        header.encode_datagram(&[0u8; 511]),
        Err(ProtocolError::PayloadTruncated {
            claimed: 512,
            available: 511
        })
    );
}

#[test]
fn negotiation_takes_the_smaller_side() {
    // The larger side's buffer is irrelevant: a datagram has to leave one
    // socket and arrive at the other.
    let small = 4064;
    let large = 425_952;
    assert_eq!(
        negotiate_block_size(small, large),
        negotiate_block_size(large, small)
    );
    assert_eq!(negotiate_block_size(small, large), Ok(3584));
}

#[test]
fn negotiation_caps_at_the_default_block_size() {
    assert_eq!(
        negotiate_block_size(u32::MAX, u32::MAX),
        Ok(DEFAULT_BLOCK_SIZE)
    );
    // The measured ceiling on a host with the default wmem_max, both
    // before and after asking the kernel for more, is well above the
    // default block, so both settle there rather than on the grant.
    assert_eq!(
        negotiate_block_size(212_960, 212_960),
        Ok(DEFAULT_BLOCK_SIZE)
    );
    assert_eq!(
        negotiate_block_size(425_952, 425_952),
        Ok(DEFAULT_BLOCK_SIZE)
    );
}

#[test]
fn negotiation_rounds_down_to_the_granularity() {
    let block = negotiate_block_size(70_000, 70_000).expect("usable");
    assert_eq!(block % BLOCK_SIZE_GRANULARITY, 0);
    assert!(block <= 70_000 - READ_REPLY_LEN as u32);
}

#[test]
fn negotiation_refuses_a_buffer_too_small_to_be_useful() {
    assert_eq!(
        negotiate_block_size(512, 512),
        Err(ProtocolError::BlockSizeUnusable { max_datagram: 512 })
    );
    assert_eq!(
        negotiate_block_size(0, 65536),
        Err(ProtocolError::BlockSizeUnusable { max_datagram: 0 })
    );
}

#[test]
fn a_greedy_peer_block_size_is_clamped_to_what_this_side_can_carry() {
    // The fetcher proposes more than this side's socket can receive.
    let reply = InitReply::new(Status::Ok, 65536, 1 << 30);
    assert_eq!(
        reply.accepted_block_size(4064),
        Err(ProtocolError::LengthTooLarge {
            length: 65536,
            max: 3584
        })
    );
    // And a proposal past the protocol's own ceiling is refused whatever
    // the socket would allow. The figure reported is the one applied:
    // this side's settled block size, not the protocol maximum, which
    // no proposal is ever measured against.
    let reply = InitReply::new(Status::Ok, MAX_BLOCK_SIZE + 512, 1 << 30);
    assert_eq!(
        reply.accepted_block_size(u32::MAX),
        Err(ProtocolError::LengthTooLarge {
            length: MAX_BLOCK_SIZE + 512,
            max: DEFAULT_BLOCK_SIZE
        })
    );
}

#[test]
fn a_refusal_names_the_ceiling_that_was_applied() {
    // The sentence a maintainer debugs a version-skewed fetcher from
    // has to carry the limit the proposal was measured against, so
    // nothing here may name a bound that was not in force.
    let reply = InitReply::new(Status::Ok, MAX_BLOCK_SIZE + 512, 1 << 30);
    let err = reply.accepted_block_size(u32::MAX).expect_err("refused");
    assert!(
        err.to_string().contains(&DEFAULT_BLOCK_SIZE.to_string()),
        "{err}"
    );
    assert!(
        !err.to_string().contains(&MAX_BLOCK_SIZE.to_string()),
        "{err}"
    );
    // A small proposal is the peer naming a figure below the floor, so
    // the sentence must not invent a socket buffer to blame.
    let reply = InitReply::new(Status::Ok, MIN_BLOCK_SIZE - 1, 1 << 30);
    let err = reply.accepted_block_size(212_960).expect_err("refused");
    assert!(err.to_string().contains("511"), "{err}");
    assert!(!err.to_string().contains("socket buffer"), "{err}");
}

#[test]
fn an_acceptable_peer_block_size_is_taken_as_offered() {
    let reply = InitReply::new(Status::Ok, DEFAULT_BLOCK_SIZE, 1 << 30);
    assert_eq!(reply.accepted_block_size(212_960), Ok(DEFAULT_BLOCK_SIZE));
}

#[test]
fn a_peer_block_size_below_the_minimum_is_refused() {
    let reply = InitReply::new(Status::Ok, MIN_BLOCK_SIZE - 1, 1 << 30);
    assert_eq!(
        reply.accepted_block_size(212_960),
        Err(ProtocolError::BlockSizeTooSmall {
            block_size: MIN_BLOCK_SIZE - 1
        })
    );
}

/// The negotiation's own answer is always inside the wire format's
/// maximum, which is why the ceiling a refusal names is simply that
/// answer. If this ever stopped holding, a peer could propose a block
/// larger than a reply header can describe and be told it was fine.
#[test]
fn the_negotiated_block_never_exceeds_the_protocol_maximum() {
    for datagram in (0..=MAX_BLOCK_SIZE * 2).step_by(997) {
        if let Ok(block) = negotiate_block_size(datagram, datagram) {
            assert!(
                block <= MAX_BLOCK_SIZE,
                "a {datagram}-byte datagram negotiated {block}"
            );
        }
    }
}

/// The capacity is the one field of an init reply that becomes a length the
/// privileged side computes with, so a figure no file offset can name is
/// refused rather than carried.
#[test]
fn a_capacity_past_the_largest_file_offset_is_refused() {
    let reply = InitReply::new(Status::Ok, DEFAULT_BLOCK_SIZE, MAX_SOURCE_CAPACITY + 1);
    assert_eq!(
        reply.accepted_capacity(),
        Err(ProtocolError::CapacityTooLarge {
            capacity: MAX_SOURCE_CAPACITY + 1,
            max: MAX_SOURCE_CAPACITY
        })
    );
}

/// The bound is the largest size, not the first refused one: an object of
/// exactly this many bytes has an addressable last byte.
#[test]
fn a_capacity_of_exactly_the_largest_file_offset_is_a_size() {
    let reply = InitReply::new(Status::Ok, DEFAULT_BLOCK_SIZE, MAX_SOURCE_CAPACITY);
    assert_eq!(reply.accepted_capacity(), Ok(MAX_SOURCE_CAPACITY));
}

/// Rounding the capacity up to a whole sector is what the privileged side
/// does with it, and it is a multiply: the bound is what stops that wrapping
/// to zero and an unreadable source being reported as an empty image.
#[test]
fn every_accepted_capacity_survives_being_rounded_to_a_sector() {
    for capacity in [
        0,
        1,
        511,
        512,
        513,
        MAX_SOURCE_CAPACITY - 512,
        MAX_SOURCE_CAPACITY,
    ] {
        let reply = InitReply::new(Status::Ok, DEFAULT_BLOCK_SIZE, capacity);
        let accepted = reply.accepted_capacity().expect("a size");
        let rounded = accepted
            .div_ceil(u64::from(BLOCK_SIZE_GRANULARITY))
            .checked_mul(u64::from(BLOCK_SIZE_GRANULARITY));
        assert!(
            rounded.is_some_and(|rounded| rounded >= accepted),
            "a capacity of {accepted} does not survive rounding to a sector"
        );
    }
}

#[test]
fn a_misaligned_peer_block_size_is_refused() {
    // Within the floor and the ceiling, and still refused: a block that
    // is not a whole number of sectors would put every split read off
    // its boundary, and the alignment is not the peer's to drop.
    let reply = InitReply::new(Status::Ok, MIN_BLOCK_SIZE + 1, 1 << 30);
    assert_eq!(
        reply.accepted_block_size(212_960),
        Err(ProtocolError::BlockSizeMisaligned {
            block_size: MIN_BLOCK_SIZE + 1
        })
    );
    // Including one close enough to the settled size to look right.
    let reply = InitReply::new(Status::Ok, DEFAULT_BLOCK_SIZE - 1, 1 << 30);
    assert_eq!(
        reply.accepted_block_size(212_960),
        Err(ProtocolError::BlockSizeMisaligned {
            block_size: DEFAULT_BLOCK_SIZE - 1
        })
    );
}

#[test]
fn every_accepted_peer_block_size_is_sector_aligned() {
    // The property the refusals exist to protect, over every proposal
    // from the floor to past the ceiling.
    for block_size in (0..=MAX_BLOCK_SIZE + 1024).step_by(509) {
        let reply = InitReply::new(Status::Ok, block_size, 1 << 30);
        if let Ok(accepted) = reply.accepted_block_size(212_960) {
            assert_eq!(accepted % BLOCK_SIZE_GRANULARITY, 0, "{block_size}");
            assert!(accepted >= MIN_BLOCK_SIZE, "{block_size}");
            assert!(accepted <= DEFAULT_BLOCK_SIZE, "{block_size}");
        }
    }
}

#[test]
fn a_decode_error_becomes_invalid_data_and_keeps_its_sentence() {
    let err: io::Error = ProtocolError::BadMagic { found: 0 }.into();
    assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    assert!(err.to_string().contains("magic"), "{err}");
}

/// A target the privileged side would build for an ordinary input.
fn an_open_request() -> OpenRequest {
    OpenRequest::new(
        Scheme::Https,
        "images.example.org",
        "/disks/base.qcow2",
        &[],
    )
    .expect("a plain open request is well formed")
}

/// Overwrite one field of an encoded open request's header, which is how
/// a test forges a header the encoder would never produce.
fn forge_open(
    request: &OpenRequest,
    off: usize,
    value: u32,
    width: usize,
) -> Result<OpenRequest, ProtocolError> {
    let mut bytes = request.encode();
    match width {
        2 => put_u16(&mut bytes, off, value as u16),
        _ => put_u32(&mut bytes, off, value),
    }
    OpenRequest::decode(&bytes)
}

#[test]
fn open_request_header_is_laid_out_as_documented() {
    assert_eq!(OpenRequest::MAGIC_OFF, 0);
    assert_eq!(OpenRequest::VERSION_OFF, 4);
    assert_eq!(OpenRequest::SCHEME_OFF, 8);
    assert_eq!(OpenRequest::HOST_LEN_OFF, 12);
    assert_eq!(OpenRequest::TARGET_LEN_OFF, 14);
    assert_eq!(OpenRequest::ANCHOR_LEN_OFF, 16);
    assert_eq!(OpenRequest::FLAGS_OFF, 20);
    // The struct owns its fields rather than mirroring the datagram, so
    // the layout is pinned on the encoded bytes instead of with
    // `offset_of`: the header's size, the declared lengths, and the order
    // the three fields follow it in.
    let request = OpenRequest::new(Scheme::Http, "h", "/t", b"\x01\x02\x03").expect("well formed");
    let bytes = request.encode();
    assert_eq!(bytes.len(), OPEN_REQUEST_HEADER_LEN + 1 + 2 + 3);
    assert_eq!(bytes.len(), request.encoded_len());
    assert_eq!(get_u32(&bytes, OpenRequest::MAGIC_OFF), MAGIC);
    assert_eq!(get_u32(&bytes, OpenRequest::VERSION_OFF), VERSION);
    assert_eq!(get_u16(&bytes, OpenRequest::HOST_LEN_OFF), 1);
    assert_eq!(get_u16(&bytes, OpenRequest::TARGET_LEN_OFF), 2);
    assert_eq!(get_u32(&bytes, OpenRequest::ANCHOR_LEN_OFF), 3);
    assert_eq!(&bytes[OPEN_REQUEST_HEADER_LEN..], b"h/t\x01\x02\x03");
}

#[test]
fn open_request_round_trips_with_and_without_an_anchor() {
    let plain = an_open_request();
    assert_eq!(OpenRequest::decode(&plain.encode()), Ok(plain.clone()));
    assert_eq!(plain.trust_anchor(), None);
    assert_eq!(plain.scheme(), Scheme::Https);
    assert_eq!(plain.host(), "images.example.org");
    assert_eq!(plain.target(), "/disks/base.qcow2");

    let der: Vec<u8> = (0..300u32).map(|i| (i % 256) as u8).collect();
    let anchored =
        OpenRequest::new(Scheme::Http, "10-0-0-1.example", "/x", &der).expect("well formed");
    let decoded = OpenRequest::decode(&anchored.encode()).expect("decodes");
    assert_eq!(decoded, anchored);
    assert_eq!(decoded.trust_anchor(), Some(&der[..]));
}

#[test]
fn a_truncated_open_request_is_refused() {
    let bytes = an_open_request().encode();
    // Short of the header: the complaint is the header's own size, since
    // nothing in it can be believed yet.
    for n in 0..OPEN_REQUEST_HEADER_LEN {
        assert_eq!(
            OpenRequest::decode(&bytes[..n]),
            Err(ProtocolError::ShortDatagram {
                message: "open request",
                need: OPEN_REQUEST_HEADER_LEN,
                got: n
            }),
            "{n} bytes"
        );
    }
    // Past the header and short of the body: the complaint is the length
    // the header declared, which is what makes a truncated body
    // detectable at all.
    for n in OPEN_REQUEST_HEADER_LEN..bytes.len() {
        assert_eq!(
            OpenRequest::decode(&bytes[..n]),
            Err(ProtocolError::ShortDatagram {
                message: "open request",
                need: bytes.len(),
                got: n
            }),
            "{n} bytes"
        );
    }
    // And trailing bytes are refused like everywhere else, rather than
    // being read as a longer anchor than the header declared.
    let mut longer = bytes.clone();
    longer.push(0);
    assert_eq!(
        OpenRequest::decode(&longer),
        Err(ProtocolError::TrailingBytes {
            message: "open request",
            extra: 1
        })
    );
}

#[test]
fn an_open_request_field_past_its_maximum_is_refused() {
    // Built here: each bound is refused when a caller asks for it and
    // when a peer declares it, and the two paths share one check.
    let long_host = "h".repeat(MAX_HOST_LEN + 1);
    assert_eq!(
        OpenRequest::new(Scheme::Http, &long_host, "/x", &[]),
        Err(ProtocolError::FieldTooLong {
            field: "open request host",
            len: MAX_HOST_LEN + 1,
            max: MAX_HOST_LEN
        })
    );
    let long_target = format!("/{}", "t".repeat(MAX_REQUEST_TARGET_LEN));
    assert_eq!(
        OpenRequest::new(Scheme::Http, "h", &long_target, &[]),
        Err(ProtocolError::FieldTooLong {
            field: "open request target",
            len: MAX_REQUEST_TARGET_LEN + 1,
            max: MAX_REQUEST_TARGET_LEN
        })
    );
    assert_eq!(
        OpenRequest::new(
            Scheme::Http,
            "h",
            "/x",
            &vec![0u8; MAX_TRUST_ANCHOR_LEN + 1]
        ),
        Err(ProtocolError::FieldTooLong {
            field: "open request trust anchor",
            len: MAX_TRUST_ANCHOR_LEN + 1,
            max: MAX_TRUST_ANCHOR_LEN
        })
    );

    // Declared by a peer: the length is refused on the header alone,
    // before the datagram's own size is consulted, so a forged length
    // cannot be made plausible by padding the datagram to match it.
    let request = an_open_request();
    assert_eq!(
        forge_open(
            &request,
            OpenRequest::TARGET_LEN_OFF,
            MAX_REQUEST_TARGET_LEN as u32 + 1,
            2
        ),
        Err(ProtocolError::FieldTooLong {
            field: "open request target",
            len: MAX_REQUEST_TARGET_LEN + 1,
            max: MAX_REQUEST_TARGET_LEN
        })
    );
    assert_eq!(
        forge_open(&request, OpenRequest::ANCHOR_LEN_OFF, u32::MAX, 4),
        Err(ProtocolError::FieldTooLong {
            field: "open request trust anchor",
            len: u32::MAX as usize,
            max: MAX_TRUST_ANCHOR_LEN
        })
    );
}

#[test]
fn the_largest_open_request_fits_one_datagram() {
    // The open exchange precedes the negotiation, so the bound is these
    // constants; what they add up to has to fit a datagram the sockets
    // are already sized for.
    let host = "h".repeat(MAX_HOST_LEN);
    let target = format!("/{}", "t".repeat(MAX_REQUEST_TARGET_LEN - 1));
    let anchor = vec![0x30u8; MAX_TRUST_ANCHOR_LEN];
    let request = OpenRequest::new(Scheme::Https, &host, &target, &anchor).expect("at the bounds");
    assert_eq!(request.encoded_len(), MAX_OPEN_REQUEST_LEN);
    assert!(MAX_OPEN_REQUEST_LEN <= DEFAULT_BLOCK_SIZE as usize);
    assert_eq!(OpenRequest::decode(&request.encode()), Ok(request));
}

#[test]
fn an_open_request_with_an_unprintable_or_empty_field_is_refused() {
    // A CRLF in either field would end the request line or the Host
    // header the fetcher builds, which is the whole reason the bytes are
    // checked rather than escaped.
    assert_eq!(
        OpenRequest::new(Scheme::Http, "a\r\nb", "/x", &[]),
        Err(ProtocolError::FieldNotPrintableAscii {
            field: "open request host",
            offset: 1
        })
    );
    assert_eq!(
        OpenRequest::new(Scheme::Http, "h", "/a b", &[]),
        Err(ProtocolError::FieldNotPrintableAscii {
            field: "open request target",
            offset: 2
        })
    );
    assert_eq!(
        OpenRequest::new(Scheme::Http, "h", "/a\0b", &[]),
        Err(ProtocolError::FieldNotPrintableAscii {
            field: "open request target",
            offset: 2
        })
    );
    assert_eq!(
        OpenRequest::new(Scheme::Http, "", "/x", &[]),
        Err(ProtocolError::FieldEmpty {
            field: "open request host"
        })
    );
    assert_eq!(
        OpenRequest::new(Scheme::Http, "h", "", &[]),
        Err(ProtocolError::FieldEmpty {
            field: "open request target"
        })
    );
    assert_eq!(
        OpenRequest::new(Scheme::Http, "h", "x", &[]),
        Err(ProtocolError::TargetNotAbsolute)
    );
    // A non-ASCII host would be an internationalised name that was never
    // put through its encoding, so it is refused rather than guessed at.
    assert!(matches!(
        OpenRequest::new(Scheme::Http, "exämple.org", "/x", &[]),
        Err(ProtocolError::FieldNotPrintableAscii { .. })
    ));
}

#[test]
fn an_open_request_with_a_bad_scheme_magic_or_version_is_refused() {
    let request = an_open_request();
    assert_eq!(
        forge_open(&request, OpenRequest::SCHEME_OFF, 0, 4),
        Err(ProtocolError::UnknownScheme { scheme: 0 })
    );
    assert_eq!(
        forge_open(&request, OpenRequest::SCHEME_OFF, 3, 4),
        Err(ProtocolError::UnknownScheme { scheme: 3 })
    );
    assert_eq!(
        forge_open(&request, OpenRequest::MAGIC_OFF, 0xDEAD_BEEF, 4),
        Err(ProtocolError::BadMagic { found: 0xDEAD_BEEF })
    );
    // Bit zero says the source will be drained; every other bit is reserved,
    // including the one beside it and the one at the top of the word.
    for flags in [
        OPEN_FLAG_DRAIN << 1,
        OPEN_FLAG_DRAIN | (OPEN_FLAG_DRAIN << 1),
        1 << 31,
        u32::MAX,
    ] {
        assert_eq!(
            forge_open(&request, OpenRequest::FLAGS_OFF, flags, 4),
            Err(ProtocolError::ReservedNotZero {
                field: "open request flags"
            })
        );
    }
}

/// The drain flag survives the wire, and is the only thing that tells the two
/// kinds of open request apart.
///
/// Worth asserting on its own because the flag changes what the fetcher asks
/// a server for: a request built to be drained and decoded as a windowed one
/// would send a range to a server that cannot serve one, and the refusal
/// would name the server rather than the bit that was lost.
#[test]
fn the_drain_flag_round_trips_and_nothing_else_sets_it() {
    let windowed = OpenRequest::new(Scheme::Https, "example.org", "/disk.qcow2", &[]).unwrap();
    let draining =
        OpenRequest::new_to_drain(Scheme::Https, "example.org", "/disk.qcow2", &[]).unwrap();
    assert!(!windowed.drains());
    assert!(draining.drains());
    assert_ne!(windowed, draining);

    let decoded = OpenRequest::decode(&draining.encode()).expect("a draining open request decodes");
    assert_eq!(decoded, draining);
    assert!(decoded.drains());
    assert_eq!(
        get_u32(&draining.encode(), OpenRequest::FLAGS_OFF),
        OPEN_FLAG_DRAIN
    );

    let decoded = OpenRequest::decode(&windowed.encode()).expect("a windowed open request decodes");
    assert_eq!(decoded, windowed);
    assert!(!decoded.drains());
    assert_eq!(get_u32(&windowed.encode(), OpenRequest::FLAGS_OFF), 0);
}

#[test]
fn every_scheme_round_trips_and_nothing_else_decodes() {
    for scheme in [Scheme::Http, Scheme::Https] {
        assert_eq!(Scheme::from_u32(scheme.as_u32()), Ok(scheme));
    }
    for raw in [0, 3, 4, u32::MAX] {
        assert_eq!(
            Scheme::from_u32(raw),
            Err(ProtocolError::UnknownScheme { scheme: raw })
        );
    }
}

/// The version is 2, and a peer speaking version 1 is refused on every
/// message that carries a version.
///
/// The two binaries ship in one package and are always the same build, so
/// a version-1 peer means a packaged fetcher against a development host
/// or the reverse -- which is the mistake the field exists to catch, and
/// it is now a mistake that can really happen rather than a hypothetical
/// one.
#[test]
fn a_version_one_peer_is_refused() {
    assert_eq!(VERSION, 2);
    let mismatch = ProtocolError::VersionMismatch {
        ours: VERSION,
        theirs: 1,
    };

    let mut bytes = InitRequest::new(65536).encode();
    put_u32(&mut bytes, InitRequest::VERSION_OFF, 1);
    assert_eq!(
        InitRequest::decode(&bytes).expect_err("version 1 is refused"),
        mismatch
    );

    let mut bytes = InitReply::new(Status::Ok, 65536, 1).encode();
    put_u32(&mut bytes, InitReply::VERSION_OFF, 1);
    assert_eq!(
        InitReply::decode(&bytes).expect_err("version 1 is refused"),
        mismatch
    );

    assert_eq!(
        forge_open(&an_open_request(), OpenRequest::VERSION_OFF, 1, 4)
            .expect_err("version 1 is refused"),
        mismatch
    );
}

#[test]
fn reconnect_request_layout() {
    assert_eq!(size_of::<ReconnectRequest>(), RECONNECT_REQUEST_LEN);
    assert_eq!(align_of::<ReconnectRequest>(), 8);
    assert_eq!(
        offset_of!(ReconnectRequest, opcode),
        ReconnectRequest::OPCODE_OFF
    );
    assert_eq!(
        offset_of!(ReconnectRequest, attempt),
        ReconnectRequest::ATTEMPT_OFF
    );
    assert_eq!(offset_of!(ReconnectRequest, id), ReconnectRequest::ID_OFF);
    assert_eq!(
        offset_of!(ReconnectRequest, flags),
        ReconnectRequest::FLAGS_OFF
    );
    assert_eq!(ReconnectRequest::OPCODE_OFF, 0);
    assert_eq!(ReconnectRequest::ATTEMPT_OFF, 4);
    assert_eq!(ReconnectRequest::ID_OFF, 8);
    assert_eq!(ReconnectRequest::FLAGS_OFF, 16);
}

#[test]
fn reconnect_reply_layout() {
    assert_eq!(size_of::<ReconnectReply>(), RECONNECT_REPLY_LEN);
    assert_eq!(align_of::<ReconnectReply>(), 8);
    assert_eq!(
        offset_of!(ReconnectReply, opcode),
        ReconnectReply::OPCODE_OFF
    );
    assert_eq!(
        offset_of!(ReconnectReply, status),
        ReconnectReply::STATUS_OFF
    );
    assert_eq!(offset_of!(ReconnectReply, id), ReconnectReply::ID_OFF);
    assert_eq!(offset_of!(ReconnectReply, flags), ReconnectReply::FLAGS_OFF);
    assert_eq!(ReconnectReply::OPCODE_OFF, 0);
    assert_eq!(ReconnectReply::STATUS_OFF, 4);
    assert_eq!(ReconnectReply::ID_OFF, 8);
    assert_eq!(ReconnectReply::FLAGS_OFF, 16);
}

#[test]
fn reconnect_messages_round_trip() {
    let request = ReconnectRequest::new(12, 3);
    assert_eq!(request.opcode, OPCODE_RECONNECT);
    assert_eq!(ReconnectRequest::decode(&request.encode()), Ok(request));

    for status in [Status::Ok, Status::Network, Status::Timeout] {
        let reply = ReconnectReply::new(12, status);
        assert_eq!(ReconnectReply::decode(&reply.encode()), Ok(reply));
    }
}

#[test]
fn a_malformed_reconnect_message_is_refused() {
    let request = ReconnectRequest::new(42, 1);
    let mut bytes = request.encode();
    put_u32(&mut bytes, ReconnectRequest::OPCODE_OFF, OPCODE_READ);
    assert_eq!(
        ReconnectRequest::decode(&bytes),
        Err(ProtocolError::UnknownOpcode {
            opcode: OPCODE_READ,
            id: 42
        })
    );
    let mut bytes = request.encode();
    put_u64(&mut bytes, ReconnectRequest::FLAGS_OFF, 1);
    assert_eq!(
        ReconnectRequest::decode(&bytes),
        Err(ProtocolError::ReservedNotZero {
            field: "reconnect request flags"
        })
    );
    assert!(matches!(
        ReconnectRequest::decode(&bytes[..RECONNECT_REQUEST_LEN - 1]),
        Err(ProtocolError::ShortDatagram { .. })
    ));

    let mut bytes = ReconnectReply::new(7, Status::Ok).encode();
    put_u32(&mut bytes, ReconnectReply::STATUS_OFF, 4096);
    assert_eq!(
        ReconnectReply::decode(&bytes),
        Err(ProtocolError::UnknownStatus { status: 4096 })
    );
    let mut bytes = ReconnectReply::new(7, Status::Ok).encode();
    put_u64(&mut bytes, ReconnectReply::FLAGS_OFF, 1 << 33);
    assert_eq!(
        ReconnectReply::decode(&bytes),
        Err(ProtocolError::ReservedNotZero {
            field: "reconnect reply flags"
        })
    );
}

#[test]
fn drain_request_layout() {
    assert_eq!(size_of::<DrainRequest>(), DRAIN_REQUEST_LEN);
    assert_eq!(align_of::<DrainRequest>(), 8);
    assert_eq!(offset_of!(DrainRequest, opcode), DrainRequest::OPCODE_OFF);
    assert_eq!(offset_of!(DrainRequest, flags), DrainRequest::FLAGS_OFF);
    assert_eq!(offset_of!(DrainRequest, id), DrainRequest::ID_OFF);
    assert_eq!(DrainRequest::OPCODE_OFF, 0);
    assert_eq!(DrainRequest::FLAGS_OFF, 4);
    assert_eq!(DrainRequest::ID_OFF, 8);
}

#[test]
fn drain_reply_layout() {
    assert_eq!(size_of::<DrainReply>(), DRAIN_REPLY_LEN);
    assert_eq!(align_of::<DrainReply>(), 8);
    assert_eq!(offset_of!(DrainReply, opcode), DrainReply::OPCODE_OFF);
    assert_eq!(offset_of!(DrainReply, status), DrainReply::STATUS_OFF);
    assert_eq!(offset_of!(DrainReply, id), DrainReply::ID_OFF);
    assert_eq!(offset_of!(DrainReply, written), DrainReply::WRITTEN_OFF);
    assert_eq!(offset_of!(DrainReply, flags), DrainReply::FLAGS_OFF);
    assert_eq!(DrainReply::OPCODE_OFF, 0);
    assert_eq!(DrainReply::STATUS_OFF, 4);
    assert_eq!(DrainReply::ID_OFF, 8);
    assert_eq!(DrainReply::WRITTEN_OFF, 16);
    assert_eq!(DrainReply::FLAGS_OFF, 24);
}

/// The drain exchange has an opcode of its own, past the two values this
/// protocol reserved for messages it has not defined yet and the one the
/// reconnection exchange took.
///
/// The number is the wire format. Reusing a reserved value would mean a peer
/// that implements the message it was reserved for and a peer that implements
/// this one both claiming to speak this version.
#[test]
fn the_drain_opcode_is_the_next_value_nothing_was_promised() {
    assert_eq!(OPCODE_DRAIN, 5);
    assert_ne!(OPCODE_DRAIN, OPCODE_READ);
    assert_ne!(OPCODE_DRAIN, OPCODE_RECONNECT);
}

#[test]
fn drain_messages_round_trip() {
    let request = DrainRequest::new(19);
    assert_eq!(request.opcode, OPCODE_DRAIN);
    assert_eq!(request.flags, 0);
    assert_eq!(DrainRequest::decode(&request.encode()), Ok(request));

    // A refusal may carry a count, a success may carry none, and the count
    // itself is not bounded on decode: it is compared with the file the
    // privileged side measured, never used as a size, so an impossible figure
    // fails that comparison rather than needing a bound of its own here.
    for (status, written) in [
        (Status::Ok, 4096),
        (Status::Ok, 0),
        (Status::NoContentLength, 0),
        (Status::IoError, 512),
        (Status::Network, u64::MAX),
    ] {
        let reply = DrainReply::new(19, status, written);
        let decoded = DrainReply::decode(&reply.encode()).expect("a well-formed reply");
        assert_eq!(decoded, reply);
        assert_eq!(decoded.written, written, "{status:?}");
    }
}

#[test]
fn a_malformed_drain_message_is_refused() {
    let request = DrainRequest::new(42);
    let mut bytes = request.encode();
    put_u32(&mut bytes, DrainRequest::OPCODE_OFF, OPCODE_RECONNECT);
    assert_eq!(
        DrainRequest::decode(&bytes),
        Err(ProtocolError::UnknownOpcode {
            opcode: OPCODE_RECONNECT,
            id: 42
        })
    );
    let mut bytes = request.encode();
    put_u32(&mut bytes, DrainRequest::FLAGS_OFF, 1);
    assert_eq!(
        DrainRequest::decode(&bytes),
        Err(ProtocolError::ReservedNotZero {
            field: "drain request flags"
        })
    );
    assert!(matches!(
        DrainRequest::decode(&bytes[..DRAIN_REQUEST_LEN - 1]),
        Err(ProtocolError::ShortDatagram { .. })
    ));
    let mut trailing = request.encode().to_vec();
    trailing.push(0);
    assert_eq!(
        DrainRequest::decode(&trailing),
        Err(ProtocolError::TrailingBytes {
            message: "drain request",
            extra: 1
        })
    );

    let reply = DrainReply::new(42, Status::Ok, 8192);
    let mut bytes = reply.encode();
    put_u32(&mut bytes, DrainReply::OPCODE_OFF, OPCODE_READ);
    assert_eq!(
        DrainReply::decode(&bytes),
        Err(ProtocolError::UnknownOpcode {
            opcode: OPCODE_READ,
            id: 42
        })
    );
    let mut bytes = reply.encode();
    put_u32(&mut bytes, DrainReply::STATUS_OFF, RESERVED_STATUS_FIRST);
    assert_eq!(
        DrainReply::decode(&bytes),
        Err(ProtocolError::UnknownStatus {
            status: RESERVED_STATUS_FIRST
        })
    );
    let mut bytes = reply.encode();
    put_u64(&mut bytes, DrainReply::FLAGS_OFF, 1 << 33);
    assert_eq!(
        DrainReply::decode(&bytes),
        Err(ProtocolError::ReservedNotZero {
            field: "drain reply flags"
        })
    );
    assert!(matches!(
        DrainReply::decode(&bytes[..DRAIN_REPLY_LEN - 1]),
        Err(ProtocolError::ShortDatagram { .. })
    ));
    let mut trailing = reply.encode().to_vec();
    trailing.push(0);
    assert_eq!(
        DrainReply::decode(&trailing),
        Err(ProtocolError::TrailingBytes {
            message: "drain reply",
            extra: 1
        })
    );
}

/// A serving loop reads the opcode before it reads anything else, so the
/// opcode has to be readable from a datagram nothing has validated.
#[test]
fn an_opcode_is_readable_before_anything_is_decoded() {
    assert_eq!(
        peek_opcode(&ReadRequest::new(7, 0, 512).encode()),
        Some(OPCODE_READ)
    );
    assert_eq!(
        peek_opcode(&DrainRequest::new(7).encode()),
        Some(OPCODE_DRAIN)
    );
    assert_eq!(
        peek_opcode(&ReconnectRequest::new(7, 1).encode()),
        Some(OPCODE_RECONNECT)
    );
    // An opcode nothing defines comes back as it was: deciding what to do
    // with it is the decoder's, which is what puts the request's id in the
    // refusal.
    let mut bytes = ReadRequest::new(7, 0, 512).encode();
    put_u32(&mut bytes, 0, 0xFFFF_FFFF);
    assert_eq!(peek_opcode(&bytes), Some(0xFFFF_FFFF));
    // Too short to hold one. A datagram like this is answered with silence,
    // because there is no id in it to address a refusal to either.
    for len in 0..size_of::<u32>() {
        assert_eq!(peek_opcode(&bytes[..len]), None, "{len} bytes");
    }
}

/// A drain request is half the length of a read request, so recovering its id
/// needs its own bound.
#[test]
fn a_drain_requests_id_is_recoverable_from_a_datagram_that_does_not_decode() {
    let mut bytes = DrainRequest::new(0xFEED_FACE).encode();
    put_u32(&mut bytes, DrainRequest::FLAGS_OFF, 1 << 7);
    assert!(DrainRequest::decode(&bytes).is_err());
    assert_eq!(DrainRequest::peek_id(&bytes), Some(0xFEED_FACE));
    // The read request's own peek refuses the same datagram for being short,
    // which is why this one exists.
    assert_eq!(ReadRequest::peek_id(&bytes), None);
    assert_eq!(DrainRequest::peek_id(&bytes[..DRAIN_REQUEST_LEN - 1]), None);
}

#[test]
fn a_descriptor_count_other_than_the_expected_one_is_refused() {
    // Including zero and including two: the sender chooses the count, so
    // neither is something the receiver may treat as near enough.
    assert_eq!(
        expect_fd_count("open request", OPEN_REQUEST_FD_COUNT, 1),
        Ok(())
    );
    for got in [0, 2, 8] {
        assert_eq!(
            expect_fd_count("open request", OPEN_REQUEST_FD_COUNT, got),
            Err(ProtocolError::DescriptorCount {
                message: "open request",
                expected: OPEN_REQUEST_FD_COUNT,
                got
            }),
            "{got} descriptors"
        );
    }

    // A reconnection's count follows its status, so a refusal carrying a
    // descriptor is as wrong as a success carrying none.
    assert_eq!(
        ReconnectReply::new(1, Status::Ok).expected_fds(),
        RECONNECT_REPLY_FD_COUNT
    );
    for status in [
        Status::Network,
        Status::Timeout,
        Status::Unsupported,
        Status::Forbidden,
    ] {
        assert_eq!(
            ReconnectReply::new(1, status).expected_fds(),
            0,
            "{status:?}"
        );
    }
}

/// A drain request's descriptor is its whole subject, so a request without
/// one has a field missing and a request with several has descriptors nobody
/// will use; and the reply, which the untrusted half sends, carries none at
/// all.
///
/// The zero is asserted rather than assumed. The privileged side is the one
/// receiving that reply, and a count it did not check is a count the fetcher
/// chose.
#[test]
fn a_drain_descriptor_count_other_than_the_expected_one_is_refused() {
    assert_eq!(
        expect_fd_count("drain request", DRAIN_REQUEST_FD_COUNT, 1),
        Ok(())
    );
    for got in [0, 2, 8] {
        assert_eq!(
            expect_fd_count("drain request", DRAIN_REQUEST_FD_COUNT, got),
            Err(ProtocolError::DescriptorCount {
                message: "drain request",
                expected: DRAIN_REQUEST_FD_COUNT,
                got
            }),
            "{got} descriptors"
        );
    }

    for status in [Status::Ok, Status::NoContentLength, Status::IoError] {
        let reply = DrainReply::new(1, status, 0);
        assert_eq!(reply.expected_fds(), DRAIN_REPLY_FD_COUNT, "{status:?}");
        assert_eq!(
            expect_fd_count("drain reply", reply.expected_fds(), 0),
            Ok(())
        );
        for got in [1, 2] {
            assert_eq!(
                expect_fd_count("drain reply", reply.expected_fds(), got),
                Err(ProtocolError::DescriptorCount {
                    message: "drain reply",
                    expected: DRAIN_REPLY_FD_COUNT,
                    got
                }),
                "{status:?} with {got} descriptors"
            );
        }
    }
}

#[test]
fn every_new_error_renders_without_quoting_the_peer() {
    // Each sentence is built from this crate's own literals and the
    // numbers this side read, which is the rule the whole status
    // vocabulary exists to keep.
    let rendered = [
        ProtocolError::UnknownScheme { scheme: 9 },
        ProtocolError::FieldTooLong {
            field: "open request host",
            len: 999,
            max: MAX_HOST_LEN,
        },
        ProtocolError::FieldEmpty {
            field: "open request target",
        },
        ProtocolError::FieldNotPrintableAscii {
            field: "open request host",
            offset: 3,
        },
        ProtocolError::TargetNotAbsolute,
        ProtocolError::DescriptorCount {
            message: "open request",
            expected: 1,
            got: 2,
        },
    ];
    for err in rendered {
        let sentence = err.to_string();
        assert!(sentence.starts_with("fetch "), "{sentence}");
        assert!(sentence.is_ascii(), "{sentence}");
    }
}
