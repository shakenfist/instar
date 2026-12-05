#![no_main]
use fetch_protocol::{
    expect_fd_count, negotiate_block_size, InitReply, InitRequest, OpenRequest, ReadReply,
    ReadRequest, ReconnectReply, ReconnectRequest, Scheme, Status, MAX_PASSED_FDS,
};
use libfuzzer_sys::fuzz_target;

fn le_u32(bytes: &[u8]) -> u32 {
    let mut raw = [0u8; 4];
    raw.copy_from_slice(&bytes[..4]);
    u32::from_le_bytes(raw)
}

fuzz_target!(|data: &[u8]| {
    // Every decoder must reject arbitrary bytes with an error rather than
    // panic; none of them is required to succeed.
    let _ = InitRequest::decode(data);
    let _ = ReadRequest::decode(data, 64 * 1024);
    let _ = ReadReply::decode(data, 64 * 1024);
    // The fetcher recovers an id from a request it is about to refuse, so
    // this reads bytes that failed every other check.
    let _ = ReadRequest::peek_id(data);
    // The messages that open a remote source. The open request is the only
    // variable-length message in the protocol, so its header's three
    // declared lengths against the datagram's real size are the arithmetic
    // most worth throwing arbitrary bytes at.
    if let Ok(open) = OpenRequest::decode(data) {
        // A decoded request has to re-encode to what it came from, or the
        // decoder and the encoder disagree about the wire format.
        let round_tripped = open.encode();
        assert_eq!(round_tripped, data, "open request did not round trip");
        assert_eq!(open.encoded_len(), data.len());
        // Every invariant the decoder is supposed to have enforced.
        assert!(open.target().starts_with('/'));
        assert!(!open.host().is_empty());
        assert!(open.host().is_ascii() && open.target().is_ascii());
        assert_eq!(OpenRequest::decode(&round_tripped), Ok(open));
    }
    let _ = ReconnectRequest::decode(data);
    if let Ok(reply) = ReconnectReply::decode(data) {
        // Only a successful reconnection carries a descriptor, so the
        // expected count has to stay inside what a datagram may carry.
        assert!(reply.expected_fds() <= MAX_PASSED_FDS);
    }

    if let Ok(reply) = InitReply::decode(data) {
        let _ = reply.accepted_block_size(64 * 1024);
    }

    // Derive the negotiated values from the input so the length and
    // overflow checks against them are explored, not just a typical size.
    // The first twelve bytes are two datagram sizes and a maximum block;
    // the rest is the datagram.
    if data.len() >= 12 {
        let ours = le_u32(&data[0..4]);
        let theirs = le_u32(&data[4..8]);
        let max_block = le_u32(&data[8..12]);
        let datagram = &data[12..];

        let _ = negotiate_block_size(ours, theirs);
        // A number that decodes as a status is that status's number: the
        // decoder and the enum's own discriminants are two lists, and a
        // status added to one and not the other shows up here.
        if let Ok(status) = Status::from_u32(ours) {
            assert_eq!(status.as_u32(), ours, "status did not round trip");
        }
        let _ = Scheme::from_u32(theirs);
        // The descriptor count is the sender's, so the check that refuses a
        // wrong one is fed arbitrary pairs rather than the pairs a correct
        // peer would produce.
        let _ = expect_fd_count("open request", ours as usize, theirs as usize);
        let _ = ReadRequest::decode(datagram, max_block);
        let _ = ReadRequest::peek_id(datagram);
        let _ = ReadReply::decode(datagram, max_block);
        let _ = OpenRequest::decode(datagram);
        let _ = ReconnectRequest::decode(datagram);
        let _ = ReconnectReply::decode(datagram);
        if let Ok(reply) = InitReply::decode(datagram) {
            let _ = reply.accepted_block_size(ours);
            let _ = reply.accepted_block_size(max_block);
        }
    }
});
