//! The HTTP source against a server written here, on a listener opened here.
//!
//! Nothing in this file reaches a network. The server is a `TcpListener` on
//! the loopback address and a few dozen lines that answer however the test
//! tells them to, which is the point: the source is only interesting when the
//! server misbehaves, and no real server misbehaves on request.
//!
//! The test also plays the privileged side. It makes the connection the
//! source is handed, and it answers the source's requests for a replacement
//! connection over a real `SOCK_SEQPACKET` pair, with the protocol's own
//! messages and a descriptor passed as `SCM_RIGHTS`, so that the path a
//! replacement takes here is the path it takes in a real run.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::os::fd::AsFd;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;

use fetch_protocol::{DEFAULT_REPLY_TIMEOUT, INIT_REPLY_LEN};

use super::*;
use crate::cache::CachingSource;

/// Size of the image the honest server serves.
const IMAGE_LEN: usize = 8192;

/// The entity tag the honest server offers.
const TAG: &str = "\"instar-test-v1\"";

/// A modification date, for a server that offers one.
const DATE: &str = "Sat, 05 Dec 2026 00:00:00 GMT";

/// Text a hostile server plants wherever a server can put text, so that a
/// test can look for it where it must never arrive.
const MARKER: &str = "PLANTED-BY-THE-SERVER";

/// The target every test asks for. It carries a query, as a signed URL does,
/// so that a client which rebuilt the target instead of sending it would be
/// caught.
const TARGET: &str = "/images/disk.qcow2?X-Signature=abc%2Fdef&x=1";

/// Limits short enough that a test of a stalled server finishes at once.
const QUICK: Limits = Limits {
    attempt: Duration::from_millis(400),
    operation: Duration::from_secs(4),
    retries: 2,
    backoff: Duration::from_millis(5),
};

/// The bytes of the image: every offset has a value that depends on it.
fn image() -> Vec<u8> {
    (0..IMAGE_LEN)
        .map(|at| (at.wrapping_mul(31).wrapping_add(at >> 8) & 0xff) as u8)
        .collect()
}

/// One request as the server received it.
#[derive(Clone, Debug)]
struct Seen {
    /// The request line, without its line ending.
    line: String,
    /// Header names, lower-cased, and their values.
    headers: Vec<(String, String)>,
}

impl Seen {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(have, _)| have == name)
            .map(|(_, value)| value.as_str())
    }

    /// The inclusive byte range the request asked for.
    fn range(&self) -> (usize, usize) {
        let value = self.header("range").expect("a ranged request");
        let (first, last) = value
            .strip_prefix("bytes=")
            .and_then(|range| range.split_once('-'))
            .expect("a single byte range");
        (
            first.parse().expect("a first byte"),
            last.parse().expect("a last byte"),
        )
    }
}

/// What the server does with one request.
enum Act {
    /// Write these bytes and wait for the next request.
    Reply(Vec<u8>),
    /// Write these bytes and close the connection.
    ReplyAndClose(Vec<u8>),
    /// Close the connection without writing anything.
    HangUp,
    /// Write these bytes, then say nothing more for this long.
    ReplyThenStall(Vec<u8>, Duration),
}

/// A server on the loopback address that answers as its script says.
struct Server {
    addr: SocketAddr,
    seen: Arc<Mutex<Vec<Seen>>>,
    connections: Arc<AtomicUsize>,
}

impl Server {
    /// Start a server. `script` is given each request and how many requests
    /// came before it, across every connection.
    fn start(script: impl Fn(&Seen, usize) -> Act + Send + Sync + 'static) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("a loopback listener");
        let addr = listener.local_addr().expect("the listener's address");
        let seen = Arc::new(Mutex::new(Vec::new()));
        let connections = Arc::new(AtomicUsize::new(0));
        let script = Arc::new(script);
        {
            let seen = Arc::clone(&seen);
            let connections = Arc::clone(&connections);
            thread::spawn(move || {
                for stream in listener.incoming() {
                    let Ok(stream) = stream else { return };
                    connections.fetch_add(1, Ordering::SeqCst);
                    let seen = Arc::clone(&seen);
                    let script = Arc::clone(&script);
                    thread::spawn(move || serve_connection(stream, &seen, &*script));
                }
            });
        }
        Self {
            addr,
            seen,
            connections,
        }
    }

    /// Every request received so far, in order.
    fn requests(&self) -> Vec<Seen> {
        self.seen.lock().expect("the lock is not poisoned").clone()
    }

    /// How many connections have been accepted.
    fn connections(&self) -> usize {
        self.connections.load(Ordering::SeqCst)
    }

    /// The `Host` value a client of this server sends.
    fn host(&self) -> String {
        self.addr.to_string()
    }
}

/// Read requests from one connection and act on each until it closes.
fn serve_connection(
    mut stream: TcpStream,
    seen: &Mutex<Vec<Seen>>,
    script: &(dyn Fn(&Seen, usize) -> Act + Send + Sync),
) {
    loop {
        let mut head = Vec::new();
        let mut byte = [0u8; 1];
        while !head.ends_with(b"\r\n\r\n") {
            match stream.read(&mut byte) {
                Ok(1) => head.push(byte[0]),
                _ => return,
            }
        }
        let text = String::from_utf8(head).expect("an ASCII request head");
        let mut lines = text.split("\r\n");
        let line = lines.next().expect("a request line").to_string();
        let headers = lines
            .filter(|line| !line.is_empty())
            .map(|line| {
                let (name, value) = line.split_once(':').expect("a header");
                (name.to_ascii_lowercase(), value.trim().to_string())
            })
            .collect();
        let request = Seen { line, headers };
        let before = {
            let mut seen = seen.lock().expect("the lock is not poisoned");
            seen.push(request.clone());
            seen.len() - 1
        };
        match script(&request, before) {
            Act::Reply(bytes) => {
                if stream.write_all(&bytes).is_err() {
                    return;
                }
            }
            Act::ReplyAndClose(bytes) => {
                let _ = stream.write_all(&bytes);
                return;
            }
            Act::HangUp => return,
            Act::ReplyThenStall(bytes, pause) => {
                let _ = stream.write_all(&bytes);
                thread::sleep(pause);
                return;
            }
        }
    }
}

/// A response with the given status line, headers and body.
fn response(status: &str, headers: &[(&str, &str)], body: &[u8]) -> Vec<u8> {
    let mut out = format!("HTTP/1.1 {status}\r\nContent-Length: {}\r\n", body.len()).into_bytes();
    for (name, value) in headers {
        out.extend_from_slice(format!("{name}: {value}\r\n").as_bytes());
    }
    out.extend_from_slice(b"\r\n");
    out.extend_from_slice(body);
    out
}

/// The honest `206` for the range `request` asks for, with these extra
/// headers.
fn partial(request: &Seen, headers: &[(&str, &str)]) -> Vec<u8> {
    let (first, last) = request.range();
    let range = format!("bytes {first}-{last}/{IMAGE_LEN}");
    let mut all = vec![("Content-Range", range.as_str())];
    all.extend_from_slice(headers);
    response("206 Partial Content", &all, &image()[first..=last])
}

/// A server that serves the image honestly, pinned by an entity tag.
fn honest(request: &Seen, _before: usize) -> Act {
    Act::Reply(partial(request, &[("ETag", TAG)]))
}

/// A reply with `status` that plants the marker everywhere a server can put
/// text: the reason phrase, a header of its own, a `Location`, and the body.
fn planted(status: u16) -> Vec<u8> {
    let location = format!("http://127.0.0.1:1/{MARKER}");
    response(
        &format!("{status} {MARKER}"),
        &[
            ("X-Detail", MARKER),
            ("Location", &location),
            ("ETag", "\"PLANTED-BY-THE-SERVER\""),
        ],
        MARKER.as_bytes(),
    )
}

/// The server, the privileged side's half of the control socket, and what
/// the source under test borrows.
struct Rig {
    server: Server,
    /// The source's end of the control socket.
    control: SeqPacketSocket,
    /// The attempt number of every replacement the source asked for.
    asked: Arc<Mutex<Vec<u32>>>,
    reporter: Reporter,
}

impl Rig {
    /// A rig whose privileged side will make up to `replacements` new
    /// connections and refuse any after that.
    fn new(
        replacements: usize,
        script: impl Fn(&Seen, usize) -> Act + Send + Sync + 'static,
    ) -> Self {
        let server = Server::start(script);
        let (control, parent) = SeqPacketSocket::pair().expect("a socket pair");
        let asked = Arc::new(Mutex::new(Vec::new()));
        {
            let asked = Arc::clone(&asked);
            let addr = server.addr;
            thread::spawn(move || {
                let mut datagram = [0u8; 64];
                loop {
                    let len = match parent.recv(&mut datagram) {
                        Ok(0) | Err(_) => return,
                        Ok(len) => len,
                    };
                    let request = ReconnectRequest::decode(&datagram[..len])
                        .expect("the source asks only for replacements");
                    let granted = {
                        let mut asked = asked.lock().expect("the lock is not poisoned");
                        asked.push(request.attempt);
                        asked.len() <= replacements
                    };
                    let sent = if granted {
                        let stream = TcpStream::connect(addr).expect("the server accepts");
                        parent.send_with_fds(
                            &ReconnectReply::new(request.id, Status::Ok).encode(),
                            &[stream.as_fd()],
                        )
                    } else {
                        parent.send(&ReconnectReply::new(request.id, Status::Network).encode())
                    };
                    if sent.is_err() {
                        return;
                    }
                }
            });
        }
        Self {
            server,
            control,
            asked,
            reporter: Reporter::new(),
        }
    }

    /// The open request a privileged side would send for this server.
    fn request(&self) -> OpenRequest {
        OpenRequest::new(Scheme::Http, &self.server.host(), TARGET, &[]).expect("well formed")
    }

    /// A connection to the server, as the privileged side would hand it over.
    fn connect(&self) -> OwnedFd {
        OwnedFd::from(TcpStream::connect(self.server.addr).expect("the server accepts"))
    }

    /// Open the source over a fresh connection.
    fn open(&self) -> Result<HttpSource<'_>, Failure> {
        self.open_as(&self.request())
    }

    fn open_as(&self, request: &OpenRequest) -> Result<HttpSource<'_>, Failure> {
        HttpSource::open(
            &Confined::for_tests(),
            &self.control,
            request,
            self.connect(),
            &self.reporter,
            QUICK,
        )
    }

    /// The attempt numbers of the replacements asked for so far.
    fn asked(&self) -> Vec<u32> {
        self.asked.lock().expect("the lock is not poisoned").clone()
    }
}

/// Everything about a failure that this process could ever write down.
fn everything_said_about(failure: &Failure) -> String {
    format!(
        "{failure:?} {} {}",
        failure.class.sentence(),
        failure.detail
    )
}

/// Read `len` bytes at `offset` and check them against the image.
///
/// Closes the request afterwards, as the serving loop does, so that a test
/// reading in a loop is reading a request at a time: without that the first
/// read's budget would still be open and every later read would be charged to
/// it.
fn read_and_check(source: &mut HttpSource<'_>, offset: usize, len: usize) {
    let mut buf = vec![0u8; len];
    let read = source
        .read_at(&mut buf, offset as u64)
        .expect("the read succeeds");
    assert_eq!(read, len);
    assert_eq!(buf, image()[offset..offset + len]);
    source.answered();
}

#[test]
fn opening_asks_for_one_byte_and_sizes_the_source_from_the_total() {
    let rig = Rig::new(0, honest);
    let source = rig.open().expect("opens");
    // The total, not the length of the one-byte reply.
    assert_eq!(source.capacity(), IMAGE_LEN as u64);
    assert_eq!(source.identity(), Identity::EntityTag);

    let requests = rig.server.requests();
    assert_eq!(requests.len(), 1, "{requests:?}");
    assert_eq!(requests[0].header("range"), Some("bytes=0-0"));
    assert_eq!(requests[0].header("if-range"), None);
    assert!(rig.asked().is_empty());
}

/// The request line and the `Host` value are the privileged side's strings,
/// byte for byte: this process composes neither.
#[test]
fn the_request_is_made_of_the_strings_it_was_given() {
    let rig = Rig::new(0, honest);
    let _source = rig.open().expect("opens");
    let requests = rig.server.requests();
    assert_eq!(requests[0].line, format!("GET {TARGET} HTTP/1.1"));
    assert_eq!(requests[0].header("host"), Some(rig.server.host().as_str()));
    assert_eq!(requests[0].header("accept-encoding"), Some("identity"));
    assert_eq!(requests[0].header("authorization"), None);
    assert_eq!(requests[0].header("cookie"), None);
}

#[test]
fn every_read_is_conditional_on_the_pin_and_uses_the_same_connection() {
    let rig = Rig::new(0, honest);
    let mut source = rig.open().expect("opens");
    read_and_check(&mut source, 0, 512);
    read_and_check(&mut source, 4096, 1024);
    read_and_check(&mut source, IMAGE_LEN - 1, 1);

    let requests = rig.server.requests();
    assert_eq!(requests.len(), 4, "{requests:?}");
    assert_eq!(requests[1].header("range"), Some("bytes=0-511"));
    assert_eq!(requests[2].header("range"), Some("bytes=4096-5119"));
    for request in &requests[1..] {
        assert_eq!(request.header("if-range"), Some(TAG), "{request:?}");
    }
    // One connection for all of it, and none asked for: the connection the
    // source was handed is kept between requests.
    assert_eq!(rig.server.connections(), 1);
    assert!(rig.asked().is_empty());
}

#[test]
fn a_read_stops_at_the_capacity_and_asks_for_nothing_past_it() {
    let rig = Rig::new(0, honest);
    let mut source = rig.open().expect("opens");
    let mut buf = vec![0u8; 100];
    let read = source
        .read_at(&mut buf, IMAGE_LEN as u64 - 10)
        .expect("reads");
    assert_eq!(read, 10);
    assert_eq!(buf[..10], image()[IMAGE_LEN - 10..]);
    assert_eq!(
        source.read_at(&mut buf, IMAGE_LEN as u64).expect("reads"),
        0
    );
    assert_eq!(source.read_at(&mut buf, u64::MAX).expect("reads"), 0);
    let requests = rig.server.requests();
    assert_eq!(requests.len(), 2, "{requests:?}");
    assert_eq!(
        requests[1].header("range"),
        Some(format!("bytes={}-{}", IMAGE_LEN - 10, IMAGE_LEN - 1).as_str())
    );
}

#[test]
fn a_modification_date_pins_a_source_with_no_usable_entity_tag() {
    for headers in [
        vec![("Last-Modified", DATE)],
        // A weak tag cannot be sent back in If-Range, so the date is used.
        vec![("ETag", "W/\"weak\""), ("Last-Modified", DATE)],
    ] {
        let rig = Rig::new(0, move |request, _| Act::Reply(partial(request, &headers)));
        let mut source = rig.open().expect("opens");
        assert_eq!(source.identity(), Identity::LastModified);
        read_and_check(&mut source, 100, 50);
        assert_eq!(rig.server.requests()[1].header("if-range"), Some(DATE));
    }
}

#[test]
fn a_source_with_nothing_to_pin_it_to_is_refused_when_it_is_opened() {
    for headers in [vec![], vec![("ETag", "W/\"weak\"")]] {
        let rig = Rig::new(0, move |request, _| Act::Reply(partial(request, &headers)));
        let failure = rig.open().err().expect("refused");
        // A status of its own. A redirect is the other thing a source can do
        // that is refused at the open, and the two must not share a number,
        // because a number is all the privileged side has to choose a
        // sentence by.
        assert_eq!(failure.status, Status::NotPinnable);
        assert_ne!(failure.status, refusal_at_open(302).status);
        assert_eq!(failure.class, Class::NoValidator);
        // Refused at the open: no read was attempted to find out.
        assert_eq!(rig.server.requests().len(), 1);
    }
}

/// A server that ignores the range answers `200` with everything. Nothing of
/// that body is read: the status alone is the refusal.
#[test]
fn a_whole_body_in_answer_to_the_opening_range_is_refused() {
    let rig = Rig::new(0, |_, _| {
        Act::Reply(response("200 OK", &[("ETag", TAG)], &image()))
    });
    let failure = rig.open().err().expect("refused");
    assert_eq!(failure.status, Status::RangeUnsupported);
    assert_eq!(failure.class, Class::RangeIgnored);
}

/// Open the same server as a source to be poured out rather than read in
/// windows.
fn open_to_drain(rig: &Rig) -> Result<HttpSource<'_>, Failure> {
    let request = OpenRequest::new_to_drain(Scheme::Http, &rig.server.host(), TARGET, &[])
        .expect("well formed");
    rig.open_as(&request)
}

/// A file to pour into, and what ended up in it.
fn poured(source: &mut HttpSource<'_>, block: usize) -> (Drained, Vec<u8>) {
    let mut file = tempfile::tempfile().expect("a temporary file");
    let drained = source.drain_to(file.as_fd(), block);
    let mut written = Vec::new();
    std::io::Seek::rewind(&mut file).expect("rewind");
    file.read_to_end(&mut written).expect("read back");
    (drained, written)
}

/// A server that answers every request with the whole body and no range at
/// all, which is the server this whole path exists for.
fn range_less(_request: &Seen, _before: usize) -> Act {
    Act::Reply(response("200 OK", &[], &image()))
}

/// The one request a drained source makes carries no range and no condition,
/// and the body it answers with reaches the file byte for byte.
#[test]
fn a_range_less_source_is_poured_into_the_file_that_was_passed() {
    let rig = Rig::new(0, range_less);
    let mut source = open_to_drain(&rig).expect("a range-less source opens to be drained");
    // Sized from `Content-Length`, which is the figure the privileged side
    // measures its file against.
    assert_eq!(source.capacity(), IMAGE_LEN as u64);
    assert_eq!(source.identity(), Identity::WholeBody);

    let (drained, written) = poured(&mut source, 1024);
    assert!(drained.outcome.is_ok(), "{:?}", drained.outcome);
    assert_eq!(drained.written, IMAGE_LEN as u64);
    assert_eq!(written, image());

    // One request, on one connection: the body that was poured is the body of
    // the reply that opened the source, so nothing asked twice.
    let requests = rig.server.requests();
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].header("range"), None);
    assert_eq!(requests[0].header("if-range"), None);
    assert_eq!(rig.server.connections(), 1);
}

/// The same source, in one piece and in pieces smaller than the body, lands
/// the same bytes: the block size is how much is in flight and not a boundary
/// in the copy.
#[test]
fn the_piece_size_does_not_change_what_reaches_the_file() {
    for block in [1, 7, 512, IMAGE_LEN, IMAGE_LEN * 4] {
        let rig = Rig::new(0, range_less);
        let mut source = open_to_drain(&rig).expect("opens");
        let (drained, written) = poured(&mut source, block);
        assert!(drained.outcome.is_ok(), "block {block}");
        assert_eq!(drained.written, IMAGE_LEN as u64, "block {block}");
        assert_eq!(written, image(), "block {block}");
    }
}

/// A source that will not say how long its body is cannot be copied, because
/// a copy that stopped early would look exactly like one that finished.
#[test]
fn a_source_with_no_declared_length_is_refused_and_nothing_is_written() {
    // Chunked rather than merely silent, because a reply with neither a
    // length nor a coding is one the connection's end delimits, which is the
    // shape a real server with no length produces.
    let rig = Rig::new(0, |_, _| {
        let mut out = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec();
        out.extend_from_slice(format!("{:x}\r\n", IMAGE_LEN).as_bytes());
        out.extend_from_slice(&image());
        out.extend_from_slice(b"\r\n0\r\n\r\n");
        Act::ReplyAndClose(out)
    });
    let mut source =
        open_to_drain(&rig).expect("the source opens; the length is the copy's problem");
    let (drained, written) = poured(&mut source, 1024);
    let failure = drained.outcome.err().expect("refused");
    assert_eq!(failure.status, Status::NoContentLength);
    assert_eq!(failure.class, Class::NoLength);
    assert_eq!(drained.written, 0);
    assert!(written.is_empty(), "nothing is written to the file");
}

/// A body that ends before the length it declared is a short copy, and a short
/// copy is never a success with a smaller number: an image parsed from one
/// would be corrupt in a way nothing downstream could see.
#[test]
fn a_body_that_stops_short_of_its_declared_length_is_not_a_success() {
    let rig = Rig::new(0, |_, _| {
        let mut out =
            format!("HTTP/1.1 200 OK\r\nContent-Length: {IMAGE_LEN}\r\n\r\n").into_bytes();
        out.extend_from_slice(&image()[..IMAGE_LEN / 2]);
        Act::ReplyAndClose(out)
    });
    let mut source = open_to_drain(&rig).expect("opens");
    let (drained, written) = poured(&mut source, 1024);
    let failure = drained.outcome.err().expect("refused");
    // A body cut off before the length it declared reaches this process as a
    // connection that ended, which is what it is, and one that nothing can
    // resume: picking up where it stopped would need a range.
    assert_eq!(failure.status, Status::Network);
    assert_eq!(failure.class, Class::DrainInterrupted);
    // The count is what reached the file, because the privileged side
    // measures the file against it.
    assert_eq!(drained.written, written.len() as u64);
    assert!(drained.written < IMAGE_LEN as u64);
    assert_eq!(written, image()[..written.len()]);
}

/// There is no second copy of a body that cannot be asked for again, and a
/// second request for one is answered rather than quietly producing an empty
/// file.
#[test]
fn a_body_is_poured_once_and_a_second_request_for_it_is_refused() {
    let rig = Rig::new(0, range_less);
    let mut source = open_to_drain(&rig).expect("opens");
    let (first, written) = poured(&mut source, 1024);
    assert!(first.outcome.is_ok());
    assert_eq!(written, image());

    let (second, written) = poured(&mut source, 1024);
    let failure = second.outcome.err().expect("refused");
    assert_eq!(failure.status, Status::BadRequest);
    assert_eq!(failure.class, Class::AlreadyDrained);
    assert_eq!(second.written, 0);
    assert!(written.is_empty());
    // And no second request went to the server to try to find one.
    assert_eq!(rig.server.requests().len(), 1);
}

/// The two kinds of source answer only their own kind of request. A poured
/// source serves no read, and a windowed one has nothing to pour.
#[test]
fn each_kind_of_source_refuses_the_other_kinds_request() {
    let rig = Rig::new(0, range_less);
    let mut poured_source = open_to_drain(&rig).expect("opens");
    let mut buf = [0u8; 16];
    let failure = poured_source
        .read_at(&mut buf, 0)
        .err()
        .expect("a poured source serves no read");
    assert_eq!(failure.status, Status::RangeUnsupported);

    let windowed = Rig::new(0, honest);
    let mut windowed_source = windowed.open().expect("opens");
    let (drained, written) = poured(&mut windowed_source, 1024);
    let failure = drained.outcome.err().expect("refused");
    assert_eq!(failure.status, Status::BadRequest);
    assert_eq!(failure.class, Class::NotDrainable);
    assert_eq!(drained.written, 0);
    assert!(written.is_empty());
}

/// A finished copy is the object only if it is as long as the source said the
/// object was. The usual way a body stops early is a connection that ends, but
/// the lengths are compared rather than trusted to disagree that loudly.
#[test]
fn a_copy_that_is_not_the_declared_length_is_a_disagreement() {
    assert!(disagreement(0, 0).is_none());
    assert!(disagreement(IMAGE_LEN as u64, IMAGE_LEN as u64).is_none());
    let short = disagreement(IMAGE_LEN as u64 - 1, IMAGE_LEN as u64).expect("short is refused");
    assert_eq!(short.status, Status::ShortRead);
    let long = disagreement(IMAGE_LEN as u64 + 1, IMAGE_LEN as u64).expect("long is refused");
    assert_eq!(long.status, Status::IoError);
    assert_eq!(long.class, Class::UnusableReply);
}

/// A server that answers a request with no range with a `206` is answering
/// something nobody asked, and its reply is not the range it claims to be.
#[test]
fn a_partial_reply_to_a_request_with_no_range_is_refused() {
    let rig = Rig::new(0, |_, _| {
        Act::Reply(response(
            "206 Partial Content",
            &[("Content-Range", &format!("bytes 0-0/{IMAGE_LEN}"))],
            &image()[..1],
        ))
    });
    let failure = open_to_drain(&rig).err().expect("refused");
    assert_eq!(failure.status, Status::IoError);
}

/// Every status a windowed open refuses is refused the same way here, and a
/// `200` is the one difference: it is the answer rather than a refusal.
#[test]
fn a_poured_source_is_refused_by_the_same_statuses_as_a_windowed_one() {
    for (code, status) in [
        (404, Status::NotFound),
        (403, Status::Forbidden),
        (302, Status::Redirected),
        (503, Status::Overloaded),
    ] {
        let rig = Rig::new(0, move |_, _| Act::Reply(planted(code)));
        let failure = open_to_drain(&rig).err().expect("refused");
        assert_eq!(failure.status, status, "HTTP {code}");
        assert!(
            !everything_said_about(&failure).contains(MARKER),
            "HTTP {code}"
        );
    }
}

/// Each status a server can refuse the opening request with, and the one
/// number the privileged side is told for it. The reply plants a marker in
/// its reason phrase, its headers and its body, and none of that is in
/// anything this process holds about the failure afterwards.
#[test]
fn a_refusal_at_open_is_a_status_and_carries_nothing_the_server_said() {
    for (code, status) in [
        (404, Status::NotFound),
        (410, Status::NotFound),
        (401, Status::Forbidden),
        (403, Status::Forbidden),
        (301, Status::Redirected),
        (302, Status::Redirected),
        (303, Status::Redirected),
        (307, Status::Redirected),
        (308, Status::Redirected),
        (408, Status::Timeout),
        (504, Status::Timeout),
        (429, Status::Overloaded),
        (503, Status::Overloaded),
        (400, Status::IoError),
        (416, Status::IoError),
        (500, Status::IoError),
    ] {
        let rig = Rig::new(0, move |_, _| Act::Reply(planted(code)));
        let failure = rig.open().err().expect("refused");
        assert_eq!(failure.status, status, "HTTP {code}");
        let said = everything_said_about(&failure);
        assert!(!said.contains(MARKER), "HTTP {code}: {said}");
        // One request and no more: a redirect is not followed, and a refusal
        // is not retried.
        assert_eq!(rig.server.requests().len(), 1, "HTTP {code}");
        assert!(rig.asked().is_empty(), "HTTP {code}");
    }
}

/// Once the source is open, a reply that is not a partial one means the
/// object behind the URL is not the one that was pinned, whatever status the
/// server chose to say so with.
#[test]
fn after_the_open_anything_but_a_partial_reply_is_a_changed_source() {
    for code in [200, 412, 404, 403, 302, 416, 500] {
        let rig = Rig::new(0, move |request, before| {
            if before == 0 {
                honest(request, before)
            } else if code == 200 {
                // What a server does when the validator no longer matches:
                // the whole of the new object, with its new tag.
                Act::Reply(response("200 OK", &[("ETag", "\"v2\"")], &image()))
            } else {
                Act::Reply(planted(code))
            }
        });
        let mut source = rig.open().expect("opens");
        let mut buf = vec![0u8; 512];
        let failure = source.read_at(&mut buf, 0).expect_err("refused");
        assert_eq!(failure.status, Status::SourceChanged, "HTTP {code}");
        assert!(!everything_said_about(&failure).contains(MARKER));
        assert!(rig.asked().is_empty(), "HTTP {code}");
    }
}

/// A server that ignores `If-Range` and goes on answering `206` for a new
/// object is caught by what the reply says about itself.
#[test]
fn a_partial_reply_from_a_different_object_is_a_changed_source() {
    let different_total = |request: &Seen, before: usize| {
        if before == 0 {
            return honest(request, before);
        }
        let (first, last) = request.range();
        let range = format!("bytes {first}-{last}/{}", IMAGE_LEN + 512);
        Act::Reply(response(
            "206 Partial Content",
            &[("Content-Range", &range), ("ETag", TAG)],
            &image()[first..=last],
        ))
    };
    let different_tag = |request: &Seen, before: usize| {
        if before == 0 {
            return honest(request, before);
        }
        Act::Reply(partial(request, &[("ETag", "\"instar-test-v2\"")]))
    };
    let rig = Rig::new(0, different_total);
    let mut source = rig.open().expect("opens");
    let mut buf = vec![0u8; 512];
    let failure = source.read_at(&mut buf, 0).expect_err("refused");
    assert_eq!(failure.status, Status::SourceChanged);

    let rig = Rig::new(0, different_tag);
    let mut source = rig.open().expect("opens");
    let failure = source.read_at(&mut buf, 0).expect_err("refused");
    assert_eq!(failure.status, Status::SourceChanged);
}

/// A block the cache is holding is not served once the server has answered
/// with a different object.
///
/// Every fetch is conditional on the validator the open pinned, so a cached
/// block was fetched under the same pin as a fresh one and a changed source
/// fails the read it is noticed on. That makes the cache safe by
/// construction -- and this is the test of the claim, against the real
/// source and a real server rather than against a stand-in.
#[test]
fn the_cache_serves_no_block_after_the_source_changed() {
    let rig = Rig::new(0, |request, before| {
        if before < 2 {
            honest(request, before)
        } else {
            // What a server that ignores `If-Range` does once its object has
            // been replaced: a partial reply, with the new object's tag.
            Act::Reply(partial(request, &[("ETag", "\"instar-test-v2\"")]))
        }
    });
    let mut source = CachingSource::new(
        rig.open().expect("opens"),
        1024,
        QUICK.room_for_another_attempt(),
    );

    // One fetch fills the first block, and a read inside it is served
    // without asking the server anything -- so the change the server is
    // about to report has not been seen when the block is cached.
    let mut buf = vec![0u8; 512];
    assert_eq!(source.read_at(&mut buf, 0).expect("the first read"), 512);
    assert_eq!(source.read_at(&mut buf, 256).expect("a cached read"), 512);
    assert_eq!(rig.server.requests().len(), 2, "the open and one fetch");

    // The next block is a fetch, and it is the one that notices.
    let failure = source.read_at(&mut buf, 1024).expect_err("refused");
    assert_eq!(failure.status, Status::SourceChanged);

    // And the block cached before it is not handed out afterwards, nor
    // fetched again: the refusal is the cache's own.
    let failure = source.read_at(&mut buf, 0).expect_err("refused");
    assert_eq!(failure.status, Status::SourceChanged);
    assert_eq!(rig.server.requests().len(), 3);
    assert!(rig.asked().is_empty());
}

/// A `206` that is not the range that was asked for, or does not say what it
/// is, is not read as though it were.
#[test]
fn a_partial_reply_that_is_not_the_range_asked_for_is_refused() {
    let one = &image()[..1];
    let cases: Vec<(&str, Vec<u8>)> = vec![
        (
            "no Content-Range",
            response("206 Partial Content", &[("ETag", TAG)], one),
        ),
        (
            "a Content-Range that does not parse",
            response(
                "206 Partial Content",
                &[("Content-Range", "bytes 0-0"), ("ETag", TAG)],
                one,
            ),
        ),
        (
            "a different range",
            response(
                "206 Partial Content",
                &[("Content-Range", "bytes 1-1/8192"), ("ETag", TAG)],
                one,
            ),
        ),
        (
            "an unknown total",
            response(
                "206 Partial Content",
                &[("Content-Range", "bytes 0-0/*"), ("ETag", TAG)],
                one,
            ),
        ),
        (
            "a total no object can have",
            response(
                "206 Partial Content",
                &[("Content-Range", "bytes 0-0/9223372036854775808")],
                one,
            ),
        ),
        (
            "two Content-Range headers",
            response(
                "206 Partial Content",
                &[
                    ("Content-Range", "bytes 0-0/8192"),
                    ("Content-Range", "bytes 0-0/4096"),
                    ("ETag", TAG),
                ],
                one,
            ),
        ),
        (
            "a content coding",
            response(
                "206 Partial Content",
                &[
                    ("Content-Range", "bytes 0-0/8192"),
                    ("Content-Encoding", "gzip"),
                    ("ETag", TAG),
                ],
                one,
            ),
        ),
        (
            "a body longer than the range",
            response(
                "206 Partial Content",
                &[("Content-Range", "bytes 0-0/8192"), ("ETag", TAG)],
                &image()[..2],
            ),
        ),
    ];
    for (what, reply) in cases {
        let rig = Rig::new(0, move |_, _| Act::Reply(reply.clone()));
        let failure = rig.open().err().expect("refused");
        assert_eq!(failure.status, Status::IoError, "{what}");
        assert_eq!(failure.class, Class::UnusableReply, "{what}");
        assert!(rig.asked().is_empty(), "{what}");
    }
}

/// The bound refuses what no object can be and does not choose how large an
/// image may be: the largest signed offset is carried as stated.
#[test]
fn the_largest_nameable_total_is_still_a_size() {
    let rig = Rig::new(0, |request, _| {
        let (first, last) = request.range();
        let range = format!("bytes {first}-{last}/{}", i64::MAX);
        let headers = [("Content-Range", range.as_str()), ("ETag", TAG)];
        let body = &image()[first..=last];
        Act::Reply(response("206 Partial Content", &headers, body))
    });
    assert_eq!(rig.open().expect("opens").capacity(), i64::MAX as u64);
}

/// A server that accepts the request and then says nothing is a timeout the
/// privileged side is told about, well inside the time one read is given,
/// and not a wait that only the privileged side's own patience would end.
#[test]
fn a_server_that_stalls_is_a_timeout_within_the_bound() {
    let long = Duration::from_secs(30);
    let scripts: Vec<(&str, Box<dyn Fn(&Seen, usize) -> Act + Send + Sync>)> = vec![
        (
            "before any reply",
            Box::new(move |_, _| Act::ReplyThenStall(Vec::new(), long)),
        ),
        (
            "part way through the headers",
            Box::new(move |_, _| {
                Act::ReplyThenStall(b"HTTP/1.1 206 Partial Content\r\nContent-".to_vec(), long)
            }),
        ),
        (
            "part way through the body",
            Box::new(move |request, before| {
                if before == 0 {
                    return honest(request, before);
                }
                let mut reply = partial(request, &[("ETag", TAG)]);
                reply.truncate(reply.len() - 100);
                Act::ReplyThenStall(reply, long)
            }),
        ),
    ];
    for (what, script) in scripts {
        let rig = Rig::new(0, script);
        let started = Instant::now();
        let failure = match rig.open() {
            Err(failure) => failure,
            Ok(mut source) => {
                let mut buf = vec![0u8; 512];
                source.read_at(&mut buf, 0).expect_err("stalls")
            }
        };
        let took = started.elapsed();
        assert_eq!(failure.status, Status::Timeout, "{what}");
        assert_eq!(failure.class, Class::Stalled, "{what}");
        assert!(took >= QUICK.attempt, "{what}: gave up after only {took:?}");
        assert!(took < QUICK.operation, "{what}: took {took:?}");
        // A stalled server is not retried: a new connection to it would
        // stall the same way, and cost one of the few there are.
        assert!(rig.asked().is_empty(), "{what}");
    }
}

/// How long a server in these tests says nothing for: longer than any limit
/// in this file, so a client waiting on it always gives up first.
const SILENCE: Duration = Duration::from_secs(30);

/// The blocks of the image, for the tests that read it through the cache.
const BLOCKS: usize = IMAGE_LEN / CACHE_UNIT as usize;

/// The cache unit those tests use: small, so that the whole image is several
/// blocks and a window has somewhere to grow.
const CACHE_UNIT: u32 = 1024;

/// Read one cached block and check its bytes against the image.
///
/// Closes the request afterwards, as the serving loop does, so that a test
/// reading several blocks is reading several requests: a block read without
/// that would leave its budget open and the next read would continue it.
fn read_block(source: &mut CachingSource<HttpSource<'_>>, block: usize) {
    let offset = block * CACHE_UNIT as usize;
    let mut buf = vec![0u8; CACHE_UNIT as usize];
    let read = source
        .read_at(&mut buf, offset as u64)
        .expect("the read succeeds");
    assert_eq!(read, CACHE_UNIT as usize, "a short read of block {block}");
    assert_eq!(buf, image()[offset..offset + CACHE_UNIT as usize]);
    source.answered();
}

/// How many of the requests `server` saw asked for more than one block.
fn windowed_requests(server: &Server) -> usize {
    server
        .requests()
        .iter()
        .filter(|request| {
            let (first, last) = request.range();
            last - first + 1 > CACHE_UNIT as usize
        })
        .count()
}

/// A server too slow to deliver a window inside the time one request is
/// given, and fast enough for a single block: the read still completes, over
/// a replacement connection, and nothing is asked for a window again.
///
/// This is the regression the readahead introduced, and the reason it is worth
/// a test of its own: a window carries up to sixteen times the bytes of a
/// block under the same per-request bound, so it raises the throughput a
/// server must sustain to be read at all by the same factor. Without the
/// narrowing, a server in the band between the two rates would have been
/// readable before the readahead existed and not after it.
///
/// The server here is slow in the way that makes the test deterministic: it
/// decides by *how much* a request asks for, answering a block at once and a
/// window never, so what the test proves does not depend on the rate the
/// machine running it happens to manage.
#[test]
fn a_server_too_slow_for_a_window_still_completes_the_read() {
    let rig = Rig::new(3, |request, before| {
        let (first, last) = request.range();
        if last - first + 1 > CACHE_UNIT as usize {
            return Act::ReplyThenStall(Vec::new(), SILENCE);
        }
        honest(request, before)
    });
    let mut source = CachingSource::new(
        rig.open().expect("opens"),
        CACHE_UNIT,
        QUICK.room_for_another_attempt(),
    );

    let started = Instant::now();
    for block in 0..BLOCKS {
        read_block(&mut source, block);
    }
    let took = started.elapsed();

    // The whole image arrived, and one request's worth of waiting was spent
    // finding out that this server cannot carry a window.
    assert!(took >= QUICK.attempt, "nothing timed out: {took:?}");
    assert!(took < QUICK.operation, "took {took:?}");

    // One window was asked for and lost: the read of block 1, which continued
    // block 0. Every request after it is a single block, so the narrowing
    // happened once rather than every time the window grew back.
    let requests = rig.server.requests();
    assert_eq!(windowed_requests(&rig.server), 1, "{requests:?}");
    assert_eq!(requests[2].range(), (1024, 3071), "the window");
    assert_eq!(requests[3].range(), (1024, 2047), "narrowed to the block");
    // The probe, the window, and one request per block.
    assert_eq!(requests.len(), BLOCKS + 2, "{requests:?}");

    // The timeout cost the connection, so the narrowed retry is read over a
    // replacement -- which is why this is worth testing against a real
    // server: the retry has to complete, not merely be attempted.
    assert_eq!(rig.asked(), vec![1]);
    assert_eq!(rig.server.connections(), 2);
}

/// A server that answers nothing still fails, one attempt later, so the
/// narrowing has not turned the stall detection into an endless retry.
///
/// It is honest for long enough to let a window grow, then silent, so the
/// window times out, the narrowed retry times out too, and the read ends.
/// Each read after that costs one request and fails, rather than growing a
/// window to lose and narrowing it again.
#[test]
fn a_server_that_stops_answering_fails_once_the_window_has_grown() {
    let rig = Rig::new(3, |request, before| {
        if before < 2 {
            return honest(request, before);
        }
        Act::ReplyThenStall(Vec::new(), SILENCE)
    });
    let mut source = CachingSource::new(
        rig.open().expect("opens"),
        CACHE_UNIT,
        QUICK.room_for_another_attempt(),
    );
    read_block(&mut source, 0);

    let mut buf = vec![0u8; CACHE_UNIT as usize];
    let started = Instant::now();
    let failure = source
        .read_at(&mut buf, u64::from(CACHE_UNIT))
        .expect_err("stalls");
    let took = started.elapsed();
    assert_eq!(failure.status, Status::Timeout);
    assert_eq!(failure.class, Class::Stalled);

    // Two attempts' worth of waiting and no more: the window, then the block
    // it narrowed to. The probe and block 0 were answered.
    assert!(took >= QUICK.attempt * 2, "only {took:?}");
    assert!(took < QUICK.operation * 2, "took {took:?}");
    let requests = rig.server.requests();
    assert_eq!(requests.len(), 4, "{requests:?}");
    assert_eq!(windowed_requests(&rig.server), 1, "{requests:?}");

    // And the next read is one request for one block, which also fails.
    let failure = source
        .read_at(&mut buf, 2 * u64::from(CACHE_UNIT))
        .expect_err("stalls");
    assert_eq!(failure.status, Status::Timeout);
    let requests = rig.server.requests();
    assert_eq!(requests.len(), 5, "{requests:?}");
    assert_eq!(requests[4].range(), (2048, 3071));
}

/// Open a source over `limits` rather than the quick ones, for the tests
/// that need a particular relationship between the two bounds.
fn open_with(rig: &Rig, limits: Limits) -> HttpSource<'_> {
    HttpSource::open(
        &Confined::for_tests(),
        &rig.control,
        &rig.request(),
        rig.connect(),
        &rig.reporter,
        limits,
    )
    .expect("opens")
}

/// A narrowed retry runs inside what is left of the read's deadline rather
/// than under a fresh one.
///
/// The bound on a read used to be measured by each call into the source from
/// its own start, and answering one read takes two calls whenever the cache
/// narrows a window it could not get. So a read could spend nearly the whole
/// of `operation` losing a window and then nearly the whole of it again on
/// the single block it narrowed to -- more, in total, than the privileged
/// side waits for a reply at all, which is the defect this proves is gone.
///
/// The limits make the difference a fact rather than a margin. `operation`
/// is one attempt plus a quarter, so a window that times out leaves the
/// retry a quarter of an attempt: it is cut short, which is reported as the
/// read running out rather than as this server stalling, and the whole read
/// ends inside `operation`. Under the old behaviour the retry was given a
/// whole attempt of its own and the read took twice as long and blamed the
/// server. The narrowing room is passed in far larger than any of these
/// numbers on purpose, because the gate that declines a narrowing with no
/// time left would otherwise answer before the deadline could.
#[test]
fn a_narrowed_retry_runs_inside_what_is_left_of_the_read() {
    let limits = Limits {
        attempt: Duration::from_millis(400),
        operation: Duration::from_millis(500),
        retries: 2,
        backoff: Duration::from_millis(5),
    };
    let rig = Rig::new(3, |request, before| {
        if before < 2 {
            return honest(request, before);
        }
        Act::ReplyThenStall(Vec::new(), SILENCE)
    });
    let mut source =
        CachingSource::new(open_with(&rig, limits), CACHE_UNIT, Duration::from_secs(60));
    read_block(&mut source, 0);

    let mut buf = vec![0u8; CACHE_UNIT as usize];
    let started = Instant::now();
    let failure = source
        .read_at(&mut buf, u64::from(CACHE_UNIT))
        .expect_err("stalls");
    let took = started.elapsed();

    // The probe, block 0, the window, and the block it narrowed to.
    let requests = rig.server.requests();
    assert_eq!(requests.len(), 4, "{requests:?}");
    assert_eq!(requests[2].range(), (1024, 3071), "the window");
    assert_eq!(requests[3].range(), (1024, 2047), "narrowed to the block");
    assert_eq!(windowed_requests(&rig.server), 1, "{requests:?}");

    // One read's worth of waiting for both of them together. The margin is
    // for a loopback round trip and a replacement connection, and is well
    // under the attempt the retry would have been given of its own.
    assert!(
        took < limits.operation + Duration::from_millis(250),
        "the read took {took:?}, past the {:?} a read is given",
        limits.operation
    );
    // An attempt cut short because the read's time was already spent found a
    // read that ran out, not a server that stalled.
    assert_eq!(failure.status, Status::Network);
    assert_eq!(failure.class, Class::RetriesExhausted);
}

/// A narrowed retry draws on the attempts the read has left, so one read
/// never asks for more connections than the privileged side will grant it.
///
/// The other half of the same defect. The retry was a fresh exchange with a
/// fresh count, so a read that narrowed had the retries of two reads: at the
/// production limits that is eight connections asked for against the four
/// the privileged side allows, and the surplus could only ever be refused.
///
/// `operation` is long here so that nothing stops this but the count. The
/// window stalls, which is the read's first failed attempt; every request
/// after it has its connection dropped, which is the failure a retry is for.
#[test]
fn a_narrowed_retry_draws_on_the_attempts_the_read_has_left() {
    let limits = Limits {
        attempt: Duration::from_millis(400),
        operation: Duration::from_secs(10),
        retries: 2,
        backoff: Duration::from_millis(5),
    };
    let rig = Rig::new(usize::MAX, |request, before| match before {
        0 | 1 => honest(request, before),
        2 => Act::ReplyThenStall(Vec::new(), SILENCE),
        _ => Act::HangUp,
    });
    let mut source =
        CachingSource::new(open_with(&rig, limits), CACHE_UNIT, Duration::from_secs(60));
    read_block(&mut source, 0);

    let mut buf = vec![0u8; CACHE_UNIT as usize];
    let failure = source
        .read_at(&mut buf, u64::from(CACHE_UNIT))
        .expect_err("gives up");
    assert_eq!(failure.status, Status::Network);
    assert_eq!(failure.class, Class::RetriesExhausted);

    // The window's timeout was the first of the read's three attempts, so
    // two are left for the narrowed retry and the third ends it. Each of
    // those two costs one replacement connection; the window and block 0
    // cost none, because the connection they used was handed over at open.
    assert_eq!(rig.asked(), vec![1, 2]);
    assert_eq!(
        rig.server.requests().len(),
        5,
        "{:?}",
        rig.server.requests()
    );
}

/// One protocol request is one budget, however many calls into the source it
/// takes to answer.
///
/// A request that crosses a cached block's boundary is answered with two
/// calls: the cache serves to the end of the block it holds and the serving
/// loop asks again for the rest. Both calls are the same request as far as
/// the privileged side is concerned -- it is waiting out one reply timeout
/// for both -- so both draw on one deadline and one set of attempts. This
/// reads the two blocks as the serving loop does and counts what the server
/// was asked, which is the only place the difference shows: with a budget per
/// call the second block would start afresh and get a third attempt.
#[test]
fn a_request_crossing_a_block_boundary_spends_one_budget() {
    let limits = Limits {
        attempt: Duration::from_millis(400),
        operation: Duration::from_secs(10),
        retries: 2,
        backoff: Duration::from_millis(5),
    };
    // The probe, then one lost connection in the first block and nothing but
    // lost connections in the second.
    let rig = Rig::new(usize::MAX, |request, before| match before {
        0 | 2 => honest(request, before),
        _ => Act::HangUp,
    });
    // One block to a fetch, so that every request the server sees is an
    // attempt at a block rather than a window or a narrowing of one.
    let mut source = CachingSource::with_window_cap(
        open_with(&rig, limits),
        CACHE_UNIT,
        Duration::from_secs(60),
        1,
    );

    // The serving loop's shape: read until the request is filled, then say
    // the request is answered. Starting half a block in is what makes this
    // one request over two blocks.
    let mut buf = vec![0u8; CACHE_UNIT as usize];
    let offset = u64::from(CACHE_UNIT) / 2;
    let mut filled = 0;
    let failure = loop {
        match source.read_at(&mut buf[filled..], offset + filled as u64) {
            Ok(0) => panic!("the source ran out inside its own capacity"),
            Ok(read) => filled += read,
            Err(failure) => break failure,
        }
        assert!(
            filled < buf.len(),
            "the second block was served, not refused"
        );
    };

    assert_eq!(filled, CACHE_UNIT as usize / 2, "the first block's half");
    assert_eq!(failure.status, Status::Network);
    assert_eq!(failure.class, Class::RetriesExhausted);
    // The probe, two attempts at the first block, and the two the second has
    // left of this request's three.
    assert_eq!(
        rig.server.requests().len(),
        5,
        "{:?}",
        rig.server.requests()
    );
}

/// A request that follows an answered one starts with the whole of its
/// budget, through the cache as well as without it.
///
/// The other half of the rule the test above pins: the budget spans one
/// request, so it both carries across the calls of one request and is gone by
/// the next. A failure that cost the first request an attempt leaves the
/// second with all of its own -- which is what makes a long read of a flaky
/// server a sequence of bounded requests rather than one budget spent on its
/// first few blocks.
#[test]
fn an_answered_request_leaves_the_next_one_a_whole_budget() {
    let limits = Limits {
        attempt: Duration::from_millis(400),
        operation: Duration::from_secs(10),
        retries: 2,
        backoff: Duration::from_millis(5),
    };
    // The probe, one lost connection in the first block, then nothing but
    // lost connections.
    let rig = Rig::new(usize::MAX, |request, before| match before {
        0 | 2 => honest(request, before),
        _ => Act::HangUp,
    });
    let mut source = CachingSource::with_window_cap(
        open_with(&rig, limits),
        CACHE_UNIT,
        Duration::from_secs(60),
        1,
    );

    // One request, answered on its retry: `read_block` closes it as the
    // serving loop does.
    read_block(&mut source, 0);

    let mut buf = vec![0u8; CACHE_UNIT as usize];
    let failure = source
        .read_at(&mut buf, u64::from(CACHE_UNIT))
        .expect_err("gives up");
    assert_eq!(failure.status, Status::Network);
    assert_eq!(failure.class, Class::RetriesExhausted);
    // The probe, two attempts at the first block, and all three of the
    // second request's own: the first request's failure went with it.
    assert_eq!(
        rig.server.requests().len(),
        6,
        "{:?}",
        rig.server.requests()
    );
}

/// A server asking to be asked again later says so, and says so mid-read
/// without claiming the source changed.
///
/// Mid-read is the sharp half. Every read after the open is conditional on
/// the validator the open pinned, so any answer but a `206` was read as the
/// object having been replaced -- which told a user that their image had
/// changed underneath a read when all that had happened was a server
/// declining to be read this fast. A statement about the request rate is not
/// a statement about the object.
///
/// Both answers are the ones a server plants text in, and none of that text
/// is anywhere in what this process knows about the failure: the three-digit
/// status is a number and it is all that is kept.
#[test]
fn a_server_asking_to_slow_down_is_not_a_source_that_changed() {
    for status in [429u16, 503] {
        let at_open = Rig::new(0, move |_, _| Act::Reply(planted(status)));
        let failure = at_open.open().err().expect("refused");
        assert_eq!(failure.status, Status::Overloaded, "{status} at open");
        assert_eq!(failure.class, Class::Overloaded, "{status} at open");
        let said = everything_said_about(&failure);
        assert!(
            said.contains(&status.to_string()),
            "{status} at open: {said}"
        );
        assert!(!said.contains(MARKER), "{status} at open: {said}");
        assert_eq!(at_open.server.requests().len(), 1, "{status} at open");

        let mid_read = Rig::new(0, move |request, before| {
            if before == 0 {
                return honest(request, before);
            }
            Act::Reply(planted(status))
        });
        let mut source = mid_read.open().expect("opens");
        let mut buf = vec![0u8; 512];
        let failure = source.read_at(&mut buf, 0).expect_err("refused");
        assert_ne!(
            failure.status,
            Status::SourceChanged,
            "{status} mid-read is reported as the source changing"
        );
        assert_eq!(failure.status, Status::Overloaded, "{status} mid-read");
        assert_eq!(failure.class, Class::Overloaded, "{status} mid-read");
        let said = everything_said_about(&failure);
        assert!(
            said.contains(&status.to_string()),
            "{status} mid-read: {said}"
        );
        assert!(!said.contains(MARKER), "{status} mid-read: {said}");
        // Answered, not retried: a server that asked for fewer requests does
        // not get another one.
        assert_eq!(mid_read.server.requests().len(), 2, "{status} mid-read");
        assert!(mid_read.asked().is_empty(), "{status} mid-read");
    }
}

/// A body that stops before its declared length is a connection that broke.
/// The source asks for another connection and reads the range again, and the
/// bytes it returns are the whole range.
#[test]
fn a_body_that_stops_early_is_read_again_over_a_replacement_connection() {
    let rig = Rig::new(3, |request, before| {
        if before == 1 {
            let mut reply = partial(request, &[("ETag", TAG)]);
            reply.truncate(reply.len() - 200);
            return Act::ReplyAndClose(reply);
        }
        honest(request, before)
    });
    let mut source = rig.open().expect("opens");
    read_and_check(&mut source, 1024, 512);
    assert_eq!(rig.asked(), vec![1]);
    assert_eq!(rig.server.connections(), 2);
    // The same range, asked for twice.
    let requests = rig.server.requests();
    assert_eq!(requests.len(), 3, "{requests:?}");
    assert_eq!(requests[1].header("range"), requests[2].header("range"));
    // And the replacement is kept, like the connection it replaced.
    read_and_check(&mut source, 0, 16);
    assert_eq!(rig.server.connections(), 2);
}

/// A source whose every body stops early does not retry for ever: the read
/// ends as a network failure once the retries are used up, having asked for
/// exactly as many replacements as it was allowed retries.
#[test]
fn a_body_that_always_stops_early_ends_as_a_network_failure() {
    let rig = Rig::new(usize::MAX, |request, before| {
        if before == 0 {
            return honest(request, before);
        }
        let mut reply = partial(request, &[("ETag", TAG)]);
        reply.truncate(reply.len() - 200);
        Act::ReplyAndClose(reply)
    });
    let mut source = rig.open().expect("opens");
    let mut buf = vec![0u8; 512];
    let started = Instant::now();
    let failure = source.read_at(&mut buf, 0).expect_err("gives up");
    assert_eq!(failure.status, Status::Network);
    assert_eq!(failure.class, Class::RetriesExhausted);
    assert_eq!(rig.asked(), vec![1, 2]);
    assert!(started.elapsed() < QUICK.operation);
}

/// The other bound: however many retries are allowed, one read does not
/// outlast the time it is given.
#[test]
fn retries_stop_when_the_time_for_one_read_runs_out() {
    let patient = Limits {
        attempt: Duration::from_millis(400),
        operation: Duration::from_millis(600),
        retries: u32::MAX,
        backoff: Duration::from_millis(40),
    };
    let rig = Rig::new(usize::MAX, |request, before| {
        if before == 0 {
            return honest(request, before);
        }
        Act::HangUp
    });
    let mut source = HttpSource::open(
        &Confined::for_tests(),
        &rig.control,
        &rig.request(),
        rig.connect(),
        &rig.reporter,
        patient,
    )
    .expect("opens");
    let mut buf = vec![0u8; 512];
    let started = Instant::now();
    let failure = source.read_at(&mut buf, 0).expect_err("gives up");
    let took = started.elapsed();
    assert_eq!(failure.status, Status::Network);
    assert!(took < Duration::from_secs(3), "took {took:?}");
    // It did retry, and it stopped because of the clock rather than a count.
    assert!(!rig.asked().is_empty());
    assert!(rig.asked().len() < 100, "{:?}", rig.asked().len());
}

/// A server that closes the connection after a reply, whether it says so or
/// not, costs a replacement connection and nothing else.
#[test]
fn a_connection_the_server_closed_is_replaced_and_the_read_succeeds() {
    // Announced: the reply says the connection is finished.
    let rig = Rig::new(3, |request, _| {
        Act::ReplyAndClose(partial(request, &[("ETag", TAG), ("Connection", "close")]))
    });
    let mut source = rig.open().expect("opens");
    read_and_check(&mut source, 0, 512);
    read_and_check(&mut source, 512, 512);
    assert_eq!(rig.asked(), vec![1, 2]);
    // Three requests, each asked once: a connection known to be finished is
    // replaced before the request, not found out by a request failing.
    assert_eq!(rig.server.requests().len(), 3);

    // Unannounced: the server just closes, and the next request finds out.
    let rig = Rig::new(3, |request, before| {
        if before == 0 {
            return Act::ReplyAndClose(partial(request, &[("ETag", TAG)]));
        }
        honest(request, before)
    });
    let mut source = rig.open().expect("opens");
    read_and_check(&mut source, 0, 512);
    assert_eq!(rig.asked(), vec![1]);
}

/// The source that a bound on connections per source could not read: it
/// answers every request and then closes the connection, so every read needs
/// a replacement. There are far more reads here than one read has attempts,
/// and none of them fails, because the count of attempts belongs to a read
/// and starts again with the next one.
#[test]
fn a_server_that_closes_after_every_reply_is_read_for_as_long_as_it_answers() {
    const READS: usize = 400;
    let rig = Rig::new(usize::MAX, |request, _| {
        Act::ReplyAndClose(partial(request, &[("ETag", TAG), ("Connection", "close")]))
    });
    let mut source = rig.open().expect("opens");
    for read in 0..READS {
        read_and_check(&mut source, (read * 16) % (IMAGE_LEN - 16), 16);
    }
    // One replacement for each read, numbered as they were asked for.
    let asked = rig.asked();
    assert_eq!(asked.len(), READS);
    assert_eq!(asked, (1..=READS as u32).collect::<Vec<_>>());
    assert_eq!(rig.server.connections(), READS + 1);
    assert_eq!(rig.server.requests().len(), READS + 1);
    assert!(READS > 100 * (QUICK.retries as usize + 1));
}

/// The same when the server does not say it is closing: each read finds the
/// connection dead, asks for another, and succeeds on its one retry. A read
/// that needed a retry does not leave the next one fewer.
#[test]
fn a_server_that_closes_without_saying_so_costs_each_read_one_retry() {
    const READS: usize = 40;
    let rig = Rig::new(usize::MAX, |request, _| {
        Act::ReplyAndClose(partial(request, &[("ETag", TAG)]))
    });
    let mut source = rig.open().expect("opens");
    for read in 0..READS {
        read_and_check(&mut source, read * 16, 16);
    }
    assert_eq!(rig.asked().len(), READS);
    assert!(READS > 10 * (QUICK.retries as usize + 1));
}

/// One read's attempts are the protocol's number, which is also what the
/// privileged side counts to before it refuses a connection. If this process
/// allowed itself more, the surplus could only ever be refused.
///
/// The equality is of a request's attempts and not of one call's, which is
/// the distinction that matters: one request can take several calls into the
/// source. `a_narrowed_retry_draws_on_the_attempts_the_read_has_left` and
/// `a_request_crossing_a_block_boundary_spends_one_budget` measure that
/// against a server rather than asserting it about constants.
#[test]
fn a_real_read_has_as_many_attempts_as_the_privileged_side_allows_connections() {
    assert_eq!(Limits::PRODUCTION.retries + 1, MAX_UNANSWERED_CONNECTIONS);
}

/// One read fits inside the time the privileged side waits for a reply, with
/// room left for the one connection attempt that can still be outstanding
/// when a read's time runs out.
///
/// The other cross-end relationship, asserted for the same reason as the one
/// above: both numbers are chosen against each other, and a number chosen
/// against a comment drifts. It holds only while both bounds span a whole
/// request. A budget per call into the source would let one request reach
/// `operation` once for every call it took -- seventy-five seconds for a
/// narrowed window, ninety for a request crossing a cached block's boundary,
/// against the sixty the privileged side waits -- so this is the arithmetic
/// the reply timeout is settled by rather than a restatement of it.
///
/// The slack is checked against ten seconds because that is what the
/// privileged side spends on one connection attempt. It is not imported from
/// there: that constant belongs to the process that connects, which this one
/// does not link, and the dependency goes the other way round.
#[test]
fn one_read_fits_inside_the_reply_the_privileged_side_waits_for() {
    // The privileged side's own constant, not a copy of its value: a copy
    // would keep agreeing with itself after the original moved, which is the
    // one way this assertion could pass while the relation it guards broke.
    let privileged_connect_timeout = fetch_protocol::CONNECT_TIMEOUT;
    let operation = Limits::PRODUCTION.operation;
    assert!(
        operation < DEFAULT_REPLY_TIMEOUT,
        "a read may take {operation:?} of the {DEFAULT_REPLY_TIMEOUT:?} a reply is given"
    );
    assert!(
        DEFAULT_REPLY_TIMEOUT - operation >= privileged_connect_timeout,
        "a read taking all of its {operation:?} leaves only {:?} of the \
         {DEFAULT_REPLY_TIMEOUT:?} a reply is given, which is less than the \
         {privileged_connect_timeout:?} a replacement connection may take",
        DEFAULT_REPLY_TIMEOUT - operation
    );
}

/// The privileged side decides whether there is another connection. When it
/// says no, the read is a network failure, at once.
#[test]
fn a_refused_replacement_ends_the_read_as_a_network_failure() {
    let rig = Rig::new(0, |request, before| {
        if before == 0 {
            return honest(request, before);
        }
        Act::HangUp
    });
    let mut source = rig.open().expect("opens");
    let mut buf = vec![0u8; 512];
    let failure = source.read_at(&mut buf, 0).expect_err("refused");
    assert_eq!(failure.status, Status::Network);
    assert_eq!(failure.class, Class::ReplacementRefused);
    assert_eq!(rig.asked(), vec![1]);
}

/// Strings that mean more than a host and a path are refused before a byte
/// is sent. Userinfo in particular: the HTTP client would turn it into an
/// `Authorization` header.
#[test]
fn an_open_request_that_is_more_than_a_host_and_a_path_sends_nothing() {
    let rig = Rig::new(0, honest);
    let host = rig.server.host();
    for (host, target) in [
        (format!("user:secret@{host}"), TARGET.to_string()),
        (host.clone(), "/image#fragment".to_string()),
        (format!("{host}/elsewhere"), TARGET.to_string()),
        (format!("{host}?x=1"), TARGET.to_string()),
    ] {
        let request = OpenRequest::new(Scheme::Http, &host, &target, &[]).expect("well formed");
        let Err(failure) = rig.open_as(&request) else {
            panic!("{host} {target} was opened");
        };
        assert_eq!(failure.status, Status::BadRequest, "{host} {target}");
        assert_eq!(failure.class, Class::UnusableTarget, "{host} {target}");
    }
    assert!(rig.server.requests().is_empty());
}

/// The privileged side's half of an open: the open request with its
/// descriptor, then the init request.
fn send_open(parent: &SeqPacketSocket, request: &OpenRequest, stream: &TcpStream) {
    parent
        .send_with_fds(&request.encode(), &[stream.as_fd()])
        .expect("the open request is sent");
    let max_datagram = parent.max_datagram().expect("a datagram ceiling");
    parent
        .send(&InitRequest::new(max_datagram).encode())
        .expect("the init request is sent");
}

/// The one reply the privileged side reads after an open.
fn init_reply(parent: &SeqPacketSocket) -> InitReply {
    let mut buf = [0u8; INIT_REPLY_LEN];
    let len = parent.recv(&mut buf).expect("an init reply");
    InitReply::decode(&buf[..len]).expect("the init reply decodes")
}

/// The whole open exchange: the capacity in the init reply is the size the
/// server reported, which is only known after the round trip to it.
#[test]
fn the_init_reply_carries_the_size_the_server_reported() {
    let server = Server::start(honest);
    let (control, parent) = SeqPacketSocket::pair().expect("a socket pair");
    let request = OpenRequest::new(Scheme::Http, &server.host(), TARGET, &[]).expect("well formed");
    let stream = TcpStream::connect(server.addr).expect("the server accepts");
    send_open(&parent, &request, &stream);
    drop(stream);

    let reporter = Reporter::new();
    let max_datagram = control.max_datagram().expect("a datagram ceiling");
    let (mut source, block_size) = open(
        &Confined::for_tests(),
        &control,
        max_datagram,
        &reporter,
        QUICK,
    )
    .expect("the exchange works")
    .expect("a source");
    let reply = init_reply(&parent);
    assert_eq!(reply.status, Status::Ok);
    assert_eq!(reply.capacity, IMAGE_LEN as u64);
    assert_eq!(reply.block_size, block_size);
    read_and_check(&mut source, 0, 4096);
}

/// An open the server refuses is answered on the init reply with the status
/// and no capacity, and the error this process exits on is its own sentence.
#[test]
fn a_refused_open_is_answered_on_the_init_reply() {
    let server = Server::start(|_, _| Act::Reply(planted(404)));
    let (control, parent) = SeqPacketSocket::pair().expect("a socket pair");
    let request = OpenRequest::new(Scheme::Http, &server.host(), TARGET, &[]).expect("well formed");
    let stream = TcpStream::connect(server.addr).expect("the server accepts");
    send_open(&parent, &request, &stream);
    drop(stream);

    let reporter = Reporter::new();
    let max_datagram = control.max_datagram().expect("a datagram ceiling");
    let err = open(
        &Confined::for_tests(),
        &control,
        max_datagram,
        &reporter,
        QUICK,
    )
    .err()
    .expect("refused");
    assert!(!err.to_string().contains(MARKER), "{err}");
    let reply = init_reply(&parent);
    assert_eq!(reply.status, Status::NotFound);
    assert_eq!(reply.capacity, 0);
}

/// An open request that arrives without its descriptor is refused on the
/// init reply rather than left unanswered, and nothing is sent anywhere.
#[test]
fn an_open_request_without_its_descriptor_is_refused() {
    let server = Server::start(honest);
    let (control, parent) = SeqPacketSocket::pair().expect("a socket pair");
    let request = OpenRequest::new(Scheme::Http, &server.host(), TARGET, &[]).expect("well formed");
    parent
        .send(&request.encode())
        .expect("the open request is sent");
    let max_datagram = parent.max_datagram().expect("a datagram ceiling");
    parent
        .send(&InitRequest::new(max_datagram).encode())
        .expect("the init request is sent");

    let reporter = Reporter::new();
    let result = open(
        &Confined::for_tests(),
        &control,
        max_datagram,
        &reporter,
        QUICK,
    );
    assert!(result.is_err());
    assert_eq!(init_reply(&parent).status, Status::BadRequest);
    assert!(server.requests().is_empty());
}

/// An init datagram the socket layer refuses is answered rather than left to
/// be inferred from a closed socket.
///
/// `open`'s contract is that both of the peer's datagrams are read before
/// anything is sent and that every exit but the peer closing its end owes the
/// peer an answer. An overlong init datagram is the one way the second read
/// can fail while the socket is still open, so it is the case that tells a
/// refusal apart from a bare `return`: without one the privileged side learns
/// only that the fetcher went away, and reports a connection failure instead
/// of the protocol error it was.
#[test]
fn an_init_datagram_the_socket_refuses_is_answered_rather_than_dropped() {
    let server = Server::start(honest);
    let (control, parent) = SeqPacketSocket::pair().expect("a socket pair");
    let request = OpenRequest::new(Scheme::Http, &server.host(), TARGET, &[]).expect("well formed");
    let stream = TcpStream::connect(server.addr).expect("the server accepts");
    parent
        .send_with_fds(&request.encode(), &[stream.as_fd()])
        .expect("the open request is sent");
    // One byte past the buffer `open` reads an init request into, which
    // `recv` reports as `InvalidData` rather than truncating.
    parent
        .send(&vec![0u8; crate::REQUEST_BUFFER + 1])
        .expect("the overlong init request is sent");
    drop(stream);
    // Bounded, because the regression this test guards against is a path
    // that sends *nothing*: without a timeout the reply below would wait for
    // a datagram that is never coming, and a hung test costs whatever CI's
    // own bound is and says less than a failed one.
    parent
        .set_recv_timeout(Duration::from_secs(10))
        .expect("a receive bound on the test's own end");

    let reporter = Reporter::new();
    let max_datagram = control.max_datagram().expect("a datagram ceiling");
    let result = open(
        &Confined::for_tests(),
        &control,
        max_datagram,
        &reporter,
        QUICK,
    );
    assert!(result.is_err(), "an overlong init request is not an open");
    assert_eq!(init_reply(&parent).status, Status::BadRequest);
    assert!(server.requests().is_empty());
}

/// A peer that goes away before asking for anything is how a run that was
/// never needed ends, and is not an error.
#[test]
fn a_peer_that_closes_before_opening_anything_is_not_an_error() {
    let (control, parent) = SeqPacketSocket::pair().expect("a socket pair");
    drop(parent);
    let reporter = Reporter::new();
    let max_datagram = control.max_datagram().expect("a datagram ceiling");
    let result = open(
        &Confined::for_tests(),
        &control,
        max_datagram,
        &reporter,
        QUICK,
    );
    assert!(matches!(result, Ok(None)));
}
