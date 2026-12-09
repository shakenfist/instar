//! What a remote read costs, measured by replaying a recorded read trace
//! through the HTTP source.
//!
//! Nothing in this file reaches a network. The server is a `TcpListener` on
//! the loopback address that answers any byte range of a generated image,
//! and the test plays the privileged side over a real `SOCK_SEQPACKET` pair,
//! exactly as the tests beside it do.
//!
//! # Why the measurement is taken here and not around the process
//!
//! The two quantities worth knowing -- how many HTTP requests a read pattern
//! costs, and how many bytes those requests ask a server for -- are decided
//! entirely by [`HttpSource::read_at`]. The protocol above it carries whole
//! blocks and the serving loop above that carries whole datagrams: neither
//! can add a request or widen a range. So measuring at the source is
//! measuring the thing itself, with no reimplementation of the wire protocol
//! standing between the number and what produces it. The counterpart test in
//! `tests/remote_source.rs` checks that the real binary agrees, which is
//! what makes this instrument's numbers numbers about the shipping path.
//!
//! # The traces
//!
//! Three come from measurements of a guest reading a qcow2 over virtio, and
//! one is synthetic. The fragmented and L2-revisit ones are recorded offset
//! by offset and are replayed exactly. The ascending one was recorded as a
//! *shape* -- 131 strictly ascending reads of 64 KiB -- and its offsets were
//! not kept, so [`ascending_trace`] reconstructs that shape rather than
//! replaying it; see the comment there, which also says why the
//! reconstruction cannot be the original.
//!
//! Only the L2-revisit trace ever reads a block twice, and the three that do
//! not say as much in their own assertions rather than leaving it to prose:
//! holding blocks can only help a trace that returns to a block, so which
//! traces do is the measurement that says what the cache alone is worth. The
//! three that do not are what the growing fetch window is for, and the
//! fragmented one is what bounds it: it has a single contiguous step in it,
//! so a window that grew anywhere else would show as bytes this file says
//! must not move.
//!
//! # Before and after
//!
//! Every trace is measured twice, once straight through the HTTP source and
//! once through the block cache, by one function over both. So the pair of
//! numbers for a trace differs by the cache and by nothing else -- not by a
//! second instrument, and not by a different idea of what a block is. The
//! two things each pair is read for are the request count, which a revisit
//! or a window can lower, and the bytes the requests asked for, which must
//! not rise anywhere: transferring nothing that is not read is half of why a
//! remote input exists at all, and a readahead that quietly broke it would
//! look like a win on every round-trip number.

use std::io::{BufRead, BufReader, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::os::fd::AsFd;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;

use super::*;
use crate::cache::CachingSource;

mod sweep;

/// The size of one protocol block, and so of one guest read in every trace.
///
/// Named here rather than taken from the protocol crate because it is the
/// trace's property: these are the reads that were observed, whatever the
/// protocol later settles on.
const READ_LEN: usize = 65_536;

/// The entity tag the server pins its image with.
const TAG: &str = "\"instar-replay\"";

/// The target the harness asks for.
const TARGET: &str = "/images/disk.qcow2";

/// The byte an honest server has at `offset`.
///
/// Every offset has a different value, so a read that returned a neighbour's
/// bytes, or a server that answered a range it was not asked for, is caught
/// by checking two bytes rather than by trusting the length.
fn byte_at(offset: u64) -> u8 {
    (offset.wrapping_mul(31).wrapping_add(offset >> 11) & 0xff) as u8
}

/// What one trace replay cost.
#[derive(Debug)]
struct Measured {
    /// Reads the trace asked the source for.
    reads: usize,
    /// HTTP requests the server saw because of those reads. The one-byte
    /// probe the open makes is not counted here: it is counted by
    /// `probe_requests`, because it is the cost of opening a source and not
    /// of reading one.
    requests: usize,
    /// Requests the open's size probe made, which should be exactly one.
    probe_requests: usize,
    /// Bytes the trace's requests asked for, summed over their ranges.
    bytes: u64,
    /// Distinct aligned 64 KiB blocks of the source the trace touches. The
    /// floor: no fetcher that answers this trace can ask for fewer bytes
    /// than those blocks hold, and a fetcher that asks for more is
    /// transferring something twice.
    distinct_blocks: usize,
    /// Bytes those distinct blocks hold, which is the floor the bytes asked
    /// for are read against. The last block of a source whose length is not
    /// a multiple of the block size holds only the bytes that exist, so this
    /// is not simply the block count times the block size.
    floor: u64,
    /// Reads that land wholly or partly on a block the trace has already
    /// read. This is the only quantity a block cache can improve without
    /// reading ahead, so a trace whose count is zero cannot show the cache
    /// is worth anything on its own.
    revisits: usize,
    /// Replacement connections the source asked the privileged side for. A
    /// replacement re-sends the request that failed, so a non-zero count
    /// means some of the requests above are retries rather than reads.
    replacements: usize,
    /// Connections the server accepted, which is one plus every replacement
    /// granted: the source never dials, so the first is the one it was
    /// handed.
    connections: usize,
}

impl Measured {
    /// The bytes the distinct blocks alone would cost, against which the
    /// bytes actually asked for are read.
    fn floor_bytes(&self) -> u64 {
        self.floor
    }

    /// One line for the record, printed so that a run with `--nocapture`
    /// reproduces the table in the plan rather than having it retyped.
    fn report(&self, trace: &str) {
        eprintln!(
            "{trace}: {} reads, {} requests (+{} probe), {} bytes asked, \
             {} distinct blocks ({} bytes), {} reads of a block already read, \
             {} replacements, {} connections",
            self.reads,
            self.requests,
            self.probe_requests,
            self.bytes,
            self.distinct_blocks,
            self.floor_bytes(),
            self.revisits,
            self.replacements,
            self.connections
        );
    }
}

/// One ranged request, as the server received it.
#[derive(Clone, Copy, Debug)]
struct Asked {
    first: u64,
    last: u64,
}

impl Asked {
    fn len(&self) -> u64 {
        self.last - self.first + 1
    }
}

/// A server on the loopback address that serves any range of an image of a
/// chosen length, and keeps every range it was asked for.
struct Server {
    addr: SocketAddr,
    asked: Arc<Mutex<Vec<Asked>>>,
    connections: Arc<AtomicUsize>,
}

impl Server {
    fn start(capacity: u64) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("a loopback listener");
        let addr = listener.local_addr().expect("the listener's address");
        let asked = Arc::new(Mutex::new(Vec::new()));
        let connections = Arc::new(AtomicUsize::new(0));
        {
            let asked = Arc::clone(&asked);
            let connections = Arc::clone(&connections);
            thread::spawn(move || {
                for stream in listener.incoming() {
                    let Ok(stream) = stream else { return };
                    connections.fetch_add(1, Ordering::SeqCst);
                    let asked = Arc::clone(&asked);
                    thread::spawn(move || serve_connection(stream, capacity, &asked));
                }
            });
        }
        Self {
            addr,
            asked,
            connections,
        }
    }

    /// Every range asked for so far, in order.
    fn asked(&self) -> Vec<Asked> {
        self.asked.lock().expect("the lock is not poisoned").clone()
    }

    /// How many connections have been accepted.
    fn connections(&self) -> usize {
        self.connections.load(Ordering::SeqCst)
    }

    fn host(&self) -> String {
        self.addr.to_string()
    }
}

/// Answer every request on one connection until it closes.
fn serve_connection(stream: TcpStream, capacity: u64, asked: &Mutex<Vec<Asked>>) {
    let mut writing = stream.try_clone().expect("the stream can be cloned");
    // Buffered because the long trace sends four thousand request heads, and
    // reading those a byte at a time is the harness measuring itself.
    let mut reading = BufReader::new(stream);
    loop {
        let mut head = String::new();
        loop {
            let mut line = String::new();
            match reading.read_line(&mut line) {
                Ok(0) => return,
                Ok(_) => {}
                Err(_) => return,
            }
            let blank = line == "\r\n" || line == "\n";
            head.push_str(&line);
            if blank {
                break;
            }
        }
        let range = head
            .to_ascii_lowercase()
            .split("\r\n")
            .find_map(|line| line.strip_prefix("range: bytes=").map(str::to_string))
            .and_then(|range| {
                let (first, last) = range.split_once('-')?;
                Some(Asked {
                    first: first.trim().parse().ok()?,
                    last: last.trim().parse().ok()?,
                })
            });
        let Some(range) = range else { return };
        asked.lock().expect("the lock is not poisoned").push(range);

        // What was asked for is recorded above; what is served is bounded by
        // the image, as a real server bounds it. The two differ only when a
        // client asks past the end, and keeping both is what lets a later
        // measurement see a fetch that overran rather than be handed bytes
        // that do not exist.
        if range.first >= capacity {
            let refusal = format!(
                "HTTP/1.1 416 Range Not Satisfiable\r\nContent-Length: 0\r\n\
                 Content-Range: bytes */{capacity}\r\n\r\n"
            );
            if writing.write_all(refusal.as_bytes()).is_err() {
                return;
            }
            continue;
        }
        let last = range.last.min(capacity - 1);
        let len = (last - range.first + 1) as usize;
        let mut body = vec![0u8; len];
        for (at, byte) in body.iter_mut().enumerate() {
            *byte = byte_at(range.first + at as u64);
        }
        let head = format!(
            "HTTP/1.1 206 Partial Content\r\nContent-Length: {len}\r\n\
             Content-Range: bytes {}-{last}/{capacity}\r\nETag: {TAG}\r\n\r\n",
            range.first
        );
        if writing.write_all(head.as_bytes()).is_err() || writing.write_all(&body).is_err() {
            return;
        }
    }
}

/// The server, the privileged side's half of the control socket, and what a
/// source opened against it borrows.
struct Rig {
    server: Server,
    control: SeqPacketSocket,
    replacements: Arc<AtomicUsize>,
    reporter: Reporter,
}

impl Rig {
    /// A rig whose privileged side grants every replacement connection asked
    /// for, so that a connection the server or the client closed costs a
    /// request rather than failing the measurement.
    fn new(capacity: u64) -> Self {
        let server = Server::start(capacity);
        let (control, parent) = SeqPacketSocket::pair().expect("a socket pair");
        let replacements = Arc::new(AtomicUsize::new(0));
        {
            let replacements = Arc::clone(&replacements);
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
                    replacements.fetch_add(1, Ordering::SeqCst);
                    let stream = TcpStream::connect(addr).expect("the server accepts");
                    let sent = parent.send_with_fds(
                        &ReconnectReply::new(request.id, Status::Ok).encode(),
                        &[stream.as_fd()],
                    );
                    if sent.is_err() {
                        return;
                    }
                }
            });
        }
        Self {
            server,
            control,
            replacements,
            reporter: Reporter::new(),
        }
    }

    /// Open the source over a fresh connection, under the limits a real run
    /// uses: a measurement under test-only limits would be measuring the
    /// limits.
    fn open(&self) -> HttpSource<'_> {
        let request = OpenRequest::new(Scheme::Http, &self.server.host(), TARGET, &[])
            .expect("a well formed open request");
        HttpSource::open(
            &Confined::for_tests(),
            &self.control,
            &request,
            OwnedFd::from(TcpStream::connect(self.server.addr).expect("the server accepts")),
            &self.reporter,
            Limits::PRODUCTION,
        )
        .expect("the source opens")
    }
}

/// The aligned 64 KiB blocks one read covers.
fn blocks_of(offset: u64, len: usize) -> std::ops::RangeInclusive<u64> {
    offset / READ_LEN as u64..=(offset + len as u64 - 1) / READ_LEN as u64
}

/// How many distinct aligned 64 KiB blocks a trace touches.
fn distinct_blocks(trace: &[(u64, usize)]) -> usize {
    touched_blocks(trace).len()
}

/// The distinct aligned 64 KiB blocks a trace touches, in order.
fn touched_blocks(trace: &[(u64, usize)]) -> Vec<u64> {
    let mut blocks: Vec<u64> = trace
        .iter()
        .flat_map(|&(offset, len)| blocks_of(offset, len))
        .collect();
    blocks.sort_unstable();
    blocks.dedup();
    blocks
}

/// The bytes a trace's distinct blocks hold in a source of `capacity` bytes.
///
/// Clamped to the capacity, because the last block of a source whose length
/// is not a multiple of the block size holds only the bytes that exist, and
/// a floor above the size of the source would be a floor no fetcher could
/// reach.
fn floor_bytes_of(trace: &[(u64, usize)], capacity: u64) -> u64 {
    touched_blocks(trace)
        .iter()
        .map(|&block| {
            let start = block * READ_LEN as u64;
            capacity.saturating_sub(start).min(READ_LEN as u64)
        })
        .sum()
}

/// How many of a trace's reads land wholly or partly on a block an earlier
/// read of the same trace already touched.
///
/// The quantity the block cache exists for, counted on the trace rather than
/// on the fetcher, so it is a property of the access pattern and not of any
/// implementation.
fn reads_of_an_already_read_block(trace: &[(u64, usize)]) -> usize {
    let mut seen: Vec<u64> = Vec::new();
    let mut revisits = 0;
    for &(offset, len) in trace {
        let blocks: Vec<u64> = blocks_of(offset, len).collect();
        if blocks.iter().any(|block| seen.contains(block)) {
            revisits += 1;
        }
        seen.extend(blocks);
    }
    revisits
}

/// Replay `trace` against a source of `capacity` bytes and report what it
/// cost, checking as it goes that the bytes handed back are the bytes asked
/// for.
fn replay(capacity: u64, trace: &[(u64, usize)]) -> Measured {
    let rig = Rig::new(capacity);
    let source = rig.open();
    measure(&rig, source, capacity, trace)
}

/// The same replay, with the block cache between the trace and the source.
///
/// The cache's unit is the block size the protocol would have settled on,
/// which is the size of every read in every trace: the before and after
/// numbers then differ only by the cache, and not by what a block is.
fn replay_through_the_cache(capacity: u64, trace: &[(u64, usize)]) -> Measured {
    let rig = Rig::new(capacity);
    let source = CachingSource::new(
        rig.open(),
        READ_LEN as u32,
        Limits::PRODUCTION.room_for_another_attempt(),
    );
    measure(&rig, source, capacity, trace)
}

/// Play `trace` through `source` and report what the server saw.
///
/// Generic over the source so that one instrument measures the cached and
/// un-cached paths: a difference in these numbers is then a difference in
/// the fetcher and not in how it was measured.
fn measure<S: Source>(rig: &Rig, mut source: S, capacity: u64, trace: &[(u64, usize)]) -> Measured {
    assert_eq!(source.capacity(), capacity);
    let probe_requests = rig.server.asked().len();

    let mut buf = vec![0u8; trace.iter().map(|&(_, len)| len).max().unwrap_or(0)];
    for &(offset, len) in trace {
        let want = &mut buf[..len];
        let read = source.read_at(want, offset).expect("the read succeeds");
        assert_eq!(read, len, "a short read at {offset}");
        // Two bytes rather than all of them: enough to catch a server or a
        // fetcher that answered some other part of the image, and cheap
        // enough that the long trace is not dominated by checking it.
        assert_eq!(want[0], byte_at(offset), "the first byte at {offset}");
        assert_eq!(
            want[len - 1],
            byte_at(offset + len as u64 - 1),
            "the last byte at {offset}"
        );
    }

    let asked = rig.server.asked();
    Measured {
        reads: trace.len(),
        requests: asked.len() - probe_requests,
        probe_requests,
        bytes: asked[probe_requests..].iter().map(Asked::len).sum(),
        distinct_blocks: distinct_blocks(trace),
        floor: floor_bytes_of(trace, capacity),
        revisits: reads_of_an_already_read_block(trace),
        replacements: rig.replacements.load(Ordering::SeqCst),
        connections: rig.server.connections(),
    }
}

/// The ascending trace, **reconstructed from a recorded shape rather than
/// replayed from recorded offsets.**
///
/// What was measured, by counting reads on the input descriptor of a
/// `convert -O raw` of an 8 MiB qcow2 written by `qemu-img convert`, was 131
/// reads of 64 KiB at strictly ascending offsets. The offsets themselves
/// were not kept, and they cannot be recovered from the count: 131 distinct
/// 64 KiB blocks do not fit in 8 MiB, which holds 128. So the original trace
/// either re-read some blocks or read a region the recorded total does not
/// describe, and this function cannot know which.
///
/// It therefore reproduces the property the measurement is about -- 131
/// ascending 64 KiB reads, each of a block the trace has not read before --
/// over a source sized to hold them, and nothing is claimed about the
/// individual offsets. Any number derived from this trace is a number about
/// that shape.
fn ascending_trace() -> Vec<(u64, usize)> {
    (0..131)
        .map(|block| (block as u64 * READ_LEN as u64, READ_LEN))
        .collect()
}

/// The fragmented trace, replayed exactly as recorded: thirteen 64 KiB reads
/// of the same 8 MiB image with ten clusters written out of order, in the
/// order the guest asked for them.
///
/// The backward jumps are the point. The order is whatever the image's own
/// metadata dictates, and the host does not parse the format, so it cannot
/// be predicted.
fn fragmented_trace() -> Vec<(u64, usize)> {
    [
        0u64, 196_608, 262_144, 393_216, 655_360, 917_504, 524_288, 786_432, 589_824, 851_968,
        458_752, 720_896, 327_680,
    ]
    .iter()
    .map(|&offset| (offset, READ_LEN))
    .collect()
}

/// The L2-revisit trace, replayed exactly as recorded: the reads a
/// `convert -O raw` made on its input descriptor, over a 400 KiB qcow2 whose
/// cluster size is 4 KiB.
///
/// Recorded by `strace`-ing the shipping binary and following the descriptor
/// the guest's virtio reads are served from, which is the method the
/// ascending and fragmented traces came from. The three traces beside this
/// one read each block once, so none of them can show what a block cache is
/// worth on its own; this one was captured to find out whether a real read
/// ever revisits a block, and it does, heavily.
///
/// The mechanism is worth stating because it decides when the cache earns
/// anything, and because it is simpler than it first looks. A read is
/// 64 KiB whatever the cluster size, so an image with 4 KiB clusters holds
/// sixteen clusters in every block a read returns, and the guest wants them
/// one at a time: it asks for the whole block again for each cluster it
/// looks up or reads. The ratio follows the two sizes rather than the
/// layout -- a block is read about 64 KiB / cluster_size times, measured at
/// 1.0, 1.7, 3.2 and 15.8 for cluster sizes of 64, 32, 16 and 4 KiB -- and
/// it is every block that repeats, not only the ones a metadata table
/// shares. At the default 64 KiB cluster size one cluster fills a read and
/// nothing is fetched twice. So this is a property of the image's geometry
/// against the read size, not of the operation and not of where the L2
/// tables happen to sit.
///
/// The four short reads are the ragged tail: the file is 400 KiB, which is
/// not a multiple of 64 KiB, so its last block holds 16 KiB.
fn small_cluster_revisit_trace() -> Vec<(u64, usize)> {
    vec![
        (0, 65536),
        (0, 65536),
        (327680, 65536),
        (393216, 16384),
        (327680, 65536),
        (65536, 65536),
        (327680, 65536),
        (65536, 65536),
        (196608, 65536),
        (196608, 65536),
        (393216, 16384),
        (327680, 65536),
        (327680, 65536),
        (393216, 16384),
        (131072, 65536),
        (131072, 65536),
        (262144, 65536),
        (65536, 65536),
        (65536, 65536),
        (262144, 65536),
        (0, 65536),
        (0, 65536),
        (65536, 65536),
        (196608, 65536),
        (196608, 65536),
        (327680, 65536),
        (131072, 65536),
        (196608, 65536),
        (196608, 65536),
        (131072, 65536),
        (196608, 65536),
        (65536, 65536),
        (65536, 65536),
        (196608, 65536),
        (0, 65536),
        (327680, 65536),
        (0, 65536),
        (65536, 65536),
        (131072, 65536),
        (65536, 65536),
        (65536, 65536),
        (196608, 65536),
        (0, 65536),
        (0, 65536),
        (262144, 65536),
        (196608, 65536),
        (262144, 65536),
        (196608, 65536),
        (65536, 65536),
        (262144, 65536),
        (131072, 65536),
        (131072, 65536),
        (65536, 65536),
        (65536, 65536),
        (327680, 65536),
        (0, 65536),
        (0, 65536),
        (262144, 65536),
        (131072, 65536),
        (131072, 65536),
        (262144, 65536),
        (262144, 65536),
        (327680, 65536),
        (262144, 65536),
        (0, 65536),
        (327680, 65536),
        (0, 65536),
        (131072, 65536),
        (131072, 65536),
        (262144, 65536),
        (327680, 65536),
        (327680, 65536),
        (327680, 65536),
        (262144, 65536),
        (262144, 65536),
        (327680, 65536),
        (0, 65536),
        (0, 65536),
        (262144, 65536),
        (131072, 65536),
        (131072, 65536),
        (196608, 65536),
        (393216, 16384),
        (131072, 65536),
        (196608, 65536),
        (327680, 65536),
        (196608, 65536),
        (262144, 65536),
        (327680, 65536),
        (262144, 65536),
        (196608, 65536),
        (262144, 65536),
        (196608, 65536),
    ]
}

/// A synthetic trace: a 256 MiB source read straight through in 64 KiB
/// reads. Long enough that per-read costs dominate any fixed cost, and long
/// enough to evict a bounded cache many times over.
fn long_sequential_trace() -> Vec<(u64, usize)> {
    (0..4096)
        .map(|block| (block as u64 * READ_LEN as u64, READ_LEN))
        .collect()
}

/// The size of the image the fragmented trace was recorded against, which
/// its offsets are scattered over.
const FRAGMENTED_CAPACITY: u64 = 8 * 1024 * 1024;

/// The size of the image the L2-revisit trace was recorded against: 400 KiB,
/// deliberately not a multiple of the 64 KiB read, so the trace exercises a
/// ragged tail as well as a revisit.
const L2_REVISIT_CAPACITY: u64 = 409_600;

#[test]
fn an_ascending_read_of_every_block_costs_one_request_each() {
    let trace = ascending_trace();
    let capacity = 131 * READ_LEN as u64;
    let measured = replay(capacity, &trace);
    measured.report("ascending (reconstructed shape)");

    assert_eq!(measured.reads, 131);
    assert_eq!(measured.probe_requests, 1);
    assert_eq!(measured.replacements, 0);
    assert_eq!(measured.connections, 1);
    // One ranged request per read, and the range is the read: the source
    // asks for what it was asked for and nothing besides.
    assert_eq!(measured.requests, 131);
    assert_eq!(measured.bytes, 131 * READ_LEN as u64);
    // Every block distinct, so the bytes asked for are already the floor and
    // a cache cannot improve on them. Only the request count can fall.
    assert_eq!(measured.distinct_blocks, 131);
    assert_eq!(measured.bytes, measured.floor_bytes());
    // And no read returns to a block, so a cache with no readahead has
    // nothing to serve from here. That is a fact about the trace.
    assert_eq!(measured.revisits, 0);
}

#[test]
fn a_fragmented_read_costs_one_request_each_and_asks_for_no_more() {
    let trace = fragmented_trace();
    let measured = replay(FRAGMENTED_CAPACITY, &trace);
    measured.report("fragmented (recorded offsets)");

    assert_eq!(measured.reads, 13);
    assert_eq!(measured.probe_requests, 1);
    assert_eq!(measured.replacements, 0);
    assert_eq!(measured.connections, 1);
    assert_eq!(measured.requests, 13);
    assert_eq!(measured.bytes, 13 * READ_LEN as u64);
    // Thirteen distinct blocks of a 128-block image: 832 KiB of 8 MiB. This
    // is the number a readahead must not raise, because never transferring
    // what is not read is half of why the feature exists.
    assert_eq!(measured.distinct_blocks, 13);
    assert_eq!(measured.bytes, measured.floor_bytes());
    assert_eq!(measured.revisits, 0);
}

#[test]
fn a_long_sequential_read_costs_one_request_per_block() {
    let trace = long_sequential_trace();
    let capacity = 256 * 1024 * 1024;
    let measured = replay(capacity, &trace);
    measured.report("long sequential (synthetic)");

    assert_eq!(measured.reads, 4096);
    assert_eq!(measured.probe_requests, 1);
    assert_eq!(measured.replacements, 0);
    assert_eq!(measured.connections, 1);
    assert_eq!(measured.requests, 4096);
    assert_eq!(measured.bytes, capacity);
    assert_eq!(measured.distinct_blocks, 4096);
    assert_eq!(measured.bytes, measured.floor_bytes());
    assert_eq!(measured.revisits, 0);
}

/// The one recorded trace that revisits a block, and so the only one that
/// can say what the block cache is worth without any readahead.
///
/// It is also the trace with a ragged tail, which is worth having here
/// rather than only in a unit test: the four short reads ask for the 16 KiB
/// the last block of the file holds, and a fetcher that rounded them up to a
/// whole block would be asking a server for bytes that do not exist.
#[test]
fn a_qcow2_whose_clusters_are_smaller_than_a_read_rereads_blocks() {
    let trace = small_cluster_revisit_trace();
    let measured = replay(L2_REVISIT_CAPACITY, &trace);
    measured.report("small-cluster revisit (recorded offsets)");

    assert_eq!(measured.reads, 93);
    assert_eq!(measured.probe_requests, 1);
    assert_eq!(measured.replacements, 0);
    assert_eq!(measured.connections, 1);
    // One request per read, as everywhere else today.
    assert_eq!(measured.requests, 93);
    assert_eq!(measured.bytes, 5_898_240);

    // Ninety-three reads of seven blocks: the whole 400 KiB file is read
    // more than fourteen times over, and all but the first touch of each
    // block is a byte the fetcher has already been given. This is the number
    // the cache has to collapse, and the floor it has to collapse it to is
    // the file itself.
    assert_eq!(measured.distinct_blocks, 7);
    assert_eq!(measured.floor_bytes(), L2_REVISIT_CAPACITY);
    assert_eq!(measured.revisits, 86);
}

/// What the cache is worth, on the one trace that can show it: ninety-three
/// requests become seven, which is one per distinct block and the fewest any
/// fetcher could make.
///
/// It is also the trace with the ragged tail, so the bytes are the file
/// itself and not seven whole blocks: a cache that rounded the last fetch up
/// to a block would ask the server for bytes that do not exist, and this
/// number is where that shows.
#[test]
fn the_cache_turns_a_revisiting_trace_into_one_request_a_block() {
    let trace = small_cluster_revisit_trace();
    let measured = replay_through_the_cache(L2_REVISIT_CAPACITY, &trace);
    measured.report("small-cluster revisit, cached");

    assert_eq!(measured.reads, 93);
    assert_eq!(measured.probe_requests, 1);
    assert_eq!(measured.replacements, 0);
    assert_eq!(measured.connections, 1);
    assert_eq!(measured.requests, 7);
    assert_eq!(measured.bytes, L2_REVISIT_CAPACITY);
    assert_eq!(measured.bytes, measured.floor_bytes());
}

/// The fragmented trace, and the number this whole design is constrained by:
/// **exactly the same bytes**.
///
/// The trace has one contiguous step in it, 3 to 4 in blocks, so the window
/// grows once and fetches block 5 a little early -- and block 5 is the last
/// block the trace reads, so that fetch saves a request rather than wasting
/// one. Thirteen requests become twelve and the bytes do not move. Blocks 1
/// and 2 exist in the source and are never read: a window that reached them
/// would show up here and nowhere else.
///
/// Equal and not merely close. The baseline is measured again here rather
/// than quoted, so the comparison is between two runs of one instrument.
#[test]
fn the_cache_asks_for_no_more_bytes_on_a_fragmented_trace() {
    let trace = fragmented_trace();
    let baseline = replay(FRAGMENTED_CAPACITY, &trace);
    let measured = replay_through_the_cache(FRAGMENTED_CAPACITY, &trace);
    measured.report("fragmented, cached");

    assert_eq!(measured.reads, 13);
    assert_eq!(measured.probe_requests, 1);
    assert_eq!(measured.replacements, 0);
    assert_eq!(measured.requests, 12);
    assert_eq!(measured.bytes, 851_968);
    assert_eq!(measured.bytes, baseline.bytes);
    assert_eq!(measured.bytes, measured.floor_bytes());
    assert!(measured.requests < baseline.requests);
}

/// The two sequential traces, which no block cache alone can improve because
/// neither reads a block twice: the growing window is what they are for.
///
/// Both fall to a round trip for every sixteenth block once the window has
/// doubled its way to the cap, and neither transfers a byte more than the
/// baseline did -- which is the point. A sequential reader consumes
/// everything a window fetches, so reading ahead for it costs nothing at
/// all.
#[test]
fn the_window_turns_a_sequential_read_into_one_request_per_window() {
    let ascending = ascending_trace();
    let capacity = 131 * READ_LEN as u64;
    let baseline = replay(capacity, &ascending);
    let measured = replay_through_the_cache(capacity, &ascending);
    measured.report("ascending (reconstructed shape), cached");
    assert_eq!(measured.reads, 131);
    // Windows of 1, 2, 4, 8 and then 16 blocks cover the first 31; seven
    // more carry the rest, the last of them clamped to the four blocks the
    // source has left rather than overrunning it.
    assert_eq!(measured.requests, 12);
    assert_eq!(measured.bytes, 131 * READ_LEN as u64);
    assert_eq!(measured.bytes, baseline.bytes);
    assert_eq!(measured.bytes, measured.floor_bytes());
    assert_eq!(measured.probe_requests, 1);
    assert_eq!(measured.replacements, 0);

    // And the long one, which is also the one that evicts: 256 MiB through a
    // 32 MiB cache drops blocks many times over, and because no block is
    // read twice no eviction costs a request.
    let long = long_sequential_trace();
    let capacity = 256 * 1024 * 1024;
    let baseline = replay(capacity, &long);
    let measured = replay_through_the_cache(capacity, &long);
    measured.report("long sequential (synthetic), cached");
    assert_eq!(measured.reads, 4096);
    // Five windows to reach the cap, 254 of sixteen blocks after it, and one
    // for the block the last of those stopped short of.
    assert_eq!(measured.requests, 260);
    assert_eq!(measured.bytes, capacity);
    assert_eq!(measured.bytes, baseline.bytes);
    assert_eq!(measured.bytes, measured.floor_bytes());
    assert_eq!(measured.probe_requests, 1);
    assert_eq!(measured.replacements, 0);
}

/// Ask `server` for one byte range over a connection of this test's own, and
/// return its reply's head and how many body bytes it sent.
///
/// A client written here rather than the real source, because the range this
/// is for is one the source will not ask for.
fn ask(server: &Server, first: u64, last: u64) -> (String, usize) {
    let mut stream = TcpStream::connect(server.addr).expect("the server accepts");
    let request =
        format!("GET {TARGET} HTTP/1.1\r\nHost: localhost\r\nRange: bytes={first}-{last}\r\n\r\n");
    stream
        .write_all(request.as_bytes())
        .expect("the request is sent");

    let mut reading = BufReader::new(stream);
    let mut head = String::new();
    loop {
        let mut line = String::new();
        let read = reading.read_line(&mut line).expect("a reply head");
        assert_ne!(read, 0, "the server answered nothing");
        let blank = line == "\r\n";
        head.push_str(&line);
        if blank {
            break;
        }
    }
    let length: usize = head
        .lines()
        .find_map(|line| line.strip_prefix("Content-Length: "))
        .expect("a reply that says its length")
        .trim()
        .parse()
        .expect("a length");
    let mut body = vec![0u8; length];
    std::io::Read::read_exact(&mut reading, &mut body).expect("the body the reply promised");
    (head, length)
}

/// The instrument's own server, checked against a client this test writes by
/// hand.
///
/// It matters because of what a later measurement will ask of it: a fetch
/// that reached past the end of the source must come back short, as a real
/// server would answer it, rather than be handed bytes that do not exist.
/// Nothing the fetcher does today asks past the end -- the source clamps
/// every read to the capacity -- so without this test that behaviour of the
/// harness would be the one part of the instrument nothing exercises.
#[test]
fn the_harness_server_serves_only_the_bytes_that_exist() {
    // A capacity that is not a multiple of the read size, so that the last
    // block of the source is ragged.
    let capacity = 2 * READ_LEN as u64 + 1000;
    let server = Server::start(capacity);

    // A range that starts inside the source and reaches past its end: a
    // short answer, bounded by the capacity.
    let straddling = 2 * READ_LEN as u64;
    let (head, body) = ask(&server, straddling, straddling + READ_LEN as u64 - 1);
    assert!(head.starts_with("HTTP/1.1 206 "), "{head}");
    assert!(
        head.contains(&format!(
            "Content-Range: bytes {straddling}-{}/{capacity}",
            capacity - 1
        )),
        "{head}"
    );
    assert_eq!(body, 1000);

    // And a range entirely past the end is refused rather than invented.
    let past = capacity + 10;
    let (head, body) = ask(&server, past, past + 10);
    assert!(head.starts_with("HTTP/1.1 416 "), "{head}");
    assert_eq!(body, 0);

    // Both were recorded as asked for, unclamped: what a client asked for is
    // the measurement, and what the server could serve is not.
    let asked = server.asked();
    assert_eq!(asked.len(), 2, "{asked:?}");
    assert_eq!(asked[0].len(), READ_LEN as u64);
    assert_eq!(asked[1].first, past);
}

/// The floor is a property of the trace and not of the fetcher, so it is
/// worth checking the arithmetic that produces it on a case the traces
/// themselves do not cover: a read that straddles two blocks, and a read of
/// a block already counted.
#[test]
fn the_block_floor_counts_a_block_once_however_it_is_touched() {
    assert_eq!(distinct_blocks(&[(0, READ_LEN)]), 1);
    assert_eq!(distinct_blocks(&[(0, READ_LEN), (0, READ_LEN)]), 1);
    assert_eq!(distinct_blocks(&[(0, 512), (1024, 512)]), 1);
    assert_eq!(distinct_blocks(&[(READ_LEN as u64 - 1, 2)]), 2);
    assert_eq!(distinct_blocks(&[(0, READ_LEN * 3)]), 3);

    // The floor is the bytes those blocks hold, so a ragged last block
    // contributes only what exists: a floor above the size of the source
    // would be one no fetcher could reach.
    let two_and_a_bit = 2 * READ_LEN as u64 + 1000;
    assert_eq!(floor_bytes_of(&[(0, READ_LEN)], two_and_a_bit), 65_536);
    assert_eq!(
        floor_bytes_of(&[(0, READ_LEN), (2 * READ_LEN as u64, 1000)], two_and_a_bit),
        66_536
    );

    // A revisit is a read, not a block: a read that returns to two blocks at
    // once is one revisit, and the read that first touched a block is not.
    assert_eq!(reads_of_an_already_read_block(&[(0, READ_LEN)]), 0);
    assert_eq!(
        reads_of_an_already_read_block(&[(0, READ_LEN), (0, READ_LEN)]),
        1
    );
    assert_eq!(
        reads_of_an_already_read_block(&[(0, 512), (1024, 512), (2048, 512)]),
        2
    );
    assert_eq!(
        reads_of_an_already_read_block(&[(0, READ_LEN * 2), (READ_LEN as u64 - 1, 2)]),
        1
    );
    // Distinct blocks in ascending order are never a revisit, whatever the
    // order the reads arrive in.
    assert_eq!(
        reads_of_an_already_read_block(&[(READ_LEN as u64, READ_LEN), (0, READ_LEN)]),
        0
    );
}
