//! The real `instar-fetch` binary serving a source it reaches over a socket
//! this test connected for it.
//!
//! The unit tests beside the HTTP source drive it in the test harness's own
//! process. These spawn the binary, which is the only way to check the two
//! things a process boundary decides: that what arrives over the control
//! socket as `SCM_RIGHTS` is really what the fetcher goes on to speak HTTP
//! over, and the order in which the fetcher confines itself and first hears
//! from anybody.
//!
//! # The order, observed from outside
//!
//! A fetcher must confine itself before it reads anything a peer chose, and
//! for a remote source that means before the first datagram from the
//! privileged side and before the first byte to or from a server. Inside the
//! fetcher that order is held by a type. Here it is observed: applying the
//! filesystem policy sets the process's `no_new_privs` bit, the kernel
//! reports that bit in `/proc/<pid>/status`, and this test is the fetcher's
//! parent and so may read it. The test starts the fetcher, sends it nothing,
//! and waits for the bit; then the server it runs looks again at the moment
//! the first request arrives. A fetcher that read first and confined
//! afterwards would never set the bit while unspoken to, and a fetcher that
//! confined after asking the server would be caught with it clear.
//!
//! Nothing here reaches a network: the server is a listener on the loopback
//! address in this process.

use std::io::{self, Read, Seek, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::os::fd::{AsFd, AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::process::CommandExt;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicU32, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use fetch_protocol::{
    DrainReply, DrainRequest, FetchClient, InitReply, InitRequest, OpenRequest, ReadReply,
    ReadRequest, ReconnectReply, ReconnectRequest, Reconnector, Scheme, SeqPacketSocket, Status,
    MAX_BLOCK_SIZE, MAX_UNANSWERED_CONNECTIONS, READ_REPLY_LEN, RECONNECT_REQUEST_LEN,
};

/// Size of the image served. Not a multiple of any block size.
const IMAGE_LEN: usize = 1_300_007;

/// Descriptor number the child finds its control socket on.
const CHILD_SOCKET_FD: RawFd = 10;

/// How long any one step may take before the test gives up on it.
const PATIENCE: Duration = Duration::from_secs(20);

/// The entity tag the server pins the image with.
const TAG: &str = "\"remote-source-test\"";

/// The bytes of the image: every offset has a value that depends on it.
fn image() -> Vec<u8> {
    (0..IMAGE_LEN)
        .map(|at| (at.wrapping_mul(131).wrapping_add(at >> 7) & 0xff) as u8)
        .collect()
}

/// What the server knows when it decides how to answer.
struct Arrival {
    /// How many requests came before this one, over every connection.
    before: usize,
}

/// What the server does with one request.
enum Act {
    /// Serve the range honestly.
    Serve,
    /// Serve the range honestly, say the connection is finished, and close
    /// it.
    ServeAndClose,
    /// Answer with the whole image and no `Content-Range`, which is what a
    /// server that serves no ranges has to say.
    ServeWhole,
    /// Answer with this status line and an empty body.
    Refuse(&'static str),
    /// Close the connection without answering.
    HangUp,
}

/// A server on the loopback address serving the image by byte range.
struct Server {
    addr: SocketAddr,
    connections: Arc<AtomicUsize>,
    /// For each request, in order, what `observe` returned when it arrived.
    observed: Arc<Mutex<Vec<Option<bool>>>>,
}

impl Server {
    /// Start a server. `script` decides each answer; `observe` is called as
    /// each request arrives, before it is answered, and what it returns is
    /// kept.
    fn start(
        script: impl Fn(&Arrival) -> Act + Send + Sync + 'static,
        observe: impl Fn() -> Option<bool> + Send + Sync + 'static,
    ) -> io::Result<Self> {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let addr = listener.local_addr()?;
        let connections = Arc::new(AtomicUsize::new(0));
        let observed = Arc::new(Mutex::new(Vec::new()));
        let script = Arc::new(script);
        let observe = Arc::new(observe);
        {
            let connections = Arc::clone(&connections);
            let observed = Arc::clone(&observed);
            thread::spawn(move || {
                for stream in listener.incoming() {
                    let Ok(stream) = stream else { return };
                    connections.fetch_add(1, Ordering::SeqCst);
                    let observed = Arc::clone(&observed);
                    let script = Arc::clone(&script);
                    let observe = Arc::clone(&observe);
                    thread::spawn(move || serve_connection(stream, &observed, &*script, &*observe));
                }
            });
        }
        Ok(Self {
            addr,
            connections,
            observed,
        })
    }

    fn connect(&self) -> io::Result<TcpStream> {
        TcpStream::connect(self.addr)
    }

    fn open_request(&self) -> OpenRequest {
        OpenRequest::new(Scheme::Http, &self.addr.to_string(), "/image.raw", &[])
            .expect("a well-formed open request")
    }

    fn connections(&self) -> usize {
        self.connections.load(Ordering::SeqCst)
    }

    fn observed(&self) -> Vec<Option<bool>> {
        self.observed
            .lock()
            .expect("the lock is not poisoned")
            .clone()
    }
}

/// Read requests from one connection and answer each until it closes.
fn serve_connection(
    mut stream: TcpStream,
    observed: &Mutex<Vec<Option<bool>>>,
    script: &(dyn Fn(&Arrival) -> Act + Send + Sync),
    observe: &(dyn Fn() -> Option<bool> + Send + Sync),
) {
    let image = image();
    loop {
        let mut head = Vec::new();
        let mut byte = [0u8; 1];
        while !head.ends_with(b"\r\n\r\n") {
            match stream.read(&mut byte) {
                Ok(1) => head.push(byte[0]),
                _ => return,
            }
        }
        let before = {
            let mut observed = observed.lock().expect("the lock is not poisoned");
            observed.push(observe());
            observed.len() - 1
        };
        let text = String::from_utf8_lossy(&head).to_ascii_lowercase();
        let range = text
            .split("\r\n")
            .find_map(|line| line.strip_prefix("range: bytes="))
            .and_then(|range| range.split_once('-'))
            .and_then(|(first, last)| Some((first.parse().ok()?, last.parse().ok()?)));
        let act = script(&Arrival { before });
        let closing = matches!(act, Act::ServeAndClose);
        let reply = match act {
            Act::Serve | Act::ServeAndClose => {
                // A ranged answer needs a range to answer. Only the whole-body
                // script is sent a request without one.
                let Some((first, last)) = range else { return };
                let body = &image[first..=last];
                let connection = if closing { "Connection: close\r\n" } else { "" };
                let mut reply = format!(
                    "HTTP/1.1 206 Partial Content\r\nContent-Length: {}\r\n\
                     Content-Range: bytes {first}-{last}/{IMAGE_LEN}\r\nETag: {TAG}\r\n\
                     {connection}\r\n",
                    body.len()
                )
                .into_bytes();
                reply.extend_from_slice(body);
                reply
            }
            Act::ServeWhole => {
                // No `Content-Range` and no validator: a server that cannot
                // serve a range has nothing to say about one, and a source
                // read once has nothing that needs pinning.
                let mut reply =
                    format!("HTTP/1.1 200 OK\r\nContent-Length: {IMAGE_LEN}\r\n\r\n").into_bytes();
                reply.extend_from_slice(&image);
                reply
            }
            Act::Refuse(status) => {
                format!("HTTP/1.1 {status}\r\nContent-Length: 0\r\n\r\n").into_bytes()
            }
            Act::HangUp => return,
        };
        if stream.write_all(&reply).is_err() || closing {
            return;
        }
    }
}

/// The spawned fetcher, reaped when the test finishes.
struct Fetcher {
    child: Child,
}

impl Fetcher {
    fn pid(&self) -> u32 {
        self.child.id()
    }

    fn wait(&mut self) -> io::Result<ExitStatus> {
        self.child.wait()
    }
}

impl Drop for Fetcher {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Spawn the fetcher for a remote source, with `socket` on the number it is
/// told and nothing else: no file, and no word about what it will serve.
fn spawn_remote_fetcher(socket: SeqPacketSocket, layers: Option<&str>) -> io::Result<Fetcher> {
    // Moved above the destination first, so the `dup2` in the child cannot
    // have a source that is also its destination, which would leave
    // `FD_CLOEXEC` set and hand the fetcher a descriptor `exec` then closes.
    //
    // SAFETY: F_DUPFD_CLOEXEC only duplicates the descriptor, and the result
    // is checked before it is treated as one.
    let raw = unsafe {
        libc::fcntl(
            socket.as_raw_fd(),
            libc::F_DUPFD_CLOEXEC,
            CHILD_SOCKET_FD + 1,
        )
    };
    if raw < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: fcntl reported a new descriptor, which this process owns and
    // nothing else holds.
    let copy = unsafe { OwnedFd::from_raw_fd(raw) };

    let mut command = Command::new(env!("CARGO_BIN_EXE_instar-fetch"));
    if let Some(layers) = layers {
        command.arg(format!("--confine={layers}"));
    }
    command
        .arg("--remote")
        .arg(CHILD_SOCKET_FD.to_string())
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    // SAFETY: the closure runs in the forked child, between fork and exec,
    // where only async-signal-safe work is allowed. It does one dup2 and
    // builds an io::Error from errno, neither of which allocates or takes a
    // lock.
    unsafe {
        command.pre_exec(move || {
            if libc::dup2(raw, CHILD_SOCKET_FD) < 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let child = command.spawn()?;
    // The fetcher's end has to be the only one left, or it never sees this
    // side hang up.
    drop(socket);
    drop(copy);
    Ok(Fetcher { child })
}

/// Whether process `pid` has promised to gain no privilege, as the kernel
/// reports it, or `None` if the process or the field cannot be read.
fn no_new_privs(pid: u32) -> Option<bool> {
    let status = std::fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
    let value = status
        .lines()
        .find_map(|line| line.strip_prefix("NoNewPrivs:"))?;
    Some(value.trim() == "1")
}

/// Whether the running kernel has Landlock, asked the way the fetcher asks.
fn kernel_has_landlock() -> bool {
    // SAFETY: the Landlock version query takes a null attribute pointer, a
    // zero size and the version flag; in that form the kernel reads nothing
    // and creates nothing, and returns the ABI it implements.
    let abi = unsafe {
        libc::syscall(
            libc::SYS_landlock_create_ruleset,
            std::ptr::null::<libc::c_void>(),
            0_usize,
            1_u32,
        )
    };
    abi > 0
}

/// Hand the fetcher its source: the open request, with the connection.
fn send_open(parent: &SeqPacketSocket, server: &Server) -> io::Result<()> {
    let stream = server.connect()?;
    parent.send_with_fds(&server.open_request().encode(), &[stream.as_fd()])
}

/// A fetcher told to confine itself does so before anybody has told it
/// anything, and is still confined when its first request reaches the server.
#[test]
fn a_remote_fetcher_is_confined_before_it_hears_from_a_peer_or_a_server() -> io::Result<()> {
    let landlock = kernel_has_landlock();
    assert!(
        landlock || std::env::var_os("INSTAR_REQUIRE_LANDLOCK").is_none(),
        "INSTAR_REQUIRE_LANDLOCK is set and this kernel has no landlock"
    );
    if !landlock {
        eprintln!("skipped: this kernel has no landlock, so there is no policy to observe");
        return Ok(());
    }
    // The observation is a bit the policy sets. If the harness already has
    // it set, every child inherits it and there is nothing to observe.
    if no_new_privs(std::process::id()) != Some(false) {
        eprintln!("skipped: the test harness itself runs with no_new_privs set");
        return Ok(());
    }

    let pid = Arc::new(AtomicU32::new(0));
    let server = {
        let pid = Arc::clone(&pid);
        Server::start(
            |_| Act::Serve,
            move || no_new_privs(pid.load(Ordering::SeqCst)),
        )?
    };
    let (parent, theirs) = SeqPacketSocket::pair()?;
    let mut fetcher = spawn_remote_fetcher(theirs, Some("landlock"))?;
    pid.store(fetcher.pid(), Ordering::SeqCst);

    // Nothing has been sent: no open request, no init request, and the
    // connection to the server has not even been made. A fetcher that waits
    // for its peer before confining itself waits here for ever.
    let started = Instant::now();
    while no_new_privs(fetcher.pid()) != Some(true) {
        assert!(
            started.elapsed() < PATIENCE,
            "the fetcher did not confine itself while nobody had spoken to it"
        );
        thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(server.connections(), 0);

    // Now the source, and the first request to the server.
    send_open(&parent, &server)?;
    let mut client = FetchClient::new(parent)?;
    assert_eq!(client.capacity(), IMAGE_LEN as u64);
    let mut buf = vec![0u8; 4096];
    client.read_at(1234, &mut buf)?;
    assert_eq!(buf, image()[1234..1234 + 4096]);

    // Every request the server received found the fetcher already confined,
    // the opening one first among them.
    let observed = server.observed();
    assert!(observed.len() >= 2, "{observed:?}");
    assert!(
        observed.iter().all(|seen| *seen == Some(true)),
        "a request reached the server from a fetcher that was not confined: {observed:?}"
    );

    drop(client);
    let status = fetcher.wait()?;
    assert_eq!(status.code(), Some(0), "{status}");
    Ok(())
}

/// The control for the test above: a fetcher told to apply nothing is seen
/// unconfined by the same observation at the same moment. Without this, the
/// test above would pass just as well if the bit were set for some reason
/// that had nothing to do with the fetcher confining itself.
#[test]
fn a_remote_fetcher_told_to_apply_nothing_is_observed_unconfined() -> io::Result<()> {
    if no_new_privs(std::process::id()) != Some(false) {
        eprintln!("skipped: the test harness itself runs with no_new_privs set");
        return Ok(());
    }
    let pid = Arc::new(AtomicU32::new(0));
    let server = {
        let pid = Arc::clone(&pid);
        Server::start(
            |_| Act::Serve,
            move || no_new_privs(pid.load(Ordering::SeqCst)),
        )?
    };
    let (parent, theirs) = SeqPacketSocket::pair()?;
    let fetcher = spawn_remote_fetcher(theirs, Some("none"))?;
    pid.store(fetcher.pid(), Ordering::SeqCst);
    send_open(&parent, &server)?;
    let client = FetchClient::new(parent)?;
    assert_eq!(client.capacity(), IMAGE_LEN as u64);
    assert_eq!(server.observed(), vec![Some(false)]);
    Ok(())
}

/// The whole path through the real binary: a descriptor passed over the
/// control socket, a source sized by asking the server, and every byte read
/// back through the protocol client the privileged side uses.
#[test]
fn a_remote_fetcher_serves_every_byte_over_the_socket_it_was_handed() -> io::Result<()> {
    let server = Server::start(|_| Act::Serve, || None)?;
    let (parent, theirs) = SeqPacketSocket::pair()?;
    let mut fetcher = spawn_remote_fetcher(theirs, None)?;
    send_open(&parent, &server)?;
    let mut client = FetchClient::new(parent)?;
    assert_eq!(client.capacity(), IMAGE_LEN as u64);

    let image = image();
    let mut whole = vec![0u8; IMAGE_LEN];
    client.read_at(0, &mut whole)?;
    assert!(
        whole == image,
        "the image read back differs from the image served"
    );
    for (offset, len) in [
        (0usize, 1usize),
        (511, 2),
        (65_535, 70_001),
        (IMAGE_LEN - 9, 9),
    ] {
        let mut buf = vec![0u8; len];
        client.read_at(offset as u64, &mut buf)?;
        assert_eq!(buf, image[offset..offset + len], "{len} bytes at {offset}");
    }
    // One connection, the one this test made and passed across.
    assert_eq!(server.connections(), 1);

    drop(client);
    let status = fetcher.wait()?;
    assert_eq!(status.code(), Some(0), "{status}");
    Ok(())
}

/// What a remote read costs the server, counted outside the fetcher.
///
/// The measurement that sizes the fetcher's block cache is taken inside the
/// crate, against the HTTP source directly, because that is the only layer
/// that decides how many ranged requests a read pattern costs: the protocol
/// above it carries whole blocks and the serving loop carries whole
/// datagrams, and neither can add a request or widen a range. This test is
/// what ties those numbers to the shipping path -- the real binary, the real
/// protocol client, and a server that counts -- so that a number measured in
/// the crate is a number about what a user's run does.
///
/// It records that a block already read costs the server nothing and that
/// reading in order costs it less than one request a block. A read inside a
/// block already fetched asks for nothing at all; and a read of three blocks
/// whose first is already held costs one request rather than three, because
/// the miss on the second block carries on from the first and so fetches a
/// window of two. Before the cache this test recorded a request for every
/// block of every read, which is the line the cache and its window moved.
#[test]
fn a_remote_read_costs_one_ranged_request_per_block_not_yet_held() -> io::Result<()> {
    let server = Server::start(|_| Act::Serve, || None)?;
    let (parent, theirs) = SeqPacketSocket::pair()?;
    let mut fetcher = spawn_remote_fetcher(theirs, None)?;
    send_open(&parent, &server)?;
    let mut client = FetchClient::new(parent)?;
    assert_eq!(client.capacity(), IMAGE_LEN as u64);
    // Opening asks for one byte to learn the size, and nothing more has been
    // asked for yet.
    assert_eq!(server.observed().len(), 1);

    let image = image();
    let block = client.block_size() as usize;
    assert_eq!(block, 65_536);
    let mut buf = vec![0u8; 4096];
    client.read_at(0, &mut buf)?;
    assert_eq!(buf, image[..4096]);
    // One request, and it asked for the whole block the read fell in rather
    // than the 4096 bytes of the read: the unit the cache holds is the
    // protocol block, which is what makes the next read free.
    assert_eq!(server.observed().len(), 2);

    // A second read inside the same block of the source costs the server
    // nothing at all.
    client.read_at(4096, &mut buf)?;
    assert_eq!(buf, image[4096..8192]);
    assert_eq!(server.observed().len(), 2);

    // A read longer than one protocol block is divided into blocks by the
    // client. The first is already held; the second is a miss that carries
    // on from it, so the fetcher asks for a window of two blocks and the
    // third is answered from that window. One request here, not three, and
    // over the same connection.
    let mut long = vec![0u8; 3 * block];
    client.read_at(0, &mut long)?;
    assert_eq!(long, image[..3 * block]);
    assert_eq!(server.observed().len(), 3);
    assert_eq!(server.connections(), 1);

    // And reading those same three blocks again costs nothing more.
    client.read_at(0, &mut long)?;
    assert_eq!(long, image[..3 * block]);
    assert_eq!(server.observed().len(), 3);

    drop(client);
    let status = fetcher.wait()?;
    assert_eq!(status.code(), Some(0), "{status}");
    Ok(())
}

/// A source the server refuses is refused to the privileged side as a status
/// on the init reply, and the fetcher then exits saying it failed.
#[test]
fn a_source_the_server_refuses_fails_the_init_with_its_status() -> io::Result<()> {
    for (line, status, kind) in [
        ("404 Not Found", Status::NotFound, io::ErrorKind::NotFound),
        (
            "403 Forbidden",
            Status::Forbidden,
            io::ErrorKind::PermissionDenied,
        ),
        ("302 Found", Status::Redirected, io::ErrorKind::Unsupported),
    ] {
        let server = Server::start(move |_| Act::Refuse(line), || None)?;
        let (parent, theirs) = SeqPacketSocket::pair()?;
        let mut fetcher = spawn_remote_fetcher(theirs, None)?;
        send_open(&parent, &server)?;
        parent.set_recv_timeout(PATIENCE)?;
        let max_datagram = parent.max_datagram()?;
        parent.send(&InitRequest::new(max_datagram).encode())?;
        let mut buf = [0u8; 64];
        let len = parent.recv(&mut buf)?;
        let reply = InitReply::decode(&buf[..len]).expect("the init reply decodes");
        assert_eq!(reply.status, status, "{line}");
        assert_eq!(reply.capacity, 0, "{line}");
        assert_eq!(fetcher.wait()?.code(), Some(1), "{line}");

        // And the same refusal as the privileged side's client reports it.
        let server = Server::start(move |_| Act::Refuse(line), || None)?;
        let (parent, theirs) = SeqPacketSocket::pair()?;
        let _fetcher = spawn_remote_fetcher(theirs, None)?;
        send_open(&parent, &server)?;
        let err = FetchClient::new(parent).expect_err("the init is refused");
        assert_eq!(err.kind(), kind, "{line}: {err}");
    }
    Ok(())
}

/// A connection that drops is replaced by asking the privileged side, over
/// the real control socket, and the read that was in flight is answered with
/// the right bytes. The fetcher never makes the connection: the descriptor
/// it carries on with is one this test connected and passed to it.
#[test]
fn a_dropped_connection_is_replaced_by_asking_for_another() -> io::Result<()> {
    // The opening request is served; the first read is hung up on; every
    // request after that is served.
    let server = Server::start(
        |arrival| {
            if arrival.before == 1 {
                Act::HangUp
            } else {
                Act::Serve
            }
        },
        || None,
    )?;
    let (parent, theirs) = SeqPacketSocket::pair()?;
    let mut fetcher = spawn_remote_fetcher(theirs, None)?;
    send_open(&parent, &server)?;
    parent.set_recv_timeout(PATIENCE)?;
    let max_datagram = parent.max_datagram()?;
    parent.send(&InitRequest::new(max_datagram).encode())?;
    let mut buf = vec![0u8; READ_REPLY_LEN + MAX_BLOCK_SIZE as usize];
    let len = parent.recv(&mut buf)?;
    let init = InitReply::decode(&buf[..len]).expect("the init reply decodes");
    assert_eq!(init.status, Status::Ok);
    let block_size = init
        .accepted_block_size(max_datagram)
        .expect("a block size");

    let (offset, length) = (4096u64, 2048u32);
    parent.send(&ReadRequest::new(77, offset, length).encode())?;

    // What comes back first is not the answer: it is the fetcher asking for
    // a connection, naming no address.
    let len = parent.recv(&mut buf)?;
    assert_eq!(len, RECONNECT_REQUEST_LEN);
    let asked = ReconnectRequest::decode(&buf[..len]).expect("a reconnect request");
    assert_eq!(asked.attempt, 1);
    let replacement = server.connect()?;
    parent.send_with_fds(
        &ReconnectReply::new(asked.id, Status::Ok).encode(),
        &[replacement.as_fd()],
    )?;
    drop(replacement);

    let len = parent.recv(&mut buf)?;
    let (reply, payload) = ReadReply::decode(&buf[..len], block_size).expect("a read reply");
    assert_eq!(reply.id, 77);
    assert_eq!(reply.status, Status::Ok, "{:?}", reply.status);
    let (start, end) = (offset as usize, offset as usize + length as usize);
    assert_eq!(payload, &image()[start..end]);
    // The connection this test made at the open and the one it made on
    // request, and no third that the fetcher made for itself.
    assert_eq!(server.connections(), 2);

    drop(parent);
    let status = fetcher.wait()?;
    assert_eq!(status.code(), Some(0), "{status}");
    Ok(())
}

/// What the privileged side does when the fetcher asks for a connection,
/// reduced to what a test needs: connect to the test's server, pass the
/// connection across, and count. It refuses nothing, so whatever stops a
/// fetcher asking in a test that uses it is the fetcher's own bound.
#[derive(Debug)]
struct ConnectsToServer {
    addr: SocketAddr,
    asked: Arc<AtomicUsize>,
    progressed: Arc<AtomicUsize>,
}

impl Reconnector for ConnectsToServer {
    fn reconnect(
        &mut self,
        socket: &SeqPacketSocket,
        request: &ReconnectRequest,
        _patience: Duration,
    ) -> io::Result<()> {
        self.asked.fetch_add(1, Ordering::SeqCst);
        let stream = TcpStream::connect(self.addr)?;
        socket.send_with_fds(
            &ReconnectReply::new(request.id, Status::Ok).encode(),
            &[stream.as_fd()],
        )
    }

    fn progressed(&mut self) {
        self.progressed.fetch_add(1, Ordering::SeqCst);
    }
}

/// The real fetcher, read through the privileged side's own client, against
/// a server that closes the connection after every reply. That is a server
/// behaving correctly, and reading an image from it takes a connection per
/// HTTP fetch -- which, now that a remote source holds what it fetched and
/// reads ahead when it is read in order, is one per fetch window and not one
/// per read. The whole image comes back, a thousand bytes at a time, over
/// five connections; and nothing is exhausted, because the bound is on
/// connections that got no answer, every one of these got one, and the
/// fetcher asks for more of them over the life of the source than the bound
/// allows in one read.
#[test]
fn a_server_that_closes_after_every_reply_is_read_to_the_end() -> io::Result<()> {
    const STEP: usize = 1000;
    let server = Server::start(|_| Act::ServeAndClose, || None)?;
    let (parent, theirs) = SeqPacketSocket::pair()?;
    let mut fetcher = spawn_remote_fetcher(theirs, None)?;
    send_open(&parent, &server)?;
    let asked = Arc::new(AtomicUsize::new(0));
    let progressed = Arc::new(AtomicUsize::new(0));
    let reconnector = ConnectsToServer {
        addr: server.addr,
        asked: Arc::clone(&asked),
        progressed: Arc::clone(&progressed),
    };
    let mut client = FetchClient::with_reconnector(parent, Box::new(reconnector))?;
    assert_eq!(client.capacity(), IMAGE_LEN as u64);
    assert!(STEP <= client.block_size() as usize);

    let image = image();
    let mut reads = 0;
    // Backwards, deliberately. Every read that reaches a new block of the
    // source reaches it from the block above, which is a jump rather than a
    // continuation, so the readahead window stays at one block and the
    // fetcher asks for a connection once per block. That is what this test
    // wants to count, and reading forwards would instead couple it to how
    // far the window is allowed to grow: a cap of sixteen turns these
    // twenty blocks into five fetches, and tuning the cap would silently
    // change what the test measures.
    for offset in (0..IMAGE_LEN).step_by(STEP).rev() {
        let len = STEP.min(IMAGE_LEN - offset);
        let mut buf = vec![0u8; len];
        client
            .read_at(offset as u64, &mut buf)
            .unwrap_or_else(|err| panic!("the read at {offset} failed: {err}"));
        assert!(buf == image[offset..offset + len], "the read at {offset}");
        reads += 1;
    }
    assert!(reads > 50 * MAX_UNANSWERED_CONNECTIONS as usize, "{reads}");
    // Every fetch found the last connection finished and asked for another;
    // the opening request used the connection the source was opened with.
    // One connection per fetch and no more, because the reads that landed in
    // a block already held asked the server for nothing and so cost no
    // connection either. Read backwards, a fetch is exactly one block, so
    // the count is the image's block count and does not move when the
    // readahead cap does.
    let blocks = IMAGE_LEN.div_ceil(client.block_size() as usize);
    assert_eq!(blocks, 20);
    assert_eq!(asked.load(Ordering::SeqCst), blocks);
    assert_eq!(server.connections(), blocks + 1);
    // And the client saw progress on every reply it got, which is what the
    // privileged side's bound is measured against: the init, and every read,
    // whether the fetcher answered it from the server or from a block it was
    // already holding.
    assert_eq!(progressed.load(Ordering::SeqCst), reads + 1);
    // Several times as many connections asked for as the bound allows in one
    // read, so a bound that was a budget for the source rather than for one
    // read would have ended this one long before the end of the image.
    assert!(blocks > 4 * MAX_UNANSWERED_CONNECTIONS as usize, "{blocks}");

    drop(client);
    let status = fetcher.wait()?;
    assert_eq!(status.code(), Some(0), "{status}");
    Ok(())
}

/// The other side of the same bound, through the real fetcher: a server that
/// hangs up on every request after the opening one. The reconnector here
/// refuses nothing, so what ends the read is the fetcher's own count -- as
/// many attempts as the protocol allows a source that is answering nothing,
/// and then a network failure, with no further connection asked for.
#[test]
fn a_server_that_answers_nothing_ends_the_read_at_the_fetchers_own_bound() -> io::Result<()> {
    let server = Server::start(
        |arrival| {
            if arrival.before == 0 {
                Act::Serve
            } else {
                Act::HangUp
            }
        },
        || None,
    )?;
    let (parent, theirs) = SeqPacketSocket::pair()?;
    let _fetcher = spawn_remote_fetcher(theirs, None)?;
    send_open(&parent, &server)?;
    let asked = Arc::new(AtomicUsize::new(0));
    let progressed = Arc::new(AtomicUsize::new(0));
    let reconnector = ConnectsToServer {
        addr: server.addr,
        asked: Arc::clone(&asked),
        progressed: Arc::clone(&progressed),
    };
    let mut client = FetchClient::with_reconnector(parent, Box::new(reconnector))?;

    let mut buf = vec![0u8; 512];
    let err = client.read_at(0, &mut buf).expect_err("nothing answers");
    assert_eq!(err.kind(), io::ErrorKind::ConnectionAborted, "{err}");
    // One attempt over the connection it had, then one new connection for
    // each retry: fewer than the bound, so the privileged side's own count
    // would not have been what stopped it.
    assert_eq!(
        asked.load(Ordering::SeqCst),
        MAX_UNANSWERED_CONNECTIONS as usize - 1
    );
    assert_eq!(progressed.load(Ordering::SeqCst), 1, "only the init");
    Ok(())
}

/// What mode a process's syscall filter is in, as the kernel reports it, or
/// `None` if the process or the field cannot be read. Filter mode is 2.
fn seccomp_mode(pid: u32) -> Option<u32> {
    let status = std::fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
    let value = status
        .lines()
        .find_map(|line| line.strip_prefix("Seccomp:"))?;
    value.trim().parse().ok()
}

/// What `/proc/<pid>/status` reports for a process whose filter is installed.
const SECCOMP_FILTER_MODE: u32 = 2;

/// Whether the running kernel can end a process for breaking a syscall
/// policy, asked the way the fetcher asks.
fn kernel_can_kill_on_a_violation() -> bool {
    let action = libc::SECCOMP_RET_KILL_PROCESS;
    // SAFETY: the action-availability operation reads the one u32 its third
    // argument points at -- a local that outlives the call -- installs
    // nothing, and changes nothing about this process.
    let answer = unsafe {
        libc::syscall(
            libc::SYS_seccomp,
            libc::SECCOMP_GET_ACTION_AVAIL,
            0_usize,
            std::ptr::addr_of!(action),
        )
    };
    answer == 0
}

/// The syscall policy for a source reached over a connection, applied to the
/// real binary and then asked to do the work.
///
/// The unit tests beside the policy run its filter over every syscall number
/// and fork a probe that makes each listed call by hand. What they cannot
/// show is that the list is the list *this binary* needs. That takes the
/// binary, a server, and reads that come all the way back through the
/// protocol client the privileged side uses. The filter is observed from
/// outside first, because the kernel reports it in `/proc/<pid>/status`
/// before anybody has spoken to the fetcher; then the whole image is read
/// through a server that closes the connection after every reply, so that
/// taking a replacement connection over the control socket happens under the
/// policy too, and not only the reading. A call missing from the list ends
/// this test with a fetcher killed by a signal rather than with a wrong
/// answer, which is the failure the list exists to prevent.
///
/// It does not cover the handshake's calls: the server here speaks cleartext,
/// because nothing in this crate can be a TLS server. Those were measured
/// against a TLS server outside the suite.
#[test]
fn a_remote_fetcher_reads_under_the_syscall_policy() -> io::Result<()> {
    const STEP: usize = 20_000;
    if !kernel_can_kill_on_a_violation() {
        assert!(
            std::env::var_os("INSTAR_REQUIRE_SECCOMP").is_none(),
            "INSTAR_REQUIRE_SECCOMP is set and this kernel cannot kill a process for \
             breaking a syscall policy, so the policy cannot be exercised here at all"
        );
        eprintln!("skipped: this kernel cannot kill a process for a syscall violation");
        return Ok(());
    }
    // Both layers where the kernel has both, which is how instar runs it.
    let layers = if kernel_has_landlock() {
        "landlock,seccomp"
    } else {
        "seccomp"
    };
    let server = Server::start(|_| Act::ServeAndClose, || None)?;
    let (parent, theirs) = SeqPacketSocket::pair()?;
    let mut fetcher = spawn_remote_fetcher(theirs, Some(layers))?;

    // The filter, while the fetcher has been told nothing: no source, and no
    // connection to ask one of.
    let started = Instant::now();
    while seccomp_mode(fetcher.pid()) != Some(SECCOMP_FILTER_MODE) {
        assert!(
            started.elapsed() < PATIENCE,
            "the fetcher did not install its syscall filter while nobody had spoken to it"
        );
        thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(server.connections(), 0);

    send_open(&parent, &server)?;
    let asked = Arc::new(AtomicUsize::new(0));
    let progressed = Arc::new(AtomicUsize::new(0));
    let reconnector = ConnectsToServer {
        addr: server.addr,
        asked: Arc::clone(&asked),
        progressed: Arc::clone(&progressed),
    };
    let mut client = FetchClient::with_reconnector(parent, Box::new(reconnector))?;
    assert_eq!(client.capacity(), IMAGE_LEN as u64);

    let image = image();
    let mut whole = vec![0u8; IMAGE_LEN];
    for offset in (0..IMAGE_LEN).step_by(STEP) {
        let len = STEP.min(IMAGE_LEN - offset);
        client
            .read_at(offset as u64, &mut whole[offset..offset + len])
            .unwrap_or_else(|err| panic!("the read at {offset} failed under {layers}: {err}"));
    }
    assert!(
        whole == image,
        "the image read back under {layers} differs from the image served"
    );
    assert!(
        asked.load(Ordering::SeqCst) > 0,
        "no replacement connection was ever handed over, so the one call that installs a \
         descriptor was never made under the policy"
    );
    assert_eq!(seccomp_mode(fetcher.pid()), Some(SECCOMP_FILTER_MODE));

    drop(client);
    let status = fetcher.wait()?;
    assert_eq!(
        status.code(),
        Some(0),
        "the fetcher did not exit of its own accord under {layers}: {status}"
    );
    Ok(())
}

/// A source that serves no ranges is poured into a file the test passed, by
/// the real binary, under the syscall policy instar applies to it.
///
/// This is the claim the whole design rests on and the only place it can be
/// proved: that a confined fetcher can fill a file it was handed without the
/// policy moving by one call. The descriptor crosses the control socket, the
/// bytes go through `write`, and the filter is still installed afterwards --
/// so a `write` the list did not allow would end this test with a fetcher
/// killed by a signal rather than with a wrong answer.
///
/// What it also records is the cost: one connection and one request for the
/// whole object, because the body poured out is the body of the reply that
/// opened the source.
#[test]
fn a_range_less_source_is_poured_into_a_passed_file_under_the_syscall_policy() -> io::Result<()> {
    if !kernel_can_kill_on_a_violation() {
        assert!(
            std::env::var_os("INSTAR_REQUIRE_SECCOMP").is_none(),
            "INSTAR_REQUIRE_SECCOMP is set and this kernel cannot kill a process for \
             breaking a syscall policy, so the policy cannot be exercised here at all"
        );
        eprintln!("skipped: this kernel cannot kill a process for a syscall violation");
        return Ok(());
    }
    let layers = if kernel_has_landlock() {
        "landlock,seccomp"
    } else {
        "seccomp"
    };
    let server = Server::start(|_| Act::ServeWhole, || None)?;
    let (parent, theirs) = SeqPacketSocket::pair()?;
    let mut fetcher = spawn_remote_fetcher(theirs, Some(layers))?;

    let started = Instant::now();
    while seccomp_mode(fetcher.pid()) != Some(SECCOMP_FILTER_MODE) {
        assert!(
            started.elapsed() < PATIENCE,
            "the fetcher did not install its syscall filter while nobody had spoken to it"
        );
        thread::sleep(Duration::from_millis(5));
    }

    // The open request says the source is to be poured out, which is what
    // stops the fetcher asking for a range it cannot be served.
    let request =
        OpenRequest::new_to_drain(Scheme::Http, &server.addr.to_string(), "/image.raw", &[])
            .expect("a well-formed open request");
    let stream = server.connect()?;
    parent.send_with_fds(&request.encode(), &[stream.as_fd()])?;
    parent.send(&InitRequest::new(parent.max_datagram()?).encode())?;

    let mut back = [0u8; 64];
    let len = parent.recv(&mut back)?;
    let init = InitReply::decode(&back[..len]).expect("an init reply");
    assert_eq!(init.status, Status::Ok);
    assert_eq!(
        init.capacity, IMAGE_LEN as u64,
        "the source is sized from what it said its body is"
    );

    // The file is this side's: made here, named here, and the fetcher is told
    // nothing about it but the descriptor.
    let mut spool = tempfile::tempfile()?;
    parent.send_with_fds(&DrainRequest::new(1).encode(), &[spool.as_fd()])?;
    let len = parent.recv(&mut back)?;
    let reply = DrainReply::decode(&back[..len]).expect("a drain reply");
    assert_eq!(reply.id, 1);
    assert_eq!(reply.status, Status::Ok, "{:?}", reply.status);
    assert_eq!(reply.written, IMAGE_LEN as u64);

    let mut written = Vec::new();
    spool.rewind()?;
    spool.read_to_end(&mut written)?;
    assert_eq!(written.len(), IMAGE_LEN);
    assert!(
        written == image(),
        "what reached the file differs from what the server served"
    );
    // One request, over the one connection this test made and passed across.
    assert_eq!(server.connections(), 1);
    assert_eq!(server.observed().len(), 1);
    assert_eq!(seccomp_mode(fetcher.pid()), Some(SECCOMP_FILTER_MODE));

    drop(parent);
    let status = fetcher.wait()?;
    assert_eq!(
        status.code(),
        Some(0),
        "the fetcher did not exit of its own accord under {layers}: {status}"
    );
    Ok(())
}
