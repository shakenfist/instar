//! `instar-fetch`: serves the bytes of one source over the fetch protocol,
//! and does nothing else at all.
//!
//! This is the untrusted half of instar's host-side partition. The process
//! that holds `/dev/kvm` and the user's credentials spawns this one, hands it
//! descriptors that are already open, and from then on talks to it only in
//! the fetch protocol's messages over a `SOCK_SEQPACKET` socket. Everything
//! this process can be made to do by a malformed message, or by a hostile
//! server, is bounded by what those descriptors allow.
//!
//! The source is one of two things: an open file, whose descriptor is named
//! on the command line, or something reached over a connection, whose
//! connected socket arrives over the protocol. See [`source`] for what the
//! two have in common and [`remote`] for the second.
//!
//! Serving bytes is nearly all of it, and the exception is the source that
//! cannot be served a window at a time: a server with no ranges is read once,
//! whole, into a file the privileged side made and passed as a descriptor,
//! and what reads the bytes afterwards is that file. So this process writes
//! as well as reads -- forward, into one descriptor, and nowhere else. It
//! still opens nothing, names nothing and seeks nothing, because it still has
//! no call that could.
//!
//! # Why it takes descriptors and neither a path nor an address
//!
//! Resolving a path is an exercise of the invoking user's authority, and
//! that authority belongs on the privileged side. So the privileged side
//! opens the image and passes the open descriptor; this process never calls
//! `open` on anything, which is what lets it be confined to no filesystem
//! access whatsoever rather than having to be permitted to reach the image.
//! There is deliberately no path argument and no fallback that would accept
//! one, because such a fallback is exactly the hole the confinement would
//! then have to leave open.
//!
//! The same holds for a network source, for the same reason. Choosing which
//! address to connect to is the decision a hostile server most wants to
//! influence, so the privileged side resolves, decides and connects, and
//! this process is handed the socket that came out of it. There is no URL
//! argument: what to ask for arrives over the protocol, after this process
//! has confined itself, and never appears on a command line that any other
//! process of the same user could read.
//!
//! # The order things happen in
//!
//! Adopt the descriptors named on the command line, do what little needs
//! doing that a confined process cannot, confine, and only then read the
//! first datagram from the peer. For a network source the first byte to or
//! from the server comes later still, because the socket to the server
//! arrives in that first datagram. The confinement returns a value that the
//! reading code requires, so the order is checked by the compiler rather
//! than kept by care; see [`confine::Confined`].
//!
//! # What it never does
//!
//! It never panics on anything that arrives over the socket. A malformed
//! datagram is a reply with a status, or a line on this process's own
//! stderr, and never an abort: the privileged side is waiting for an answer,
//! and a crash turns a refusable request into a hang for it to time out.
//!
//! There is one shape it answers with silence, and it is a limit rather than
//! a choice: a datagram too short to contain a request id. A reply is
//! addressed by the id it carries back, so there is nothing to address, and
//! inventing one would put an id on the wire that the peer never used --
//! which a peer that had lost framing could match to a different request in
//! flight and read as a refusal of that one. A client's read deadline is
//! what covers this, and no correct client can produce the shape: the
//! request header is fixed-size, so a short datagram means the peer is
//! already not speaking the protocol.
//!
//! Nothing it says to the privileged side is text. Diagnostics go to stderr,
//! where the parent can route them into its own log; the socket carries only
//! numbers from a closed vocabulary, so nothing this process writes can
//! become unsanitised text in a user's terminal. The diagnostics are bounded
//! as well: each kind of failure is reported once, however often a peer
//! causes it, and none of them quotes anything a peer sent. See [`report`].
//!
//! # Exit status
//!
//! `0` when the peer closes the socket, which is how a normal run ends, and
//! for `--help`, which serves no bytes and touches no descriptor; `2` for a
//! usage error, before any descriptor is touched; `1` for everything else,
//! each case preceded by a line on stderr saying what failed.

use std::ffi::OsString;
use std::io;
use std::os::fd::{AsFd, FromRawFd, OwnedFd, RawFd};
use std::process::ExitCode;

use fetch_protocol::{
    expect_fd_count, negotiate_block_size, peek_opcode, Datagram, DrainReply, DrainRequest,
    InitReply, InitRequest, ProtocolError, ReadReply, ReadRequest, SeqPacketSocket, Status,
    DRAIN_REQUEST_FD_COUNT, OPCODE_DRAIN, READ_REQUEST_FD_COUNT,
};

mod cache;
mod confine;
mod remote;
mod report;
mod source;

use cache::CachingSource;
use confine::{Backend, Confined, Confinement, CONFINE_FLAG};
use report::{say, Class, Reporter};
use source::{Failure, FileSource, Source};

/// The flag that says the source is not a file.
///
/// A flag rather than the absence of the file descriptor, so that a caller
/// who drops an argument by mistake gets a usage error instead of a fetcher
/// waiting to be told about a source nobody is going to describe.
const REMOTE_FLAG: &str = "--remote";

/// What to print when the arguments do not make sense.
const USAGE: &str = "\
usage: instar-fetch [--confine=<layers>] <socket-fd> <file-fd>
       instar-fetch [--confine=<layers>] --remote <socket-fd>

  socket-fd  an inherited AF_UNIX/SOCK_SEQPACKET socket connected to instar
  file-fd    an inherited, open, readable regular file to serve
  --remote   serve a source reached over a connection instead of a file.
             What to ask for, and the already-connected socket to ask over,
             arrive on socket-fd once this process has confined itself;
             nothing about the source is named on the command line
  --confine  what this process applies to itself once it is running and
             before it reads anything from the socket: a comma-separated
             list of \"landlock\", \"seccomp\", or \"none\" for a kernel
             that can provide neither

Every descriptor argument is a number that the parent process has already
opened. instar-fetch takes no paths and no addresses, opens nothing and
connects to nothing.

instar probes the running kernel and names the layers it can provide, which
is why the list is given rather than chosen here. A layer named on the list
and not applied ends the run; a layer left off it is not applied, so a
missing list means no confinement rather than a quiet default.";

/// Buffer for one incoming datagram.
///
/// Every message the privileged side sends is at most a 32-byte header, so
/// this is far larger than anything legitimate. The slack is deliberate: a
/// datagram that is merely malformed still lands in the buffer, which means
/// its request id can be recovered and the request refused by id, whereas a
/// buffer sized exactly to the header would turn the same mistake into an
/// unanswerable receive error. A datagram larger than this is refused by the
/// id in the prefix the kernel kept, which `MSG_TRUNC` makes detectable
/// rather than silent.
const REQUEST_BUFFER: usize = 1024;

/// The smallest buffer a drain copies with. The body goes from the network to
/// a passed file and never crosses the control socket, so the negotiated
/// datagram block that sizes the windowed path has no bearing here.
const DRAIN_BUFFER: usize = 1 << 20;

/// Where the bytes to serve come from, as far as the command line says.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Backing {
    /// The file open on this descriptor.
    File(RawFd),
    /// Something reached over a connection, described over the socket.
    Remote,
}

/// The descriptors this process was given, and what it was told to do to
/// itself before it uses them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Args {
    /// The SEQPACKET socket connected to the privileged side.
    socket_fd: RawFd,
    /// What is served.
    backing: Backing,
    /// The confinement the privileged side asked for.
    confinement: Confinement,
}

/// What the command line asked for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Invocation {
    /// Serve the file on the socket.
    Serve(Args),
    /// Print the usage and stop.
    Help,
}

fn main() -> ExitCode {
    match parse_args(std::env::args_os()) {
        Ok(Invocation::Help) => {
            println!("{USAGE}");
            ExitCode::SUCCESS
        }
        Ok(Invocation::Serve(args)) => match serve(args) {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => {
                eprintln!("instar-fetch: {err}");
                ExitCode::FAILURE
            }
        },
        Err(err) => {
            eprintln!("instar-fetch: {err}");
            eprintln!("{USAGE}");
            ExitCode::from(2)
        }
    }
}

/// Parse the command line: the socket's descriptor number and then either
/// the file's or the flag that says there is no file, optionally with the
/// confinement the privileged side asks for; or a request for the usage.
fn parse_args<I: IntoIterator<Item = OsString>>(args: I) -> Result<Invocation, String> {
    let mut positional = Vec::new();
    // Kept as the text it arrived as, because the policy it names cannot be
    // built until the rest of the command line has said what is being
    // served: which syscalls a fetcher keeps is a fact about its source.
    let mut layers: Option<String> = None;
    let mut remote = false;
    for arg in args.into_iter().skip(1) {
        let text = arg
            .to_str()
            .ok_or_else(|| {
                "arguments must be descriptor numbers, and this one is not text".to_string()
            })?
            .to_string();
        if text == "-h" || text == "--help" {
            return Ok(Invocation::Help);
        }
        // `--confine=<list>` is the privileged side naming the confinement
        // layers it expects this process to apply to itself. Two of them
        // would be two answers to one question, and guessing which was meant
        // is the kind of guess that ends with a process confined by less
        // than its caller believes.
        if let Some(list) = text.strip_prefix(CONFINE_FLAG) {
            if layers.is_some() {
                return Err(format!("{CONFINE_FLAG} was given more than once"));
            }
            layers = Some(list.to_string());
            continue;
        }
        if text == REMOTE_FLAG {
            if remote {
                return Err(format!("{REMOTE_FLAG} was given more than once"));
            }
            remote = true;
            continue;
        }
        positional.push(text);
    }
    let (socket_fd, backing) = match (remote, positional.as_slice()) {
        (false, [socket, file]) => {
            let socket_fd = parse_fd("socket", socket)?;
            let file_fd = parse_fd("file", file)?;
            if socket_fd == file_fd {
                return Err(format!(
                    "the socket and the file are both descriptor {socket_fd}, which cannot be \
                     both"
                ));
            }
            (socket_fd, Backing::File(file_fd))
        }
        (true, [socket]) => (parse_fd("socket", socket)?, Backing::Remote),
        (false, _) => {
            return Err(format!(
                "expected two descriptor numbers, got {}",
                positional.len()
            ))
        }
        // A file descriptor beside the flag is two answers to what is being
        // served, and neither is taken.
        (true, _) => {
            return Err(format!(
                "{REMOTE_FLAG} takes the socket's descriptor number and nothing else, got {} \
                 numbers",
                positional.len()
            ))
        }
    };
    // The same question the descriptors above answered, without the
    // descriptors: the confinement needs to know which source is being served
    // to choose its syscall list, and has no business knowing the number the
    // source arrived on.
    let backend = match backing {
        Backing::File(_) => Backend::File,
        Backing::Remote => Backend::Remote,
    };
    Ok(Invocation::Serve(Args {
        socket_fd,
        backing,
        // No flag asks for nothing. instar always sends one, and sends an
        // explicit "none" where the kernel has nothing to offer, so this is
        // the shape of a fetcher someone ran by hand.
        confinement: match layers {
            Some(list) => Confinement::parse(&list, backend)?,
            None => Confinement::nothing(backend),
        },
    }))
}

/// Parse one descriptor number, refusing the three standard descriptors.
///
/// Descriptors 0, 1 and 2 are this process's own plumbing -- and stderr in
/// particular is where every diagnostic goes -- so a parent that passes one
/// of them has made a mistake worth naming rather than discovering as
/// garbled output.
fn parse_fd(label: &str, text: &str) -> Result<RawFd, String> {
    let fd: RawFd = text
        .parse()
        .map_err(|_| format!("the {label} argument must be a descriptor number, not {text:?}"))?;
    if fd < 3 {
        return Err(format!(
            "the {label} argument is descriptor {fd}, which is one of this process's own \
             standard descriptors"
        ));
    }
    Ok(fd)
}

/// Take ownership of a descriptor number the parent passed.
///
/// The check is not ceremony. Building an `OwnedFd` from a number that is not
/// open would leave this process believing it owns a descriptor it does not,
/// and closing it later would close whatever had since been opened onto that
/// number. Failing here instead means a mistyped descriptor is a sentence on
/// stderr before anything has been read.
fn adopt_fd(raw: RawFd) -> io::Result<OwnedFd> {
    // SAFETY: F_GETFD only reads the descriptor's flags; it does not alter,
    // consume or close anything, and the result is checked before the number
    // is treated as a descriptor.
    let flags = unsafe { libc::fcntl(raw, libc::F_GETFD) };
    if flags < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the fcntl above proves the descriptor is open. The parent
    // passed it on the command line for this process to own, and this is the
    // only place that adopts it, so no other owner exists.
    Ok(unsafe { OwnedFd::from_raw_fd(raw) })
}

/// A source whose descriptor has been adopted but which has not been opened
/// to the peer yet.
///
/// The split is the confinement's. What is here is everything a source needs
/// done *before* this process confines itself, which for a file is reading
/// its size and for a remote source is nothing at all: its socket has not
/// arrived, and nothing about it is known.
enum Unopened {
    /// A file, already sized.
    File(FileSource),
    /// A remote source, which is opened by the peer's first datagram.
    Remote,
}

impl Unopened {
    /// Do what has to be done outside the confinement.
    fn prepare(backing: Backing) -> io::Result<Self> {
        match backing {
            Backing::File(number) => {
                let fd = adopt_fd(number).map_err(|err| {
                    io::Error::new(
                        err.kind(),
                        format!("descriptor {number} is not open: {err}"),
                    )
                })?;
                // The capacity is the file's own size, read from the
                // descriptor rather than from a path, and read here because
                // the call that reads it is not one the confined process
                // keeps.
                Ok(Self::File(FileSource::adopt(fd, number)?))
            }
            Backing::Remote => Ok(Self::Remote),
        }
    }
}

/// Open the source to the peer and then serve reads until the peer goes away.
fn serve(args: Args) -> io::Result<()> {
    let socket_fd = adopt_fd(args.socket_fd).map_err(|err| {
        io::Error::new(
            err.kind(),
            format!("descriptor {} is not open: {err}", args.socket_fd),
        )
    })?;
    let socket = SeqPacketSocket::from_fd(socket_fd).map_err(|err| {
        io::Error::new(
            err.kind(),
            format!(
                "descriptor {} cannot serve as the fetch socket: {err}",
                args.socket_fd
            ),
        )
    })?;
    // Asked before the source is prepared, because it is a fact about the
    // command line rather than about the source: it decides which receive the
    // serving loop may use, and that has to match the syscall policy the same
    // answer chose.
    let remote = matches!(args.backing, Backing::Remote);
    let unopened = Unopened::prepare(args.backing)?;

    // Ask for the largest buffer a block could need, in both directions, and
    // then read back what was granted: the ceiling is derived from the grant
    // and never from a sysctl or a constant. A kernel that refuses the
    // request is not fatal -- the negotiation simply settles lower.
    if let Err(err) = socket.request_largest_buffers() {
        say(&format_args!("could not enlarge the socket buffers: {err}"));
    }
    let max_datagram = socket.max_datagram()?;

    // Confined here, and here is the only place it can be. Everything the
    // setup needed is behind it -- the descriptors named on the command line
    // are adopted, a file's size is read, the socket's buffers are settled --
    // and nothing chosen by a peer has been read: not a datagram from the
    // privileged side, and not a byte from a server, whose socket this
    // process does not have yet. A policy applied any later would be applied
    // after the surface it covers was already exposed. A layer that was asked
    // for and cannot be applied ends the run, which is what keeps the
    // privileged side's report of what it asked for true of what happened.
    //
    // What comes back is required by everything below that reads from a
    // peer, so moving this line down past any of it is a compile error.
    let confined = args.confinement.apply()?;

    let reporter = Reporter::new();
    let mut datagram = [0u8; REQUEST_BUFFER];
    let (mut source, block_size): (Box<dyn Source + '_>, u32) = match unopened {
        // No cache in front of a file: the kernel's page cache already
        // holds the blocks a second read would want, and a copy of them in
        // this process would be the same bytes twice.
        Unopened::File(file) => {
            let capacity = file.capacity();
            match initialise(&confined, &socket, &mut datagram, max_datagram, capacity)? {
                Some(block_size) => (Box::new(file), block_size),
                None => return Ok(()),
            }
        }
        // A remote source is sized by asking the server, so its size is only
        // known after a round trip that must happen inside the confinement.
        // The init reply therefore waits for it.
        Unopened::Remote => {
            let limits = remote::Limits::PRODUCTION;
            match remote::open(&confined, &socket, max_datagram, &reporter, limits)? {
                // The cache is installed here and only here, with the block
                // size the init exchange just settled on as its unit, so a
                // cached block is exactly a block a read can ask for. A
                // round trip to a server is worth remembering the answer
                // to; a read of a local file is not.
                Some((source, block_size)) => {
                    let cache =
                        CachingSource::new(source, block_size, limits.room_for_another_attempt());
                    (Box::new(cache), block_size)
                }
                None => return Ok(()),
            }
        }
    };
    say(&format_args!(
        "serving {} bytes pinned by {} in blocks of at most {block_size} bytes on a \
         {max_datagram}-byte datagram ceiling",
        source.capacity(),
        source.identity()
    ));

    loop {
        // A remote source takes every datagram with the receive that collects
        // descriptors, not only the one message that is defined to carry one.
        // A receive with no control buffer does not ignore a descriptor the
        // peer attached: the kernel closes and discards it as the datagram is
        // delivered, so by the time this loop could refuse one there would be
        // nothing left to refuse. Which count each message may arrive with is
        // checked below, against the message; an oversized datagram's are
        // closed unexamined, because it is refused by id for its length.
        //
        // A file source takes them with the plain receive, and that is the
        // confinement's decision rather than an oversight. Its syscall policy
        // has no `recvmsg` at all, because no message it can be sent carries
        // anything but a header; a descriptor sent to it is therefore closed
        // by the kernel on delivery and could not be used if it survived,
        // which is a narrower outcome than any check here could produce.
        let (received, descriptors) = if remote {
            socket.recv_allowing_overlong_with_fds(&mut datagram)?
        } else {
            (socket.recv_allowing_overlong(&mut datagram)?, Vec::new())
        };
        let len = match received {
            Datagram::Whole(0) => {
                say(&"the peer closed the socket, exiting");
                return Ok(());
            }
            Datagram::Whole(len) => len,
            // The remainder of an oversized datagram is already gone: the
            // kernel discarded it on delivery, so there is nothing to
            // resynchronise. What it kept is the head of the datagram,
            // which is where the request id lives, so this is refused by id
            // like any other malformed request rather than dropped in
            // silence. Keep serving: the next message may be sound.
            Datagram::Overlong { len, kept } => {
                reporter.once(Class::OverlongDatagram, &format_args!(" ({len} bytes)"));
                refuse_overlong(&socket, &reporter, &datagram[..kept])?;
                continue;
            }
        };
        answer(
            &socket,
            source.as_mut(),
            block_size,
            &reporter,
            &datagram[..len],
            descriptors,
        )?;
    }
}

/// Perform the init exchange for a source whose size is already known,
/// returning the settled block size, or `None` if the peer closed the socket
/// before sending anything.
///
/// `_confined` is the proof that this process has confined itself, required
/// because this is where the first datagram from the peer is read.
fn initialise(
    _confined: &Confined,
    socket: &SeqPacketSocket,
    datagram: &mut [u8],
    max_datagram: u32,
    capacity: u64,
) -> io::Result<Option<u32>> {
    let len = socket.recv(datagram)?;
    if len == 0 {
        say(&"the peer closed the socket before the init exchange");
        return Ok(None);
    }

    let request = match InitRequest::decode(&datagram[..len]) {
        Ok(request) => request,
        Err(err) => return Err(refuse_init(socket, err)),
    };
    let block_size = match negotiate_block_size(max_datagram, request.max_datagram) {
        Ok(block_size) => block_size,
        Err(err) => return Err(refuse_init(socket, err)),
    };
    socket.send(&InitReply::new(Status::Ok, block_size, capacity).encode())?;
    Ok(Some(block_size))
}

/// Tell the peer its init was refused, and turn the refusal into the error
/// this process exits on.
///
/// A reply is sent even when the magic was wrong and the peer may not speak
/// this protocol at all: a well-formed refusal is 32 bytes and lets a peer
/// that does speak it report the reason, whereas silence leaves it waiting
/// for a timeout. The reply carries this build's own version, so a version
/// mismatch is detectable from either end of it.
fn refuse_init(socket: &SeqPacketSocket, err: ProtocolError) -> io::Error {
    let status = match err {
        ProtocolError::VersionMismatch { .. } => Status::Unsupported,
        _ => Status::BadRequest,
    };
    if let Err(send_err) = socket.send(&InitReply::new(status, 0, 0).encode()) {
        say(&format_args!(
            "could not report the refusal to the peer: {send_err}"
        ));
    }
    io::Error::new(
        io::ErrorKind::InvalidData,
        format!("refusing the init request: {err}"),
    )
}

/// Refuse a datagram that was longer than the request buffer, by its id.
///
/// `head` is the prefix the kernel kept. A request header is fixed-size and
/// far shorter than that buffer, so the id is present whenever the peer sent
/// anything header-shaped at all; the one shape left unanswered is the same
/// one [`answer`] leaves unanswered, for the same reason.
fn refuse_overlong(socket: &SeqPacketSocket, reporter: &Reporter, head: &[u8]) -> io::Result<()> {
    match ReadRequest::peek_id(head) {
        Some(id) => reply(socket, id, Status::BadRequest, &[]),
        None => {
            reporter.once(Class::UnaddressableDatagram, &"");
            Ok(())
        }
    }
}

/// Answer one datagram from the peer.
///
/// Returning `Err` means the socket itself failed and the process is done; a
/// request this process will not satisfy is a reply with a status, not an
/// error, because the peer is owed an answer either way.
///
/// The opcode is read before anything is decoded, because the messages are
/// not the same length and do not carry the same fields: a request decoded as
/// the wrong message is refused for the wrong reason, and a peer told its
/// drain request carried an unknown opcode would be told this build does not
/// speak a message it speaks.
fn answer(
    socket: &SeqPacketSocket,
    source: &mut dyn Source,
    block_size: u32,
    reporter: &Reporter,
    datagram: &[u8],
    descriptors: Vec<OwnedFd>,
) -> io::Result<()> {
    if peek_opcode(datagram) == Some(OPCODE_DRAIN) {
        return drain(socket, source, block_size, reporter, datagram, descriptors);
    }
    read(socket, source, block_size, reporter, datagram, descriptors)
}

/// Answer a read request: the whole of the serving loop's ordinary work.
fn read(
    socket: &SeqPacketSocket,
    source: &mut dyn Source,
    block_size: u32,
    reporter: &Reporter,
    datagram: &[u8],
    descriptors: Vec<OwnedFd>,
) -> io::Result<()> {
    // A read request carries no descriptor, and that zero is checked rather
    // than ignored. A peer attaching one to a read has sent a descriptor this
    // process has no use for and will not be told about; refusing says so,
    // and the descriptor is closed as this returns.
    if let Err(err) = expect_fd_count("read request", READ_REQUEST_FD_COUNT, descriptors.len()) {
        reporter.once(Class::MalformedRequest, &format_args!(": {err}"));
        return match ReadRequest::peek_id(datagram) {
            Some(id) => reply(socket, id, Status::BadRequest, &[]),
            None => {
                reporter.once(Class::UnaddressableDatagram, &"");
                Ok(())
            }
        };
    }
    let request = match ReadRequest::decode(datagram, block_size) {
        Ok(request) => request,
        Err(err) => {
            // An opcode from a later version of the protocol is refused as
            // unsupported and the socket stays open: this process is not the
            // one that decides whether the peer can carry on without it.
            // Everything else malformed is the peer's own bug, and is
            // answered by the id if the datagram was long enough to carry
            // one.
            let (status, id) = match err {
                ProtocolError::UnknownOpcode { id, .. } => (Status::Unsupported, Some(id)),
                _ => (Status::BadRequest, ReadRequest::peek_id(datagram)),
            };
            // The error is numbers this side read out of the datagram, never
            // the datagram's own bytes as text.
            reporter.once(Class::MalformedRequest, &format_args!(": {err}"));
            match id {
                Some(id) => return reply(socket, id, status, &[]),
                None => {
                    // Silence, deliberately: see the module header. An
                    // invented id is worse than nothing, because the peer
                    // may match it to a request that is really outstanding.
                    reporter.once(Class::UnaddressableDatagram, &"");
                    return Ok(());
                }
            }
        }
    };

    match read_source(source, &request) {
        Ok((status, payload)) => {
            let class = match status {
                Status::OutOfRange => Some(Class::OutOfRange),
                Status::ShortRead => Some(Class::ShortRead),
                _ => None,
            };
            if let Some(class) = class {
                reporter.once(
                    class,
                    &format_args!(
                        ": request {} for {} bytes at offset {} was answered with {} bytes",
                        request.id,
                        request.length,
                        request.offset,
                        payload.len()
                    ),
                );
            }
            reply(socket, request.id, status, &payload)
        }
        // The status is all the peer is told. What else is known about the
        // failure is said here, once for its kind.
        Err(failure) => {
            reporter.once(failure.class, &failure.detail);
            reply(socket, request.id, failure.status, &[])
        }
    }
}

/// Read what a request asks for, and decide which status describes the
/// outcome.
///
/// The three outcomes that are not simply `Ok` are distinguished on purpose,
/// because the privileged side acts on them differently:
///
/// * A request that starts at or beyond the advertised capacity asks for
///   bytes that were never offered, which is the privileged side's own bug,
///   and gets [`Status::OutOfRange`].
/// * A request that starts inside the capacity but reaches past the end of
///   the source gets the bytes that do exist and [`Status::ShortRead`] --
///   never `Ok` with a short payload, which would let a truncated source
///   look like a successful read of zeroes.
/// * A request of zero bytes inside the capacity is satisfied by sending
///   nothing, since there is no shortfall to report.
///
/// `Err` means the source itself failed, and carries the status the source
/// chose for the failure, which the caller answers with.
fn read_source(
    source: &mut dyn Source,
    request: &ReadRequest,
) -> Result<(Status, Vec<u8>), Failure> {
    let capacity = source.capacity();
    let length = request.length as usize;
    if length == 0 {
        if request.offset > capacity {
            return Ok((Status::OutOfRange, Vec::new()));
        }
        return Ok((Status::Ok, Vec::new()));
    }
    if request.offset >= capacity {
        return Ok((Status::OutOfRange, Vec::new()));
    }

    // The request's length is already bounded by the negotiated block size,
    // which the decoder enforced, so this allocation is bounded too.
    let available = capacity - request.offset;
    let want = usize::try_from(available).unwrap_or(usize::MAX).min(length);
    let mut payload = vec![0u8; want];
    let mut filled = 0;
    while filled < want {
        let at = request.offset.saturating_add(filled as u64);
        match source.read_at(&mut payload[filled..], at)? {
            // The source ended earlier than its own size said it would,
            // which a file being truncated under us does.
            0 => break,
            read => filled += read,
        }
    }
    payload.truncate(filled);
    // The request is answered. A source that bounds a request's time or its
    // attempts is told here rather than inside its own read, because the loop
    // above is the only place that knows how many of its reads one request
    // took: a read crossing a cached block's boundary comes back short and
    // goes round again, and a budget cleared per read would start afresh on
    // the second lap.
    source.answered();
    let status = if filled < length {
        Status::ShortRead
    } else {
        Status::Ok
    };
    Ok((status, payload))
}

/// Pour the whole source into the file a drain request carried, and say how
/// much of it got there.
///
/// The descriptor is everything this process is told about the file. It does
/// not know its name, its size, its directory or whether any other file
/// exists, and it has no call that could find out: what it can do is write
/// forward from wherever the privileged side left it. How large that file may
/// grow is not arithmetic here either -- it is a limit set on this process
/// before it started, which the kernel enforces by failing the write and
/// ending the process. That is the limit working, so nothing here tries to
/// survive it or to report what was written before it as a success.
fn drain(
    socket: &SeqPacketSocket,
    source: &mut dyn Source,
    block_size: u32,
    reporter: &Reporter,
    datagram: &[u8],
    mut descriptors: Vec<OwnedFd>,
) -> io::Result<()> {
    let request = match DrainRequest::decode(datagram) {
        Ok(request) => request,
        Err(err) => {
            reporter.once(Class::MalformedRequest, &format_args!(": {err}"));
            return match DrainRequest::peek_id(datagram) {
                Some(id) => answer_drain(socket, id, Status::BadRequest, 0),
                None => {
                    // Silence, for the reason the read path's is: there is no
                    // id to address a refusal to, and an invented one is worse
                    // than none.
                    reporter.once(Class::UnaddressableDatagram, &"");
                    Ok(())
                }
            };
        }
    };
    // Exactly one, chosen by the message and not adopted from what arrived.
    // Without a file there is nowhere to pour, and with two there would be a
    // choice this process has no basis for making.
    if let Err(err) = expect_fd_count("drain request", DRAIN_REQUEST_FD_COUNT, descriptors.len()) {
        reporter.once(Class::MalformedRequest, &format_args!(": {err}"));
        return answer_drain(socket, request.id, Status::BadRequest, 0);
    }
    let Some(file) = descriptors.pop() else {
        reporter.once(
            Class::MalformedRequest,
            &": the drain request carried no file",
        );
        return answer_drain(socket, request.id, Status::BadRequest, 0);
    };

    let drained = source.drain_to(file.as_fd(), DRAIN_BUFFER.max(block_size as usize));
    let status = match drained.outcome {
        Ok(()) => Status::Ok,
        // The status is all the peer is told; what else is known about the
        // failure is said here, once for its kind. The count goes back either
        // way, because a drain that stopped part-way did write those bytes and
        // the privileged side measures the file against them.
        Err(failure) => {
            reporter.once(failure.class, &failure.detail);
            failure.status
        }
    };
    answer_drain(socket, request.id, status, drained.written)
}

/// Send one drain reply.
fn answer_drain(socket: &SeqPacketSocket, id: u64, status: Status, written: u64) -> io::Result<()> {
    socket.send(&DrainReply::new(id, status, written).encode())
}

/// Send one read reply.
fn reply(socket: &SeqPacketSocket, id: u64, status: Status, payload: &[u8]) -> io::Result<()> {
    let length = u32::try_from(payload.len())
        .map_err(|_| io::Error::other("a payload longer than the protocol can describe"))?;
    let datagram = ReadReply::new(id, status, length).encode_datagram(payload)?;
    socket.send(&datagram)
}

#[cfg(test)]
mod tests {
    use super::*;
    use fetch_protocol::DEFAULT_BLOCK_SIZE;
    use source::{Detail, Identity};

    /// A source of known bytes that advertises a capacity of its own, so the
    /// status decisions can be checked against a capacity that does and does
    /// not match the bytes behind it.
    struct Bytes {
        bytes: Vec<u8>,
        capacity: u64,
    }

    impl Bytes {
        fn advertising(bytes: Vec<u8>, capacity: u64) -> Self {
            Self { bytes, capacity }
        }
    }

    impl Source for Bytes {
        fn capacity(&self) -> u64 {
            self.capacity
        }

        fn identity(&self) -> Identity {
            Identity::Descriptor
        }

        fn read_at(&mut self, buf: &mut [u8], offset: u64) -> Result<usize, Failure> {
            let start = usize::try_from(offset)
                .unwrap_or(usize::MAX)
                .min(self.bytes.len());
            let end = (start + buf.len()).min(self.bytes.len());
            buf[..end - start].copy_from_slice(&self.bytes[start..end]);
            Ok(end - start)
        }
    }

    /// A source that answers a bounded number of bytes at a time, counting
    /// the calls it took and the requests it was told were answered.
    ///
    /// The two counts are the distinction the budget rests on: one protocol
    /// request can take several calls into a source, and a source that bounds
    /// how long it may spend needs to know which calls were the same request.
    /// A real one short-reads at a cached block's boundary; this one does it
    /// every `stride` bytes, which is the same shape without a server.
    struct Segmented {
        capacity: u64,
        stride: usize,
        /// Fail the call with this one-based number, if any.
        fail_on: Option<usize>,
        reads: usize,
        answered: usize,
    }

    impl Segmented {
        fn new(capacity: u64, stride: usize, fail_on: Option<usize>) -> Self {
            Self {
                capacity,
                stride,
                fail_on,
                reads: 0,
                answered: 0,
            }
        }
    }

    impl Source for Segmented {
        fn capacity(&self) -> u64 {
            self.capacity
        }

        fn identity(&self) -> Identity {
            Identity::Descriptor
        }

        fn read_at(&mut self, buf: &mut [u8], _offset: u64) -> Result<usize, Failure> {
            self.reads += 1;
            if self.fail_on == Some(self.reads) {
                return Err(Failure::with(
                    Status::IoError,
                    Class::FileRead,
                    Detail::Os(io::Error::from_raw_os_error(libc::EIO)),
                ));
            }
            let take = buf.len().min(self.stride);
            buf[..take].fill(0xA5);
            Ok(take)
        }

        fn answered(&mut self) {
            self.answered += 1;
        }
    }

    /// A source that fails with a status of its choosing, which no file
    /// reliably does on demand.
    struct Failing(Status);

    impl Source for Failing {
        fn capacity(&self) -> u64 {
            4096
        }

        fn identity(&self) -> Identity {
            Identity::Descriptor
        }

        fn read_at(&mut self, _buf: &mut [u8], _offset: u64) -> Result<usize, Failure> {
            Err(Failure::with(
                self.0,
                Class::FileRead,
                Detail::Os(io::Error::from_raw_os_error(libc::EIO)),
            ))
        }
    }

    fn argv(args: &[&str]) -> Vec<OsString> {
        std::iter::once(OsString::from("instar-fetch"))
            .chain(args.iter().map(OsString::from))
            .collect()
    }

    fn request(offset: u64, length: u32) -> ReadRequest {
        ReadRequest::new(7, offset, length)
    }

    #[test]
    fn two_descriptor_numbers_are_the_whole_command_line() {
        assert_eq!(
            parse_args(argv(&["3", "4"])).expect("parses"),
            Invocation::Serve(Args {
                socket_fd: 3,
                backing: Backing::File(4),
                confinement: Confinement::nothing(Backend::File),
            })
        );
    }

    /// A remote source is asked for by a flag and one descriptor number, and
    /// by nothing that names the source.
    #[test]
    fn a_remote_source_is_one_flag_and_the_socket() {
        assert_eq!(
            parse_args(argv(&["--confine=landlock", "--remote", "3"])).expect("parses"),
            Invocation::Serve(Args {
                socket_fd: 3,
                backing: Backing::Remote,
                confinement: Confinement::parse("landlock", Backend::Remote)
                    .expect("the layer parses"),
            })
        );
        // The flag may follow the number: it is a flag, not a position.
        assert_eq!(
            parse_args(argv(&["3", "--remote"])).expect("parses"),
            Invocation::Serve(Args {
                socket_fd: 3,
                backing: Backing::Remote,
                confinement: Confinement::nothing(Backend::Remote),
            })
        );
    }

    /// Dropping the file descriptor by mistake must not turn a file fetcher
    /// into one that waits to be told about a remote source, and a file
    /// descriptor beside the flag is two answers to one question.
    #[test]
    fn the_remote_flag_and_a_file_descriptor_exclude_each_other() {
        let err = parse_args(argv(&["3"])).expect_err("refused");
        assert!(err.contains("two descriptor numbers"), "{err}");
        let err = parse_args(argv(&["--remote", "3", "4"])).expect_err("refused");
        assert!(err.contains("nothing else"), "{err}");
        assert!(parse_args(argv(&["--remote"])).is_err());
        let err = parse_args(argv(&["--remote", "--remote", "3"])).expect_err("refused");
        assert!(err.contains("more than once"), "{err}");
        assert!(parse_args(argv(&["--remote", "2"])).is_err());
    }

    /// There is no argument that names a remote source. A URL on the command
    /// line would be readable by every process of the same user.
    #[test]
    fn a_url_is_not_an_argument() {
        let err =
            parse_args(argv(&["--remote", "3", "https://example.org/x"])).expect_err("refused");
        assert!(err.contains("nothing else"), "{err}");
        let err = parse_args(argv(&["--remote", "https://example.org/x"])).expect_err("refused");
        assert!(err.contains("descriptor number"), "{err}");
    }

    /// The flag instar really passes, parsed into the policy it names, and
    /// not counted as one of the descriptor numbers.
    #[test]
    fn the_confinement_list_is_read_and_is_not_a_descriptor_number() {
        assert_eq!(
            parse_args(argv(&["--confine=landlock,seccomp", "3", "4"])).expect("parses"),
            Invocation::Serve(Args {
                socket_fd: 3,
                backing: Backing::File(4),
                confinement: Confinement::parse("landlock,seccomp", Backend::File)
                    .expect("the layers parse"),
            })
        );
    }

    /// A list this build cannot obey is a usage error before any descriptor
    /// is touched, and it names the token, because what it means is that the
    /// two sides of the partition disagree about the vocabulary.
    #[test]
    fn an_unknown_confinement_layer_is_refused_by_name() {
        let err = parse_args(argv(&["--confine=nonsense", "3", "4"])).expect_err("refused");
        assert!(err.contains("nonsense"), "{err}");
    }

    #[test]
    fn the_confinement_flag_cannot_be_given_twice() {
        let err = parse_args(argv(&["--confine=landlock", "--confine=none", "3", "4"]))
            .expect_err("refused");
        assert!(err.contains("more than once"), "{err}");
    }

    #[test]
    fn help_is_answered_without_descriptors() {
        assert_eq!(
            parse_args(argv(&["--help"])).expect("parses"),
            Invocation::Help
        );
        assert_eq!(parse_args(argv(&["-h"])).expect("parses"), Invocation::Help);
    }

    #[test]
    fn a_missing_or_extra_argument_is_refused() {
        assert!(parse_args(argv(&["3"])).is_err());
        assert!(parse_args(argv(&[])).is_err());
        assert!(parse_args(argv(&["3", "4", "5"])).is_err());
    }

    /// A path argument is the mistake this CLI exists to make impossible, so
    /// it has to fail rather than be interpreted.
    #[test]
    fn a_path_is_not_a_descriptor_number() {
        let err = parse_args(argv(&["3", "/tmp/image.qcow2"])).expect_err("refused");
        assert!(err.contains("descriptor number"), "{err}");
    }

    #[test]
    fn the_standard_descriptors_are_refused() {
        assert!(parse_args(argv(&["0", "4"])).is_err());
        assert!(parse_args(argv(&["3", "2"])).is_err());
    }

    #[test]
    fn one_descriptor_cannot_be_both_the_socket_and_the_file() {
        let err = parse_args(argv(&["3", "3"])).expect_err("refused");
        assert!(err.contains("cannot be both"), "{err}");
    }

    #[test]
    fn a_whole_read_inside_the_capacity_is_ok() {
        let mut source = Bytes::advertising((0u8..=255).collect(), 256);
        let (status, payload) = read_source(&mut source, &request(16, 32)).expect("reads");
        assert_eq!(status, Status::Ok);
        assert_eq!(payload, (16u8..48).collect::<Vec<u8>>());
    }

    #[test]
    fn a_read_reaching_past_the_end_is_a_short_read_of_what_exists() {
        let mut source = Bytes::advertising((0u8..=255).collect(), 256);
        let (status, payload) = read_source(&mut source, &request(240, 64)).expect("reads");
        assert_eq!(status, Status::ShortRead);
        assert_eq!(payload, (240u8..=255).collect::<Vec<u8>>());
    }

    /// The source being shorter than the capacity advertised at init is what
    /// a file truncated under the fetcher looks like, and it must not read as
    /// a successful read of zeroes.
    #[test]
    fn a_source_shorter_than_the_capacity_is_a_short_read() {
        let mut source = Bytes::advertising(vec![0xA5; 10], 4096);
        let (status, payload) = read_source(&mut source, &request(0, 64)).expect("reads");
        assert_eq!(status, Status::ShortRead);
        assert_eq!(payload, vec![0xA5; 10]);
    }

    #[test]
    fn a_read_at_or_past_the_capacity_is_out_of_range() {
        let mut source = Bytes::advertising((0u8..=255).collect(), 256);
        let (status, payload) = read_source(&mut source, &request(256, 8)).expect("reads");
        assert_eq!(status, Status::OutOfRange);
        assert!(payload.is_empty());
        let (status, _) = read_source(&mut source, &request(4096, 8)).expect("reads");
        assert_eq!(status, Status::OutOfRange);
    }

    #[test]
    fn a_zero_length_read_inside_the_capacity_asks_for_nothing() {
        let mut source = Bytes::advertising((0u8..=255).collect(), 256);
        let (status, payload) = read_source(&mut source, &request(16, 0)).expect("reads");
        assert_eq!(status, Status::Ok);
        assert!(payload.is_empty());
    }

    /// One protocol request is closed once, however many calls into the
    /// source it took to answer -- which is what makes a source's deadline
    /// and attempt count bound the request rather than the call.
    #[test]
    fn a_request_answered_by_several_calls_is_closed_once() {
        let mut source = Segmented::new(4096, 16, None);
        let (status, payload) = read_source(&mut source, &request(0, 64)).expect("reads");
        assert_eq!(status, Status::Ok);
        assert_eq!(payload.len(), 64);
        assert_eq!(source.reads, 4, "the request took four calls");
        assert_eq!(source.answered, 1, "and was closed once");
    }

    /// A request that failed is not closed: it is the one whose budget has to
    /// still be standing, because the privileged side may ask for those bytes
    /// again.
    #[test]
    fn a_failed_request_is_not_closed() {
        let mut source = Segmented::new(4096, 16, Some(2));
        read_source(&mut source, &request(0, 64)).expect_err("fails");
        assert_eq!(source.reads, 2);
        assert_eq!(source.answered, 0, "a failed request was closed");
    }

    /// A source that fails chooses the status the peer is told, and the
    /// serving code passes it on rather than deciding again: a file says
    /// `IoError`, and a source further away has six other things to say.
    #[test]
    fn a_failing_source_names_the_status_it_is_answered_with() {
        for status in [Status::IoError, Status::SourceChanged, Status::Timeout] {
            let failure = read_source(&mut Failing(status), &request(0, 512)).expect_err("fails");
            assert_eq!(failure.status, status);
            assert!(
                matches!(&failure.detail, Detail::Os(err) if err.raw_os_error() == Some(libc::EIO))
            );
        }
    }

    /// A source and a connected pair, so that what `answer` sends can be read
    /// back as the message it is meant to be.
    fn answering(
        datagram: &[u8],
        descriptors: Vec<OwnedFd>,
    ) -> (SeqPacketSocket, Bytes, io::Result<()>) {
        let (ours, theirs) = SeqPacketSocket::pair().expect("a socket pair");
        let mut source = Bytes::advertising(vec![0xA5; 4096], 4096);
        let sent = answer(
            &ours,
            &mut source,
            DEFAULT_BLOCK_SIZE,
            &Reporter::new(),
            datagram,
            descriptors,
        );
        (theirs, source, sent)
    }

    /// A pair of descriptors, one to pass and one to keep so the passed one
    /// refers to something.
    fn passable() -> (std::os::unix::net::UnixStream, OwnedFd) {
        let (keep, give) = std::os::unix::net::UnixStream::pair().expect("a pair");
        (keep, OwnedFd::from(give))
    }

    /// A drain request is answered as a drain, not decoded as a read. Decoding
    /// it as a read would refuse it for carrying an unknown opcode, which
    /// would tell the peer this build does not speak a message it speaks.
    #[test]
    fn a_drain_request_is_answered_with_a_drain_reply() {
        let (_keep, file) = passable();
        let (peer, _source, sent) = answering(&DrainRequest::new(77).encode(), vec![file]);
        sent.expect("the reply is sent");

        let mut back = [0u8; 64];
        let len = peer.recv(&mut back).expect("a reply arrives");
        let reply = DrainReply::decode(&back[..len]).expect("it is a drain reply");
        assert_eq!(reply.id, 77);
        // This source cannot be poured out, which is the answer the request
        // gets -- and the point is that it is this answer rather than one
        // about an opcode.
        assert_eq!(reply.status, Status::BadRequest);
        assert_eq!(reply.written, 0);
    }

    /// Without a file there is nowhere to pour, and the count a message
    /// carries is the sender's: it is checked, never adopted.
    #[test]
    fn a_drain_request_without_its_file_is_refused_by_its_id() {
        let (peer, _source, sent) = answering(&DrainRequest::new(5).encode(), Vec::new());
        sent.expect("the reply is sent");
        let mut back = [0u8; 64];
        let len = peer.recv(&mut back).expect("a reply arrives");
        let reply = DrainReply::decode(&back[..len]).expect("it is a drain reply");
        assert_eq!(reply.id, 5);
        assert_eq!(reply.status, Status::BadRequest);
    }

    /// A read request carries no descriptor. One attached to it is a
    /// descriptor this process will never be told about and has no use for, so
    /// the request is refused rather than served as though nothing arrived.
    #[test]
    fn a_read_request_carrying_a_descriptor_is_refused() {
        let (_keep, file) = passable();
        let (peer, source, sent) = answering(&ReadRequest::new(9, 0, 512).encode(), vec![file]);
        sent.expect("the reply is sent");

        let mut back = [0u8; 1024];
        let len = peer.recv(&mut back).expect("a reply arrives");
        let (reply, payload) =
            ReadReply::decode(&back[..len], DEFAULT_BLOCK_SIZE).expect("it is a read reply");
        assert_eq!(reply.id, 9);
        assert_eq!(reply.status, Status::BadRequest);
        assert!(payload.is_empty(), "no bytes were served");
        assert_eq!(source.capacity(), 4096, "and the source was left alone");
    }

    /// The same request with nothing attached is served, which is what makes
    /// the refusal above about the descriptor and not about the request.
    #[test]
    fn the_same_read_request_with_no_descriptor_is_served() {
        let (peer, _source, sent) = answering(&ReadRequest::new(9, 0, 512).encode(), Vec::new());
        sent.expect("the reply is sent");
        let mut back = [0u8; 1024];
        let len = peer.recv(&mut back).expect("a reply arrives");
        let (reply, payload) =
            ReadReply::decode(&back[..len], DEFAULT_BLOCK_SIZE).expect("it is a read reply");
        assert_eq!(reply.status, Status::Ok);
        assert_eq!(payload.len(), 512);
    }
}
