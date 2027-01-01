//! Resolving a remote input's name once, pinning one address, and connecting
//! to that address for as long as the input is being read.
//!
//! This is the half of a remote input that stays in the privileged process.
//! The fetcher holds no `socket` and no `connect`; it is handed a descriptor
//! that is already connected, and when that connection fails it asks for
//! another. So every address decision instar makes is made here, once, and the
//! consequences of making it wrongly are not something a compromised fetcher
//! can reach around.
//!
//! # The pinned address is the security property
//!
//! A name is resolved exactly once, when the input is opened. One of its
//! addresses is pinned, and every connection the input is ever given -- the
//! first and each replacement -- goes to that address. DNS rebinding is
//! therefore not so much defended against here as structurally absent: there
//! is no second resolution to rebind.
//!
//! What makes that true is the shape of the types rather than the care of the
//! caller. [`pin_target`] takes the resolver and the parsed target and returns
//! a [`PinnedEndpoint`], which holds one [`SocketAddr`] and a budget and
//! nothing else -- no host name, no resolver, no reference to the target. The
//! replacement connection is not a second code path that could drift from the
//! first: it is the same [`PinnedEndpoint::connect`] call. Resolving again
//! would have to begin by adding a field to a struct that deliberately has
//! nowhere to put one.
//!
//! # Why the resolver and the dialer are injected
//!
//! Every address the deny list exists to refuse is one a test can neither
//! resolve nor connect to reliably: a test that resolved a real name would
//! fail whenever somebody's DNS was slow, and the only addresses a test can
//! actually connect to are loopback ones, which the deny list refuses. So
//! resolution is a trait and so is connecting, each production implementation
//! is three lines, and the policy and the pinning are tested without a packet
//! leaving the process.
//!
//! Note what the [`Dial`] trait cannot express: it takes a [`SocketAddr`].
//! There is no implementation of it, in a test or anywhere else, that could be
//! handed a name.
//!
//! # What is bounded is a lack of progress
//!
//! An input is not given a fixed number of connections for its life. A server
//! closes connections for ordinary reasons -- it has served as many requests
//! over one as it allows, or the connection sat idle between two of the
//! guest's reads -- and an image read a block at a time is tens of thousands
//! of requests, so a healthy source can need any number of connections and a
//! lifetime allowance would be a limit on the size of image that can be read.
//!
//! What is bounded is a source that takes connections and answers nothing:
//! the number made since the source last answered a request, and the time
//! spent making them. Both start again when the protocol client sees a
//! request answered, which is [`PinnedEndpoint::progressed`]. A connection
//! being established does not start them again, because a server that accepts
//! and hangs up establishes connections all day.

use std::fmt;
use std::io;
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::os::fd::AsFd;
use std::time::{Duration, Instant};

use fetch_protocol::{
    FetchClient, OpenRequest, ReconnectReply, ReconnectRequest, Reconnector, SeqPacketSocket,
    Status, CONNECT_TIMEOUT, MAX_UNANSWERED_CONNECTIONS,
};

use super::address::{self, Allowance};
use super::spawn::{self, ChildBacking, StartedFetcher, FETCHER_BINARY};
use super::url::RemoteTarget;
use super::RemoteSource;
use crate::runtime_files::get_binary_path;

/// How long the connections made since the source last answered may take
/// together.
///
/// Measured from the first connection attempted after an answer, and
/// forgotten at the next answer, so it is a bound on one stretch of
/// reconnecting and never on the input. Such a stretch lies inside one read,
/// because a read that fails ends the protocol client.
///
/// Half the protocol client's own reply timeout, which is a minute, because
/// the fetcher waits on this and the client waits on the fetcher: a connection
/// budget that outlasted the reply timeout would turn a slow address into a
/// client giving up on a fetcher that is still working. The other half is for
/// the request the connections are being made to serve.
///
/// Smaller than the per-attempt timeout times the attempt count, so it binds:
/// a source whose every connection takes the whole ten seconds runs out of
/// budget before it runs out of attempts, and the test below fails if that
/// stops being true.
const UNANSWERED_BUDGET: Duration = Duration::from_secs(30);

/// Resolving a host name to the addresses it has.
///
/// The one thing the privileged process does with a name. It is a trait so
/// that the address policy can be tested over answers no real resolver would
/// give -- several addresses, one of them private -- without a test depending
/// on DNS.
pub trait ResolveHost {
    /// Every address `host` has, at `port`, in the order the resolver put them
    /// in.
    fn resolve(&self, host: &str, port: u16) -> io::Result<Vec<SocketAddr>>;
}

/// The system resolver, which is `getaddrinfo` behind [`ToSocketAddrs`].
///
/// The order it answers in matters and is kept: `getaddrinfo` sorts its
/// answers by RFC 6724, so the first address is the one the host's own policy
/// prefers, and that is the one worth pinning.
pub struct SystemResolver;

impl ResolveHost for SystemResolver {
    fn resolve(&self, host: &str, port: u16) -> io::Result<Vec<SocketAddr>> {
        (host, port).to_socket_addrs().map(Iterator::collect)
    }
}

/// Making a TCP connection to one address.
///
/// Injected for the same reason as the resolver, and with the same property
/// worth stating: its argument is an address. Nothing that implements this
/// trait can be given a name to resolve.
pub trait Dial {
    /// Connect to `addr`, giving up after `timeout`.
    fn dial(&self, addr: SocketAddr, timeout: Duration) -> io::Result<TcpStream>;
}

/// The real connector.
#[derive(Debug)]
pub struct SystemDialer;

impl Dial for SystemDialer {
    fn dial(&self, addr: SocketAddr, timeout: Duration) -> io::Result<TcpStream> {
        TcpStream::connect_timeout(&addr, timeout)
    }
}

/// The one address a remote input is read over, and the budget for connecting
/// to it.
///
/// Everything a connection needs and nothing a resolution needs. See the
/// module documentation: the absence of a host name here is the point of the
/// type, so the field list is part of the design rather than an implementation
/// detail to be extended for convenience.
#[derive(Debug)]
pub struct PinnedEndpoint {
    /// The address resolution settled on, which every connection goes to.
    addr: SocketAddr,
    /// How many connections have been made since the source last answered a
    /// request, or since the input was opened if it has answered none.
    unanswered: u32,
    /// When the first of those connections was attempted, for the
    /// elapsed-time bound. `None` when there are none, so neither an endpoint
    /// that sits unused nor an input that sits idle between reads spends
    /// anything.
    since: Option<Instant>,
}

impl PinnedEndpoint {
    /// An endpoint pinned to an address that has already been screened.
    ///
    /// Reachable without the policy because the tests build one directly: the
    /// only addresses a test can connect to are the ones [`address::screen`]
    /// refuses, so a test needing a live connection cannot get its endpoint
    /// from [`pin_target`]. Production code reaches this through
    /// [`pin_target`], which is where the screening is.
    pub fn new(addr: SocketAddr) -> Self {
        Self {
            addr,
            unanswered: 0,
            since: None,
        }
    }

    /// The pinned address.
    ///
    /// Only the tests ask. Production code never needs to see it, which is
    /// the property this module is built around: the address is handed to a
    /// dialer and never to anything that could log it or compose it into a
    /// sentence.
    #[cfg(test)]
    pub fn address(&self) -> SocketAddr {
        self.addr
    }

    /// Connect to the pinned address, taking no longer than `patience`.
    ///
    /// This serves both the first connection and every replacement, which is
    /// deliberate: a replacement that went through its own function could come
    /// to differ from the first, and the difference that matters -- resolving
    /// again -- is exactly the one that would look like an improvement.
    ///
    /// Bounded twice, and both bounds are on connections the source has
    /// answered nothing over. The count stops a source whose connection keeps
    /// dropping from being reconnected to for ever; the elapsed time stops one
    /// whose connections each take most of the connect timeout from outlasting
    /// the protocol client's patience. Each attempt is given the smallest of
    /// the per-attempt timeout, what is left of the budget, and `patience`,
    /// which is what the caller itself has left to wait.
    pub fn connect(&mut self, dialer: &dyn Dial, patience: Duration) -> io::Result<TcpStream> {
        self.connect_within(dialer, patience, UNANSWERED_BUDGET)
    }

    /// [`PinnedEndpoint::connect`] with the elapsed-time budget as a
    /// parameter, so that a test can watch it run out without waiting half a
    /// minute.
    fn connect_within(
        &mut self,
        dialer: &dyn Dial,
        patience: Duration,
        budget: Duration,
    ) -> io::Result<TcpStream> {
        if self.unanswered >= MAX_UNANSWERED_CONNECTIONS {
            return Err(io::Error::other(format!(
                "the input has been given {MAX_UNANSWERED_CONNECTIONS} connections in a row \
                 and answered a request over none of them, which is as many as instar opens \
                 before giving up on a source"
            )));
        }
        let since = *self.since.get_or_insert_with(Instant::now);
        let spent = since.elapsed();
        let left = budget.saturating_sub(spent);
        if left.is_zero() {
            return Err(io::Error::other(format!(
                "instar has spent {spent:?} reconnecting to the input without it answering a \
                 request, past the {budget:?} it spends that way"
            )));
        }
        self.unanswered += 1;
        dialer.dial(self.addr, CONNECT_TIMEOUT.min(left).min(patience))
    }

    /// The source answered a request, so the connections made so far were
    /// not made for nothing: start counting them, and timing them, again.
    ///
    /// Called when the protocol client has a reply in hand that it checked --
    /// an `Ok` status and the bytes it asked for -- and at no other time. In
    /// particular not when a connection is established: a source that accepts
    /// a connection and answers nothing over it has made no progress, and
    /// counting its connections is the whole of what stops it.
    pub fn progressed(&mut self) {
        self.unanswered = 0;
        self.since = None;
    }
}

/// Resolve `target`'s host, apply the address policy to every answer, and pin
/// one address.
///
/// # Why one denied address refuses the whole name
///
/// The alternative -- connect to the answers that passed -- sounds more
/// helpful and is the rebinding attack with extra steps. A resolver answering
/// with one public address and one private one is a resolver choosing which of
/// its answers instar dials; if instar skips the private one and dials the
/// other, the resolver has learned that it controls the selection, and the
/// next answer can be two addresses of its choosing. Refusing the name takes
/// that choice away: the only thing a resolver can do with an answer instar
/// will not reach is fail.
///
/// It can be argued with, and a split-horizon deployment whose name genuinely
/// has a private address beside a public one is refused by it. The refusal
/// says so, in terms somebody can act on, which is the mitigation; the
/// alternative is a selection rule nobody can reason about.
///
/// An address written out in the URL arrives here too, because
/// `getaddrinfo` answers a numeric host with the address itself: the policy
/// has one entry point, and a user cannot step around it by writing the
/// address instead of a name.
pub fn pin_target(
    resolver: &dyn ResolveHost,
    target: &RemoteTarget,
    allowance: Allowance,
) -> Result<PinnedEndpoint, String> {
    let answers = resolver
        .resolve(target.host(), target.port())
        .map_err(|err| format!("instar cannot resolve {}: {err}", target.origin()))?;
    let Some(first) = answers.first().copied() else {
        return Err(format!(
            "instar found no address for {}; the resolver answered with none",
            target.origin()
        ));
    };
    // Every answer, not only the one about to be pinned. See above.
    for answer in &answers {
        if let Err(denial) = address::screen(answer.ip()) {
            // An allowance forgives at most a loopback denial, and only
            // because somebody set an environment variable saying so. It is
            // checked here rather than inside the policy so that the policy
            // stays a judgement of an address and this stays the one place a
            // judgement can be overridden.
            if allowance.forgives(denial) {
                continue;
            }
            return Err(format!(
                "instar will not read {}: the host resolves to {}, which instar refuses for a \
                 remote input. A name is refused whole when any one of its addresses is refused, \
                 so that a resolver cannot choose which of its answers instar connects to",
                target.origin(),
                denial.describe()
            ));
        }
    }
    Ok(PinnedEndpoint::new(first))
}

/// How a remote source is to be read, settled before the fetcher exists.
///
/// The fetcher cannot move between these: a source opened to be read a
/// window at a time was asked for a range and pinned to a validator, and one
/// opened to be poured out was asked for neither. Which it is decides what
/// the opening request asks the server for, so it has to be known before the
/// request is built -- and the cap has to be known before that, because it is
/// a limit set on the child between its fork and its exec.
pub enum Reading {
    /// A window at a time, from a server that serves byte ranges.
    Windowed,
    /// Once, whole, into a file of at most `cap` bytes.
    Whole {
        /// What `RLIMIT_FSIZE` is set to on the fetcher.
        cap: u64,
    },
}

impl Reading {
    /// The file-size limit the fetcher runs under.
    ///
    /// `None` leaves the limit alone, which is what every fetcher but a
    /// pouring one gets, for the reason the spawn's own comment gives.
    fn file_size_cap(&self) -> Option<u64> {
        match self {
            Self::Windowed => None,
            Self::Whole { cap } => Some(*cap),
        }
    }

    /// Whether the open request asks for the whole body.
    fn drains(&self) -> bool {
        matches!(self, Self::Whole { .. })
    }
}

/// Connect to the pinned address and send the fetcher the open request that
/// carries the descriptor.
///
/// The request is built here, from the target this side parsed: the scheme,
/// the `Host` value and the request target are finished strings by the time
/// they cross the socket, so the fetcher composes no part of its request line.
/// `trust_anchor` is DER, empty when there is none; the fetcher can open no
/// path, so an extra anchor has to arrive this way.
///
/// `reading` decides which request this is. A pouring one asks for no range
/// at all, which is also what lifts the two refusals a range-less source
/// meets -- a `200` where a range was asked for, and a source with nothing to
/// pin it to -- because neither question is put.
pub fn open_remote_source(
    socket: &SeqPacketSocket,
    target: &RemoteTarget,
    trust_anchor: &[u8],
    endpoint: &mut PinnedEndpoint,
    dialer: &dyn Dial,
    reading: &Reading,
) -> Result<(), String> {
    let build = if reading.drains() {
        OpenRequest::new_to_drain
    } else {
        OpenRequest::new
    };
    let request = build(
        target.scheme(),
        target.host_header(),
        target.target(),
        trust_anchor,
    )
    .map_err(|err| format!("instar cannot ask for {}: {err}", target.origin()))?;
    let stream = endpoint
        .connect(dialer, CONNECT_TIMEOUT)
        .map_err(|err| format!("instar cannot connect to {}: {err}", target.origin()))?;
    socket
        .send_with_fds(&request.encode(), &[stream.as_fd()])
        .map_err(|err| {
            format!(
                "instar cannot hand the fetcher its connection to {}: {err}",
                target.origin()
            )
        })
}

/// Answer one of the fetcher's requests for a replacement connection.
///
/// The parameters are the whole of the guarantee. There is no target here and
/// no resolver, so this connects to the pinned address because there is no
/// other address in scope to connect to. A reply carrying a descriptor is
/// [`Status::Ok`]; a refusal carries none and is [`Status::Network`], which is
/// what the fetcher turns into the sentence the user reads.
///
/// A failure to connect is not an error of this function: it is an answer.
/// What is returned as an error is a failure to *say* anything -- a socket
/// that could not be written -- because that is the fetcher left waiting.
///
/// `patience` is how long the connection may take, on top of the endpoint's
/// own bounds: what is left of the deadline of the read this request arrived
/// during.
pub fn answer_reconnect(
    socket: &SeqPacketSocket,
    request: &ReconnectRequest,
    endpoint: &mut PinnedEndpoint,
    dialer: &dyn Dial,
    patience: Duration,
) -> io::Result<()> {
    match endpoint.connect(dialer, patience) {
        Ok(stream) => socket.send_with_fds(
            &ReconnectReply::new(request.id, Status::Ok).encode(),
            &[stream.as_fd()],
        ),
        Err(err) => {
            // Said on this side's stderr rather than on the wire: the protocol
            // carries a number, and the reason a connection failed is text
            // from this process that the fetcher has no use for.
            eprintln!(
                "instar: replacement connection {} for the remote input failed: {err}",
                request.attempt
            );
            socket.send(&ReconnectReply::new(request.id, Status::Network).encode())
        }
    }
}

/// A remote input's pinned endpoint and the means to dial it, in the form the
/// protocol client holds them.
///
/// The client is where the fetcher's requests for a replacement arrive, and
/// where a request being answered is seen, so it is the client that drives
/// both halves of the bound: [`answer_reconnect`] for the first and
/// [`PinnedEndpoint::progressed`] for the second. Neither is left for the
/// code that reads the input to remember.
///
/// Like the endpoint it wraps, this holds an address and no name.
#[derive(Debug)]
pub struct Replacements<D> {
    endpoint: PinnedEndpoint,
    dialer: D,
}

impl<D: Dial> Replacements<D> {
    /// Take over `endpoint`, which has already made the input's first
    /// connection, for the rest of the input's life.
    pub fn new(endpoint: PinnedEndpoint, dialer: D) -> Self {
        Self { endpoint, dialer }
    }
}

impl<D: Dial + fmt::Debug + Send> Reconnector for Replacements<D> {
    fn reconnect(
        &mut self,
        socket: &SeqPacketSocket,
        request: &ReconnectRequest,
        patience: Duration,
    ) -> io::Result<()> {
        answer_reconnect(socket, request, &mut self.endpoint, &self.dialer, patience)
    }

    fn progressed(&mut self) {
        self.endpoint.progressed();
    }
}

/// Start a fetcher serving `target`, and return it together with a client
/// that has completed the init exchange.
///
/// The order is the whole of this function's content, and every step of it
/// is before the one that could not be undone:
///
/// 1. resolve, screen every answer and pin one address. A refused name stops
///    here, having started no process and sent no packet;
/// 2. start the fetcher, which confines itself before it reads a byte from
///    anybody;
/// 3. connect to the pinned address and hand the descriptor over with the
///    target the request is built from;
/// 4. complete the init exchange, whose reply carries the capacity the
///    fetcher's probe measured -- which is why the client is built last and
///    with a reconnector: the probe is a network round trip, it happens
///    inside the init exchange, and a connection that fails during it is
///    replaced by [`Replacements`] rather than failing the open.
///
/// Call it before opening `/dev/kvm`, for the reason given on
/// [`super::spawn_file_fetcher`].
pub fn spawn_remote_fetcher(
    target: &RemoteTarget,
    allowance: Allowance,
    trust_anchor: &[u8],
    verbose: bool,
    reading: Reading,
) -> Result<RemoteSource, String> {
    let endpoint = pin_target(&SystemResolver, target, allowance)?;
    let fetcher = get_binary_path(FETCHER_BINARY);
    spawn_remote_fetcher_binary(&fetcher, target, endpoint, trust_anchor, verbose, reading)
}

/// Start `fetcher` serving `target` at an address that is already pinned.
///
/// Separate from [`spawn_remote_fetcher`] so that a test can run the binary
/// it has just built against an endpoint it pinned itself, which is also the
/// only way a test reaches a server it can actually bind. Reachable from the
/// rest of the module tree for that reason and no other.
pub(super) fn spawn_remote_fetcher_binary(
    fetcher: &std::path::Path,
    target: &RemoteTarget,
    endpoint: PinnedEndpoint,
    trust_anchor: &[u8],
    verbose: bool,
    reading: Reading,
) -> Result<RemoteSource, String> {
    let StartedFetcher {
        child,
        socket,
        confinement,
    } = spawn::start_fetcher(
        fetcher,
        ChildBacking::Remote,
        verbose,
        reading.file_size_cap(),
    )
    .map_err(|err| err.to_string())?;

    // The child is alive from here, so it is owned by a value whose `Drop`
    // reaps it before anything else can fail.
    let mut source = RemoteSource::new(child);
    source.attach_client(open_and_init(
        socket,
        target,
        endpoint,
        trust_anchor,
        &confinement,
        verbose,
        &reading,
    )?);
    confinement.say_report(verbose);
    Ok(source)
}

/// Tell a started fetcher what to open and complete the init exchange.
///
/// The socket is taken by value, which is the point of the function existing:
/// every way out of it either moves the socket into the client or drops it,
/// and dropping it is how the fetcher is told to exit. A version of this
/// written inline would leave the parent's end open in the caller's frame
/// while the caller waited for a child that was waiting for a request.
fn open_and_init(
    socket: SeqPacketSocket,
    target: &RemoteTarget,
    mut endpoint: PinnedEndpoint,
    trust_anchor: &[u8],
    confinement: &super::confine::KernelConfinement,
    verbose: bool,
    reading: &Reading,
) -> Result<FetchClient, String> {
    open_remote_source(
        &socket,
        target,
        trust_anchor,
        &mut endpoint,
        &SystemDialer,
        reading,
    )?;
    let replacements = Replacements::new(endpoint, SystemDialer);
    FetchClient::with_reconnector(socket, Box::new(replacements))
        .map_err(|err| spawn::explain_init_failure(err, &confinement.confine_argument(), verbose))
        .map_err(|err| format!("instar cannot read {}: {err}", target.origin()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fetch::url::parse_http_url;
    use fetch_protocol::{
        InitReply, InitRequest, ReadReply, ReadRequest, Scheme, DEFAULT_REPLY_TIMEOUT,
        MAX_OPEN_REQUEST_LEN, OPEN_REQUEST_FD_COUNT, RECONNECT_REPLY_FD_COUNT, RECONNECT_REPLY_LEN,
    };
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::os::fd::OwnedFd;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};
    use std::thread::{self, JoinHandle};

    /// A resolver that answers from a list the test wrote, and can be made to
    /// answer differently the second time it is asked.
    struct FixedResolver {
        answers: Mutex<Vec<Vec<SocketAddr>>>,
        asked: Mutex<Vec<String>>,
    }

    impl FixedResolver {
        /// A resolver that always gives the same answer.
        fn always(addrs: &[&str]) -> Self {
            Self {
                answers: Mutex::new(vec![addrs.iter().map(|a| socket_addr(a)).collect()]),
                asked: Mutex::new(Vec::new()),
            }
        }

        /// A resolver that answers differently each time, and repeats its last
        /// answer once the list is used up.
        fn changing(answers: &[&[&str]]) -> Self {
            Self {
                answers: Mutex::new(
                    answers
                        .iter()
                        .map(|answer| answer.iter().map(|a| socket_addr(a)).collect())
                        .collect(),
                ),
                asked: Mutex::new(Vec::new()),
            }
        }

        /// How many times it was asked anything.
        fn times_asked(&self) -> usize {
            self.asked.lock().expect("the lock is not poisoned").len()
        }
    }

    impl ResolveHost for FixedResolver {
        fn resolve(&self, host: &str, port: u16) -> io::Result<Vec<SocketAddr>> {
            self.asked
                .lock()
                .expect("the lock is not poisoned")
                .push(host.to_string());
            let mut answers = self.answers.lock().expect("the lock is not poisoned");
            let answer = if answers.len() > 1 {
                answers.remove(0)
            } else {
                answers[0].clone()
            };
            Ok(answer
                .into_iter()
                .map(|mut addr| {
                    addr.set_port(port);
                    addr
                })
                .collect())
        }
    }

    /// A resolver that fails, as one does for a name that does not exist.
    struct FailingResolver;

    impl ResolveHost for FailingResolver {
        fn resolve(&self, _host: &str, _port: u16) -> io::Result<Vec<SocketAddr>> {
            Err(io::Error::new(
                io::ErrorKind::NotFound,
                "no such host is known",
            ))
        }
    }

    /// A resolver that answers with nothing, which `getaddrinfo` does not do
    /// and something standing in for it might.
    struct EmptyResolver;

    impl ResolveHost for EmptyResolver {
        fn resolve(&self, _host: &str, _port: u16) -> io::Result<Vec<SocketAddr>> {
            Ok(Vec::new())
        }
    }

    /// A dialer that records every address it was asked for and connects to
    /// one address of the test's choosing instead.
    ///
    /// The indirection is what makes an assertion about the address possible
    /// at all: the addresses this code is interesting about are ones nothing
    /// can connect to from a test, and the one address that can be connected
    /// to is refused by the policy. So the test asks for one and reaches
    /// another, and asserts on what was asked for.
    #[derive(Debug)]
    struct RecordingDialer {
        asked: Mutex<Vec<SocketAddr>>,
        /// The timeout each connection was given.
        allowed: Mutex<Vec<Duration>>,
        reach: Option<SocketAddr>,
    }

    impl RecordingDialer {
        /// A dialer whose connections land on `reach`.
        fn reaching(reach: SocketAddr) -> Self {
            Self {
                asked: Mutex::new(Vec::new()),
                allowed: Mutex::new(Vec::new()),
                reach: Some(reach),
            }
        }

        /// A dialer whose every connection fails.
        fn failing() -> Self {
            Self {
                asked: Mutex::new(Vec::new()),
                allowed: Mutex::new(Vec::new()),
                reach: None,
            }
        }

        /// The addresses it was asked for, in order.
        fn asked(&self) -> Vec<SocketAddr> {
            self.asked.lock().expect("the lock is not poisoned").clone()
        }

        /// The timeout each of those connections was given.
        fn allowed(&self) -> Vec<Duration> {
            self.allowed
                .lock()
                .expect("the lock is not poisoned")
                .clone()
        }
    }

    /// So that a test can hand the dialer to something that owns it and still
    /// ask afterwards what it was asked for.
    impl Dial for Arc<RecordingDialer> {
        fn dial(&self, addr: SocketAddr, timeout: Duration) -> io::Result<TcpStream> {
            self.as_ref().dial(addr, timeout)
        }
    }

    impl Dial for RecordingDialer {
        fn dial(&self, addr: SocketAddr, timeout: Duration) -> io::Result<TcpStream> {
            self.asked
                .lock()
                .expect("the lock is not poisoned")
                .push(addr);
            self.allowed
                .lock()
                .expect("the lock is not poisoned")
                .push(timeout);
            match self.reach {
                Some(reach) => TcpStream::connect_timeout(&reach, timeout),
                None => Err(io::Error::new(
                    io::ErrorKind::ConnectionRefused,
                    "this dialer connects to nothing",
                )),
            }
        }
    }

    /// A socket address from an address written as a URL would write it.
    fn socket_addr(text: &str) -> SocketAddr {
        format!("{text}:80").parse().unwrap_or_else(|_| {
            format!("[{text}]:80")
                .parse()
                .expect("a test address parses")
        })
    }

    /// An `http` target for a host, with no port and a path.
    fn target(host: &str) -> RemoteTarget {
        parse_http_url(Scheme::Http, &format!("{host}/disk.qcow2")).expect("the test target parses")
    }

    /// The address the far end of a delivered descriptor is connected to.
    ///
    /// Asked of the descriptor the control socket delivered, which is the only
    /// way to prove that what arrived is a connection to the pinned address
    /// rather than some other socket of the right type.
    fn peer_of(fd: OwnedFd) -> SocketAddr {
        TcpStream::from(fd)
            .peer_addr()
            .expect("the delivered descriptor is a connected socket")
    }

    #[test]
    fn a_public_answer_is_pinned() {
        let resolver = FixedResolver::always(&["93.184.216.34"]);
        let endpoint = pin_target(&resolver, &target("example.com"), Allowance::default())
            .expect("a public address");
        assert_eq!(endpoint.address(), socket_addr("93.184.216.34"));
        assert_eq!(resolver.times_asked(), 1);
    }

    #[test]
    fn the_first_answer_is_the_one_pinned() {
        // The resolver's order is the host's own preference policy, so the
        // first answer is pinned rather than, say, the first IPv4 one.
        let resolver = FixedResolver::always(&["2606:2800:220:1::1", "93.184.216.34"]);
        let endpoint = pin_target(&resolver, &target("example.com"), Allowance::default())
            .expect("public addresses");
        assert_eq!(endpoint.address(), socket_addr("2606:2800:220:1::1"));
    }

    #[test]
    fn a_mixed_answer_refuses_the_whole_name() {
        // The decision this test exists for: the public address in this answer
        // is not tried. Picking the survivors would let the resolver choose
        // which of its answers instar dials.
        let resolver = FixedResolver::always(&["93.184.216.34", "10.0.0.1"]);
        let why = pin_target(&resolver, &target("example.com"), Allowance::default())
            .expect_err("an answer holding a private address");
        assert!(
            why.contains("IPv4 private address"),
            "the refusal does not name what was refused: {why}"
        );
        assert!(
            why.contains("refused whole"),
            "the refusal does not say why the public address was not used: {why}"
        );
        assert!(
            !why.contains("10.0.0.1") && !why.contains("93.184.216.34"),
            "the refusal repeats an address the resolver chose: {why}"
        );
    }

    #[test]
    fn a_mixed_answer_is_refused_whichever_order_it_arrives_in() {
        for answer in [["10.0.0.1", "93.184.216.34"], ["93.184.216.34", "10.0.0.1"]] {
            let resolver = FixedResolver::always(&answer);
            pin_target(&resolver, &target("example.com"), Allowance::default())
                .expect_err(&format!("{answer:?} holds a private address"));
        }
    }

    #[test]
    fn every_denied_class_refuses_the_name_by_its_class() {
        // The ranges themselves are the address module's table; this asserts
        // that the pinning applies the policy at all, in both families, and
        // that what reaches the user names the class and not the address.
        let cases = [
            ("127.0.0.1", "IPv4 loopback"),
            ("169.254.169.254", "IPv4 link-local"),
            ("10.0.0.1", "IPv4 private"),
            ("172.16.0.1", "IPv4 private"),
            ("192.168.1.1", "IPv4 private"),
            ("100.64.0.1", "IPv4 carrier-grade NAT"),
            ("224.0.0.1", "IPv4 multicast"),
            ("255.255.255.255", "IPv4 broadcast"),
            ("0.0.0.0", "IPv4 unspecified"),
            ("::1", "IPv6 loopback"),
            ("fe80::1", "IPv6 link-local"),
            ("fc00::1", "IPv6 unique-local"),
            ("fec0::1", "IPv6 site-local"),
            ("ff02::1", "IPv6 multicast"),
            ("::", "IPv6 unspecified"),
            ("::ffff:10.0.0.1", "IPv4-mapped IPv6"),
            ("::10.0.0.1", "IPv4-compatible IPv6"),
        ];
        for (addr, class) in cases {
            let resolver = FixedResolver::always(&[addr]);
            let why = pin_target(&resolver, &target("example.com"), Allowance::default())
                .expect_err(&format!("{addr} is a denied address"));
            assert!(
                why.contains(class),
                "an answer of {addr} was refused without naming {class}: {why}"
            );
            assert!(
                !why.contains(addr),
                "the refusal for {addr} repeats the address a resolver chose: {why}"
            );
        }
    }

    #[test]
    fn an_address_written_into_the_url_is_screened_by_the_same_policy() {
        // Resolved by the real resolver, which answers a numeric host with
        // the address itself and consults no name server to do it. The point
        // is that there is one policy entry point: writing the address out
        // rather than naming a host does not step around it.
        let why = pin_target(
            &SystemResolver,
            &target("169.254.169.254"),
            Allowance::default(),
        )
        .expect_err("a link-local literal is refused");
        assert!(
            why.contains("IPv4 link-local address"),
            "a literal address was refused without naming the class: {why}"
        );
        let why = pin_target(&SystemResolver, &target("[::1]"), Allowance::default())
            .expect_err("a loopback literal is refused");
        assert!(
            why.contains("IPv6 loopback address"),
            "a bracketed literal was refused without naming the class: {why}"
        );
    }

    #[test]
    fn a_resolver_failure_names_the_input_and_not_an_address() {
        let why = pin_target(
            &FailingResolver,
            &target("example.com"),
            Allowance::default(),
        )
        .expect_err("a name that does not resolve");
        assert!(
            why.contains("http://example.com") && why.contains("no such host"),
            "a resolution failure is not explained: {why}"
        );
    }

    #[test]
    fn an_empty_answer_is_refused_rather_than_panicking() {
        let why = pin_target(&EmptyResolver, &target("example.com"), Allowance::default())
            .expect_err("an empty answer");
        assert!(
            why.contains("no address"),
            "an empty answer is not explained: {why}"
        );
    }

    #[test]
    fn every_connection_goes_to_the_pinned_address_and_nothing_is_resolved_again() {
        // A replacement connection must not be a fresh resolution. The
        // resolver here would answer with a different address if it were asked
        // again, and the dialer records what it was asked for, so a
        // re-resolution shows up as a later connection asking for an address
        // the policy screened at a moment that has passed.
        let resolver = FixedResolver::changing(&[&["93.184.216.34"], &["198.51.100.7"]]);
        let listener = TcpListener::bind("127.0.0.1:0").expect("a loopback listener");
        let reachable = listener.local_addr().expect("the listener's address");
        let dialer = RecordingDialer::reaching(reachable);

        let mut endpoint = pin_target(&resolver, &target("example.com"), Allowance::default())
            .expect("a public address");
        let pinned = endpoint.address();
        assert_eq!(pinned, socket_addr("93.184.216.34"));

        for connection in 1..=3 {
            endpoint
                .connect(&dialer, CONNECT_TIMEOUT)
                .unwrap_or_else(|err| panic!("connection {connection} failed: {err}"));
        }
        assert_eq!(
            dialer.asked(),
            vec![pinned; 3],
            "a connection went somewhere other than the pinned address"
        );
        assert_eq!(
            resolver.times_asked(),
            1,
            "the host was resolved more than once, so a replacement connection could go \
             somewhere the policy never screened"
        );
    }

    /// A listener that accepts every connection and hangs up on it at once:
    /// a server that is there, and answers nothing.
    fn accepting_listener() -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").expect("a loopback listener");
        let addr = listener.local_addr().expect("the listener's address");
        thread::spawn(move || {
            for stream in listener.incoming() {
                drop(stream);
            }
        });
        addr
    }

    /// The bound that is left: connections the source answered nothing over.
    ///
    /// The dialer here *connects*, every time. That is the case the bound has
    /// to hold in, because a connection being established is not the source
    /// doing anything useful -- a server that accepts and hangs up would
    /// otherwise be reconnected to for ever.
    #[test]
    fn connections_the_source_answers_nothing_over_are_bounded() {
        let dialer = RecordingDialer::reaching(accepting_listener());
        let mut endpoint = PinnedEndpoint::new(socket_addr("93.184.216.34"));
        for connection in 1..=MAX_UNANSWERED_CONNECTIONS {
            endpoint
                .connect(&dialer, CONNECT_TIMEOUT)
                .unwrap_or_else(|err| panic!("connection {connection} failed: {err}"));
        }
        let err = endpoint
            .connect(&dialer, CONNECT_TIMEOUT)
            .expect_err("four connections went unanswered");
        assert!(
            err.to_string()
                .contains(&MAX_UNANSWERED_CONNECTIONS.to_string())
                && err.to_string().contains("in a row"),
            "the refusal does not name the bound: {err}"
        );
        assert_eq!(
            dialer.asked().len(),
            MAX_UNANSWERED_CONNECTIONS as usize,
            "a connection past the bound still reached the dialer"
        );
        // And it stays refused: asking again is not what lifts it.
        endpoint
            .connect(&dialer, CONNECT_TIMEOUT)
            .expect_err("nothing has been answered since");
    }

    /// A connection that fails to be made counts the same as one that was
    /// made and wasted: either way the source answered nothing.
    #[test]
    fn a_connection_that_cannot_be_made_counts_against_the_bound() {
        let mut endpoint = PinnedEndpoint::new(socket_addr("93.184.216.34"));
        let dialer = RecordingDialer::failing();
        for _ in 0..MAX_UNANSWERED_CONNECTIONS {
            let err = endpoint
                .connect(&dialer, CONNECT_TIMEOUT)
                .expect_err("this dialer connects to nothing");
            assert!(err.to_string().contains("connects to nothing"), "{err}");
        }
        let err = endpoint
            .connect(&dialer, CONNECT_TIMEOUT)
            .expect_err("the bound is reached");
        assert!(err.to_string().contains("in a row"), "{err}");
        assert_eq!(dialer.asked().len(), MAX_UNANSWERED_CONNECTIONS as usize);
    }

    /// The bound is not on the input. An input that has been given far more
    /// connections than the bound, each of which the source answered a
    /// request over, is refused nothing -- and is back to a full allowance
    /// the moment it answers, however close to the bound it had come.
    #[test]
    fn an_answer_starts_the_count_again() {
        let dialer = RecordingDialer::reaching(accepting_listener());
        let mut endpoint = PinnedEndpoint::new(socket_addr("93.184.216.34"));
        for round in 0..50 {
            // Right up to the bound, every time.
            for _ in 0..MAX_UNANSWERED_CONNECTIONS {
                endpoint
                    .connect(&dialer, CONNECT_TIMEOUT)
                    .unwrap_or_else(|err| panic!("round {round}: {err}"));
            }
            endpoint.progressed();
        }
        assert_eq!(
            dialer.asked().len(),
            50 * MAX_UNANSWERED_CONNECTIONS as usize
        );
    }

    /// The time bound is on the same thing as the count: a stretch of
    /// reconnecting that the source answered nothing during. It runs out, an
    /// answer forgets it, and time that passes while no connection is being
    /// asked for is not counted at all.
    #[test]
    fn the_time_spent_reconnecting_without_an_answer_is_bounded() {
        let dialer = RecordingDialer::reaching(accepting_listener());
        let budget = Duration::from_millis(40);
        let mut endpoint = PinnedEndpoint::new(socket_addr("93.184.216.34"));

        // An input that sits idle before its first connection spends nothing.
        thread::sleep(budget * 2);
        endpoint
            .connect_within(&dialer, CONNECT_TIMEOUT, budget)
            .expect("the first connection of a stretch starts its clock");
        thread::sleep(budget * 2);
        let err = endpoint
            .connect_within(&dialer, CONNECT_TIMEOUT, budget)
            .expect_err("the stretch has outlasted its budget");
        assert!(
            err.to_string().contains("without it answering"),
            "the refusal does not say what ran out: {err}"
        );
        assert_eq!(dialer.asked().len(), 1, "a refused connection was dialled");

        // An answer, then a long idle gap, then a connection: allowed, because
        // the gap was the guest not reading and not the source not answering.
        endpoint.progressed();
        thread::sleep(budget * 2);
        endpoint
            .connect_within(&dialer, CONNECT_TIMEOUT, budget)
            .expect("an answer forgot the earlier stretch");
    }

    /// A connection is given no longer than its caller has left to wait, so a
    /// fetcher asking for connections cannot hold a read past its deadline.
    #[test]
    fn a_connection_is_given_no_longer_than_the_caller_has_left() {
        let dialer = RecordingDialer::reaching(accepting_listener());
        let mut endpoint = PinnedEndpoint::new(socket_addr("93.184.216.34"));
        endpoint
            .connect(&dialer, Duration::from_millis(250))
            .expect("connects");
        endpoint
            .connect(&dialer, Duration::from_secs(3600))
            .expect("connects");
        let allowed = dialer.allowed();
        assert_eq!(allowed[0], Duration::from_millis(250));
        assert!(allowed[1] <= CONNECT_TIMEOUT, "{:?}", allowed[1]);
    }

    #[test]
    fn the_elapsed_bound_sits_inside_the_protocol_clients_patience() {
        // The dialer is handed the smaller of the per-attempt timeout and what
        // is left of the budget, which is what keeps the worst case inside the
        // reply timeout the client is already waiting under.
        assert!(
            CONNECT_TIMEOUT
                .checked_mul(MAX_UNANSWERED_CONNECTIONS)
                .is_some_and(|worst| worst > UNANSWERED_BUDGET),
            "the per-attempt timeouts no longer need the budget to bound them, so this test \
             proves nothing"
        );
        assert!(
            UNANSWERED_BUDGET < DEFAULT_REPLY_TIMEOUT,
            "the connection budget is longer than the protocol client's reply timeout, so a \
             fetcher waiting for a connection outlives the client waiting for the fetcher"
        );
    }

    const BLOCK: u32 = 4096;

    /// Play the fetcher of a remote input: take the open request and its
    /// connection, answer the init, and then, for every read, ask for
    /// `per_read` replacement connections before answering it -- which is
    /// what a fetcher does when its server closes the connection after each
    /// reply. A refused replacement ends that read as a network failure.
    ///
    /// Returns the status of every replacement it asked for.
    fn fetcher_reconnecting(theirs: SeqPacketSocket, per_read: u32) -> JoinHandle<Vec<Status>> {
        thread::spawn(move || {
            let mut statuses = Vec::new();
            let mut buf = vec![0u8; MAX_OPEN_REQUEST_LEN];
            let (len, fds) = theirs
                .recv_with_fds(&mut buf, OPEN_REQUEST_FD_COUNT)
                .expect("fetcher: the open request");
            OpenRequest::decode(&buf[..len]).expect("fetcher: a well-formed open request");
            assert_eq!(fds.len(), OPEN_REQUEST_FD_COUNT);
            let len = theirs.recv(&mut buf).expect("fetcher: the init request");
            InitRequest::decode(&buf[..len]).expect("fetcher: a well-formed init request");
            theirs
                .send(&InitReply::new(Status::Ok, BLOCK, 1 << 30).encode())
                .expect("fetcher: the init reply");

            let mut asked = 0u32;
            'reads: loop {
                let len = match theirs.recv(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(len) => len,
                };
                let read = ReadRequest::decode(&buf[..len], BLOCK).expect("fetcher: a read");
                for _ in 0..per_read {
                    asked += 1;
                    theirs
                        .send(&ReconnectRequest::new(u64::from(asked), asked).encode())
                        .expect("fetcher: ask for a connection");
                    let mut answer = [0u8; RECONNECT_REPLY_LEN];
                    let (len, fds) = theirs
                        .recv_with_fds(&mut answer, RECONNECT_REPLY_FD_COUNT)
                        .expect("fetcher: the answer");
                    let reply = ReconnectReply::decode(&answer[..len]).expect("fetcher: a reply");
                    assert_eq!(reply.id, u64::from(asked));
                    assert_eq!(fds.len(), reply.expected_fds());
                    statuses.push(reply.status);
                    if reply.status != Status::Ok {
                        let refusal = ReadReply::new(read.id, Status::Network, 0);
                        theirs
                            .send(&refusal.encode_datagram(&[]).expect("fetcher: encode"))
                            .expect("fetcher: the refusal");
                        continue 'reads;
                    }
                }
                let payload = vec![0xa5u8; read.length as usize];
                let reply = ReadReply::new(read.id, Status::Ok, read.length);
                theirs
                    .send(&reply.encode_datagram(&payload).expect("fetcher: encode"))
                    .expect("fetcher: the reply");
            }
            statuses
        })
    }

    /// Open a remote input against `fetcher_reconnecting` and hand back the
    /// protocol client the privileged side would read it through, with the
    /// real endpoint and the real reconnection service behind it.
    fn open_input(per_read: u32) -> (FetchClient, Arc<RecordingDialer>, JoinHandle<Vec<Status>>) {
        let dialer = Arc::new(RecordingDialer::reaching(accepting_listener()));
        let (ours, theirs) = SeqPacketSocket::pair().expect("a control socket");
        let fetcher = fetcher_reconnecting(theirs, per_read);
        let mut endpoint = PinnedEndpoint::new(socket_addr("93.184.216.34"));
        open_remote_source(
            &ours,
            &target("example.com"),
            &[],
            &mut endpoint,
            &dialer,
            &Reading::Windowed,
        )
        .expect("the open request is sent");
        let replacements = Replacements::new(endpoint, Arc::clone(&dialer));
        let client = FetchClient::with_reconnector(ours, Box::new(replacements))
            .expect("the init exchange completes");
        (client, dialer, fetcher)
    }

    /// The input that could not be read before: a source that answers every
    /// request and closes the connection after each one. Every read costs a
    /// replacement connection, there are hundreds of times more of them than
    /// the bound, and nothing runs out -- because every one of those
    /// connections had a request answered over it.
    #[test]
    fn an_input_whose_server_closes_after_every_read_is_read_to_the_end() {
        const READS: usize = 600;
        let (mut client, dialer, fetcher) = open_input(1);
        let mut buf = [0u8; 512];
        for read in 0..READS {
            client
                .read_at(read as u64 * 512, &mut buf)
                .unwrap_or_else(|err| panic!("read {read} of {READS} failed: {err}"));
            assert_eq!(buf, [0xa5u8; 512], "read {read}");
        }
        drop(client);
        let statuses = fetcher.join().expect("the fetcher thread");
        assert_eq!(statuses.len(), READS);
        assert!(
            statuses.iter().all(|status| *status == Status::Ok),
            "a replacement was refused to a source that was answering"
        );
        // The first connection and one for each read, all to the one address.
        let asked = dialer.asked();
        assert_eq!(asked.len(), READS + 1);
        assert!(asked
            .iter()
            .all(|addr| *addr == socket_addr("93.184.216.34")));
        assert!(READS > 100 * MAX_UNANSWERED_CONNECTIONS as usize);
    }

    /// The same machinery with a source that answers nothing: the fetcher
    /// asks for connection after connection inside one read. It gets as many
    /// as the bound allows and then a refusal, and the read fails as a
    /// network failure.
    #[test]
    fn a_fetcher_reconnecting_without_an_answer_is_refused_at_the_bound() {
        let (mut client, dialer, fetcher) = open_input(MAX_UNANSWERED_CONNECTIONS + 3);
        let mut buf = [0u8; 512];
        let err = client
            .read_at(0, &mut buf)
            .expect_err("nothing was answered");
        assert_eq!(err.kind(), io::ErrorKind::ConnectionAborted, "{err}");
        drop(client);

        let statuses = fetcher.join().expect("the fetcher thread");
        let mut expected = vec![Status::Ok; MAX_UNANSWERED_CONNECTIONS as usize];
        expected.push(Status::Network);
        assert_eq!(statuses, expected);
        // The connection the input opened with, which the init answered over,
        // and then exactly the bound.
        assert_eq!(
            dialer.asked().len(),
            1 + MAX_UNANSWERED_CONNECTIONS as usize
        );
    }

    /// A read that needed several replacements and then succeeded leaves the
    /// next read a full allowance, not what was left of the last one's.
    #[test]
    fn a_read_that_succeeds_after_replacements_leaves_a_full_allowance() {
        let (mut client, dialer, fetcher) = open_input(MAX_UNANSWERED_CONNECTIONS);
        let mut buf = [0u8; 512];
        for read in 0..20u64 {
            client
                .read_at(read * 512, &mut buf)
                .unwrap_or_else(|err| panic!("read {read} failed: {err}"));
        }
        drop(client);
        let statuses = fetcher.join().expect("the fetcher thread");
        assert_eq!(statuses.len(), 20 * MAX_UNANSWERED_CONNECTIONS as usize);
        assert!(statuses.iter().all(|status| *status == Status::Ok));
        assert_eq!(dialer.asked().len(), statuses.len() + 1);
    }

    #[test]
    fn an_open_request_carries_the_connected_socket_and_the_parsed_parts() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("a loopback listener");
        let reachable = listener.local_addr().expect("the listener's address");
        let (ours, theirs) = SeqPacketSocket::pair().expect("a control socket");
        let mut endpoint = PinnedEndpoint::new(reachable);

        let target = parse_http_url(Scheme::Https, "example.com:8443/images/d.qcow2?sig=1")
            .expect("the test target parses");
        open_remote_source(
            &ours,
            &target,
            &[],
            &mut endpoint,
            &SystemDialer,
            &Reading::Windowed,
        )
        .expect("the open request is sent");

        let mut buf = vec![0u8; MAX_OPEN_REQUEST_LEN];
        let (len, mut fds) = theirs
            .recv_with_fds(&mut buf, OPEN_REQUEST_FD_COUNT)
            .expect("the fetcher receives the open request");
        assert_eq!(fds.len(), OPEN_REQUEST_FD_COUNT);
        let request = OpenRequest::decode(&buf[..len]).expect("a well-formed open request");
        assert_eq!(request.scheme(), Scheme::Https);
        assert_eq!(request.host(), "example.com:8443");
        assert_eq!(request.target(), "/images/d.qcow2?sig=1");
        assert_eq!(request.trust_anchor(), None);

        // The descriptor is the connection and not merely a descriptor: it is
        // already joined to the address the endpoint was pinned to, which is
        // the whole of what the fetcher is given.
        assert_eq!(peer_of(fds.remove(0)), reachable);
    }

    #[test]
    fn an_extra_trust_anchor_rides_along() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("a loopback listener");
        let (ours, theirs) = SeqPacketSocket::pair().expect("a control socket");
        let mut endpoint =
            PinnedEndpoint::new(listener.local_addr().expect("the listener's address"));
        let anchor = b"not really DER, but bytes the fetcher could not have opened".to_vec();

        open_remote_source(
            &ours,
            &target("example.com"),
            &anchor,
            &mut endpoint,
            &SystemDialer,
            &Reading::Windowed,
        )
        .expect("the open request is sent");

        let mut buf = vec![0u8; MAX_OPEN_REQUEST_LEN];
        let (len, _fds) = theirs
            .recv_with_fds(&mut buf, OPEN_REQUEST_FD_COUNT)
            .expect("the fetcher receives the open request");
        let request = OpenRequest::decode(&buf[..len]).expect("a well-formed open request");
        assert_eq!(request.trust_anchor(), Some(anchor.as_slice()));
    }

    #[test]
    fn a_reconnection_is_answered_with_a_connection_to_the_pinned_address() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("a loopback listener");
        let reachable = listener.local_addr().expect("the listener's address");
        let (ours, theirs) = SeqPacketSocket::pair().expect("a control socket");
        let mut endpoint = PinnedEndpoint::new(reachable);

        let request = ReconnectRequest::new(0x5eed, 1);
        answer_reconnect(
            &ours,
            &request,
            &mut endpoint,
            &SystemDialer,
            CONNECT_TIMEOUT,
        )
        .expect("the reply is sent");

        let mut buf = vec![0u8; MAX_OPEN_REQUEST_LEN];
        let (len, mut fds) = theirs
            .recv_with_fds(&mut buf, RECONNECT_REPLY_FD_COUNT)
            .expect("the fetcher receives its replacement");
        let reply = ReconnectReply::decode(&buf[..len]).expect("a well-formed reply");
        assert_eq!(reply.status, Status::Ok);
        assert_eq!(reply.id, request.id);
        assert_eq!(fds.len(), RECONNECT_REPLY_FD_COUNT);
        assert_eq!(peer_of(fds.remove(0)), reachable);
    }

    #[test]
    fn a_refused_reconnection_is_a_network_status_carrying_nothing() {
        let (ours, theirs) = SeqPacketSocket::pair().expect("a control socket");
        let mut endpoint = PinnedEndpoint::new(socket_addr("93.184.216.34"));
        let dialer = RecordingDialer::failing();

        answer_reconnect(
            &ours,
            &ReconnectRequest::new(7, 2),
            &mut endpoint,
            &dialer,
            CONNECT_TIMEOUT,
        )
        .expect("a refusal is still an answer");

        let mut buf = vec![0u8; MAX_OPEN_REQUEST_LEN];
        let len = theirs
            .recv(&mut buf)
            .expect("the fetcher receives a refusal");
        let reply = ReconnectReply::decode(&buf[..len]).expect("a well-formed reply");
        assert_eq!(reply.status, Status::Network);
        assert_eq!(reply.id, 7);
        assert_eq!(
            reply.expected_fds(),
            0,
            "a refusal claiming to carry a descriptor would leave the fetcher waiting for one"
        );
    }

    /// The bytes of the image the test server serves: every offset has a
    /// value that depends on it, so a read of the wrong place is caught.
    fn image_bytes(len: usize) -> Vec<u8> {
        (0..len)
            .map(|at| (at.wrapping_mul(131).wrapping_add(at >> 7) & 0xff) as u8)
            .collect()
    }

    /// A loopback server answering ranged GETs over one in-memory image,
    /// counting the connections it is given.
    ///
    /// Hand-written rather than brought in, because what is being tested is
    /// the privileged side and the fetcher between them: the server only has
    /// to be honest enough for a probe and a read.
    struct HttpServer {
        addr: SocketAddr,
        connections: Arc<AtomicUsize>,
    }

    impl HttpServer {
        fn start(image: Vec<u8>) -> io::Result<Self> {
            let listener = TcpListener::bind("127.0.0.1:0")?;
            let addr = listener.local_addr()?;
            let connections = Arc::new(AtomicUsize::new(0));
            let counted = Arc::clone(&connections);
            let image = Arc::new(image);
            thread::spawn(move || {
                for stream in listener.incoming() {
                    let Ok(stream) = stream else { return };
                    counted.fetch_add(1, Ordering::SeqCst);
                    let image = Arc::clone(&image);
                    thread::spawn(move || serve_ranges(stream, &image));
                }
            });
            Ok(Self { addr, connections })
        }

        fn connections(&self) -> usize {
            self.connections.load(Ordering::SeqCst)
        }
    }

    /// Answer every ranged GET on one connection until it closes.
    fn serve_ranges(mut stream: TcpStream, image: &[u8]) {
        loop {
            let mut head = Vec::new();
            let mut byte = [0u8; 1];
            while !head.ends_with(b"\r\n\r\n") {
                match stream.read(&mut byte) {
                    Ok(1) => head.push(byte[0]),
                    _ => return,
                }
            }
            let text = String::from_utf8_lossy(&head).to_ascii_lowercase();
            let Some((first, last)) = text
                .split("\r\n")
                .find_map(|line| line.strip_prefix("range: bytes="))
                .and_then(|range| range.split_once('-'))
                .and_then(|(first, last)| {
                    Some((first.parse::<usize>().ok()?, last.parse::<usize>().ok()?))
                })
            else {
                return;
            };
            let last = last.min(image.len() - 1);
            let body = &image[first..=last];
            let mut reply = format!(
                "HTTP/1.1 206 Partial Content\r\nContent-Length: {}\r\n\
                 Content-Range: bytes {first}-{last}/{}\r\nETag: \"test\"\r\n\r\n",
                body.len(),
                image.len()
            )
            .into_bytes();
            reply.extend_from_slice(body);
            if stream.write_all(&reply).is_err() {
                return;
            }
        }
    }

    /// The whole of this step's point, in one test: a URL goes in, a fetcher
    /// is started, and the image's bytes come back out through the protocol
    /// with the capacity the fetcher's own probe measured.
    ///
    /// The endpoint is pinned by the test rather than resolved, because the
    /// only address a test can bind a server to is one the deny list
    /// refuses; that the deny list refuses it is the next test.
    #[test]
    fn a_remote_fetcher_serves_the_image_at_the_pinned_address() {
        const LEN: usize = 128 * 1024;
        let image = image_bytes(LEN);
        let server = HttpServer::start(image.clone()).expect("a loopback server");
        let target = parse_http_url(Scheme::Http, &format!("{}/image.raw", server.addr))
            .expect("the server's address parses as a target");
        let mut source = spawn_remote_fetcher_binary(
            &crate::fetch::test_support::fetcher_binary(),
            &target,
            PinnedEndpoint::new(server.addr),
            &[],
            true,
            Reading::Windowed,
        )
        .expect("the fetcher serves the loopback server");

        assert_eq!(
            source.capacity(),
            LEN as u64,
            "the capacity came from somewhere other than the probe's Content-Range"
        );
        let client = source.client_mut();
        client
            .set_reply_timeout(crate::fetch::test_support::TEST_READ_TIMEOUT)
            .expect("a test timeout the client accepts");
        let mut buf = [0u8; 4096];
        client.read_at(64 * 1024, &mut buf).expect("a read");
        assert_eq!(
            buf.as_slice(),
            &image[64 * 1024..64 * 1024 + 4096],
            "the bytes served are not the bytes at that offset"
        );
        assert!(server.connections() >= 1);
    }

    /// The same server, reached the way a user reaches it, is refused before
    /// a process is started or a packet is sent -- which the server proves by
    /// never being contacted.
    #[test]
    fn a_loopback_url_is_refused_before_the_server_is_contacted() {
        let server = HttpServer::start(image_bytes(4096)).expect("a loopback server");
        let target = parse_http_url(Scheme::Http, &format!("{}/image.raw", server.addr))
            .expect("the server's address parses as a target");
        let why = spawn_remote_fetcher(&target, Allowance::default(), &[], true, Reading::Windowed)
            .err()
            .expect("a loopback address is refused");
        assert!(why.contains("loopback address"), "{why}");
        assert_eq!(
            server.connections(),
            0,
            "the refusal came after something connected to the server"
        );
    }
}
