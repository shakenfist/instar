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

use std::io;
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::os::fd::AsFd;
use std::time::{Duration, Instant};

use fetch_protocol::{OpenRequest, ReconnectReply, ReconnectRequest, SeqPacketSocket, Status};

use super::address;
use super::url::RemoteTarget;

/// How many connections one remote input may be given, the first included.
///
/// Three replacements. A source that cannot keep a connection up for three
/// tries is not one this read will finish against, and each replacement costs
/// a round trip through the fetcher, so a larger number buys a longer wait
/// rather than a better chance.
const MAX_CONNECTIONS: u32 = 4;

/// How long one connection attempt may take.
///
/// A deliberate bound rather than the kernel's own, which is a TCP
/// retransmission schedule measured in minutes: an address that is not
/// answering is a failure, and finding that out quickly is what leaves room in
/// the budget below for the replacements.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// How long all of one input's connections may take together.
///
/// Half the protocol client's own reply timeout, which is a minute, because
/// the fetcher waits on this and the client waits on the fetcher: a connection
/// budget that outlasted the reply timeout would turn a slow address into a
/// client giving up on a fetcher that is still working. The other half is for
/// the request the connections are being made to serve.
///
/// Smaller than the per-attempt timeout times the attempt count, so it binds:
/// an input whose every connection takes the whole ten seconds runs out of
/// budget before it runs out of attempts, and the test below fails if that
/// stops being true.
const CONNECT_BUDGET: Duration = Duration::from_secs(30);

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
    /// How many connections have been made so far, the first included.
    made: u32,
    /// When the first connection was attempted, for the elapsed-time bound.
    /// `None` until then, so an endpoint that sits unused spends nothing.
    started: Option<Instant>,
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
            made: 0,
            started: None,
        }
    }

    /// The pinned address.
    pub fn address(&self) -> SocketAddr {
        self.addr
    }

    /// Connect to the pinned address.
    ///
    /// This serves both the first connection and every replacement, which is
    /// deliberate: a replacement that went through its own function could come
    /// to differ from the first, and the difference that matters -- resolving
    /// again -- is exactly the one that would look like an improvement.
    ///
    /// Bounded twice. The count stops an input whose connection keeps dropping
    /// from retrying for ever; the elapsed time stops one whose connections
    /// each take most of the connect timeout from outlasting the protocol
    /// client's patience. Each attempt is given whichever is smaller of the
    /// per-attempt timeout and what is left of the budget.
    pub fn connect(&mut self, dialer: &dyn Dial) -> io::Result<TcpStream> {
        if self.made >= MAX_CONNECTIONS {
            return Err(io::Error::other(format!(
                "the input has already been given {MAX_CONNECTIONS} connections, which is all \
                 instar will open for one remote input"
            )));
        }
        let started = *self.started.get_or_insert_with(Instant::now);
        let spent = started.elapsed();
        let Some(left) = CONNECT_BUDGET.checked_sub(spent) else {
            return Err(io::Error::other(format!(
                "connecting to the input has taken {spent:?}, past the {CONNECT_BUDGET:?} instar \
                 spends on one remote input's connections"
            )));
        };
        self.made += 1;
        dialer.dial(self.addr, CONNECT_TIMEOUT.min(left))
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

/// Connect to the pinned address and send the fetcher the open request that
/// carries the descriptor.
///
/// The request is built here, from the target this side parsed: the scheme,
/// the `Host` value and the request target are finished strings by the time
/// they cross the socket, so the fetcher composes no part of its request line.
/// `trust_anchor` is DER, empty when there is none; the fetcher can open no
/// path, so an extra anchor has to arrive this way.
pub fn open_remote_source(
    socket: &SeqPacketSocket,
    target: &RemoteTarget,
    trust_anchor: &[u8],
    endpoint: &mut PinnedEndpoint,
    dialer: &dyn Dial,
) -> Result<(), String> {
    let request = OpenRequest::new(
        target.scheme(),
        target.host_header(),
        target.target(),
        trust_anchor,
    )
    .map_err(|err| format!("instar cannot ask for {}: {err}", target.origin()))?;
    let stream = endpoint
        .connect(dialer)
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
pub fn answer_reconnect(
    socket: &SeqPacketSocket,
    request: &ReconnectRequest,
    endpoint: &mut PinnedEndpoint,
    dialer: &dyn Dial,
) -> io::Result<()> {
    match endpoint.connect(dialer) {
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fetch::url::parse_http_url;
    use fetch_protocol::{
        Scheme, MAX_OPEN_REQUEST_LEN, OPEN_REQUEST_FD_COUNT, RECONNECT_REPLY_FD_COUNT,
    };
    use std::net::TcpListener;
    use std::os::fd::OwnedFd;
    use std::sync::Mutex;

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
    struct RecordingDialer {
        asked: Mutex<Vec<SocketAddr>>,
        reach: Option<SocketAddr>,
    }

    impl RecordingDialer {
        /// A dialer whose connections land on `reach`.
        fn reaching(reach: SocketAddr) -> Self {
            Self {
                asked: Mutex::new(Vec::new()),
                reach: Some(reach),
            }
        }

        /// A dialer whose every connection fails.
        fn failing() -> Self {
            Self {
                asked: Mutex::new(Vec::new()),
                reach: None,
            }
        }

        /// The addresses it was asked for, in order.
        fn asked(&self) -> Vec<SocketAddr> {
            self.asked.lock().expect("the lock is not poisoned").clone()
        }
    }

    impl Dial for RecordingDialer {
        fn dial(&self, addr: SocketAddr, timeout: Duration) -> io::Result<TcpStream> {
            self.asked
                .lock()
                .expect("the lock is not poisoned")
                .push(addr);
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
        let endpoint = pin_target(&resolver, &target("example.com")).expect("a public address");
        assert_eq!(endpoint.address(), socket_addr("93.184.216.34"));
        assert_eq!(resolver.times_asked(), 1);
    }

    #[test]
    fn the_first_answer_is_the_one_pinned() {
        // The resolver's order is the host's own preference policy, so the
        // first answer is pinned rather than, say, the first IPv4 one.
        let resolver = FixedResolver::always(&["2606:2800:220:1::1", "93.184.216.34"]);
        let endpoint = pin_target(&resolver, &target("example.com")).expect("public addresses");
        assert_eq!(endpoint.address(), socket_addr("2606:2800:220:1::1"));
    }

    #[test]
    fn a_mixed_answer_refuses_the_whole_name() {
        // The decision this test exists for: the public address in this answer
        // is not tried. Picking the survivors would let the resolver choose
        // which of its answers instar dials.
        let resolver = FixedResolver::always(&["93.184.216.34", "10.0.0.1"]);
        let why = pin_target(&resolver, &target("example.com"))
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
            pin_target(&resolver, &target("example.com"))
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
            let why = pin_target(&resolver, &target("example.com"))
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
        let why = pin_target(&SystemResolver, &target("169.254.169.254"))
            .expect_err("a link-local literal is refused");
        assert!(
            why.contains("IPv4 link-local address"),
            "a literal address was refused without naming the class: {why}"
        );
        let why = pin_target(&SystemResolver, &target("[::1]"))
            .expect_err("a loopback literal is refused");
        assert!(
            why.contains("IPv6 loopback address"),
            "a bracketed literal was refused without naming the class: {why}"
        );
    }

    #[test]
    fn a_resolver_failure_names_the_input_and_not_an_address() {
        let why = pin_target(&FailingResolver, &target("example.com"))
            .expect_err("a name that does not resolve");
        assert!(
            why.contains("http://example.com") && why.contains("no such host"),
            "a resolution failure is not explained: {why}"
        );
    }

    #[test]
    fn an_empty_answer_is_refused_rather_than_panicking() {
        let why = pin_target(&EmptyResolver, &target("example.com")).expect_err("an empty answer");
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

        let mut endpoint = pin_target(&resolver, &target("example.com")).expect("a public address");
        let pinned = endpoint.address();
        assert_eq!(pinned, socket_addr("93.184.216.34"));

        for connection in 1..=3 {
            endpoint
                .connect(&dialer)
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

    #[test]
    fn the_number_of_connections_is_bounded() {
        let mut endpoint = PinnedEndpoint::new(socket_addr("93.184.216.34"));
        let dialer = RecordingDialer::failing();
        for _ in 0..MAX_CONNECTIONS {
            endpoint
                .connect(&dialer)
                .expect_err("this dialer connects to nothing");
        }
        let err = endpoint
            .connect(&dialer)
            .expect_err("the connection budget is spent");
        assert!(
            err.to_string().contains(&MAX_CONNECTIONS.to_string()),
            "the exhaustion does not name the bound: {err}"
        );
        assert_eq!(
            dialer.asked().len(),
            MAX_CONNECTIONS as usize,
            "a connection past the bound still reached the dialer"
        );
    }

    #[test]
    fn the_elapsed_bound_sits_inside_the_protocol_clients_patience() {
        // The dialer is handed the smaller of the per-attempt timeout and what
        // is left of the budget, which is what keeps the worst case inside the
        // reply timeout the client is already waiting under.
        assert!(
            CONNECT_TIMEOUT
                .checked_mul(MAX_CONNECTIONS)
                .is_some_and(|worst| worst > CONNECT_BUDGET),
            "the per-attempt timeouts no longer need the budget to bound them, so this test \
             proves nothing"
        );
        assert!(
            CONNECT_BUDGET < Duration::from_secs(60),
            "the connection budget is longer than the protocol client's reply timeout, so a \
             fetcher waiting for a connection outlives the client waiting for the fetcher"
        );
    }

    #[test]
    fn an_open_request_carries_the_connected_socket_and_the_parsed_parts() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("a loopback listener");
        let reachable = listener.local_addr().expect("the listener's address");
        let (ours, theirs) = SeqPacketSocket::pair().expect("a control socket");
        let mut endpoint = PinnedEndpoint::new(reachable);

        let target = parse_http_url(Scheme::Https, "example.com:8443/images/d.qcow2?sig=1")
            .expect("the test target parses");
        open_remote_source(&ours, &target, &[], &mut endpoint, &SystemDialer)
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
        answer_reconnect(&ours, &request, &mut endpoint, &SystemDialer).expect("the reply is sent");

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

        answer_reconnect(&ours, &ReconnectRequest::new(7, 2), &mut endpoint, &dialer)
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
}
