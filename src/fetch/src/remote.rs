//! A source reached over HTTP, through a socket somebody else connected.
//!
//! This process is handed a connected descriptor and three strings: the
//! scheme, the `Host` value and the request target. It never resolves a
//! name, never connects, and never opens a path; it has no call that could.
//! What it does is speak HTTP/1.1, and TLS when the scheme says so, over the
//! descriptor it was given, and turn everything that can happen there into
//! one of the fetch protocol's statuses.
//!
//! # How the source is opened
//!
//! One ranged request for the first byte. A `206` with a `Content-Range`
//! gives the size of the source, which is its total and not the length of
//! the reply. The same reply must offer something to pin the source to -- a
//! strong entity tag, or failing that a modification date -- and a source
//! offering neither is refused with a status of its own, because there would
//! be no way to notice it changing underneath a read that takes thousands of
//! round trips. A `200`
//! means the server ignored the range and is sending everything, which is
//! refused rather than read.
//!
//! # How it is read
//!
//! Every later read is a ranged request carrying the pinned validator as
//! `If-Range`. A server whose object has changed answers that with the whole
//! new body instead of a part of it, so after a successful open any reply
//! that is not a `206` means the source is no longer the one that was
//! opened. So does a `206` whose total or validator differs from what was
//! pinned.
//!
//! # The source that is read once instead
//!
//! A server that serves no ranges cannot be read that way at all, and the
//! privileged side says so in its open request: the request then carries no
//! range, the whole body is what comes back, and it is written to a file the
//! privileged side created and passed as a descriptor. Everything downstream
//! reads that file, so the source is a remote one for exactly one request.
//!
//! Neither refusal above applies to it, and neither is being waived. A `200`
//! is the answer to the question that was asked rather than a server ignoring
//! a range, and a validator exists to tell a later read it is reading the
//! same object -- of which there is no later read, because the copy is what
//! gets read. What is required instead is `Content-Length`: without it there
//! is no figure for the copy to be measured against, so a body that stopped
//! early could not be told from one that finished. Such a source is refused
//! by name when the pouring is asked for, which is before anything has been
//! written to the file and is where the privileged side learns of it.
//!
//! The file is written with `write` and nothing else. This process cannot
//! name a file, seek one, shorten one or discover that any other exists, so
//! what it can do with the descriptor is put bytes at the end of it; how
//! large the file may grow is a limit the privileged side set on this process
//! before it started, enforced by the kernel rather than by arithmetic here.
//!
//! # What crosses the socket, and what does not
//!
//! A number. The status vocabulary is closed and the privileged side writes
//! the sentence a user reads from it, so nothing here forwards a reason
//! phrase, a header value, a response body or the HTTP client's rendering of
//! an error. [`classify`] and the two functions that read a status are the
//! whole of the mapping, and each produces a [`Failure`], which has nowhere
//! to put text.
//!
//! # Connections
//!
//! There is one at a time. It is kept open between requests, and when it
//! fails this process asks the privileged side for another over the control
//! socket; the privileged side connects again to the address it pinned when
//! the source was opened. Retrying is this process's business and is bounded
//! twice, by a count and by the time one read may take; making the socket is
//! never its business.
//!
//! Both bounds are on one read, and neither is on the source. A server that
//! closes its connection after every reply, or after a hundred, or whenever
//! it has sat idle, is a server working as configured, and an image is tens
//! of thousands of reads: this process asks for as many connections over the
//! life of a source as that takes. What it will not do is go on asking within
//! one read that is getting no answer. The count is the protocol's
//! [`MAX_UNANSWERED_CONNECTIONS`], which the privileged side enforces from
//! its end with the same number, so the two cannot disagree about when to
//! stop.
//!
//! Both bounds are on one protocol request and not on one call into the
//! source, because the cache above answers one request with several calls:
//! when it narrows a window it could not get, and when a request crosses a
//! cached block's boundary. Each of those continues the first call's deadline
//! and attempt count, and the serving loop is what says where the request
//! ended; see [`ReadBudget`].

use std::io::{self, Read};
use std::os::fd::{BorrowedFd, OwnedFd};
use std::sync::Arc;
use std::time::{Duration, Instant};

use fetch_protocol::{
    expect_fd_count, negotiate_block_size, InitReply, InitRequest, OpenRequest, ReconnectReply,
    ReconnectRequest, Scheme, SeqPacketSocket, Status, MAX_OPEN_REQUEST_LEN, MAX_SOURCE_CAPACITY,
    MAX_UNANSWERED_CONNECTIONS, OPEN_REQUEST_FD_COUNT, RECONNECT_REPLY_FD_COUNT,
    RECONNECT_REPLY_LEN,
};
use ureq::config::Config;
use ureq::http::header::{CONTENT_RANGE, HOST, IF_RANGE, RANGE};
use ureq::http::Uri;
use ureq::tls::{Certificate, RootCerts, TlsConfig, TlsProvider};
use ureq::unversioned::transport::{Connector, RustlsConnector};
use ureq::{Agent, Body};

use crate::confine::Confined;
use crate::report::{say, Class, Reporter};
use crate::source::{pour, Detail, Drained, Failure, Identity, Source};

mod headers;
mod link;

use headers::{is_content_encoded, parse_content_range, single, Validator};
use link::{Adopter, Link, NoResolver};

/// How long this process will work on one request before answering it.
///
/// Chosen against two numbers that belong to the privileged side: it gives up
/// on a reply after sixty seconds, and it spends at most ten on one
/// connection attempt. A read here stops starting new work once
/// `operation` has passed, and the longest thing it can then still be waiting
/// for is one replacement connection, so the worst case is the sum of the two
/// and stays under the minute. An answer of [`Status::Timeout`] or
/// [`Status::Network`] that arrives is worth more than a silence the
/// privileged side has to time.
///
/// Both bounds are on the read being answered and not on one call into the
/// source. That distinction is the whole of why the sum above is true: a
/// caller may answer one read with more than one call -- the block cache
/// narrows a window it could not get and asks again -- and a bound measured
/// from each call's own start would let such a pair run to nearly twice
/// `operation`, past the minute the privileged side waits. [`Wire`] therefore
/// holds what the read has spent and charges every call against it.
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    /// The longest one request may take, start to last byte. A server that
    /// has not finished answering by then has stalled.
    pub attempt: Duration,
    /// The longest one read may take over all its attempts, pauses and
    /// replacement connections.
    pub operation: Duration,
    /// How many times one read may be retried after its connection failed.
    /// The count starts again with every read: it bounds a read that is
    /// getting nowhere, not a source that replaces its connections often.
    pub retries: u32,
    /// The pause before the first retry. Each later pause is four times the
    /// one before.
    pub backoff: Duration,
}

impl Limits {
    /// The limits a real run uses.
    ///
    /// One attempt and then a retry for each further connection the protocol
    /// allows a source that is answering nothing, which makes three. Every
    /// attempt uses at most one new connection, so a read that keeps to this
    /// never asks the privileged side for a connection it would refuse, and
    /// the number is taken from the protocol rather than written again here
    /// so that the two ends stop at the same place. Pauses of 0.1, 0.4 and
    /// 1.6 seconds: long enough that a server restarting has a chance, short
    /// enough to fit several times over in the time a read is given.
    pub const PRODUCTION: Self = Self {
        attempt: Duration::from_secs(15),
        operation: Duration::from_secs(45),
        retries: MAX_UNANSWERED_CONNECTIONS - 1,
        backoff: Duration::from_millis(100),
    };

    /// How long a request may already have spent and still have room inside
    /// [`Self::operation`] for one more attempt.
    ///
    /// For a caller that answers one request with more than one call into the
    /// source, which the block cache does when it narrows a window it could
    /// not get. The later call is bounded by what is left of the request's
    /// own deadline, so the pair cannot outlast `operation` however this is
    /// answered; what this decides is whether making the call is worth
    /// anything. A request with less than one attempt's worth of time left
    /// can only send something that times out short, so it is better to
    /// answer with the failure already in hand than to spend a round trip
    /// finding out.
    pub fn room_for_another_attempt(&self) -> Duration {
        self.operation.saturating_sub(self.attempt)
    }

    /// The pause before retry number `retry`, counted from one.
    fn pause(&self, retry: u32) -> Duration {
        self.backoff
            .saturating_mul(4u32.saturating_pow(retry.saturating_sub(1)))
    }
}

/// Largest response header block this process will read.
///
/// A ranged reply's headers are a few hundred bytes. The bound is what stops
/// a server making this process buffer headers without end.
const MAX_RESPONSE_HEADERS: usize = 16 * 1024;

/// Room for one HTTP request: a target of up to eight kilobytes, a `Host`, a
/// validator and the fixed headers. Named for the HTTP request because the
/// crate root has a `REQUEST_BUFFER` of its own for a protocol datagram, and
/// this file refers to both.
const HTTP_REQUEST_BUFFER: usize = 16 * 1024;

/// How long an unused connection is kept for the next request.
///
/// Long, deliberately. A replacement costs a round trip to the privileged
/// side and a new handshake with the source, so a connection is never given
/// up for having sat idle; a server that has closed it says so when the next
/// request fails, and that is when it is replaced.
const KEEP_IDLE: Duration = Duration::from_secs(24 * 60 * 60);

/// What one request asks the source for.
///
/// The two are not variations on a range. A windowed request names the bytes
/// it wants and is made conditional on what the open pinned; a whole-body
/// request names no range at all, because the only source that needs one is
/// the source that would answer a range with everything anyway. What they
/// share is the connection, the deadline and the retrying, which is what puts
/// them in one type and one [`Wire::exchange`].
enum Ask<'b> {
    /// `buf.len()` bytes starting at `first`, made conditional on `pinned`
    /// once the source has been opened.
    Window {
        first: u64,
        buf: &'b mut [u8],
        pinned: Option<&'b Validator>,
    },
    /// The whole body, once.
    Whole,
}

/// What one request ended as, when it ended with a reply at all.
enum Reply {
    /// A `206` carrying exactly the range that was asked for.
    Partial {
        /// The size of the whole source, as this reply states it.
        total: u64,
        /// What this reply offers to pin the source to, if anything.
        validator: Option<Validator>,
        /// Whether this reply's validator headers disagree with `pinned`.
        contradicts_pin: bool,
    },
    /// A `200` to a request that asked for no range: the whole body, unread.
    ///
    /// The body is carried rather than read here because reading it is
    /// writing it: it goes straight to the descriptor the privileged side
    /// passes with its drain request, which has not arrived yet when the
    /// source is opened.
    Whole {
        /// What `Content-Length` said, or `None` when the server did not say.
        declared: Option<u64>,
        /// The reply's body, waiting for somewhere to be poured.
        body: Body,
    },
    /// Any other status, which the caller decides the meaning of.
    Other(u16),
}

/// Why one attempt did not produce a reply.
enum Attempt {
    /// Nothing more to try: the answer is this failure.
    Final(Failure),
    /// The connection failed, which a new connection may fix.
    ConnectionLost(io::ErrorKind),
}

/// Turn the HTTP client's error into what this process does about it.
///
/// This is where the client's own error text stops. Only the variant is
/// read, and an I/O error contributes its kind and nothing else: the
/// rendering of a TLS error can quote the names a certificate presented, and
/// those are the peer's words.
fn classify(err: ureq::Error) -> Attempt {
    match err {
        ureq::Error::Timeout(_) => Attempt::Final(Failure::new(Status::Timeout, Class::Stalled)),
        ureq::Error::Io(err) => match err.kind() {
            io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock => {
                Attempt::Final(Failure::new(Status::Timeout, Class::Stalled))
            }
            // Not a kind a socket produces: it is how a TLS session reports
            // that the handshake or a record was wrong, and a new connection
            // to the same server would be wrong the same way.
            io::ErrorKind::InvalidData => Attempt::Final(Failure::new(Status::Network, Class::Tls)),
            kind => Attempt::ConnectionLost(kind),
        },
        ureq::Error::Rustls(_) | ureq::Error::Tls(_) | ureq::Error::TlsRequired => {
            Attempt::Final(Failure::new(Status::Network, Class::Tls))
        }
        ureq::Error::Protocol(_)
        | ureq::Error::LargeResponseHeader(_, _)
        | ureq::Error::BodyStalled => {
            Attempt::Final(Failure::new(Status::IoError, Class::UnusableReply))
        }
        _ => Attempt::Final(Failure::new(Status::IoError, Class::Internal)),
    }
}

/// A server asking to be asked again later, whether the source is open yet
/// or not.
///
/// `429` is the rate limit and `503` is the server saying it cannot serve
/// this now; both are statements about the request rather than about the
/// object, which is why neither can be read as the object having changed and
/// why they share a status of their own.
///
/// # `Retry-After` is read by nobody
///
/// Both answers may carry it, and this process ignores it. Three reasons,
/// and the first is the one that decides it. Honouring the header means a
/// server choosing how long this process sleeps; clamping that to the time a
/// read has left would bound it, but the clamp is what makes it worthless.
/// A read is given tens of seconds and an image is tens of thousands of
/// reads, while a rate limiter asks for tens of seconds to minutes: a sleep
/// short enough to fit inside one read is not the delay that was asked for,
/// and a sleep long enough to be the delay leaves the read no time to happen
/// in. Second, waiting it out is wrong even where it would fit, because the
/// next read would meet the same limit: what a rate-limited source needs is
/// to be read later, which is the user's decision and not this process's.
/// Third, the value is text the server chose, and nothing a server chose
/// reaches this process's behaviour anywhere else -- not a reason phrase, not
/// a header, not a body. So the failure is answered at once, with a status
/// whose sentence says what the server asked for, and the user decides.
fn asked_to_slow_down(status: u16) -> Option<Failure> {
    match status {
        429 | 503 => Some(Failure::with(
            Status::Overloaded,
            Class::Overloaded,
            Detail::HttpStatus(status),
        )),
        _ => None,
    }
}

/// What a status other than `206` means when it answers the opening request.
fn refusal_at_open(status: u16) -> Failure {
    if let Some(failure) = asked_to_slow_down(status) {
        return failure;
    }
    let (answer, class) = match status {
        // The server ignored the range and is sending the whole body.
        200 => (Status::RangeUnsupported, Class::RangeIgnored),
        404 | 410 => (Status::NotFound, Class::NotFound),
        401 | 403 => (Status::Forbidden, Class::Forbidden),
        // Never followed. Following one would mean a request to a host the
        // privileged side did not resolve, police or connect to. Its own
        // status, so that the sentence the privileged side renders can name a
        // redirect and say to pass the URL it leads to.
        300..=399 => (Status::Redirected, Class::Redirected),
        // The server, or a gateway in front of it, saying it gave up waiting.
        408 | 504 => (Status::Timeout, Class::Stalled),
        _ => (Status::IoError, Class::UnexpectedStatus),
    };
    Failure::with(answer, class, Detail::HttpStatus(status))
}

/// What a status other than `206` means once the source has been opened.
///
/// Nearly one answer for all of them. The request was conditional on the
/// validator pinned at open, so a server still serving that object answers
/// `206`; a `200` is the server sending a different object whole, and a
/// `412`, a `404` or anything else is the object that was opened no longer
/// being there to read.
///
/// The exception is a server asking to be asked again later. That reasoning
/// holds only for answers that are *about the object*, and a `429` or a `503`
/// is not one: the object may be exactly where it was and perfectly
/// unchanged. Telling a user that their image was replaced underneath a read
/// because the server rate-limited one request would be a false statement
/// about their data, which is worse than no statement at all.
fn refusal_after_open(status: u16) -> Failure {
    if let Some(failure) = asked_to_slow_down(status) {
        return failure;
    }
    Failure::with(
        Status::SourceChanged,
        Class::SourceChanged,
        Detail::HttpStatus(status),
    )
}

/// Whether a copy that ran to the end of the body is as long as the source
/// said the body was.
///
/// The copy is only the object if these two numbers agree, so they are
/// compared rather than assumed to: a body that stopped early usually reaches
/// this process as a connection that ended, and this is what catches the case
/// where it does not. A copy that is short and then parsed as a whole image is
/// a corrupt image wearing a network's clothes, and the privileged side's own
/// measurement of the file is the third figure that has to agree as well.
fn disagreement(written: u64, declared: u64) -> Option<Failure> {
    match written.cmp(&declared) {
        std::cmp::Ordering::Equal => None,
        // The body ended before the length it declared.
        std::cmp::Ordering::Less => Some(Failure::new(Status::ShortRead, Class::ShortRead)),
        // More bytes than it said it had: a reply that is not what it claimed
        // to be, which is the judgement a window past its range gets.
        std::cmp::Ordering::Greater => Some(Failure::new(Status::IoError, Class::UnusableReply)),
    }
}

/// What the request being answered has spent of the two bounds it is under.
///
/// Held across calls into the source rather than taken afresh by each,
/// because one protocol request can take several: the cache narrows a window
/// it could not get, and a request crossing a cached block's boundary comes
/// back short for the serving loop to finish. Both bounds belong to the
/// request, so those later calls run inside what the earlier ones left rather
/// than starting their own. A budget per call would let one request take
/// `operation` as many times as it took calls to answer, and ask for that
/// many times the replacement connections the privileged side allows it --
/// which is the arithmetic the privileged side's sixty-second reply timeout
/// is derived from, so it has to hold per request and not per call.
///
/// [`Source::answered`] is what clears it, which the serving loop calls for a
/// request it answered and not for one that failed: a failed request is
/// exactly the one whose budget must still be standing, because the caller
/// may ask again for the same bytes. So a request that follows a failed one
/// starts with what the failure left rather than with the whole of both
/// bounds, which is stricter and never looser. Nothing reaches that case in a
/// real run: the privileged side's client retires itself on its first failure
/// and sends no further read, which is why this is written down rather than
/// guarded against.
#[derive(Clone, Copy)]
struct ReadBudget {
    /// When this request must have stopped starting new attempts.
    deadline: Instant,
    /// Attempts of this request that produced no reply, whichever call into
    /// the source made them.
    failures: u32,
}

/// The HTTP client, the one connection, and the way to ask for another.
struct Wire<'a> {
    agent: Agent,
    link: Arc<Link>,
    /// The absolute URL, assembled from the privileged side's strings.
    url: String,
    /// The `Host` value, sent exactly as the privileged side wrote it.
    host: String,
    /// The control socket, for asking the privileged side to reconnect.
    control: &'a SeqPacketSocket,
    reporter: &'a Reporter,
    limits: Limits,
    /// How many replacement connections have been asked for, over the life
    /// of the source. It numbers the requests and bounds nothing.
    replacements: u32,
    /// What the request now being answered has spent. `None` between
    /// requests, so the next one starts with the whole of both bounds.
    read: Option<ReadBudget>,
}

impl<'a> Wire<'a> {
    fn new(
        control: &'a SeqPacketSocket,
        request: &OpenRequest,
        stream: OwnedFd,
        reporter: &'a Reporter,
        limits: Limits,
    ) -> Result<Self, Failure> {
        let scheme = match request.scheme() {
            Scheme::Http => "http",
            Scheme::Https => "https",
        };
        let url = format!("{scheme}://{}{}", request.host(), request.target());
        // The strings are the privileged side's and are sent as they are.
        // Parsing the URL they make is a check and not a normalisation: if
        // the parts do not come back out exactly as they went in, something
        // in them means more than it appears to -- userinfo, say, which the
        // client would turn into credentials -- and the open is refused.
        let unusable = || Failure::new(Status::BadRequest, Class::UnusableTarget);
        let uri: Uri = url.parse().map_err(|_| unusable())?;
        let authority = uri.authority().ok_or_else(unusable)?;
        let target = uri.path_and_query().ok_or_else(unusable)?;
        if authority.as_str() != request.host()
            || authority.as_str().contains('@')
            || target.as_str() != request.target()
        {
            return Err(unusable());
        }

        // With an anchor from the privileged side, that anchor is what is
        // trusted; without one, the roots compiled into this binary are.
        // Neither reads a file, which this process could not do.
        let roots = match request.trust_anchor() {
            Some(der) => RootCerts::new_with_certs(&[Certificate::from_der(der).to_owned()]),
            None => RootCerts::WebPki,
        };
        let config = Config::builder()
            // A status is something to read, not an error to unwrap.
            .http_status_as_error(false)
            // No redirect is ever followed; the reply comes back as it is.
            .max_redirects(0)
            // The environment's proxy settings are not this process's to
            // obey: it has one socket and no way to reach a proxy.
            .proxy(None)
            .https_only(request.scheme() == Scheme::Https)
            .tls_config(
                TlsConfig::builder()
                    .provider(TlsProvider::Rustls)
                    .root_certs(roots)
                    .build(),
            )
            .user_agent(concat!("instar-fetch/", env!("CARGO_PKG_VERSION")))
            // A coding applied to a range would make it a range of something
            // else.
            .accept_encoding("identity")
            .max_response_header_size(MAX_RESPONSE_HEADERS)
            .output_buffer_size(HTTP_REQUEST_BUFFER)
            .max_idle_connections(1)
            .max_idle_connections_per_host(1)
            .max_idle_age(KEEP_IDLE)
            .build();

        let link = Link::new();
        link.hand_over(stream);
        let connector = Adopter(Arc::clone(&link)).chain(RustlsConnector::default());
        Ok(Self {
            agent: Agent::with_parts(config, connector, NoResolver),
            link,
            url,
            host: request.host().to_string(),
            control,
            reporter,
            limits,
            replacements: 0,
            read: None,
        })
    }

    /// Make what `ask` asks for, retrying over replacement connections while
    /// the limits allow.
    ///
    /// The time and the attempts this spends come out of the read's budget
    /// and not out of a fresh one, so a caller that calls twice to answer one
    /// read -- the block cache narrowing a window -- gets the remainder of
    /// the first call's bounds rather than a second helping of them. The
    /// budget is cleared when a read is answered, by [`Self::answered`].
    ///
    /// A whole-body ask is retried on the same terms, which it can be because
    /// what comes back from it is a body nothing has read yet: the bytes go to
    /// the descriptor later, so a connection that failed before this returned
    /// cost nothing that a replacement cannot make again.
    fn exchange(&mut self, ask: &mut Ask<'_>) -> Result<Reply, Failure> {
        let deadline = self.deadline();
        loop {
            if !self.link.has_connection() {
                self.replace_connection()?;
            }
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Err(Failure::new(Status::Network, Class::RetriesExhausted));
            }
            let cut_short = left < self.limits.attempt;
            let failures = self.failures();
            match self.attempt(ask, left.min(self.limits.attempt)) {
                Ok(reply) => return Ok(reply),
                // An attempt that ran out of time because earlier failures
                // had already used the time up did not find a stalled
                // server; it found a read that ran out of retries. "Earlier"
                // includes earlier calls into this source for the same read,
                // which is what the count being the read's makes true.
                Err(Attempt::Final(failure))
                    if failure.status == Status::Timeout && cut_short && failures > 0 =>
                {
                    return Err(Failure::new(Status::Network, Class::RetriesExhausted));
                }
                Err(Attempt::Final(failure)) => {
                    self.note_failure();
                    return Err(failure);
                }
                Err(Attempt::ConnectionLost(kind)) => {
                    self.reporter
                        .once(Class::ConnectionLost, &Detail::Kind(kind));
                    let failures = self.note_failure();
                    let pause = self.limits.pause(failures);
                    if failures > self.limits.retries
                        || pause >= deadline.saturating_duration_since(Instant::now())
                    {
                        return Err(Failure::with(
                            Status::Network,
                            Class::RetriesExhausted,
                            Detail::Kind(kind),
                        ));
                    }
                    std::thread::sleep(pause);
                }
            }
        }
    }

    /// When the request now being answered must stop starting attempts,
    /// opening a budget for it if this is its first call into the source.
    fn deadline(&mut self) -> Instant {
        match self.read {
            Some(budget) => budget.deadline,
            None => {
                let deadline = Instant::now() + self.limits.operation;
                self.read = Some(ReadBudget {
                    deadline,
                    failures: 0,
                });
                deadline
            }
        }
    }

    /// Attempts of this request that have produced no reply so far.
    fn failures(&self) -> u32 {
        self.read.map_or(0, |budget| budget.failures)
    }

    /// Count an attempt that produced no reply, and return the new count.
    fn note_failure(&mut self) -> u32 {
        match &mut self.read {
            Some(budget) => {
                budget.failures = budget.failures.saturating_add(1);
                budget.failures
            }
            None => 0,
        }
    }

    /// The request being answered is finished, so the next one starts with
    /// the whole of its bounds.
    ///
    /// Reached from [`Source::answered`], which the serving loop calls for a
    /// request it answered and nowhere else. A request that failed leaves its
    /// budget standing: the caller may be about to ask again for the same
    /// bytes, and that second ask is the thing the budget exists to cover.
    fn answered(&mut self) {
        self.read = None;
    }

    /// Make one request and read its reply, without retrying anything.
    fn attempt(&self, ask: &mut Ask<'_>, timeout: Duration) -> Result<Reply, Attempt> {
        match ask {
            Ask::Window { first, buf, pinned } => self.window(*first, buf, *pinned, timeout),
            Ask::Whole => self.whole(timeout),
        }
    }

    /// Ask for one window of the source and read all of it.
    fn window(
        &self,
        first: u64,
        buf: &mut [u8],
        pinned: Option<&Validator>,
        timeout: Duration,
    ) -> Result<Reply, Attempt> {
        let unusable = || Attempt::Final(Failure::new(Status::IoError, Class::UnusableReply));
        let wanted = buf.len() as u64;
        let last = wanted
            .checked_sub(1)
            .and_then(|span| first.checked_add(span))
            .ok_or_else(|| Attempt::Final(Failure::new(Status::IoError, Class::Internal)))?;

        let mut request = self
            .agent
            .get(&self.url)
            .config()
            .timeout_global(Some(timeout))
            .build()
            .header(HOST, &self.host)
            .header(RANGE, format!("bytes={first}-{last}"));
        if let Some(validator) = pinned {
            request = request.header(IF_RANGE, validator.value());
        }
        let mut response = request.call().map_err(classify)?;

        let status = response.status().as_u16();
        if status != 206 {
            return Ok(Reply::Other(status));
        }
        let headers = response.headers();
        let range = single(headers, &CONTENT_RANGE)
            .and_then(parse_content_range)
            .ok_or_else(unusable)?;
        let total = range
            .total
            .filter(|total| *total <= MAX_SOURCE_CAPACITY)
            .ok_or_else(unusable)?;
        if range.first != first || range.last != last || is_content_encoded(headers) {
            return Err(unusable());
        }
        let validator = Validator::choose(headers);
        let contradicts_pin = pinned.is_some_and(|pinned| pinned.contradicted_by(headers));
        if response
            .body()
            .content_length()
            .is_some_and(|length| length != wanted)
        {
            return Err(unusable());
        }

        // Exactly the bytes asked for: fewer is a connection that ended
        // early, and one more is a reply that is not the range it said it
        // was. Reading to the end is also what lets the connection be kept
        // for the next request.
        let mut body = response.body_mut().as_reader();
        let mut filled = 0;
        while filled < buf.len() {
            match body.read(&mut buf[filled..]) {
                Ok(0) => return Err(Attempt::ConnectionLost(io::ErrorKind::UnexpectedEof)),
                Ok(read) => filled += read,
                Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
                Err(err) => return Err(classify(ureq::Error::from(err))),
            }
        }
        let mut excess = [0u8; 1];
        loop {
            match body.read(&mut excess) {
                Ok(0) => break,
                Ok(_) => return Err(unusable()),
                Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
                Err(err) => return Err(classify(ureq::Error::from(err))),
            }
        }
        Ok(Reply::Partial {
            total,
            validator,
            contradicts_pin,
        })
    }

    /// Ask for the whole source and read none of it.
    ///
    /// No `Range` and no `If-Range`, so a server that serves ranges and one
    /// that does not answer the same way: a `200` carrying everything. The
    /// body comes back unread because the file it is destined for arrives
    /// later, on the request that asks for the pouring.
    ///
    /// `timeout` is spent differently here than on a window, and that is the
    /// point of the two being separate requests. A window is bounded
    /// end-to-end, because a window has a size this process chose and a reply
    /// that takes longer than an attempt is a server that has stalled. A body
    /// is as large as the object, which nobody here chose, so an end-to-end
    /// bound on it would refuse large objects for being large. What is bounded
    /// instead is the wait for the headers and the wait for each piece of the
    /// body: a server that stops sending is still an answer rather than a
    /// process waiting for ever, and a server that keeps sending may take as
    /// long as its object takes.
    fn whole(&self, timeout: Duration) -> Result<Reply, Attempt> {
        let unusable = || Attempt::Final(Failure::new(Status::IoError, Class::UnusableReply));
        let response = self
            .agent
            .get(&self.url)
            .config()
            .timeout_send_request(Some(timeout))
            .timeout_recv_response(Some(timeout))
            .timeout_per_read(Some(timeout))
            .build()
            .header(HOST, &self.host)
            .call()
            .map_err(classify)?;

        let status = response.status().as_u16();
        if status != 200 {
            return Ok(Reply::Other(status));
        }
        // A coding applied to the body would make the copy a copy of
        // something else, exactly as it would make a range a range of
        // something else.
        if is_content_encoded(response.headers()) {
            return Err(unusable());
        }
        let declared = response.body().content_length();
        // A length no object can have is a malformed answer rather than a
        // large object, which is the reasoning the same bound carries where a
        // `Content-Range` states a total.
        if declared.is_some_and(|length| length > MAX_SOURCE_CAPACITY) {
            return Err(unusable());
        }
        Ok(Reply::Whole {
            declared,
            body: response.into_body(),
        })
    }

    /// Ask the privileged side for a new connection, and wait for it.
    ///
    /// The request names no address, because this process knows none: the
    /// privileged side connects again to the address it pinned. Any answer
    /// but a descriptor is the end of the read, and it is always
    /// [`Status::Network`] -- why the privileged side declined is its own
    /// business and stays on its side.
    fn replace_connection(&mut self) -> Result<(), Failure> {
        let refused = |detail| Failure::with(Status::Network, Class::ReplacementRefused, detail);
        self.replacements = self.replacements.saturating_add(1);
        let id = u64::from(self.replacements);
        self.control
            .send(&ReconnectRequest::new(id, self.replacements).encode())
            .map_err(|err| refused(Detail::Kind(err.kind())))?;

        // A little longer than a reply, so that a datagram that is not one
        // is refused by its length rather than read as one.
        let mut datagram = [0u8; RECONNECT_REPLY_LEN + 8];
        let (len, mut descriptors) = self
            .control
            .recv_with_fds(&mut datagram, RECONNECT_REPLY_FD_COUNT)
            .map_err(|err| refused(Detail::Kind(err.kind())))?;
        let reply = ReconnectReply::decode(&datagram[..len]).map_err(|_| refused(Detail::None))?;
        if reply.id != id
            || expect_fd_count("reconnect reply", reply.expected_fds(), descriptors.len()).is_err()
        {
            return Err(refused(Detail::None));
        }
        match (reply.status, descriptors.pop()) {
            (Status::Ok, Some(descriptor)) => {
                self.link.hand_over(descriptor);
                Ok(())
            }
            _ => Err(refused(Detail::None)),
        }
    }
}

/// A source read over HTTP, pinned to what it was when it was opened.
pub struct HttpSource<'a> {
    wire: Wire<'a>,
    capacity: u64,
    reach: Reach,
}

/// How the bytes of an open source are got at.
///
/// The privileged side decided which of these it is before the source was
/// opened, and the fetcher cannot move between them: a source opened to be
/// read a window at a time has no body put aside, and one opened to be poured
/// out was never asked for a range or pinned to anything.
enum Reach {
    /// A window at a time, each request made conditional on this validator.
    Windows(Validator),
    /// Once, whole: the body of the reply that opened the source, waiting for
    /// a file to be written to.
    Whole {
        /// What `Content-Length` said, or `None` when the server did not say.
        /// Without it a copy cannot be measured, so there is nothing to pour.
        declared: Option<u64>,
        /// Taken by the drain that writes it out, so that a second request to
        /// pour the same body finds nothing rather than a body already read.
        body: Option<Body>,
    },
}

impl<'a> HttpSource<'a> {
    /// Open the source: one ranged request, which sizes it and pins it.
    ///
    /// `_confined` is the proof that this process has already confined
    /// itself. Nothing here uses it; it is required so that sending the first
    /// byte to a server, and parsing the first byte from one, cannot be
    /// written before the confinement is applied.
    pub fn open(
        _confined: &Confined,
        control: &'a SeqPacketSocket,
        request: &OpenRequest,
        stream: OwnedFd,
        reporter: &'a Reporter,
        limits: Limits,
    ) -> Result<Self, Failure> {
        let mut wire = Wire::new(control, request, stream, reporter, limits)?;
        if request.drains() {
            return Self::opened_whole(wire);
        }
        let mut first_byte = [0u8; 1];
        let opened = wire.exchange(&mut Ask::Window {
            first: 0,
            buf: &mut first_byte,
            pinned: None,
        })?;
        // Whatever the open spent is the open's. The first read is a read of
        // its own and starts with the whole of what a read is given.
        wire.answered();
        match opened {
            Reply::Partial {
                total, validator, ..
            } => match validator {
                Some(validator) => Ok(Self {
                    wire,
                    capacity: total,
                    reach: Reach::Windows(validator),
                }),
                // Its own status, and not the one a redirect gets: the
                // privileged side writes one sentence per status, and this
                // refusal has to be able to say what the source lacks.
                None => Err(Failure::new(Status::NotPinnable, Class::NoValidator)),
            },
            Reply::Other(status) => Err(refusal_at_open(status)),
            // A reply of a shape the request cannot produce. The arm exists
            // because the type of a reply spans both kinds of request.
            Reply::Whole { .. } => Err(Failure::new(Status::IoError, Class::UnusableReply)),
        }
    }

    /// Open a source that is to be poured into a file: one request for all of
    /// it, and the body put aside until there is somewhere to put it.
    ///
    /// Neither of the refusals the windowed open makes is waived here, and
    /// that distinction is worth the words. A `200` is not a server ignoring a
    /// range, because no range was sent; a missing validator pins nothing
    /// against a later read, because the later reads are reads of the copy.
    /// What is required in their place is a declared length, and a source
    /// without one is still refused -- not here, but by the pouring, which is
    /// where the privileged side learns it and where nothing has been written.
    fn opened_whole(mut wire: Wire<'a>) -> Result<Self, Failure> {
        let opened = wire.exchange(&mut Ask::Whole)?;
        wire.answered();
        match opened {
            Reply::Whole { declared, body } => Ok(Self {
                wire,
                // Nothing downstream sizes a device from this: the privileged
                // side measures the file it made. It is carried so that the
                // length the source declared is one of the figures that
                // measurement can be compared with.
                capacity: declared.unwrap_or(0),
                reach: Reach::Whole {
                    declared,
                    body: Some(body),
                },
            }),
            // Including a `206`, which is a server answering a question that
            // was not asked and so cannot be read as the range it claims.
            Reply::Other(status) => Err(refusal_at_open(status)),
            Reply::Partial { .. } => Err(Failure::new(Status::IoError, Class::UnusableReply)),
        }
    }
}

impl Source for HttpSource<'_> {
    fn capacity(&self) -> u64 {
        self.capacity
    }

    /// The request is answered, so what it spent of its deadline and of its
    /// attempts is not charged to the next one. A request that failed leaves
    /// both standing, which is why this is the serving loop's call to make
    /// and not a read's.
    fn answered(&mut self) {
        self.wire.answered();
    }

    fn identity(&self) -> Identity {
        match &self.reach {
            Reach::Windows(validator) => validator.identity(),
            Reach::Whole { .. } => Identity::WholeBody,
        }
    }

    fn read_at(&mut self, buf: &mut [u8], offset: u64) -> Result<usize, Failure> {
        // A source opened to be poured out serves no read at all. It cannot:
        // its server answers no range, which is why it was poured, and what
        // the bytes are read from afterwards is the file rather than this
        // process.
        let Reach::Windows(validator) = &self.reach else {
            return Err(Failure::new(Status::RangeUnsupported, Class::RangeIgnored));
        };
        // All of what is asked for inside the capacity, or a failure: a
        // reply shorter than its range is a connection that broke, never a
        // short read to hand on.
        let available = self.capacity.saturating_sub(offset);
        let want = usize::try_from(available)
            .unwrap_or(usize::MAX)
            .min(buf.len());
        if want == 0 {
            return Ok(0);
        }
        match self.wire.exchange(&mut Ask::Window {
            first: offset,
            buf: &mut buf[..want],
            pinned: Some(validator),
        })? {
            Reply::Partial {
                total,
                contradicts_pin,
                ..
            } => {
                if total != self.capacity || contradicts_pin {
                    return Err(Failure::new(Status::SourceChanged, Class::SourceChanged));
                }
                Ok(want)
            }
            Reply::Other(status) => Err(refusal_after_open(status)),
            Reply::Whole { .. } => Err(Failure::new(Status::IoError, Class::UnusableReply)),
        }
    }

    /// Pour the body this source was opened with into `file`.
    ///
    /// Three things have to agree before the privileged side can treat the
    /// copy as the object: the length the source declared, the count returned
    /// here, and the size of the file, which only the privileged side can
    /// measure. This checks the first two against each other, because a body
    /// that ended early is the failure this side can name -- and names as a
    /// short read rather than as a success with a smaller number, since a
    /// short copy parsed as a whole image is a corrupt image wearing a
    /// network's clothes.
    fn drain_to(&mut self, file: BorrowedFd<'_>, block: usize) -> Drained {
        let Reach::Whole { declared, body } = &mut self.reach else {
            return Drained::refused(Failure::new(Status::BadRequest, Class::NotDrainable));
        };
        let Some(declared) = *declared else {
            return Drained::refused(Failure::new(Status::NoContentLength, Class::NoLength));
        };
        let Some(body) = body.take() else {
            return Drained::refused(Failure::new(Status::BadRequest, Class::AlreadyDrained));
        };

        let drained = pour(&mut body.into_reader(), file, block, &|err| {
            match classify(ureq::Error::from(err)) {
                Attempt::Final(failure) => failure,
                // A connection that failed part-way cannot be picked up where
                // it stopped: resuming needs a range, and a source that served
                // one would never have been poured out.
                Attempt::ConnectionLost(kind) => {
                    Failure::with(Status::Network, Class::DrainInterrupted, Detail::Kind(kind))
                }
            }
        });
        match (drained.outcome, disagreement(drained.written, declared)) {
            (Ok(()), None) => Drained::whole(drained.written),
            (Ok(()), Some(failure)) => Drained::broke_off(drained.written, failure),
            (Err(failure), _) => Drained::broke_off(drained.written, failure),
        }
    }
}

/// Receive the open request and the init request, open the source, and
/// answer the init with the size the source turned out to have.
///
/// Returns the source and the settled block size, or `None` if the peer
/// closed the socket before asking for anything.
///
/// Both of the peer's datagrams are read before anything is sent to the
/// server, and before any refusal is sent to the peer. The privileged side
/// sends its open request and then its init request without waiting between
/// them, and reads one reply; a refusal sent before the second datagram was
/// taken could find this process gone by the time the privileged side sent
/// it, and be lost behind a broken pipe.
pub fn open<'a>(
    confined: &Confined,
    socket: &'a SeqPacketSocket,
    max_datagram: u32,
    reporter: &'a Reporter,
    limits: Limits,
) -> io::Result<Option<(HttpSource<'a>, u32)>> {
    let mut opening = vec![0u8; MAX_OPEN_REQUEST_LEN];
    let received = socket.recv_with_fds(&mut opening, OPEN_REQUEST_FD_COUNT);
    if matches!(received, Ok((0, _))) {
        say(&"the peer closed the socket before opening a source");
        return Ok(None);
    }
    let mut init = [0u8; crate::REQUEST_BUFFER];
    // A refusal here for the same reason the refused-open arm below carries
    // one: every path out of this function that is not the peer closing its
    // end owes the peer an answer. `recv` turns an overlong init datagram
    // into `InvalidData`, and returning on it with nothing sent would leave
    // the privileged side to infer a protocol error from a closed socket.
    let init_len = match socket.recv(&mut init) {
        Ok(init_len) => init_len,
        Err(err) => {
            refuse(socket, Status::BadRequest);
            return Err(err);
        }
    };
    if init_len == 0 {
        say(&"the peer closed the socket before the init exchange");
        return Ok(None);
    }

    let (len, mut descriptors) = match received {
        Ok(received) => received,
        // A datagram the socket layer itself refused: too long, too many
        // descriptors, or a control message that is not descriptors. The
        // peer is still owed an answer.
        Err(err) => {
            refuse(socket, Status::BadRequest);
            return Err(err);
        }
    };
    let request = match OpenRequest::decode(&opening[..len]) {
        Ok(request) => request,
        Err(err) => return Err(crate::refuse_init(socket, err)),
    };
    if let Err(err) = expect_fd_count("open request", OPEN_REQUEST_FD_COUNT, descriptors.len()) {
        return Err(crate::refuse_init(socket, err));
    }
    let Some(stream) = descriptors.pop() else {
        refuse(socket, Status::BadRequest);
        return Err(io::Error::other("the open request carried no descriptor"));
    };
    let init_request = match InitRequest::decode(&init[..init_len]) {
        Ok(init_request) => init_request,
        Err(err) => return Err(crate::refuse_init(socket, err)),
    };
    let block_size = match negotiate_block_size(max_datagram, init_request.max_datagram) {
        Ok(block_size) => block_size,
        Err(err) => return Err(crate::refuse_init(socket, err)),
    };

    match HttpSource::open(confined, socket, &request, stream, reporter, limits) {
        Ok(source) => {
            socket.send(&InitReply::new(Status::Ok, block_size, source.capacity()).encode())?;
            Ok(Some((source, block_size)))
        }
        Err(failure) => {
            refuse(socket, failure.status);
            // The sentence and the detail are this process's own: a class has
            // fixed text and a detail cannot hold a string.
            Err(io::Error::other(format!(
                "the source could not be opened: {}{}",
                failure.class.sentence(),
                failure.detail
            )))
        }
    }
}

/// Answer the init exchange with a refusal, which is the only reply an open
/// that failed gets.
fn refuse(socket: &SeqPacketSocket, status: Status) {
    if let Err(err) = socket.send(&InitReply::new(status, 0, 0).encode()) {
        say(&format_args!(
            "could not report the refusal to the peer: {err}"
        ));
    }
}

#[cfg(test)]
mod replay;
#[cfg(test)]
mod tests;
