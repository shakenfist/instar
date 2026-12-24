//! Telling a URL from a path on an instar input, and serving either through a
//! fetcher.
//!
//! An input argument is either a filesystem path, exactly as it has always
//! been, or a URL that names where the bytes live. Deciding which has to happen
//! before anything is opened, because the wrong guess produces the wrong error:
//! `instar info https://example.com/disk.qcow2` would otherwise fail with "No
//! such file or directory", telling the user their file is missing rather than
//! that the feature is not built.
//!
//! The rule is deliberately mechanical. An argument that starts with a scheme
//! (a letter, then letters, digits, `+`, `-` or `.`) followed by `://` is a
//! URL. Anything else is a path, so a file called `weird:name` or `c:foo`
//! still opens, because without the `//` there is no URL here.
//!
//! The parse is by hand rather than through a URL or regex crate: instar's
//! dependency tree is part of its attack surface, and what is accepted is a
//! narrow `file://` and an `http`/`https` URL reduced to the host, port,
//! `Host` value and request target a request needs, for which the rest of RFC
//! 3986 would be machinery nothing uses. The `http` parser is in [`url`],
//! beside the address policy in [`address`] and the resolving, pinning and
//! connecting in [`connect`], because a URL parser, a deny list and a
//! connector are three separate things.
//!
//! # The fetcher that serves an input
//!
//! Classifying a string opens nothing and starts nothing. Serving the input it
//! names does both. [`spawn_file_fetcher`] opens the file with the invoking
//! user's authority, starts `instar-fetch` with that descriptor and one end of
//! a `SOCK_SEQPACKET` socketpair, and returns a [`RemoteSource`] owning the
//! child and the client to it together. A remote input takes the same shape
//! through [`connect::spawn_remote_fetcher`], which differs only in what the
//! child is handed: a connected socket instead of a file, after an address
//! has been resolved, screened and pinned on this side.
//!
//! Three things about that child are worth saying here rather than leaving to
//! be inferred:
//!
//! * **It is started before the VM it serves opens `/dev/kvm`.** A child
//!   cannot inherit a descriptor its parent has not opened, so the ordering
//!   does not depend on anyone remembering a flag, or on a dependency's
//!   default. `compare` resolves two inputs and is the exception: its second
//!   fetcher starts after the first input's VM has opened and closed a
//!   `/dev/kvm`. That handle is a local that has dropped by then, and the KVM
//!   crate's close-on-exec default is the backstop.
//! * **It holds five descriptors to serve a read, and six while draining:**
//!   the three standard ones, its socket, and the file -- or, for a remote
//!   input, the connection, which arrives over the socket instead of across
//!   the `exec`. A `--spool` drain is handed the spool file over the socket
//!   too and holds it alongside the connection. Everything it is handed is
//!   something the sandbox would otherwise have to take back off it.
//! * **It is confined before its first instruction, and again once it is
//!   running.** What only a parent can set -- the resource limits, and the
//!   promise that no `exec` of its can gain privilege -- is set between the
//!   `fork` and the `exec`. The policies that have to come later, because a
//!   filesystem denial applied before `exec` would stop the `exec` itself,
//!   are applied by the fetcher to itself; this side decides which of those
//!   the running kernel can provide and names them on the command line, so
//!   the child applies what it was told or fails, and never quietly nothing.
//! * **It is reaped by a `Drop`,** not by a call at the end of an operation,
//!   because the paths that most need reaping are the ones nobody writes
//!   down. `std::process::exit` is the one path a `Drop` cannot cover, so an
//!   operation serving a remote input returns its errors through `main`.

use std::io;
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::{Child, ExitStatus};
use std::time::{Duration, Instant};

use fetch_protocol::{FetchClient, Scheme};

mod address;
mod confine;
mod connect;
mod input;
mod progress;
mod scope;
mod spawn;
mod spool;
mod url;

use progress::ReadProgress;

use url::parse_http_url;

// A field of `InputSource`, so it is reachable wherever that enum is.
pub use url::RemoteTarget;

// Starting a fetcher for a local file. The remote half lives in [`connect`],
// beside the resolving and pinning it depends on.
pub use spawn::spawn_file_fetcher;

// The host-side reads of an input, which an operation asks for by name
// rather than performing itself.
pub use input::{
    input_display, input_display_unredacted, open_info_input, reads_as_vmdk_descriptor,
    vmdk_flat_preflight, OpenedInput,
};

// Which argument of which operation may name a URL. Consulted once, before
// a subcommand runs, rather than by each operation for itself.
pub use scope::{check_input_file_type, check_url_scope};

// `--spool`, which every subcommand that may be given a URL flattens into
// its own arguments, and the copy it writes, which the backing store over
// that copy takes over together with its removal.
pub use spool::{SpoolArgs, SpoolCleanup, SpoolFile};

/// What an input argument turned out to be.
#[derive(Debug, PartialEq, Eq)]
pub enum InputSource {
    /// An ordinary filesystem path, to be opened as instar always has.
    Path(PathBuf),
    /// A `file://` URL, reduced to the absolute path it names. The path is
    /// not percent-decoded: a `%` anywhere in the URL is refused instead, so
    /// the text the user typed and the path that is opened cannot differ.
    FileUrl(PathBuf),
    /// An `http` or `https` URL, parsed into the parts a request needs. The
    /// first input with no path at all, which is why it is a variant and not
    /// another way of arriving at one: every host-side read that stats the
    /// input, resolves a sibling of it or walks a chain from it has to be
    /// answered or refused for this variant rather than quietly given a path
    /// that does not exist.
    Url(RemoteTarget),
}

impl InputSource {
    /// The local path this input reduces to, or the refusal for one that has
    /// none.
    ///
    /// An operation that may serve a remote input reads it through the
    /// protocol and so does not ask for this. What asks for it is a host-side
    /// read that only a path can answer, and this is the one place that says
    /// what happens to an input that has not got one. Which operations may be
    /// given a URL in the first place is not decided here: the `scope` module
    /// decides that for the whole command line before a subcommand runs, so
    /// an argument that reaches this with a URL has already passed that
    /// policy.
    pub fn local_path(&self) -> Result<&Path, String> {
        match self {
            Self::Path(path) | Self::FileUrl(path) => Ok(path),
            Self::Url(target) => Err(target.unsupported_here()),
        }
    }
}

/// The sentence shown for each scheme that is recognised but not served,
/// keyed by lowercase scheme. This is the one place that says which schemes
/// exist, so enabling one is an edit to this table and nowhere else.
///
/// The table is keyed by scheme and nothing else, and [`classify_input`]
/// takes no operation, deliberately: which operations may be given a URL is
/// a separate question with a separate answer per argument, and it is
/// answered by the `scope` module, which has the parsed command line. So a
/// refusal worded for an operation is an edit there, not a parameter here.
///
/// `http` and `https` were here and are not: they are parsed now, and an
/// input instar understands but has no local path for is refused by
/// [`RemoteTarget::unsupported_here`]. What changed for those two schemes is
/// where the refusal comes from, not that there is one.
const REFUSED_SCHEMES: &[(&str, &str)] = &[
    (
        "s3",
        "instar does not accept s3:// inputs yet; pass a local path",
    ),
    (
        "nbd",
        "instar does not accept nbd:// inputs yet; pass a local path",
    ),
];

/// Returns the length of the scheme if `arg` begins with `scheme://`, where a
/// scheme is `[A-Za-z][A-Za-z0-9+.-]*`.
fn url_scheme_len(arg: &str) -> Option<usize> {
    let bytes = arg.as_bytes();
    if !bytes.first()?.is_ascii_alphabetic() {
        return None;
    }
    let len = bytes
        .iter()
        .position(|b| !(b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.')))
        .unwrap_or(bytes.len());
    if arg[len..].starts_with("://") {
        Some(len)
    } else {
        None
    }
}

/// Parses the part of a `file://` URL after the scheme: an empty authority or
/// `localhost`, then an absolute path. A query, a fragment, a percent escape,
/// a NUL, or any other authority is refused, because each would make the path
/// that is opened differ from the one the user wrote or reach a different host.
fn parse_file_url(rest: &str) -> Result<PathBuf, String> {
    let refuse = |why: &str| {
        Err(format!(
            "instar cannot use the input file://{}: {}",
            rest, why
        ))
    };
    if rest.contains('?') {
        return refuse("a query string is not supported");
    }
    if rest.contains('#') {
        return refuse("a fragment is not supported");
    }
    if rest.contains('%') {
        return refuse("percent escapes are not supported");
    }
    if rest.contains('\0') {
        return refuse("a NUL byte is not allowed");
    }
    let path = match rest.find("/") {
        Some(slash) => {
            let authority = &rest[..slash];
            if !authority.is_empty() && !authority.eq_ignore_ascii_case("localhost") {
                return refuse("only an empty or localhost host is supported");
            }
            &rest[slash..]
        }
        // No slash at all: either `file://localhost` with no path, or a bare
        // word that is a relative path or a host. Neither is absolute.
        None => {
            return refuse(
                if rest.is_empty() || rest.eq_ignore_ascii_case("localhost") {
                    "no path was given"
                } else {
                    "the path must be absolute"
                },
            );
        }
    };
    Ok(PathBuf::from(path))
}

/// Classifies an input argument as a plain path or a `file://` URL, or refuses
/// it with a sentence fit to show the user.
///
/// The scheme is compared case-insensitively, as RFC 3986 says to. Every URL
/// scheme other than `file`, `http` and `https` is refused by name, using the
/// sentence in [`REFUSED_SCHEMES`] or a generic one for a scheme not in it.
///
/// Classifying an `http` or `https` URL does not resolve anything and does not
/// connect to anything. It parses, which is what makes a refusal for a URL
/// that cannot be used say which part of it was wrong; the address policy runs
/// later, after resolution, in [`connect`].
pub fn classify_input(arg: &str) -> Result<InputSource, String> {
    let Some(len) = url_scheme_len(arg) else {
        return Ok(InputSource::Path(PathBuf::from(arg)));
    };
    let scheme = arg[..len].to_ascii_lowercase();
    let rest = &arg[len + 3..];
    match scheme.as_str() {
        "file" => return parse_file_url(rest).map(InputSource::FileUrl),
        "http" => return parse_http_url(Scheme::Http, rest).map(InputSource::Url),
        "https" => return parse_http_url(Scheme::Https, rest).map(InputSource::Url),
        _ => {}
    }
    match REFUSED_SCHEMES.iter().find(|(name, _)| *name == scheme) {
        Some((_, sentence)) => Err((*sentence).to_string()),
        None => Err(format!(
            "instar does not accept {}:// inputs; pass a local path",
            scheme
        )),
    }
}

/// How long a fetcher is given to notice its socket has closed and exit by
/// itself before it is killed.
///
/// A fetcher that needs the kill is a bug in the fetcher. The bound is here
/// because the alternative is worse: a reap that waits for ever turns that
/// bug into every instar run hanging as it exits.
const REAP_GRACE: Duration = Duration::from_secs(2);

/// How often the reap looks to see whether the child has gone.
const REAP_POLL: Duration = Duration::from_millis(10);

/// A fetcher serving one input, and the client that talks to it.
///
/// The two are owned together because they are one lifetime: the client is
/// the only way to reach the child, and closing the client's socket is how
/// the child is told to stop. Dropping this does both, in that order, so no
/// caller has to remember to -- which is what makes the child reaped on the
/// paths nobody writes down, a `?` out of the middle of an operation or a
/// panic in the vCPU loop. The one path a `Drop` cannot cover is
/// `std::process::exit`, so an operation that serves a remote input must
/// return its errors through `main` instead of exiting under them.
#[derive(Debug)]
pub struct RemoteSource {
    /// The fetcher. Nothing else reaps it: `Child`'s own drop deliberately
    /// does not wait, so this type's `Drop` is the difference between an
    /// exited child and a zombie on every run.
    child: Child,
    /// The client. In an `Option` only so that `Drop` can close the socket
    /// before waiting for the child that is reading it; it is `Some` for the
    /// whole of the value's useful life, and `None` only while it is being
    /// torn down or if the init exchange never completed.
    client: Option<FetchClient>,
    /// What has been read from this input, and what the user has been told
    /// about it. Per-source because the final line belongs to the end of this
    /// source's life, which is this type's `Drop` and nothing else's.
    progress: ReadProgress,
    /// How the fetcher exited, once something has waited for it.
    ///
    /// Kept because the status can be wanted twice: once by whoever asked
    /// [`RemoteSource::settle`] why an exchange failed, and once by the drop
    /// that reports a child which was killed. A `wait` answers only the first
    /// caller.
    exited: Option<ExitStatus>,
}

impl RemoteSource {
    /// A source owning `child`, with no client until the init exchange
    /// produces one.
    ///
    /// Separate from attaching the client so that a caller can own the child
    /// -- and therefore be certain of reaping it -- before running the
    /// fallible exchange that produces the client.
    fn new(child: Child) -> Self {
        Self {
            child,
            client: None,
            // Replaced wholesale once the capacity is known; a source whose
            // init never completes reads nothing and reports nothing.
            progress: ReadProgress::new(0),
            exited: None,
        }
    }

    /// Adopt the client the init exchange produced.
    ///
    /// The progress counter is built here rather than in [`new`] because this
    /// is the first moment the capacity it counts against exists, and the
    /// first moment a byte could be read.
    ///
    /// [`new`]: RemoteSource::new
    fn attach_client(&mut self, client: FetchClient) {
        self.progress = ReadProgress::new(client.capacity());
        self.client = Some(client);
    }

    /// The client, for reading the input's bytes.
    pub fn client_mut(&mut self) -> &mut FetchClient {
        self.client
            .as_mut()
            .expect("the client is taken only when the source is settled or dropped, and nothing reads it after")
    }

    /// The byte counter, for the read path to tell what it served.
    pub fn progress_mut(&mut self) -> &mut ReadProgress {
        &mut self.progress
    }

    /// The size of the input in bytes, as the fetcher advertised it at init.
    ///
    /// This, rather than a `stat` of the path, is the number a device built
    /// on this source should be given: it is the only size a fetcher reading
    /// from somewhere other than a local file will be able to report, so
    /// taking it from the protocol now is what keeps this code honest while
    /// there is still a local file to check it against.
    pub fn capacity(&self) -> u64 {
        self.client
            .as_ref()
            .expect("the client is taken only when the source is settled or dropped, and nothing reads it after")
            .capacity()
    }

    /// The fetcher's process id, for the tests that inspect what the child
    /// holds. Everything else reaches the child through the client, so this
    /// is gated rather than merely excused from the dead-code warning: a
    /// production caller would fail to compile and be reconsidered.
    #[cfg(test)]
    pub fn pid(&self) -> u32 {
        self.child.id()
    }

    /// End the fetcher now and say how it exited, or `None` if it has not.
    ///
    /// What [`Drop`] does to stop the child, asked for early because a failed
    /// exchange has one explanation the protocol cannot carry: a fetcher the
    /// kernel killed says nothing at all, the socket simply stops answering,
    /// and the signal is the only account of it anybody has. A caller that
    /// has to tell the file-size limit doing its job from the sandbox failing
    /// asks here.
    ///
    /// It costs nothing extra. Closing the socket is how the fetcher is told
    /// to stop and the wait is the one the drop would have made; the drop
    /// still says its piece about a child that was killed, from the status
    /// this recorded.
    pub fn settle(&mut self) -> Option<ExitStatus> {
        let _ = self.client.take();
        self.exited = self.wait_out_the_grace().ok().flatten();
        self.exited
    }

    /// Wait up to [`REAP_GRACE`] for the child, polling every
    /// [`REAP_POLL`].
    ///
    /// `Ok(None)` is the grace having run out with the child still there,
    /// which is the case a kill answers; `Err` is a child that cannot be
    /// waited for, and so also cannot be confirmed killed.
    fn wait_out_the_grace(&mut self) -> io::Result<Option<ExitStatus>> {
        if let Some(status) = self.exited {
            return Ok(Some(status));
        }
        let started = Instant::now();
        loop {
            match self.child.try_wait()? {
                Some(status) => return Ok(Some(status)),
                None if started.elapsed() >= REAP_GRACE => return Ok(None),
                None => std::thread::sleep(REAP_POLL),
            }
        }
    }
}

/// The name of `signal`, for the handful a fetcher could plausibly die on.
///
/// A table rather than `strsignal`, which would mean a pointer from the C
/// library to read and a locale to render it in: the number is printed in
/// every case, so an unnamed signal is still identified, and what the name
/// buys is that the common ones are recognisable without a lookup.
fn signal_name(signal: i32) -> Option<&'static str> {
    Some(match signal {
        libc::SIGSYS => "SIGSYS",
        libc::SIGSEGV => "SIGSEGV",
        libc::SIGBUS => "SIGBUS",
        libc::SIGILL => "SIGILL",
        libc::SIGFPE => "SIGFPE",
        libc::SIGABRT => "SIGABRT",
        libc::SIGKILL => "SIGKILL",
        libc::SIGTERM => "SIGTERM",
        libc::SIGINT => "SIGINT",
        libc::SIGHUP => "SIGHUP",
        libc::SIGQUIT => "SIGQUIT",
        libc::SIGPIPE => "SIGPIPE",
        libc::SIGXCPU => "SIGXCPU",
        libc::SIGXFSZ => "SIGXFSZ",
        _ => return None,
    })
}

/// What to tell the operator about a fetcher that has been reaped, or `None`
/// where there is nothing to tell.
///
/// A fetcher that exited by itself, with any status, says nothing here: a
/// clean exit is the normal end of a run, and a failure it reports through the
/// protocol has already reached the user as a sentence this side wrote from a
/// status. A fetcher killed by a signal is the case this exists for, because
/// the protocol carries nothing at all in that case -- the socket simply stops
/// answering -- and the signal is the only description of what happened that
/// anybody has.
///
/// `SIGSYS` gets its own sentence because it has a single cause: the fetcher
/// reached a system call its own policy does not allow. That is this program's
/// mistake and not the user's, and saying so is the difference between a bug
/// that gets reported and a user who concludes their image is broken.
///
/// `SIGXFSZ` gets its own sentence for the opposite reason: it is the one
/// signal here that is working as intended. A fetcher pouring a source into a
/// spool file runs under an `RLIMIT_FSIZE` the privileged side set, and the
/// way that limit refuses an oversized object is by killing the process. Told
/// in the words a crash gets, it would read as the sandbox having failed on
/// an object one byte too large.
///
/// The signals a user sends -- an interrupt from the terminal, a hangup, a
/// quit, a polite termination -- get a sentence of their own too, because a
/// Ctrl-C reaches every process in the foreground group and the fetcher may be
/// reaped before instar itself goes. Told in the same words as a crash, it
/// would read as the fetcher misbehaving when somebody had stopped it.
///
/// Said whatever verbosity the caller asked for. A child killed by a signal is
/// abnormal by definition, the operation it was serving has already failed by
/// the time this is known, and a diagnosis that only appears if the user
/// happens to run the command again with another flag is a diagnosis nobody
/// gets. The runs that are required to be silent on stderr are the ones that
/// succeed, and on those this returns `None`.
fn reaped_fetcher_note(pid: u32, status: ExitStatus) -> Option<String> {
    let signal = status.signal()?;
    let named = match signal_name(signal) {
        Some(name) => format!("signal {signal} ({name})"),
        None => format!("signal {signal}"),
    };
    if signal == libc::SIGSYS {
        return Some(format!(
            "instar: the fetcher (pid {pid}) was killed by {named}, which means it made a system \
             call its sandbox does not allow. That is a bug in instar rather than anything wrong \
             with the input or the way it was invoked, and the input it was serving was not read \
             to the end"
        ));
    }
    if signal == libc::SIGXFSZ {
        return Some(format!(
            "instar: the fetcher (pid {pid}) was stopped by {named}, which means the copy it was \
             writing reached the size limit instar set on it before it started. That is the \
             limit doing its job rather than anything wrong with the fetcher or with instar's \
             sandbox, and the run's own error says what the limit was"
        ));
    }
    if matches!(
        signal,
        libc::SIGINT | libc::SIGHUP | libc::SIGQUIT | libc::SIGTERM
    ) {
        return Some(format!(
            "instar: the fetcher (pid {pid}) was stopped by {named}, a signal sent to interrupt \
             it rather than one it raised itself, and the input it was serving was not read to \
             the end"
        ));
    }
    Some(format!(
        "instar: the fetcher (pid {pid}) was killed by {named} rather than exiting when its \
         socket closed; the input it was serving was not read to the end"
    ))
}

impl Drop for RemoteSource {
    fn drop(&mut self) {
        // The last line of the progress display, before anything else this
        // teardown might print. `Drop` is the only honest place for it: the
        // operations do not share an "the input is finished with" moment --
        // a read can be the last one because the image was converted, because
        // the guest refused it, or because a `?` unwound out of the middle --
        // and this is the one point every one of those passes through. It
        // runs before the reap so that the line is not interleaved with a
        // note about a killed fetcher, and `finish` is idempotent and silent
        // for a source that read nothing.
        self.progress.finish();

        // Closing the socket is how the fetcher is asked to stop: its `recv`
        // returns zero and it exits zero. Nothing is sent to it, because a
        // message would need an answer and the point here is to stop waiting
        // on this child, not to start.
        let _ = self.client.take();

        let started = Instant::now();
        match self.wait_out_the_grace() {
            Ok(Some(status)) => {
                // The status is the only account of a fetcher that was
                // killed, so it is read here rather than discarded: this is
                // the last moment it exists.
                if let Some(note) = reaped_fetcher_note(self.child.id(), status) {
                    eprintln!("{note}");
                }
                return;
            }
            Ok(None) => {}
            Err(err) => {
                // Nothing useful is left to do: the child cannot be waited
                // for, so it also cannot be confirmed killed.
                eprintln!(
                    "instar: could not wait for the fetcher (pid {}): {err}",
                    self.child.id()
                );
                return;
            }
        }

        let pid = self.child.id();
        let Ok(raw_pid) = libc::pid_t::try_from(pid) else {
            // Unreachable: the pid came from this process's own fork. There
            // is no safe fallback, because a wrong pid_t is another process.
            eprintln!("instar: the fetcher's pid {pid} is not a pid this process can signal");
            return;
        };
        // SAFETY: raw_pid is this process's own child and has not been
        // waited for, so the kernel still holds the pid against it and it
        // cannot have been reused by something else.
        unsafe { libc::kill(raw_pid, libc::SIGKILL) };
        eprintln!(
            "instar: the fetcher (pid {pid}) ignored its closed socket for {:?}; killed it",
            started.elapsed()
        );
        // Bounded by the SIGKILL above, which nothing can block or ignore.
        let _ = self.child.wait();
    }
}

/// Helpers for any module's tests that need a real fetcher.
///
/// They live outside `mod tests` because the backing store's tests need them
/// too, and a second copy of the search below is how the two would come to
/// disagree: the one property that matters about it -- that a missing fetcher
/// fails loudly rather than skipping -- is exactly the one a divergent copy
/// would lose, and it would lose it silently, as a green run.
#[cfg(test)]
pub(crate) mod test_support {
    use super::spawn::{spawn_fetcher_binary, FETCHER_BINARY};
    use super::*;

    /// How long a read is given in a test before it is a failure.
    ///
    /// Shorter than the client's operational default, because a test that
    /// hangs for a minute is still a test that hangs.
    pub(crate) const TEST_READ_TIMEOUT: Duration = Duration::from_secs(10);

    /// The byte a fixture holds at `offset`, so that a read answered from the
    /// wrong offset -- or from the wrong descriptor -- is a mismatch rather
    /// than a buffer of zeros that happens to agree.
    pub(crate) fn pattern(offset: u64) -> u8 {
        (offset.wrapping_mul(31).wrapping_add(offset >> 9) & 0xff) as u8
    }

    /// Write a fixture of `len` bytes of [`pattern`] at `path`.
    pub(crate) fn write_fixture(path: &Path, len: u64) {
        let bytes: Vec<u8> = (0..len).map(pattern).collect();
        std::fs::write(path, &bytes).expect("writing the fixture");
    }

    /// The `instar-fetch` binary for a test to spawn.
    ///
    /// `instar-fetch` is a different package, so `CARGO_BIN_EXE_` -- which
    /// cargo defines only for a package's own integration tests -- does not
    /// exist here. What does exist is this test binary's own path, and cargo
    /// links every workspace binary into the profile directory above
    /// wherever it put the test binary: that has been `target/<profile>/deps`
    /// and is `target/<profile>/build/<package>/<hash>/out` on the toolchain
    /// this is pinned to, so the depth is not something to hardcode. Every
    /// ancestor is searched instead, nearest first, which finds the right
    /// profile's fetcher whichever layout the toolchain uses.
    /// `INSTAR_BIN_DIR` is honoured first, exactly as the resolver instar
    /// uses in production honours it.
    ///
    /// Not finding it fails and never skips. A test that skips when its
    /// subject is missing is a green run that proved nothing, so this panics
    /// and names the command that builds what is missing.
    pub(crate) fn fetcher_binary() -> PathBuf {
        let mut candidates = Vec::new();
        if let Some(dir) = std::env::var_os("INSTAR_BIN_DIR") {
            candidates.push(PathBuf::from(dir));
        }
        let exe = std::env::current_exe().expect("this test binary has a path");
        candidates.extend(exe.ancestors().skip(1).map(Path::to_path_buf));

        let mut tried = Vec::new();
        for dir in candidates {
            let candidate = dir.join(FETCHER_BINARY);
            if candidate.is_file() {
                return candidate;
            }
            tried.push(candidate);
        }
        panic!(
            "{FETCHER_BINARY} is at none of {tried:?}; build the workspace with \
             `make instar`, or point INSTAR_BIN_DIR at the directory holding it, and run \
             this test again"
        );
    }

    /// Start the freshly built fetcher on `path`, with reads bounded so that a
    /// fetcher which never answers fails the test instead of holding it for
    /// the client's operational minute.
    pub(crate) fn spawn_test_fetcher(path: &Path) -> RemoteSource {
        let mut source = spawn_fetcher_binary(&fetcher_binary(), path, true)
            .expect("spawn a fetcher on the fixture");
        source
            .client_mut()
            .set_reply_timeout(TEST_READ_TIMEOUT)
            .expect("a ten-second read timeout is accepted");
        source
    }
}

#[cfg(test)]
mod tests {
    use std::io;

    use super::confine::{KernelConfinement, CHILD_MAX_FILES};
    use super::spawn::{
        spawn_fetcher_binary, stage_clear_of_child_fds, CHILD_FILE_FD, CHILD_SOCKET_FD,
        FIRST_STAGING_FD,
    };
    use super::test_support::*;
    use super::*;
    use std::collections::BTreeSet;
    use std::ffi::CString;
    use std::fs::File;
    use std::os::fd::{AsFd, AsRawFd, RawFd};
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::FileExt;

    use tempfile::tempdir;

    fn file_url(arg: &str) -> PathBuf {
        match classify_input(arg) {
            Ok(InputSource::FileUrl(p)) => p,
            other => panic!("{} did not classify as a file URL: {:?}", arg, other),
        }
    }

    fn refusal(arg: &str) -> String {
        match classify_input(arg) {
            Err(e) => e,
            other => panic!("{} was not refused: {:?}", arg, other),
        }
    }

    fn path(arg: &str) {
        assert_eq!(
            classify_input(arg),
            Ok(InputSource::Path(PathBuf::from(arg)))
        );
    }

    #[test]
    fn empty_authority_absolute_path() {
        assert_eq!(file_url("file:///tmp/x"), PathBuf::from("/tmp/x"));
    }

    #[test]
    fn localhost_authority_absolute_path() {
        assert_eq!(file_url("file://localhost/tmp/x"), PathBuf::from("/tmp/x"));
    }

    #[test]
    fn scheme_and_localhost_are_case_insensitive() {
        assert_eq!(file_url("FILE://LocalHost/tmp/x"), PathBuf::from("/tmp/x"));
    }

    #[test]
    fn foreign_authority_refused() {
        assert!(refusal("file://evil.example/tmp/x").contains("host"));
    }

    #[test]
    fn relative_path_refused() {
        assert!(refusal("file://relative").contains("absolute"));
    }

    #[test]
    fn no_path_after_localhost_refused() {
        assert!(refusal("file://localhost").contains("no path"));
    }

    #[test]
    fn nothing_after_scheme_refused() {
        assert!(refusal("file://").contains("no path"));
    }

    #[test]
    fn query_refused() {
        assert!(refusal("file:///x?y").contains("query"));
    }

    #[test]
    fn fragment_refused() {
        assert!(refusal("file:///x#y").contains("fragment"));
    }

    #[test]
    fn percent_escape_refused() {
        assert!(refusal("file:///%2e%2e/x").contains("percent"));
    }

    #[test]
    fn nul_byte_refused() {
        assert!(refusal("file:///tm\0p/x").contains("NUL"));
    }

    /// Classify an input as a remote one, or fail the test.
    fn remote(arg: &str) -> RemoteTarget {
        match classify_input(arg) {
            Ok(InputSource::Url(target)) => target,
            other => panic!("{} did not classify as a remote input: {:?}", arg, other),
        }
    }

    #[test]
    fn an_http_url_is_parsed_rather_than_refused_by_scheme() {
        let target = remote("https://example.com/images/disk.qcow2");
        assert_eq!(target.origin(), "https://example.com");
        assert_eq!(target.target(), "/images/disk.qcow2");
        assert_eq!(
            remote("http://example.com/x").origin(),
            "http://example.com"
        );
    }

    #[test]
    fn a_remote_input_has_no_local_path_and_says_so() {
        // A host-side read that only a path can answer refuses a remote
        // input by naming its scheme. It says "here" and not "yet": which
        // operations may be given a URL at all is settled by the scope
        // policy before any of them runs, so this sentence is not standing
        // in for a feature that is on its way.
        for (arg, sentence) in [
            (
                "https://example.com/x",
                "instar does not accept https:// inputs here; pass a local path",
            ),
            (
                "http://example.com/x",
                "instar does not accept http:// inputs here; pass a local path",
            ),
        ] {
            let source = classify_input(arg).expect("a well-formed URL classifies");
            assert_eq!(source.local_path().expect_err("no local path"), sentence);
        }
    }

    #[test]
    fn a_local_input_has_a_local_path() {
        assert_eq!(
            classify_input("/plain/path")
                .expect("a path classifies")
                .local_path()
                .expect("a path has a path"),
            Path::new("/plain/path")
        );
        assert_eq!(
            classify_input("file:///tmp/x")
                .expect("a file URL classifies")
                .local_path()
                .expect("a file URL has a path"),
            Path::new("/tmp/x")
        );
    }

    #[test]
    fn a_malformed_remote_url_is_refused_by_the_parser() {
        // The parse happens in classification, so a URL that cannot be used
        // is refused for the part of it that is wrong rather than for its
        // scheme.
        assert!(refusal("https://user:pw@example.com/x").contains("user name or password"));
        assert!(refusal("http://example.com/x#y").contains("fragment"));
    }

    #[test]
    fn scheme_case_is_folded() {
        // The scheme is lowercased before it is matched, so an upper-case one
        // reaches the same parser rather than the unknown-scheme refusal.
        assert_eq!(
            remote("HTTPS://Example.COM/x").origin(),
            "https://example.com"
        );
        assert!(refusal("S3://bucket/x").contains("s3://"));
    }

    #[test]
    fn unknown_scheme_refused_by_name() {
        assert!(refusal("gopher://example.com/x").contains("gopher://"));
    }

    #[test]
    fn plain_absolute_path() {
        path("/plain/path");
    }

    #[test]
    fn dot_relative_path() {
        path("./rel");
    }

    #[test]
    fn colon_without_slashes_is_a_path() {
        path("weird:name");
    }

    #[test]
    fn single_slash_after_colon_is_a_path() {
        path("file:/tmp/x");
    }

    #[test]
    fn digit_leading_scheme_is_a_path() {
        path("1http://x");
    }

    #[test]
    fn empty_argument_is_a_path() {
        path("");
    }

    /// A fetcher path that cannot be spawned.
    ///
    /// Used by the tests that assert an input is refused: with a fetcher that
    /// could never start, a refusal naming the input proves the check happens
    /// before the spawn rather than after it.
    const UNSPAWNABLE_FETCHER: &str = "/nonexistent/instar-fetch-that-is-never-spawned";

    /// How long after a drop a test waits for the child to be gone.
    const TEST_REAP_WINDOW: Duration = Duration::from_secs(5);

    #[test]
    fn a_staged_descriptor_is_clear_of_the_childs_numbers() {
        let dir = tempdir().expect("a temporary directory");
        let path = dir.path().join("image.raw");
        write_fixture(&path, 64);
        let file = File::open(&path).expect("open the fixture");

        let staged = stage_clear_of_child_fds(file.as_fd()).expect("stage the descriptor");
        assert!(
            staged.as_raw_fd() >= FIRST_STAGING_FD,
            "a staged copy on descriptor {} is still in the way of the two the child is \
             given, so a dup2 onto one of them could close the other",
            staged.as_raw_fd()
        );

        // And it is a copy of the same file, not merely some descriptor: one
        // that read something else would have the child serving the wrong
        // bytes rather than failing.
        let staged_file = File::from(staged);
        let mut byte = [0u8; 1];
        FileExt::read_exact_at(&staged_file, &mut byte, 7).expect("read through the staged copy");
        assert_eq!(byte[0], pattern(7));
    }

    #[test]
    fn a_remote_read_matches_a_local_pread() {
        let dir = tempdir().expect("a temporary directory");
        let path = dir.path().join("image.raw");
        // Not a multiple of any block size in play, so the last read of the
        // file is a partial one.
        write_fixture(&path, 70_001);
        let mut source = spawn_test_fetcher(&path);

        let local = File::open(&path).expect("open the fixture locally");
        for (offset, len) in [(0u64, 512usize), (512, 4096), (65_536, 4_465), (0, 70_001)] {
            let mut through_the_socket = vec![0u8; len];
            source
                .client_mut()
                .read_at(offset, &mut through_the_socket)
                .expect("the fetcher answers a read inside the file");
            let mut locally = vec![0u8; len];
            FileExt::read_exact_at(&local, &mut locally, offset).expect("pread the fixture");
            assert_eq!(
                through_the_socket, locally,
                "the {len} bytes at offset {offset} differ between the fetcher and a pread"
            );
        }
    }

    #[test]
    fn the_advertised_capacity_is_the_hosts_file_length() {
        let dir = tempdir().expect("a temporary directory");
        let path = dir.path().join("image.raw");
        write_fixture(&path, 70_001);
        let source = spawn_fetcher_binary(&fetcher_binary(), &path, true).expect("spawn a fetcher");
        let length = std::fs::metadata(&path).expect("stat the fixture").len();
        assert_eq!(
            source.capacity(),
            length,
            "the capacity from the init reply disagrees with the host's own file length"
        );
    }

    #[test]
    fn the_child_holds_exactly_the_five_descriptors_it_needs() {
        let dir = tempdir().expect("a temporary directory");
        let path = dir.path().join("image.raw");
        write_fixture(&path, 4096);
        let source = spawn_fetcher_binary(&fetcher_binary(), &path, true).expect("spawn a fetcher");

        // The whole set, not the absence of one descriptor: the failure this
        // guards against is the child holding something nobody meant to give
        // it, which an assertion about particular numbers would not see.
        let fds: BTreeSet<RawFd> = std::fs::read_dir(format!("/proc/{}/fd", source.pid()))
            .expect("a live fetcher has a /proc/<pid>/fd")
            .map(|entry| {
                entry
                    .expect("a /proc/<pid>/fd entry")
                    .file_name()
                    .to_string_lossy()
                    .parse::<RawFd>()
                    .expect("a descriptor is named by its number")
            })
            .collect();
        assert_eq!(
            fds,
            BTreeSet::from([0, 1, 2, CHILD_SOCKET_FD, CHILD_FILE_FD]),
            "the fetcher holds descriptors it was not given"
        );
    }

    /// The soft and hard limit `/proc/<pid>/limits` reports for `label`.
    ///
    /// The file is a fixed-width table whose first column is a label with
    /// spaces in it, so the line is found by its label and the two numbers
    /// are the first two fields of what is left.
    fn reported_limit(limits: &str, label: &str) -> (String, String) {
        let line = limits
            .lines()
            .find(|line| line.starts_with(label))
            .unwrap_or_else(|| panic!("/proc/<pid>/limits has no {label:?} line:\n{limits}"));
        let mut fields = line[label.len()..].split_whitespace();
        let soft = fields.next().expect("a soft limit").to_string();
        let hard = fields.next().expect("a hard limit").to_string();
        (soft, hard)
    }

    #[test]
    fn the_child_serves_under_the_limits_the_parent_set() {
        let dir = tempdir().expect("a temporary directory");
        let path = dir.path().join("image.raw");
        write_fixture(&path, 4096);
        // Read of a fetcher that has completed its init exchange, so the
        // limits are asserted of a process that got far enough to serve
        // rather than of one that died on its way up.
        let mut source = spawn_fetcher_binary(&fetcher_binary(), &path, true)
            .expect("spawn a fetcher under the limits");
        let mut byte = [0u8; 1];
        source
            .client_mut()
            .read_at(7, &mut byte)
            .expect("a confined fetcher still answers a read");
        assert_eq!(byte[0], pattern(7));

        let limits = std::fs::read_to_string(format!("/proc/{}/limits", source.pid()))
            .expect("a live fetcher has a /proc/<pid>/limits");
        assert_eq!(
            reported_limit(&limits, "Max processes"),
            ("0".to_string(), "0".to_string()),
            "the fetcher can fork:\n{limits}"
        );
        assert_eq!(
            reported_limit(&limits, "Max core file size"),
            ("0".to_string(), "0".to_string()),
            "a crash would write the image's bytes to a core dump:\n{limits}"
        );
        assert_eq!(
            reported_limit(&limits, "Max open files"),
            (CHILD_MAX_FILES.to_string(), CHILD_MAX_FILES.to_string()),
            "the fetcher's descriptor ceiling is not the one it was given:\n{limits}"
        );
    }

    #[test]
    fn the_child_cannot_gain_privilege_by_exec() {
        let dir = tempdir().expect("a temporary directory");
        let path = dir.path().join("image.raw");
        write_fixture(&path, 4096);
        let source = spawn_fetcher_binary(&fetcher_binary(), &path, true).expect("spawn a fetcher");

        let status = std::fs::read_to_string(format!("/proc/{}/status", source.pid()))
            .expect("a live fetcher has a /proc/<pid>/status");
        let line = status
            .lines()
            .find(|line| line.starts_with("NoNewPrivs:"))
            .expect("a kernel that reports NoNewPrivs");
        assert_eq!(
            line.split_whitespace().nth(1),
            Some("1"),
            "the fetcher runs without no_new_privs, so a setuid binary it exec'd could gain \
             privilege and it could not install a filter on itself: {line}"
        );
    }

    #[test]
    fn a_fetcher_that_exited_by_itself_is_not_reported() {
        for raw in [0, 1 << 8, 70 << 8] {
            let status = ExitStatus::from_raw(raw);
            assert_eq!(
                None,
                reaped_fetcher_note(4242, status),
                "a fetcher that exited with {status:?} was reported as though it had been killed, \
                 which would put a line on the stderr of a run that is required to be silent"
            );
        }
    }

    #[test]
    fn a_fetcher_killed_for_a_call_its_policy_denies_is_told_as_this_programs_fault() {
        // A wait status whose low seven bits are the signal is what the
        // kernel reports for a process that died on one.
        let note = reaped_fetcher_note(4242, ExitStatus::from_raw(libc::SIGSYS))
            .expect("a fetcher killed by a signal is reported");
        assert!(
            note.contains("SIGSYS") && note.contains(&format!("signal {}", libc::SIGSYS)),
            "the note does not name the signal: {note}"
        );
        assert!(
            note.contains("system call") && note.contains("sandbox"),
            "the note does not say what SIGSYS means for this process: {note}"
        );
        assert!(
            note.contains("bug in instar"),
            "the note leaves the user to conclude their input was at fault: {note}"
        );
        assert!(
            note.contains("4242"),
            "the note does not name the pid: {note}"
        );
    }

    #[test]
    fn a_fetcher_killed_by_any_other_signal_names_that_signal() {
        let note = reaped_fetcher_note(4242, ExitStatus::from_raw(libc::SIGSEGV))
            .expect("a fetcher killed by a signal is reported");
        assert!(
            note.contains("SIGSEGV") && note.contains(&format!("signal {}", libc::SIGSEGV)),
            "the note does not name the signal: {note}"
        );
        assert!(
            !note.contains("bug in instar"),
            "a signal that is not SIGSYS was described as a policy violation: {note}"
        );

        // A signal with no name in the table is still identified, because the
        // number is in every one of these sentences.
        let unnamed = reaped_fetcher_note(4242, ExitStatus::from_raw(libc::SIGWINCH))
            .expect("a fetcher killed by a signal is reported");
        assert!(
            unnamed.contains(&format!("signal {}", libc::SIGWINCH)),
            "an unnamed signal is not identified at all: {unnamed}"
        );
    }

    /// The one signal here that is the sandbox working rather than failing.
    ///
    /// A fetcher pouring a source into a spool file is killed by the kernel
    /// when the copy reaches the limit the privileged side set, so an object
    /// one byte over the cap reaches this function. Told in the words a crash
    /// gets, it would read as instar's confinement having been breached by a
    /// large image.
    #[test]
    fn a_fetcher_stopped_by_its_size_limit_is_not_told_as_a_crash() {
        let note = reaped_fetcher_note(4242, ExitStatus::from_raw(libc::SIGXFSZ))
            .expect("a fetcher killed by a signal is reported");
        assert!(
            note.contains("SIGXFSZ") && note.contains(&format!("signal {}", libc::SIGXFSZ)),
            "the note does not name the signal: {note}"
        );
        assert!(
            note.contains("size limit"),
            "the note does not say what stopped the fetcher: {note}"
        );
        assert!(
            !note.contains("bug in instar")
                && !note.contains("system call")
                && !note.contains("rather than exiting"),
            "the size limit doing its job was described as the fetcher misbehaving: {note}"
        );
    }

    #[test]
    fn a_fetcher_somebody_interrupted_is_told_as_an_interruption() {
        for signal in [libc::SIGINT, libc::SIGHUP, libc::SIGQUIT, libc::SIGTERM] {
            let note = reaped_fetcher_note(4242, ExitStatus::from_raw(signal))
                .expect("a fetcher killed by a signal is reported");
            assert!(
                note.contains(&format!("signal {signal} (SIG")),
                "the note does not name signal {signal}: {note}"
            );
            assert!(
                note.contains("interrupt"),
                "signal {signal} is one a user sends, and the note does not say the fetcher was \
                 interrupted: {note}"
            );
            assert!(
                !note.contains("bug in instar") && !note.contains("rather than exiting"),
                "signal {signal} was described as the fetcher misbehaving: {note}"
            );
        }
        // SIGKILL stays with the crashes: it is how the OOM killer ends a
        // process, so it is not evidence that anybody meant to stop this one.
        let killed = reaped_fetcher_note(4242, ExitStatus::from_raw(libc::SIGKILL))
            .expect("a fetcher killed by a signal is reported");
        assert!(
            !killed.contains("interrupt"),
            "SIGKILL was described as an interruption: {killed}"
        );
    }

    #[test]
    fn a_fetcher_that_fails_before_its_init_reply_is_explained_on_a_quiet_run() {
        // `false` stands in for a fetcher that exits before it replies, which
        // is what a real one does when it cannot apply a layer it was named:
        // the kernel under test can apply every layer the probe names, so
        // that failure cannot be provoked with the real binary here.
        let dir = tempdir().expect("a temporary directory");
        let path = dir.path().join("image.raw");
        write_fixture(&path, 4096);
        let stand_in = Path::new("/bin/false");
        let confine = KernelConfinement::probe().confine_argument();

        let quiet = spawn_fetcher_binary(stand_in, &path, false)
            .err()
            .expect("a fetcher that exits before replying fails the init exchange");
        let quiet = quiet.to_string();
        assert!(
            quiet.contains(&confine) && quiet.contains("--verbose"),
            "a default run hides the fetcher's stderr, and the error neither says what the \
             fetcher was asked to apply nor how to see why it stopped: {quiet}"
        );

        let verbose = spawn_fetcher_binary(stand_in, &path, true)
            .err()
            .expect("a fetcher that exits before replying fails the init exchange");
        assert!(
            !verbose.to_string().contains("--verbose"),
            "a verbose run was told to use --verbose: {verbose}"
        );
    }

    #[test]
    fn dropping_the_source_reaps_the_child() {
        let dir = tempdir().expect("a temporary directory");
        let path = dir.path().join("image.raw");
        write_fixture(&path, 4096);
        let source = spawn_fetcher_binary(&fetcher_binary(), &path, true).expect("spawn a fetcher");
        let pid = source.pid();

        let dropped_at = Instant::now();
        drop(source);
        let reap_took = dropped_at.elapsed();
        assert!(
            reap_took < REAP_GRACE,
            "the reap took {reap_took:?}, the whole grace period, so the fetcher (pid {pid}) \
             had to be killed instead of exiting when its socket closed"
        );

        // The pid is free once it has been waited for, so in principle
        // something could take it; nothing in this process forks while this
        // test runs, and the window is microseconds.
        let signal_pid = libc::pid_t::try_from(pid).expect("a pid fits a pid_t");
        let deadline = Instant::now() + TEST_REAP_WINDOW;
        loop {
            // SAFETY: signal 0 makes the permission checks and delivers
            // nothing, so this only asks whether the pid still exists.
            let ret = unsafe { libc::kill(signal_pid, 0) };
            if ret < 0 && io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH) {
                return;
            }
            assert!(
                Instant::now() < deadline,
                "the fetcher (pid {pid}) was still there {TEST_REAP_WINDOW:?} after its \
                 source was dropped"
            );
            std::thread::sleep(REAP_POLL);
        }
    }

    #[test]
    fn a_fifo_is_refused_before_anything_is_spawned() {
        let dir = tempdir().expect("a temporary directory");
        let fifo = dir.path().join("pipe");
        let c_fifo = CString::new(fifo.as_os_str().as_bytes()).expect("a path without a NUL");
        // SAFETY: the path is a NUL-terminated C string that outlives the
        // call, and the result is checked.
        let made = unsafe { libc::mkfifo(c_fifo.as_ptr(), 0o600) };
        assert_eq!(made, 0, "mkfifo failed: {}", io::Error::last_os_error());

        // Reaching this with a fetcher that cannot be spawned is the point:
        // the refusal has to come from the input, not from the child.
        let err = spawn_fetcher_binary(Path::new(UNSPAWNABLE_FETCHER), &fifo, true)
            .expect_err("a FIFO cannot be served");
        assert!(
            err.to_string().contains("not a regular file"),
            "a FIFO was refused for the wrong reason: {err}"
        );
    }

    #[test]
    fn a_directory_is_refused_before_anything_is_spawned() {
        let dir = tempdir().expect("a temporary directory");
        let err = spawn_fetcher_binary(Path::new(UNSPAWNABLE_FETCHER), dir.path(), true)
            .expect_err("a directory cannot be served");
        assert!(
            err.to_string().contains("not a regular file"),
            "a directory was refused for the wrong reason: {err}"
        );
    }

    #[test]
    fn a_missing_input_is_refused_naming_the_path() {
        let dir = tempdir().expect("a temporary directory");
        let absent = dir.path().join("absent.raw");
        let err = spawn_fetcher_binary(Path::new(UNSPAWNABLE_FETCHER), &absent, true)
            .expect_err("a missing file cannot be served");
        assert_eq!(err.kind(), io::ErrorKind::NotFound);
        assert!(
            err.to_string().contains(&absent.display().to_string()),
            "the refusal does not name the input: {err}"
        );
    }
}
