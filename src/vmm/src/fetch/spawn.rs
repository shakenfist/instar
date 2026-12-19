//! Starting a fetcher, and what the privileged side hands it.
//!
//! Split from [`super`] because it is a self-contained group: the descriptor
//! numbers the child is told to use, the staging that stops two `dup2` calls
//! from closing each other, the opening and refusing of a local file, and the
//! `fork` whose limits and confinement argument are the parent's half of the
//! sandbox. Nothing here decides what an input is, and nothing here speaks
//! the protocol.
//!
//! Both kinds of fetcher come through [`start_fetcher`]. What differs between
//! them is one descriptor and one argument, which is why they share it: the
//! limits, the staging and the confinement are a sandbox, and a second copy
//! of a sandbox is a second thing to keep in step.

use std::fs::{File, OpenOptions};
use std::io;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Child, Command, Stdio};

use fetch_protocol::{FetchClient, SeqPacketSocket};

use super::confine::{set_hard_limit, KernelConfinement, CHILD_MAX_FILES};

/// The smallest `RLIMIT_FSIZE` a fetcher is given: more than any diagnostic stream reaches.
const FSIZE_FLOOR: u64 = 8 * 1024 * 1024;
use super::RemoteSource;

/// The fetcher's file name, resolved from the directory instar loads its
/// runtime files out of.
pub(super) const FETCHER_BINARY: &str = "instar-fetch";

/// Where the child finds the socket it answers on.
///
/// This and [`CHILD_FILE_FD`] are the two numbers passed on the fetcher's
/// command line, and -- with the three standard descriptors -- the only ones
/// it is meant to hold. A fetcher that was handed anything else would be a
/// process holding privilege nobody intended it to have, and the sandbox that
/// will one day confine it would have to be built around that hole.
pub(super) const CHILD_SOCKET_FD: RawFd = 3;

/// Where the child finds the already-open file whose bytes it serves.
pub(super) const CHILD_FILE_FD: RawFd = 4;

/// The flag that tells the fetcher its source arrives over the socket rather
/// than as a descriptor on the command line.
///
/// It takes no argument naming the source, which is the point: the target is
/// sent over the control socket after the fetcher has confined itself, so it
/// is never in a command line anybody can read.
const REMOTE_FLAG: &str = "--remote";

/// The lowest descriptor number the parent stages a copy on before the fork.
///
/// Above both of the child's, which is the entire point: see
/// [`stage_clear_of_child_fds`].
pub(super) const FIRST_STAGING_FD: RawFd = CHILD_FILE_FD + 1;

/// Duplicate `fd` onto a descriptor number at or above [`FIRST_STAGING_FD`],
/// close-on-exec.
///
/// This exists because the two descriptors the child needs are very likely to
/// be sitting already on the two numbers they have to end up on. The image is
/// opened first and takes the lowest free number, typically 3; the socketpair
/// is created next and takes 4 and 5. A `dup2` of the socket onto 3 would
/// then close the image in the child, and a `dup2` of the image onto 4 would
/// close the socket -- and no ordering of the two calls escapes it, because
/// each one's target is the other's source. Both would leave the child
/// serving the wrong descriptor rather than failing outright, which is the
/// kind of mistake that survives a passing test.
///
/// Staging both copies out of the way first makes the two `dup2` calls in the
/// child independent of each other and of whatever the parent's descriptor
/// table happens to look like. The staged copies are close-on-exec, so they
/// are gone before the fetcher's first instruction: what crosses the `exec`
/// is the pair of copies `dup2` made, which are not.
pub(super) fn stage_clear_of_child_fds(fd: BorrowedFd<'_>) -> io::Result<OwnedFd> {
    // SAFETY: F_DUPFD_CLOEXEC duplicates the descriptor onto the lowest free
    // number at or above its argument and returns it. The borrowed descriptor
    // is open for the whole call, and the result is checked before it is
    // adopted.
    let raw = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_DUPFD_CLOEXEC, FIRST_STAGING_FD) };
    if raw < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: fcntl reported success, so raw is a fresh descriptor this
    // process owns and nothing else holds a copy of.
    Ok(unsafe { OwnedFd::from_raw_fd(raw) })
}

/// Clear `O_NONBLOCK` from a descriptor, leaving its other flags alone.
fn clear_nonblock(fd: BorrowedFd<'_>) -> io::Result<()> {
    // SAFETY: F_GETFL takes no further argument and returns the file status
    // flags; the result is checked before it is used.
    let flags = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_GETFL) };
    if flags < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: F_SETFL takes an int of file status flags, here the ones just
    // read with one bit cleared. The result is checked.
    let ret = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_SETFL, flags & !libc::O_NONBLOCK) };
    if ret < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Open `path` read-only for a fetcher to serve, refusing anything that is
/// not a regular file.
///
/// Resolving the path is an exercise of the invoking user's authority, so it
/// happens here and the open descriptor is what the child is given. The
/// refusal is written here too, for the same reason: this side has the path
/// the user typed and can say something about it. The fetcher refuses a
/// non-regular descriptor as well, but by then the user's error would be a
/// failed init on a socket, which says nothing about which input was wrong.
///
/// `O_NONBLOCK` is on the open because a FIFO opened read-only blocks until
/// someone opens its write end, which would turn "instar cannot read a FIFO"
/// into a hang; `O_NOCTTY` stops a terminal becoming this process's
/// controlling one. Neither flag means anything for a regular file, and
/// `O_NONBLOCK` is cleared once the file is known to be one, so what crosses
/// the `exec` is an ordinary blocking read-only descriptor.
fn open_regular_file(path: &Path) -> io::Result<File> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_NOCTTY)
        .open(path)
        .map_err(|err| {
            io::Error::new(
                err.kind(),
                format!("instar cannot open {}: {err}", path.display()),
            )
        })?;
    // Asked of the descriptor rather than of the path, so the answer
    // describes the file that was opened and will be served rather than
    // whatever the path named a moment ago.
    if !file.metadata()?.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "instar cannot read {}: it is not a regular file, so it has no size to \
                 advertise and cannot answer a read at an offset",
                path.display()
            ),
        ));
    }
    clear_nonblock(file.as_fd())?;
    Ok(file)
}

/// Start a fetcher serving the file at `path`, and return it together with a
/// client that has completed the init exchange.
///
/// The fetcher is resolved out of the directory instar loads its runtime
/// files from, which is where the developer build and both packages put it.
///
/// Call this before opening `/dev/kvm`. A child cannot inherit a descriptor
/// its parent has not opened yet, so the ordering is a guarantee that holds
/// whatever flags someone else's `open` chooses, and it costs nothing:
/// nothing in an operation needs the VM before it has its input.
pub fn spawn_file_fetcher(path: &Path, verbose: bool) -> io::Result<RemoteSource> {
    spawn_fetcher_binary(&crate::get_binary_path(FETCHER_BINARY), path, verbose)
}

/// Start `fetcher` serving the file at `path`.
///
/// Separate from [`spawn_file_fetcher`] so that a test can run the binary it
/// has just built, rather than the one an installed instar would resolve to.
pub(super) fn spawn_fetcher_binary(
    fetcher: &Path,
    path: &Path,
    inherit_stderr: bool,
) -> io::Result<RemoteSource> {
    // Opened, checked and refused before anything is spawned, so that a bad
    // input costs nothing and is reported in terms of the path the user gave.
    let file = open_regular_file(path)?;
    let started = start_fetcher(
        fetcher,
        ChildBacking::File(file.as_fd()),
        inherit_stderr,
        // No file-size limit: a file-backed fetcher is handed a descriptor to
        // read and has no call that could open another, so the only regular
        // file it could write is the stderr its caller chose.
        None,
    )?;
    // The fork has taken its copy, so the parent closes its own.
    drop(file);

    // From here on the child is alive and has to be reaped on every path
    // out, so it is owned by a RemoteSource before the first thing that can
    // fail. The init exchange is that thing: if it fails, this value is
    // dropped on the way out, which closes what is left of the socket and
    // waits for the child.
    let mut source = RemoteSource::new(started.child);
    source.attach_client(FetchClient::new(started.socket).map_err(|err| {
        explain_init_failure(err, &started.confinement.confine_argument(), inherit_stderr)
    })?);
    started.confinement.say_report(inherit_stderr);
    Ok(source)
}

/// What a fetcher is being started to serve.
///
/// The difference between the two is one descriptor and one argument, and it
/// is the whole difference: a file arrives before the `exec` because the
/// parent opened it with the invoking user's authority, and a connection
/// arrives afterwards over the control socket because it cannot exist until
/// an address has been resolved, policed and dialled. Everything else about
/// starting a fetcher -- the socket pair, the staging, the limits, the
/// confinement it is told to apply -- is the same for both, and is written
/// once in [`start_fetcher`] rather than twice.
pub(super) enum ChildBacking<'a> {
    /// A local file, already opened and checked, handed over as a descriptor.
    File(BorrowedFd<'a>),
    /// A source reached over a connection the privileged side makes after the
    /// child exists and sends to it over the control socket.
    Remote,
}

/// A fetcher that is running, with the parent's end of its control socket.
///
/// The init exchange is not done here, because it differs: a file's fetcher
/// answers it straight away, and a remote source's has to be told what to
/// open first.
pub(super) struct StartedFetcher {
    /// The child, not yet owned by a [`RemoteSource`] and so not yet reaped
    /// by anything. A caller takes ownership before the first fallible step.
    pub(super) child: Child,
    /// The parent's end of the control socket.
    pub(super) socket: SeqPacketSocket,
    /// What the child was told to apply to itself.
    pub(super) confinement: KernelConfinement,
}

/// Start `fetcher` with `backing`, and return it before anything is said to
/// it.
///
/// `file_size_cap` bounds every regular file the child may write, which is
/// the spool file a pouring fetcher is handed and nothing else. `None` leaves
/// the limit where the kernel had it; see the closure below for why that is
/// the default rather than zero.
///
/// Call this before opening `/dev/kvm`, for the reason given on
/// [`spawn_file_fetcher`].
pub(super) fn start_fetcher(
    fetcher: &Path,
    backing: ChildBacking<'_>,
    inherit_stderr: bool,
    file_size_cap: Option<u64>,
) -> io::Result<StartedFetcher> {
    let (ours, theirs) = SeqPacketSocket::pair()?;

    // Staged clear of the numbers they have to land on, so that the two dup2
    // calls after the fork cannot overwrite one of these descriptors with
    // the other.
    let staged_socket = stage_clear_of_child_fds(theirs.as_fd())?;
    let staged_file = match backing {
        ChildBacking::File(fd) => Some(stage_clear_of_child_fds(fd)?),
        ChildBacking::Remote => None,
    };
    let staged_socket_fd = staged_socket.as_raw_fd();
    let staged_file_fd = staged_file.as_ref().map(AsRawFd::as_raw_fd);

    // Asked before the spawn, so that the layers the child is told to apply
    // are the ones this kernel really has, and so that the answer can be
    // reported to a caller who asked for it.
    let confinement = KernelConfinement::probe();

    let mut command = Command::new(fetcher);
    command.arg(confinement.confine_argument());
    match backing {
        // The file's number, like the socket's, is a position on the command
        // line rather than something the child discovers.
        ChildBacking::File(_) => {
            command.arg(CHILD_SOCKET_FD.to_string());
            command.arg(CHILD_FILE_FD.to_string());
        }
        // No target on the command line, deliberately: `/proc/<pid>/cmdline`
        // is readable by any process of the same user, and a URL can carry a
        // signature. The fetcher learns what to ask for over the socket,
        // after it has confined itself.
        ChildBacking::Remote => {
            command.arg(REMOTE_FLAG);
            command.arg(CHILD_SOCKET_FD.to_string());
        }
    }
    command
        // The child is assumed hostile, and instar's stdout is the output a
        // user pipes into something else: a fetcher that could write to it
        // could put text into a JSON document the user trusts. It has no use
        // for stdin either.
        //
        // Its stderr follows the caller's own verbosity. The fetcher says
        // two things on a run that goes well -- what it is serving, and
        // that its peer closed the socket -- and an operation reading a
        // local file says nothing at all on stderr, so inheriting
        // unconditionally would make the same command noisier for no
        // reason the user asked for. Its diagnostics are still the only
        // thing it can say that is not a status code, so a caller that
        // wants them asks, and every protocol failure reaches the user
        // anyway as a sentence this side writes from a status.
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(if inherit_stderr {
            Stdio::inherit()
        } else {
            Stdio::null()
        });
    // What this closure does and does not do is the parent's half of the
    // confinement, and both halves are deliberate.
    //
    // It sets what only a parent can set. The three limits have to be in
    // place before the image of a new program exists, and `no_new_privs` has
    // to be set by something the fetcher cannot later be talked out of: once
    // set it cannot be unset, which is what makes it a promise that no
    // `exec` of the fetcher's -- it makes none -- could gain privilege, and
    // it is also the precondition for an unprivileged process installing a
    // seccomp filter on itself at all.
    //
    // It sets a file-size limit only for a fetcher that has a file to fill,
    // and the reason is the one that kept the limit out of here when no
    // fetcher had one. A fetcher's stderr is a file the caller chose:
    // `instar info --verbose file:///x 2>log` makes it a regular file, and a
    // zero `RLIMIT_FSIZE` turns the fetcher's first diagnostic line into a
    // SIGXFSZ -- the limit killing the process for printing what it was asked
    // to print. A pouring fetcher's cap is measured against the object it is
    // pouring, which is orders of magnitude past anything its stderr could
    // reach, so the two do not collide there.
    //
    // It does not make the child undumpable either. What that would protect
    // against is a process of the same uid attaching to the fetcher, and
    // such a process can attach to instar itself just as easily, so it is
    // not a boundary; the fetcher holds no secret of its own beyond an image
    // the invoking user already owns. What it would cost is this side's own
    // diagnostics: `/proc/<pid>` of the child becomes unreadable even to its
    // parent, and reading it is how the descriptor set is asserted and how
    // an operator straces a fetcher that is misbehaving. The crash-dump
    // worry it is usually reached for is covered by the core limit below.
    //
    // SAFETY: the closure runs in the child between `fork` and `exec`, where
    // only async-signal-safe work is permitted: a thread holding a lock in
    // the parent did not come across the fork, so taking that lock here
    // would deadlock a process that can never be released. It therefore
    // makes one or two `dup2` calls, three or four `setrlimit` calls and one
    // `prctl`, and nothing else. It captures three numbers by value,
    // allocates nothing, locks nothing and formats nothing;
    // `io::Error::last_os_error` only records errno, and the message for it is
    // rendered by the parent.
    //
    // The limits come after the `dup2` calls, which is the only order that
    // works: the descriptors being copied are staged on numbers that may be
    // above the new ceiling, and lowering it first would leave them
    // uncopyable.
    unsafe {
        command.pre_exec(move || {
            if libc::dup2(staged_socket_fd, CHILD_SOCKET_FD) < 0 {
                return Err(io::Error::last_os_error());
            }
            if let Some(staged_file_fd) = staged_file_fd {
                if libc::dup2(staged_file_fd, CHILD_FILE_FD) < 0 {
                    return Err(io::Error::last_os_error());
                }
            }
            // A fetcher serves one file on one socket in one thread; it has
            // no reason to fork, and the limit is enforced at `fork` rather
            // than at `exec`, so setting it here costs the `exec` nothing.
            set_hard_limit(libc::RLIMIT_NPROC, 0)?;
            // A core dump of the fetcher would be the image's bytes written
            // somewhere nobody asked for them.
            set_hard_limit(libc::RLIMIT_CORE, 0)?;
            set_hard_limit(libc::RLIMIT_NOFILE, CHILD_MAX_FILES)?;
            // The cap on a spooled copy, which the kernel enforces so that
            // nothing depends on the untrusted half counting correctly: at
            // the cap the write fails and the process takes SIGXFSZ. The
            // privileged side reads that death for what it is rather than as
            // a sandbox failure.
            if let Some(bytes) = file_size_cap {
                // Floored so a nearly-full filesystem cannot make the limit
                // small enough to kill the fetcher on a line of its own
                // redirected stderr. The refusal figures use the true cap.
                set_hard_limit(libc::RLIMIT_FSIZE, bytes.max(FSIZE_FLOOR))?;
            }
            if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) < 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let child = command.spawn().map_err(|err| {
        io::Error::new(
            err.kind(),
            format!("instar could not start {}: {err}", fetcher.display()),
        )
    })?;

    // The fork has taken its copies, so the parent closes its own. The
    // child's socket end matters most: another copy of it open here would
    // keep the child's `recv` from ever seeing the connection close, which is
    // how it is told to exit.
    drop(staged_socket);
    drop(staged_file);
    drop(theirs);

    Ok(StartedFetcher {
        child,
        socket: ours,
        confinement,
    })
}

/// The error for a fetcher whose init exchange failed, with the way to find
/// out why.
///
/// A fetcher that fails before it replies -- a layer it was named and could
/// not apply is the case its confinement adds -- says why on its own stderr,
/// and on a default run that is `/dev/null`, so all that reaches the user is
/// a socket that closed. This side cannot know what the fetcher would have
/// said, but it can say what the fetcher was asked to do and where its own
/// account goes, which is the same argument that makes a signal death a
/// sentence whatever the verbosity: the run has failed, and a diagnosis
/// nobody is told how to see is a diagnosis nobody gets. Under `--verbose`
/// the fetcher's own line is already on stderr, so the error is left alone.
pub(super) fn explain_init_failure(
    err: io::Error,
    confine_argument: &str,
    inherit_stderr: bool,
) -> io::Error {
    if inherit_stderr {
        return err;
    }
    io::Error::new(
        err.kind(),
        format!(
            "{err}; the fetcher was started with {confine_argument}, and its own account of why \
             it stopped is printed with --verbose"
        ),
    )
}
