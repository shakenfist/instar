//! A process that confines itself the way the fetcher does and then does
//! something the confinement forbids, so that a test can watch what stops it.
//!
//! Every other test of the policy asks whether it lets the fetcher work. This
//! one asks the opposite question, and the only honest way to ask it is with
//! a process that is genuinely confined: the policy cannot be taken off
//! again, so whatever applies it cannot also be the test harness, and the
//! harness cannot apply it in a fork of itself without a child of a
//! multi-threaded process allocating and taking locks on its way to the
//! answer.
//!
//! So the shape is the fetcher's own: a single-threaded process that got here
//! by `exec`, told on its command line which layers to apply, applying them to
//! itself before it does anything else. The policy is not described here and
//! not copied here -- it arrives by `#[path]` include, so this binary
//! compiles the same file the shipped fetcher compiles, and a policy that
//! drifted would drift for both.
//!
//! What it reports is the distinction the test rests on. An operation that
//! completed, an operation the kernel refused with an errno, and a layer that
//! could not be applied at all are three different exits, because a test that
//! accepted any non-zero status would pass just as well for a helper that
//! died of something else entirely.

use std::ffi::CString;
use std::io;
use std::process::ExitCode;

// The policy under test, compiled from the file the fetcher is built from.
// `allow(dead_code)`: this binary applies the policy and nothing more, so the
// parts of the module the fetcher's own command line reaches are unreachable
// from here, and that is the point rather than a defect.
#[path = "../../../fetch/src/confine.rs"]
#[allow(dead_code)]
mod confine;

use confine::{Backend, Confinement, CONFINE_FLAG};

/// The operation ran to completion. In a run with no layers this is what is
/// expected; in a confined run it is the result worth shouting about.
const EXIT_ALLOWED: u8 = 0;

/// The command line was not one this binary understands.
const EXIT_USAGE: u8 = 2;

/// A layer was named and could not be applied, so nothing was attempted. Kept
/// apart from a refusal because a test that read the two as one would pass
/// for a helper that never confined itself.
const EXIT_POLICY_FAILED: u8 = 3;

/// The kernel refused the operation, and the line on stdout says with which
/// errno.
const EXIT_REFUSED: u8 = 4;

/// What one attempt came to.
enum Attempt {
    /// The kernel did it, described for the log.
    Allowed(String),
    /// The kernel refused, with this errno.
    Refused(i32),
}

/// The forbidden thing this process is being asked to try.
enum Operation {
    /// Open a path that exists and that an unconfined process reads. The
    /// filesystem layer handles every access and permits none, so there is no
    /// path this can name and succeed with.
    Openat(CString),
    /// Ask the kernel for this process's own identity: a call on neither the
    /// measured list nor the margin of either backend, and one that changes
    /// nothing and reveals nothing if it is allowed, so the only thing its
    /// outcome can be evidence of is whether the filter bites.
    Getpid,
    /// Make a second process. The limit that forbids it is the parent's to
    /// set, before the `exec`, so a run that is to be refused here is spawned
    /// with it; this binary only tries the call.
    Fork,
}

fn main() -> ExitCode {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    let borrowed: Vec<&str> = arguments.iter().map(String::as_str).collect();
    let (asked, operation) = match read_command_line(&borrowed) {
        Ok(parsed) => parsed,
        Err(message) => {
            eprintln!("confine-probe: {message}");
            eprintln!(
                "usage: confine-probe {CONFINE_FLAG}<layers> <file|remote> <openat PATH|getpid|\
                 fork>"
            );
            return ExitCode::from(EXIT_USAGE);
        }
    };

    // Said before the policy, because after it a diagnostic is itself a call
    // the policy may forbid, and a run that died applying its layers would
    // otherwise leave no trace of what it had been asked to do.
    eprintln!(
        "confine-probe: applying the named layers, then {}",
        name(&operation)
    );
    if let Err(err) = asked.apply() {
        eprintln!("confine-probe: the policy could not be applied: {err}");
        return ExitCode::from(EXIT_POLICY_FAILED);
    }

    match attempt(&operation) {
        Attempt::Allowed(detail) => {
            println!("allowed {} {detail}", name(&operation));
            ExitCode::from(EXIT_ALLOWED)
        }
        Attempt::Refused(errno) => {
            println!(
                "refused {} errno={errno} ({})",
                name(&operation),
                io::Error::from_raw_os_error(errno)
            );
            ExitCode::from(EXIT_REFUSED)
        }
    }
}

/// Read the layer list, the backend and the one operation off the command
/// line.
///
/// The layer list is passed in the fetcher's own spelling, and parsed by the
/// fetcher's own parser, so a test cannot name a layer here that the
/// privileged side could not name there.
fn read_command_line(arguments: &[&str]) -> Result<(Confinement, Operation), String> {
    let [layers, backend, rest @ ..] = arguments else {
        return Err("a layer list, a backend and an operation are all required".to_string());
    };
    let layers = layers
        .strip_prefix(CONFINE_FLAG)
        .ok_or_else(|| format!("{layers:?} does not begin with {CONFINE_FLAG}"))?;
    let backend = match *backend {
        "file" => Backend::File,
        "remote" => Backend::Remote,
        other => return Err(format!("{other:?} is not a backend")),
    };
    let asked = Confinement::parse(layers, backend)?;
    let operation = match rest {
        ["openat", path] => {
            let path = CString::new(*path).map_err(|_| format!("{path:?} holds a nul"))?;
            Operation::Openat(path)
        }
        ["getpid"] => Operation::Getpid,
        ["fork"] => Operation::Fork,
        other => return Err(format!("{other:?} is not one operation this binary knows")),
    };
    Ok((asked, operation))
}

/// What to call `operation` in a line somebody has to read.
fn name(operation: &Operation) -> &'static str {
    match operation {
        Operation::Openat(_) => "openat",
        Operation::Getpid => "getpid",
        Operation::Fork => "fork",
    }
}

/// Make the one call, and say how the kernel answered.
fn attempt(operation: &Operation) -> Attempt {
    match operation {
        Operation::Openat(path) => openat(path),
        Operation::Getpid => getpid(),
        Operation::Fork => fork(),
    }
}

/// Open the path, and close it again if the kernel allows it.
fn openat(path: &CString) -> Attempt {
    // SAFETY: openat reads the nul-terminated path it is given, which
    // outlives the call, and writes nothing. Its result is checked before it
    // is treated as a descriptor.
    let opened = unsafe { libc::openat(libc::AT_FDCWD, path.as_ptr(), libc::O_RDONLY) };
    if opened < 0 {
        return Attempt::Refused(errno());
    }
    // SAFETY: the call above returned this descriptor and nothing else holds
    // it, so closing it here is closing it once.
    unsafe { libc::close(opened) };
    Attempt::Allowed(format!("descriptor {opened}"))
}

/// Ask the kernel which process this is.
///
/// Through `syscall` rather than through the C library's wrapper, because a
/// wrapper that answered from a cached copy would make the filter look as if
/// it had allowed a call that was never made.
fn getpid() -> Attempt {
    // SAFETY: getpid takes no argument, reads no memory of this process's and
    // changes nothing about it.
    let pid = unsafe { libc::syscall(libc::SYS_getpid) };
    if pid < 0 {
        return Attempt::Refused(errno());
    }
    Attempt::Allowed(format!("pid {pid}"))
}

/// Try to make a second process, and reap it if the kernel allows one.
fn fork() -> Attempt {
    // SAFETY: fork(2) touches nothing of this process's state. This process
    // is single-threaded and the child below reaches only `_exit`, so it
    // allocates nothing, takes no lock, runs no destructor and never returns
    // into this function. Anything buffered for stdout is dropped with it
    // rather than written twice.
    let child = unsafe { libc::fork() };
    if child == 0 {
        // SAFETY: the child, as described above.
        unsafe { libc::_exit(0) };
    }
    if child < 0 {
        return Attempt::Refused(errno());
    }
    // SAFETY: waitpid writes the one int its second argument points at, a
    // local that outlives the call, and reaps the child forked just above.
    let mut status = 0;
    unsafe { libc::waitpid(child, std::ptr::addr_of_mut!(status), 0) };
    Attempt::Allowed(format!("child {child}"))
}

/// The errno the last call left behind.
fn errno() -> i32 {
    io::Error::last_os_error().raw_os_error().unwrap_or(0)
}
