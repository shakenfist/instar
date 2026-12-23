//! What the fetcher's confinement stops, asserted by trying it.
//!
//! The rest of the suite asks whether the policy lets a fetcher do its work:
//! that it serves every byte, that it can refuse a bad request without being
//! killed for it, that `/proc/<pid>` shows the filter installed and the
//! limits lowered. None of that would notice a policy that had become
//! permissive. These tests ask the other question, by driving a binary that
//! applies the real policy to itself and then reaches past it, and they
//! assert on which kernel mechanism answered rather than on a non-zero
//! status: a helper that died of something else would otherwise read exactly
//! like a policy at work.
//!
//! Each denial is paired with the same operation attempted with no layers,
//! which must succeed. Without that pair, a path that had become unreadable
//! or a kernel that forbade a call for its own reasons would pass the denial
//! and prove nothing.

use std::io;
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::process::{Command, ExitStatus, Stdio};

use tempfile::tempdir;

/// The layer that leaves the process no reachable path, spelled as the
/// privileged side spells it on the fetcher's command line.
const LANDLOCK: &str = "landlock";

/// The layer that leaves it only the syscalls it serves with.
const SECCOMP: &str = "seccomp";

/// What the list says when no layer is wanted. An explicit nothing rather
/// than an absent flag, so the control runs reach the same parser.
const NONE: &str = "none";

/// Turns a kernel without Landlock from a weaker test into a failure, as the
/// fetcher's own tests already do with the same variable.
const REQUIRE_LANDLOCK: &str = "INSTAR_REQUIRE_LANDLOCK";

/// The same for a kernel that cannot kill a process for a syscall violation.
const REQUIRE_SECCOMP: &str = "INSTAR_REQUIRE_SECCOMP";

/// Turns a privileged harness, which the kernel exempts from `RLIMIT_NPROC`,
/// from a skipped fork denial into a failure.
const REQUIRE_UNPRIVILEGED: &str = "INSTAR_REQUIRE_UNPRIVILEGED";

/// The helper completed the operation it was told to attempt.
const EXIT_ALLOWED: i32 = 0;

/// The helper was named a layer it could not apply, and attempted nothing.
const EXIT_POLICY_FAILED: i32 = 3;

/// The kernel refused the operation, with the errno on the helper's stdout.
const EXIT_REFUSED: i32 = 4;

/// How a run of the helper ended, with everything it said.
struct Outcome {
    status: ExitStatus,
    stdout: String,
    stderr: String,
}

impl Outcome {
    /// Whether the helper reported this errno for its refusal.
    fn refused_with(&self, errno: i32) -> bool {
        self.status.code() == Some(EXIT_REFUSED) && self.stdout.contains(&format!("errno={errno} "))
    }

    /// Everything the helper said, for a failure message that has to explain
    /// itself to somebody reading a red log and nothing else.
    fn account(&self) -> String {
        format!(
            "status {}, stdout {:?}, stderr {:?}",
            self.status,
            self.stdout.trim_end(),
            self.stderr.trim_end()
        )
    }
}

/// Run the helper: confine it with `layers` for `backend`, then have it
/// attempt `operation`.
///
/// `limit_processes` sets the process limit the privileged side sets before
/// its own `exec`, which is the layer the fork test is about. The core limit
/// goes to zero on every run, as it does for the real fetcher: a syscall
/// violation is a signal that dumps core, and a helper sent to commit one
/// would otherwise leave a core wherever the machine's core pattern points.
fn probe(
    layers: &str,
    backend: &str,
    operation: &[&str],
    limit_processes: bool,
) -> io::Result<Outcome> {
    let mut command = Command::new(env!("CARGO_BIN_EXE_confine-probe"));
    command
        .arg(format!("--confine={layers}"))
        .arg(backend)
        .args(operation)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    // SAFETY: the closure runs in the forked child, between fork and exec,
    // where only async-signal-safe work is allowed. It makes one or two
    // setrlimit calls on locals, captures one bool by value, allocates
    // nothing, locks nothing and formats nothing.
    unsafe {
        command.pre_exec(move || {
            set_limit(libc::RLIMIT_CORE, 0)?;
            if limit_processes {
                set_limit(libc::RLIMIT_NPROC, 0)?;
            }
            Ok(())
        });
    }
    let finished = command.output()?;
    Ok(Outcome {
        status: finished.status,
        stdout: String::from_utf8_lossy(&finished.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&finished.stderr).into_owned(),
    })
}

/// Lower one limit to `value`, soft and hard together.
///
/// # Safety
///
/// For the forked child only: it makes one syscall on a local, allocates
/// nothing and takes no lock.
unsafe fn set_limit(resource: libc::__rlimit_resource_t, value: libc::rlim_t) -> io::Result<()> {
    let limit = libc::rlimit {
        rlim_cur: value,
        rlim_max: value,
    };
    // SAFETY: setrlimit reads the one structure it is given, a local that
    // outlives the call, and writes nothing; the result is checked.
    if unsafe { libc::setrlimit(resource, std::ptr::addr_of!(limit)) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Whether the running kernel has Landlock at all, asked the way the fetcher
/// asks.
fn kernel_has_landlock() -> bool {
    // SAFETY: the version query takes a null attribute pointer, a zero size
    // and the version flag; in that form the kernel reads nothing through the
    // pointer, creates nothing and returns the ABI it implements.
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

/// Whether the running kernel can end a process for a syscall violation.
fn kernel_can_kill_on_a_violation() -> bool {
    let action = libc::SECCOMP_RET_KILL_PROCESS;
    // SAFETY: the action-availability question reads the one u32 its third
    // argument points at, a local that outlives the call, and installs
    // nothing on this process.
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

/// The filesystem layer refuses a path that the very same probe opens without
/// it.
///
/// The ruleset handles every filesystem access and permits none, so there is
/// no path at all this process can name; the one it is given is a file it
/// could read a moment ago, which is what makes the refusal the layer's doing
/// and not the path's.
#[test]
fn the_filesystem_layer_refuses_a_path_an_unconfined_probe_opens() -> io::Result<()> {
    let dir = tempdir()?;
    let path = dir.path().join("readable.raw");
    std::fs::write(&path, [0xA5; 512])?;
    let path = path.to_str().expect("a temporary path is UTF-8");

    // The control first. A path that had become unopenable for a reason of
    // its own would make the denial below pass without the layer doing
    // anything.
    let control = probe(NONE, "remote", &["openat", path], false)?;
    assert_eq!(
        control.status.code(),
        Some(EXIT_ALLOWED),
        "the control for the {LANDLOCK} layer could not open the path with no layer applied, so \
         a refusal under the layer would not be the layer's doing: {}",
        control.account()
    );
    assert!(
        control.stdout.starts_with("allowed openat"),
        "the control did not report the open it made: {}",
        control.account()
    );

    if !kernel_has_landlock() {
        assert!(
            std::env::var_os(REQUIRE_LANDLOCK).is_none(),
            "{REQUIRE_LANDLOCK} is set and this kernel has no {LANDLOCK}, so the filesystem \
             layer cannot be exercised here at all"
        );
        // Not a skip: this kernel is owed the other behaviour, which is that
        // a process named a layer it cannot apply attempts nothing.
        let refused = probe(LANDLOCK, "remote", &["openat", path], false)?;
        assert_eq!(
            refused.status.code(),
            Some(EXIT_POLICY_FAILED),
            "this kernel has no {LANDLOCK}, so a process asked for it has to fail before it \
             attempts anything: {}",
            refused.account()
        );
        return Ok(());
    }

    let denied = probe(LANDLOCK, "remote", &["openat", path], false)?;
    assert!(
        denied.refused_with(libc::EACCES),
        "the {LANDLOCK} layer did not refuse an openat of a path the same probe opens without \
         it: {}",
        denied.account()
    );
    Ok(())
}

/// The syscall layer kills the process for a call on neither of its lists.
///
/// `getpid` is the call, and it is deliberately a dull one: it changes
/// nothing and tells the process nothing it does not know, so the only thing
/// its outcome is evidence of is whether a call off the list ends the
/// process. Both backends, because each carries a list of its own and a
/// widened list is exactly the mistake this test exists to catch.
#[test]
fn the_syscall_layer_kills_a_call_on_neither_of_its_lists() -> io::Result<()> {
    for backend in ["file", "remote"] {
        let control = probe(NONE, backend, &["getpid"], false)?;
        assert_eq!(
            control.status.code(),
            Some(EXIT_ALLOWED),
            "the control for the {SECCOMP} layer could not make getpid succeed with no layer \
             applied on the {backend} backend, so a death under the layer would not be the \
             layer's doing: {}",
            control.account()
        );
        assert!(
            control.stdout.starts_with("allowed getpid"),
            "the control did not report the call it made: {}",
            control.account()
        );

        if !kernel_can_kill_on_a_violation() {
            assert!(
                std::env::var_os(REQUIRE_SECCOMP).is_none(),
                "{REQUIRE_SECCOMP} is set and this kernel cannot kill a process for breaking a \
                 syscall policy, so the {SECCOMP} layer cannot be exercised here at all"
            );
            // Not a skip, for the reason the filesystem test gives.
            let refused = probe(SECCOMP, backend, &["getpid"], false)?;
            assert_eq!(
                refused.status.code(),
                Some(EXIT_POLICY_FAILED),
                "this kernel cannot kill on a violation, so a process asked for the {SECCOMP} \
                 layer has to fail before it attempts anything: {}",
                refused.account()
            );
            continue;
        }

        let killed = probe(SECCOMP, backend, &["getpid"], false)?;
        assert_eq!(
            killed.status.signal(),
            Some(libc::SIGSYS),
            "the {SECCOMP} layer for the {backend} backend did not kill the process for getpid, \
             which is on neither its measured list nor its margin: {}",
            killed.account()
        );
    }
    Ok(())
}

/// The calls whose admission would matter most are on neither list either,
/// and the layer kills the process for every one of them.
///
/// `getpid` above establishes that a call off both lists is fatal, and it is
/// deliberately dull. These are the opposite: making a process, becoming
/// another program, reading another process's memory, sending a signal, and
/// sending on a socket by a route neither policy carries. A margin widened
/// to admit any of them is the mistake with consequences, so each is sampled
/// rather than inferred from `getpid`.
///
/// The control proves the call reached the kernel, which is all it can prove
/// and all that is needed: three of the five are given arguments the kernel
/// refuses, because an `execve` that succeeded would replace the process that
/// has to report, and a `ptrace` or `sendmsg` that succeeded would need a
/// victim or a socket to succeed against. An errno from the kernel and a
/// completed call are both evidence that nothing filtered the call; a process
/// killed before it attempted anything is not, which is why
/// `EXIT_POLICY_FAILED` is not accepted here.
#[test]
fn the_syscall_layer_kills_the_calls_that_would_matter_most() -> io::Result<()> {
    for call in ["fork", "execve", "ptrace", "kill", "sendmsg"] {
        for backend in ["file", "remote"] {
            let control = probe(NONE, backend, &[call], false)?;
            assert!(
                matches!(control.status.code(), Some(EXIT_ALLOWED | EXIT_REFUSED)),
                "the control for the {SECCOMP} layer did not get {call} as far as the kernel \
                 with no layer applied on the {backend} backend, so a death under the layer \
                 would not be the layer's doing: {}",
                control.account()
            );
            assert!(
                control.stdout.starts_with(&format!("allowed {call}"))
                    || control.stdout.starts_with(&format!("refused {call}")),
                "the control did not report the call it made: {}",
                control.account()
            );

            if !kernel_can_kill_on_a_violation() {
                assert!(
                    std::env::var_os(REQUIRE_SECCOMP).is_none(),
                    "{REQUIRE_SECCOMP} is set and this kernel cannot kill a process for \
                     breaking a syscall policy, so the {SECCOMP} layer cannot be exercised \
                     here at all"
                );
                // Not a skip, for the reason the filesystem test gives.
                let refused = probe(SECCOMP, backend, &[call], false)?;
                assert_eq!(
                    refused.status.code(),
                    Some(EXIT_POLICY_FAILED),
                    "this kernel cannot kill on a violation, so a process asked for the \
                     {SECCOMP} layer has to fail before it attempts {call}: {}",
                    refused.account()
                );
                continue;
            }

            let killed = probe(SECCOMP, backend, &[call], false)?;
            assert_eq!(
                killed.status.signal(),
                Some(libc::SIGSYS),
                "the {SECCOMP} layer for the {backend} backend did not kill the process for \
                 {call}, which is on neither its measured list nor its margin: {}",
                killed.account()
            );
        }
    }
    Ok(())
}

/// Why the kernel would not enforce `RLIMIT_NPROC` against this process, if it
/// would not.
fn exempt_from_process_limit() -> io::Result<Option<String>> {
    // SAFETY: geteuid has no preconditions and cannot fail.
    if unsafe { libc::geteuid() } == 0 {
        return Ok(Some("running as root".to_string()));
    }
    const CAP_SYS_ADMIN: u32 = 21;
    const CAP_SYS_RESOURCE: u32 = 24;
    for line in std::fs::read_to_string("/proc/self/status")?.lines() {
        if let Some(hex) = line.strip_prefix("CapEff:") {
            let caps = u64::from_str_radix(hex.trim(), 16)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
            for (bit, name) in [
                (CAP_SYS_ADMIN, "CAP_SYS_ADMIN"),
                (CAP_SYS_RESOURCE, "CAP_SYS_RESOURCE"),
            ] {
                if caps & (1 << bit) != 0 {
                    return Ok(Some(format!("holding {name}")));
                }
            }
        }
    }
    Ok(None)
}

/// The process limit refuses a second process.
///
/// This layer is the parent's, set between its fork and its exec because the
/// kernel enforces it at fork and not at exec, so it is set here the way the
/// privileged side sets it rather than by the confined process itself. The
/// control is the same helper spawned without it, which forks a child and
/// leaves it, without complaint (see `fork()` in `main.rs` for why it is
/// not reaped).
///
/// The kernel skips this limit for a process that is root or holds
/// CAP_SYS_RESOURCE or CAP_SYS_ADMIN, so the layer holds only for an
/// unprivileged fetcher and the test says so rather than failing there.
///
/// This shows the kernel refuses a fork under a zero limit. That the parent
/// really sets that limit is `the_child_serves_under_the_limits_the_parent_set`
/// in `src/vmm/src/fetch/mod.rs`, which the probe cannot depend on.
#[test]
fn the_process_limit_refuses_a_fork() -> io::Result<()> {
    if let Some(why) = exempt_from_process_limit()? {
        assert!(
            std::env::var_os(REQUIRE_UNPRIVILEGED).is_none(),
            "{REQUIRE_UNPRIVILEGED} is set and this harness is {why}, so the kernel would not \
             enforce the process limit and the fork denial cannot be shown"
        );
        eprintln!("not asserting the process limit: {why}");
        return Ok(());
    }
    let control = probe(NONE, "remote", &["fork"], false)?;
    assert_eq!(
        control.status.code(),
        Some(EXIT_ALLOWED),
        "the control for the process limit could not fork without the limit set, so a refusal \
         under it would not be the limit's doing: {}",
        control.account()
    );
    assert!(
        control.stdout.starts_with("allowed fork"),
        "the control did not report the child it made: {}",
        control.account()
    );

    let refused = probe(NONE, "remote", &["fork"], true)?;
    assert!(
        refused.refused_with(libc::EAGAIN),
        "a zero process limit did not refuse a fork the same probe makes without it: {}",
        refused.account()
    );
    Ok(())
}
