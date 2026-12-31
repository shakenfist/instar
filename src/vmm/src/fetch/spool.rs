//! The copy a source that cannot serve byte ranges is read into, and the
//! bounds on it.
//!
//! A server that answers a ranged request with its whole body cannot be read
//! the way the guest reads an image, which is a window at a time in whatever
//! order the format leads. It can be read once, from the first byte to the
//! last, and that is what `--spool` asks for: the privileged side makes a
//! file in the directory the flag names, the fetcher pours the body into a
//! descriptor for it, and everything downstream reads a local file.
//!
//! # What this side decides and the fetcher does not
//!
//! Where the file is, what it is called, how large it may grow and whether
//! the copy is the object. The fetcher is handed one descriptor and nothing
//! else: it cannot name a file, seek the one it has, shorten it or learn that
//! any other exists. So each of those decisions is made here, before the
//! fetcher is started, and the last of them -- whether the copy is the object
//! -- is made afterwards by measuring the file this side owns rather than by
//! believing the count the fetcher reports.
//!
//! # Why the cap is a resource limit and not arithmetic
//!
//! The size of the object is a remote server's to choose. A cap this side
//! counted towards would be a cap the fetcher had to count towards too, which
//! means trusting the untrusted half with the one number the whole copy is
//! bounded by. `RLIMIT_FSIZE`, set on the child between its fork and its
//! exec, is enforced by the kernel instead: at the cap the write fails and
//! the process is killed. That is the cap working, and the one cost of it is
//! that a fetcher's death has to be read correctly, which is why
//! [`super::RemoteSource::settle`] exists.

use std::ffi::CString;
use std::fs::{File, OpenOptions};
use std::io;
use std::os::fd::{AsFd, BorrowedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use clap::Args;
use fetch_protocol::DEFAULT_REPLY_TIMEOUT;

use super::address::Allowance;
use super::connect::{self, Reading};
use super::input::OpenedInput;
use super::{RemoteSource, RemoteTarget};
use crate::backing::BackingStore;
use crate::output_file::remove_output_file;
use crate::size::format_size_human;

/// The most instar will pour into a spool file, whatever room the filesystem
/// has.
///
/// Sixteen gibibytes. The figure is instar's own policy rather than anything
/// measured: the object's size is chosen by a server somebody else runs, and
/// a tool that will fill whatever disk it is pointed at on a stranger's say-so
/// is not one to leave running unattended. Images larger than this exist, and
/// an operator who has one fetches it themselves and passes the file.
pub const SPOOL_CEILING: u64 = 16 * 1024 * 1024 * 1024;

/// The smallest cap a pour is given.
///
/// The cap is also the fetcher's `RLIMIT_FSIZE`, and a limit much smaller
/// than this would kill the fetcher on a line of its own redirected stderr.
/// A directory that cannot give this much, after [`SPOOL_RESERVE`], is
/// refused rather than given a larger limit, so that the figure quoted in a
/// message is always the figure enforced.
const SPOOL_FLOOR: u64 = 8 * 1024 * 1024;

/// Free space a pour leaves alone, so that a successful pour does not leave
/// the filesystem at zero for whatever is written next to the copy (an output
/// image on the same filesystem, or another writer).
const SPOOL_RESERVE: u64 = 8 * 1024 * 1024;

/// The slowest transfer a pour waits out, in bytes a second.
///
/// A mebibyte a second: slower than a domestic connection of twenty years
/// ago, and slow enough that a multi-gibibyte object was never going to
/// arrive. See [`pour_deadline`], which is the only thing that uses it.
const FLOOR_THROUGHPUT: u64 = 1024 * 1024;

/// How long the pour exchange may take, for a copy bounded at `cap` bytes.
///
/// Every other exchange gets [`DEFAULT_REPLY_TIMEOUT`], and a pour cannot:
/// its reply does not arrive until the last byte has been written, so sixty
/// seconds would end a healthy transfer of anything over a few dozen
/// megabytes. The bound here is derived from the two numbers that decide how
/// long an honest pour can legitimately take -- the most bytes that can reach
/// the file, which is the cap, and the slowest transfer worth waiting out --
/// plus the sixty seconds every reply gets for the request reaching the
/// fetcher and the answer coming back.
///
/// It is not what catches a server that has gone quiet. The fetcher bounds
/// each read of the body itself and gives up long before this, so what is
/// left for this to bound is a transfer that is moving and will not finish.
fn pour_deadline(cap: u64) -> Duration {
    DEFAULT_REPLY_TIMEOUT + Duration::from_secs(cap.div_ceil(FLOOR_THROUGHPUT))
}

/// `--spool DIRECTORY`, on every subcommand that may be given a URL to read.
///
/// Flattened into each of those subcommands' argument structs rather than
/// written out in each, so the flag, its help and the check on its directory
/// have one definition. It is deliberately not a global option: a global one
/// would appear on `create` and `resize` too, where a URL is refused outright,
/// and a flag that exists everywhere and does something nowhere is harder to
/// explain than one that appears where it works.
#[derive(Args, Debug, Clone, Default)]
pub struct SpoolArgs {
    /// Read a URL input by copying the whole object into this directory
    /// first and working from the copy. This is the only way to read a
    /// source whose server serves no byte ranges, and the copy is made
    /// whatever the server can do. The directory must exist and be
    /// writable; the copy is removed when the run ends.
    #[arg(long, value_name = "DIRECTORY", value_parser = writable_directory)]
    spool: Option<PathBuf>,
}

impl SpoolArgs {
    /// The directory to spool into, or `None` where the flag was not given.
    pub fn directory(&self) -> Option<&Path> {
        self.spool.as_deref()
    }
}

/// Check that a `--spool` argument names a directory this process can write
/// into.
///
/// At parse time, which is the point of it being a `value_parser`: a
/// directory that does not exist or cannot be written is a mistake in the
/// command line, and the refusal for one has to arrive before a name is
/// resolved, a connection is made and a fetcher is started.
///
/// Nothing here creates the directory. A flag that said where to put
/// gigabytes and also made the place to put them would be a larger promise
/// than the one being made, and a typo in a path would then be a new
/// directory rather than a refusal.
fn writable_directory(raw: &str) -> Result<PathBuf, String> {
    let path = PathBuf::from(raw);
    let metadata = std::fs::metadata(&path)
        .map_err(|err| format!("instar cannot spool into {}: {err}", path.display()))?;
    if !metadata.is_dir() {
        return Err(format!(
            "instar cannot spool into {}: it is not a directory",
            path.display()
        ));
    }
    let c_path = CString::new(path.as_os_str().as_bytes())
        .map_err(|_| format!("{} has a NUL byte in it", path.display()))?;
    // Asked of the kernel rather than worked out from the mode bits, which
    // say nothing about who this process is, which groups it is in or what an
    // access control list adds. Both bits are needed: a file is created in a
    // directory by writing the directory and reached by searching it.
    // `AT_EACCESS` asks about the effective user, which is the one that will
    // make the file.
    //
    // SAFETY: the path is a NUL-terminated C string that outlives the call,
    // and the result is checked.
    let reachable = unsafe {
        libc::faccessat(
            libc::AT_FDCWD,
            c_path.as_ptr(),
            libc::W_OK | libc::X_OK,
            libc::AT_EACCESS,
        )
    };
    if reachable < 0 {
        return Err(format!(
            "instar cannot spool into {}: {}",
            path.display(),
            io::Error::last_os_error()
        ));
    }
    Ok(path)
}

/// Where a spool file's size limit came from, for the sentence that refuses
/// an object over it.
///
/// A user who is told a number wants to know whose number it is, because the
/// two have different answers: instar's ceiling is lifted by fetching the
/// object yourself, and a filesystem's free space is lifted by spooling
/// somewhere else.
#[derive(Debug, PartialEq, Eq)]
enum Bound {
    /// [`SPOOL_CEILING`]: instar will pour no more than this anywhere.
    Ceiling,
    /// What the filesystem holding the spool directory still has free.
    FreeSpace,
}

impl Bound {
    /// The clause naming this bound, as it reads inside a refusal.
    fn why(&self) -> &'static str {
        match self {
            Self::Ceiling => "the most instar will spool anywhere",
            Self::FreeSpace => "what is free on the filesystem holding that directory",
        }
    }
}

/// How large a spool file in a directory may grow, and which bound says so.
#[derive(Debug)]
struct Cap {
    bytes: u64,
    bound: Bound,
}

/// The cap for a spool file in `dir`: the smaller of two bounds, each of
/// which exists for its own reason.
///
/// Both are measured before the fetcher is started, because the limit is set
/// on the child between its fork and its exec and the object's real size does
/// not arrive until after that. Measuring the free space is what turns a disk
/// that would fill part-way through into a refusal naming a number, rather
/// than an `ENOSPC` out of the middle of a pour; the disk-full path still
/// exists underneath for a filesystem that fills from somewhere else while
/// the pour is running.
fn cap_for(dir: &Path) -> io::Result<Cap> {
    cap_from_free(dir, free_space(dir)?)
}

/// [`cap_for`] with the free space already measured.
fn cap_from_free(dir: &Path, free: u64) -> io::Result<Cap> {
    let least = SPOOL_FLOOR + SPOOL_RESERVE;
    if free < least {
        return Err(io::Error::new(
            io::ErrorKind::StorageFull,
            format!(
                "{} has {} bytes ({}) free, and instar will not spool into less than {} bytes ({})",
                dir.display(),
                free,
                format_size_human(free, false),
                least,
                format_size_human(least, false),
            ),
        ));
    }
    let usable = free - SPOOL_RESERVE;
    Ok(if usable < SPOOL_CEILING {
        Cap {
            bytes: usable,
            bound: Bound::FreeSpace,
        }
    } else {
        Cap {
            bytes: SPOOL_CEILING,
            bound: Bound::Ceiling,
        }
    })
}

/// Bytes this process can still write into the filesystem `dir` is on.
fn free_space(dir: &Path) -> io::Result<u64> {
    let c_dir = CString::new(dir.as_os_str().as_bytes()).map_err(|_| {
        io::Error::new(io::ErrorKind::InvalidInput, "the path has a NUL byte in it")
    })?;
    // SAFETY: a zeroed statvfs is a valid one to be filled in, the path is a
    // NUL-terminated C string that outlives the call, and the result is
    // checked before any field is read.
    let mut stats: libc::statvfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::statvfs(c_dir.as_ptr(), &mut stats) } < 0 {
        let err = io::Error::last_os_error();
        return Err(io::Error::new(
            err.kind(),
            format!(
                "instar cannot measure the free space in {}: {err}",
                dir.display()
            ),
        ));
    }
    // `f_bavail` and not `f_bfree`: the difference between them is the
    // reserve a filesystem keeps for root, which this process cannot write
    // into and must not count on.
    Ok((stats.f_bavail as u64).saturating_mul(stats.f_frsize as u64))
}

/// Removes a spool file, on every exit from the run that this process
/// controls.
///
/// Armed by the creation of the file and never disarmed, which is where it
/// differs from the guard it is otherwise shaped after
/// (`EmptyOutputCleanup`): a spool file is nobody's output. It is a copy made
/// so that a source which can be read only once could be read at all, and the
/// run that made it is the only thing that ever wanted it, succeed or fail.
///
/// `SIGKILL` is the one exit this cannot cover, and the file is deliberately
/// left linked rather than unlinked at creation so that what a `SIGKILL`
/// leaks is a named file in a directory the user chose, rather than consumed
/// space with nothing to show for it.
pub struct SpoolCleanup {
    path: PathBuf,
}

impl Drop for SpoolCleanup {
    fn drop(&mut self) {
        // The same rule an output gets, through the same function: what is
        // unlinked must be a regular file, so a symlink or a device node that
        // has appeared at the name is never removed, and a failure to remove
        // is not reported because the run's own result is the message worth
        // printing.
        remove_output_file(&self.path);
    }
}

/// A spool file: open, named, and removed when this is dropped.
pub struct SpoolFile {
    /// Open for reading as well as writing. The fetcher is given a copy of
    /// this descriptor to append to, and the copy is read back through this
    /// one afterwards rather than through a second open of the path, so what
    /// is measured and what the guest reads are the file this created and not
    /// whatever the name happens to resolve to by then.
    file: File,
    cleanup: SpoolCleanup,
}

impl SpoolFile {
    /// Create a spool file in `dir`, refusing anything already at the name.
    ///
    /// `O_EXCL` is what makes the file this run's own. The name carries this
    /// process's id and eight random bytes, so something already at it is
    /// somebody who guessed, and a create that opened it would be a pour into
    /// another party's file. `O_NOFOLLOW` says the same of a symlink:
    /// `O_CREAT | O_EXCL` already refuses one, dangling or not, and the flag
    /// is here so that a later change to this open cannot quietly start
    /// following one.
    ///
    /// `CreatedOutputFiles::open` is the shape this follows and not the
    /// behaviour. That one deliberately accepts a file or a symlink already
    /// at the path, because an output is a path the user chose and may mean
    /// to overwrite. This is a name instar invented, so anything at it is a
    /// surprise.
    pub(crate) fn create(dir: &Path) -> io::Result<Self> {
        let path = dir.join(spool_file_name());
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            // `O_APPEND` because the fetcher shares this open file
            // description: every write it makes lands at the end, by
            // construction and not only because it has no `lseek`.
            .custom_flags(libc::O_NOFOLLOW | libc::O_NOCTTY | libc::O_APPEND)
            // The copy is the object's bytes, and nothing but this run reads
            // it, so it is readable by nobody else.
            .mode(0o600)
            .open(&path)
            .map_err(|err| {
                io::Error::new(
                    err.kind(),
                    format!(
                        "instar cannot create the spool file {}: {err}",
                        path.display()
                    ),
                )
            })?;
        Ok(Self {
            file,
            cleanup: SpoolCleanup { path },
        })
    }

    /// The descriptor to hand the fetcher.
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.file.as_fd()
    }

    /// Where the file is, for a sentence that names it.
    fn path(&self) -> &Path {
        &self.cleanup.path
    }

    /// The directory the file is in, which is what a sentence about the size
    /// limit names: the limit came from that filesystem, and the file itself
    /// has been removed by the time anybody reads the sentence.
    fn directory(&self) -> &Path {
        self.cleanup.path.parent().unwrap_or(Path::new("."))
    }

    /// The length of the file, measured through the descriptor this side
    /// owns.
    ///
    /// The authority on how much of the object arrived. It is an `fstat` of a
    /// descriptor and not a `stat` of a path, so it cannot be answered by a
    /// different file, and it is this side's own measurement rather than a
    /// figure either the fetcher or the server supplied.
    fn measure(&self) -> io::Result<u64> {
        Ok(self.file.metadata()?.len())
    }

    /// Split into the open file and the removal of it, for a backing store
    /// that takes over both.
    pub fn into_parts(self) -> (File, SpoolCleanup) {
        (self.file, self.cleanup)
    }
}

/// The name for this run's spool file.
///
/// The process id makes it identifiable, which is what a `SIGKILL` leak needs
/// -- somebody finding the file can tell which run left it. The random half
/// is what makes it unguessable, so that the exclusive create below is
/// refusing a collision rather than an ambush, and the `.tmp` suffix keeps it
/// out of the way of anything that globs a directory for images.
fn spool_file_name() -> String {
    use rand::RngExt;

    let mut bytes = [0u8; 8];
    rand::rng().fill(&mut bytes[..]);
    format!(
        "instar-spool-{}-{:016x}.tmp",
        std::process::id(),
        u64::from_be_bytes(bytes)
    )
}

/// Open a remote source by reading all of it into a file in `dir`.
///
/// The order is the content of this function, and every step is before the
/// one that could not be undone:
///
/// 1. make the file and measure what may be written to it, both before the
///    fetcher exists, because the cap is a limit set on the child between its
///    fork and its exec;
/// 2. start the fetcher under that limit, with an open request that asks for
///    the whole body rather than a window of it;
/// 3. refuse an object the source itself says is over the cap, which is
///    before a byte has been poured and is what makes the common case a
///    sentence naming two numbers rather than a fetcher the kernel killed;
/// 4. pour, on a deadline of its own;
/// 5. agree the three figures, measuring the file rather than believing
///    anybody;
/// 6. hand the copy on as an ordinary local input.
pub fn open_spooled_input(
    target: &RemoteTarget,
    allowance: Allowance,
    trust_anchor: &[u8],
    verbose: bool,
    dir: &Path,
) -> Result<OpenedInput, String> {
    let cap = cap_for(dir).map_err(|err| err.to_string())?;
    let spool = SpoolFile::create(dir).map_err(|err| err.to_string())?;
    let name = target.redacted_url();

    let source = connect::spawn_remote_fetcher(
        target,
        allowance,
        trust_anchor,
        verbose,
        Reading::Whole { cap: cap.bytes },
    )?;
    // What `Content-Length` said, which for a source opened to be poured out
    // is the capacity the init reply carried. Checked here, before a byte is
    // written, so that an object too large for where it was going is a
    // sentence naming two numbers rather than a fetcher the kernel killed.
    let declared = source.capacity();
    if declared > cap.bytes {
        return Err(too_large(&name, dir, declared, &cap));
    }
    pour_into(source, spool, &cap, &name, verbose)
}

/// Pour an opened source into `spool`, and make the three figures agree.
///
/// Split from [`open_spooled_input`] because it is the half that does not
/// need a resolver: a test pins its own endpoint and starts the fetcher
/// against a server it can bind, and reaches the pouring through here.
fn pour_into(
    mut source: RemoteSource,
    spool: SpoolFile,
    cap: &Cap,
    name: &str,
    verbose: bool,
) -> Result<OpenedInput, String> {
    let declared = source.capacity();
    if verbose {
        eprintln!(
            "instar: reading {name} ({declared} bytes) into {}; no progress is drawn meanwhile",
            spool.path().display()
        );
    }
    source
        .client_mut()
        .set_reply_timeout(pour_deadline(cap.bytes))
        .map_err(|err| format!("instar cannot bound the read of {name}: {err}"))?;
    let poured = source.client_mut().drain_to(spool.as_fd());
    // Back to the deadline every other exchange gets. Nothing is asked of
    // this client afterwards, and it is restored anyway, because a client left
    // holding a deadline measured in hours is a trap for whatever is written
    // next.
    let _ = source.client_mut().set_reply_timeout(DEFAULT_REPLY_TIMEOUT);
    let written = match poured {
        Ok(written) => written,
        Err(err) => return Err(pour_failed(&mut source, name, &spool, cap, declared, err)),
    };

    // Nothing more will be asked of the fetcher: the body it was serving has
    // been written, and the copy is what is read from here on. Dropping it
    // closes the socket, which is how it is told to exit, and waits for it.
    // This must happen before the measurement: a live fetcher could still
    // alter the file (it may hold a shared mapping) between the `fstat` and
    // the guest's reads.
    drop(source);

    let measured = spool
        .measure()
        .map_err(|err| format!("instar cannot measure {}: {err}", spool.path().display()))?;
    agree(name, declared, written, measured)?;
    if verbose {
        eprintln!("instar: read {name} ({measured} bytes); the copy is removed when this run ends");
    }

    Ok(OpenedInput {
        // The copy's own length, not the figure the source declared: the two
        // have just been made to agree, and this is the one of them that was
        // measured.
        backing: BackingStore::open_spooled(spool, measured),
        device_size: measured,
        apparent_size: measured,
        // The allocation of the copy is not the allocation of the image. It
        // is a property of the file instar made a moment ago on a filesystem
        // the user named, and reporting it as the image's disk size would be
        // a statement about how the server stores the object that nobody
        // made.
        disk_size: None,
    })
}

/// The refusal for an object the source says is larger than may be written.
///
/// It names both numbers and whose the limit is, because those are the three
/// things a user can act on, and it says nothing about the fetcher: at this
/// point the fetcher has done exactly what it was asked and the object is
/// simply too big for where it was going to be put.
fn too_large(name: &str, dir: &Path, declared: u64, cap: &Cap) -> String {
    format!(
        "instar will not read {name} into {}: the source says the object is {declared} bytes \
         ({}) and at most {} bytes ({}) may be spooled there, which is {}",
        dir.display(),
        format_size_human(declared, false),
        cap.bytes,
        format_size_human(cap.bytes, false),
        cap.bound.why()
    )
}

/// The sentence for a pour that did not finish.
///
/// A fetcher killed by the size limit is the case this exists for. The limit
/// works by ending the process, and an unexpected fetcher death is read here
/// as a confinement failure, so the two have to be told apart or an object a
/// byte over the cap reads as instar's sandbox having been breached. What
/// distinguishes them is the signal, and `SIGXFSZ` has one cause: a write
/// past `RLIMIT_FSIZE`.
///
/// The sentence for that case names the cap and the size the copy reached,
/// and says the limit stopped the fetcher rather than anything being wrong
/// with it. A source that declared a length inside the cap and then sent more
/// than it declared is how this is reached at all, the declared length having
/// already been checked.
fn pour_failed(
    source: &mut RemoteSource,
    name: &str,
    spool: &SpoolFile,
    cap: &Cap,
    declared: u64,
    err: std::io::Error,
) -> String {
    if source.settle().and_then(|status| status.signal()) == Some(libc::SIGXFSZ) {
        return format!(
            "instar stopped reading {name}: the copy reached {} bytes ({}), which is the most \
             that may be spooled into {} -- {} -- while the source had said the object is \
             {declared} bytes, so the source sent more than it declared. The size limit stopped \
             the fetcher; nothing is wrong with it",
            cap.bytes,
            format_size_human(cap.bytes, false),
            spool.directory().display(),
            cap.bound.why(),
        );
    }
    format!("instar cannot read {name}: {err}")
}

/// Check the three figures that have to agree before a copy is the object.
///
/// What the source declared, what the fetcher says it wrote, and what the
/// file holds. A mismatch is a failure and never a warning: the thing being
/// guarded against is a copy that is short and is then parsed as a whole
/// image, which is a corrupt-image bug wearing a network's clothes, and a
/// warning on stderr would be read past.
///
/// The measurement is the authority, and the other two are compared against
/// it rather than against each other. The declared length and the count both
/// reach this side through the fetcher (the first as its report of what the
/// source said); the measurement is this side's own `fstat` of a descriptor
/// it has held since before the fetcher existed, the only figure that does
/// not pass through the fetcher, and the one that describes what the guest is
/// about to read.
fn agree(name: &str, declared: u64, written: u64, measured: u64) -> Result<(), String> {
    if declared == measured && written == measured {
        return Ok(());
    }
    Err(format!(
        "instar read {name} but the copy is not the object: the source said it is {declared} \
         bytes, the fetcher reported writing {written}, and the copy holds {measured}, which is \
         the figure instar measured for itself"
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::{SocketAddr, TcpListener, TcpStream};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    use fetch_protocol::Scheme;

    use super::super::connect::{spawn_remote_fetcher_binary, PinnedEndpoint};
    use super::super::test_support::fetcher_binary;
    use super::super::url::parse_http_url;

    /// The bytes the test server serves: every offset has a value that
    /// depends on it, so a copy that is right in length and wrong in content
    /// is still caught.
    fn image_bytes(len: usize) -> Vec<u8> {
        (0..len)
            .map(|at| (at.wrapping_mul(131).wrapping_add(at >> 7) & 0xff) as u8)
            .collect()
    }

    /// A loopback server that answers every GET with its whole body, which is
    /// the only kind of server `--spool` is for.
    ///
    /// It never looks at a `Range` header, because the server this phase
    /// exists for is one that cannot honour one. Whether it states a
    /// `Content-Length` is the variable: without it there is no figure for
    /// the copy to be measured against, and the refusal for that is a case of
    /// its own.
    struct WholeBodyServer {
        addr: SocketAddr,
        connections: Arc<AtomicUsize>,
    }

    impl WholeBodyServer {
        fn start(image: Vec<u8>, state_length: bool) -> io::Result<Self> {
            let listener = TcpListener::bind("127.0.0.1:0")?;
            let addr = listener.local_addr()?;
            let connections = Arc::new(AtomicUsize::new(0));
            let counted = Arc::clone(&connections);
            let image = Arc::new(image);
            std::thread::spawn(move || {
                for stream in listener.incoming() {
                    let Ok(stream) = stream else { return };
                    counted.fetch_add(1, Ordering::SeqCst);
                    let image = Arc::clone(&image);
                    std::thread::spawn(move || serve_whole(stream, &image, state_length));
                }
            });
            Ok(Self { addr, connections })
        }

        fn connections(&self) -> usize {
            self.connections.load(Ordering::SeqCst)
        }
    }

    /// Answer one GET with the whole body and close.
    fn serve_whole(mut stream: TcpStream, image: &[u8], state_length: bool) {
        let mut head = Vec::new();
        let mut byte = [0u8; 1];
        while !head.ends_with(b"\r\n\r\n") {
            match stream.read(&mut byte) {
                Ok(1) => head.push(byte[0]),
                _ => return,
            }
        }
        let length = if state_length {
            format!("Content-Length: {}\r\n", image.len())
        } else {
            // No length and no chunking, so the body ends when the
            // connection does -- which is what a server with nothing to
            // declare does, and what instar will not read.
            String::new()
        };
        let mut reply =
            format!("HTTP/1.1 200 OK\r\n{length}Connection: close\r\n\r\n").into_bytes();
        reply.extend_from_slice(image);
        let _ = stream.write_all(&reply);
    }

    /// Start the freshly built fetcher against `server`, to pour at most
    /// `cap` bytes.
    ///
    /// The endpoint is pinned by the test rather than resolved, because the
    /// only address a test can bind a server to is one the address policy
    /// refuses.
    fn pouring_fetcher(server: &WholeBodyServer, cap: u64) -> Result<RemoteSource, String> {
        let target = parse_http_url(Scheme::Http, &format!("{}/image.raw", server.addr))
            .expect("the server's address parses as a target");
        spawn_remote_fetcher_binary(
            &fetcher_binary(),
            &target,
            PinnedEndpoint::new(server.addr),
            &[],
            // Not verbose: a diagnostic line written to a regular-file stderr
            // under a small RLIMIT_FSIZE would kill the fetcher before the drain.
            false,
            Reading::Whole { cap },
        )
    }

    /// The refusal from a pour that must not have succeeded.
    ///
    /// `expect_err` would do, but an opened input has no `Debug` form: its
    /// backing store owns a file, a fetcher or several extents, none of which
    /// is a thing to print.
    fn refusal(outcome: Result<OpenedInput, String>, what: &str) -> String {
        match outcome {
            Ok(_) => panic!("{what}"),
            Err(why) => why,
        }
    }

    /// How many files are in a directory, for the assertions about what a run
    /// leaves behind.
    fn entries(dir: &Path) -> usize {
        std::fs::read_dir(dir)
            .expect("the directory is readable")
            .count()
    }

    /// A directory that exists and can be written is accepted, and the parse
    /// hands back the path rather than a copy of the string.
    #[test]
    fn a_writable_directory_is_accepted() {
        let dir = tempfile::tempdir().expect("a temporary directory");
        let raw = dir.path().to_str().expect("a UTF-8 path");
        assert_eq!(writable_directory(raw).expect("accepted"), dir.path());
    }

    /// A directory that is not there is refused by name, at parse time, so
    /// the refusal arrives before anything is resolved or connected to.
    #[test]
    fn a_missing_directory_is_refused_by_name() {
        let dir = tempfile::tempdir().expect("a temporary directory");
        let absent = dir.path().join("not-here");
        let why = writable_directory(absent.to_str().expect("a UTF-8 path"))
            .expect_err("a directory that is not there cannot be spooled into");
        assert!(why.contains("not-here"), "{why}");
    }

    /// A file where a directory was asked for is refused for being a file,
    /// not for being unwritable: a user who passed a path by mistake is told
    /// which mistake it was.
    #[test]
    fn a_file_is_refused_for_not_being_a_directory() {
        let dir = tempfile::tempdir().expect("a temporary directory");
        let path = dir.path().join("image.raw");
        std::fs::write(&path, b"not a directory").expect("the fixture is written");
        let why = writable_directory(path.to_str().expect("a UTF-8 path"))
            .expect_err("a file cannot be spooled into");
        assert!(why.contains("not a directory"), "{why}");
    }

    /// A directory nothing may write into is refused, and the refusal is the
    /// kernel's answer rather than a reading of the mode bits.
    #[test]
    fn an_unwritable_directory_is_refused() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().expect("a temporary directory");
        let closed = dir.path().join("closed");
        std::fs::create_dir(&closed).expect("the fixture directory");
        std::fs::set_permissions(&closed, std::fs::Permissions::from_mode(0o500))
            .expect("make it unwritable");
        let why = writable_directory(closed.to_str().expect("a UTF-8 path"));
        // Running as root defeats the permission bits entirely, and a test
        // that silently proved nothing would be worse than one that says so.
        //
        // SAFETY: geteuid takes no argument, touches no memory and cannot
        // fail.
        if unsafe { libc::geteuid() } == 0 {
            assert!(why.is_ok(), "root is refused a directory it can write");
            return;
        }
        let why = why.expect_err("a directory this user cannot write cannot be spooled into");
        assert!(why.contains("closed"), "{why}");
    }

    /// The file is created exclusively, is not readable by anybody else, and
    /// is gone once the guard that owns it is dropped.
    #[test]
    fn a_spool_file_is_private_and_removed_with_its_guard() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().expect("a temporary directory");
        let spool = SpoolFile::create(dir.path()).expect("a spool file");
        let path = spool.path().to_path_buf();
        let name = path
            .file_name()
            .expect("a file name")
            .to_string_lossy()
            .into_owned();
        assert!(
            name.starts_with(&format!("instar-spool-{}-", std::process::id()))
                && name.ends_with(".tmp"),
            "the spool file is not named so that a leak can be traced to this run: {name}"
        );
        let mode = std::fs::metadata(&path).expect("stat").permissions().mode();
        assert_eq!(mode & 0o777, 0o600, "the copy is readable by others");

        // Creating the same name twice is the collision the exclusive open is
        // for, and a second create must refuse rather than open what is there.
        assert!(
            OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&path)
                .is_err(),
            "an exclusive create opened a file that was already there"
        );

        drop(spool);
        assert!(
            !path.exists(),
            "the spool file outlived the guard that owns it: {}",
            path.display()
        );
    }

    /// A symlink at the name is not followed and not created through.
    ///
    /// The name is unguessable, so this is the case nobody reaches by
    /// accident; it is asserted because the two flags that stop it are the
    /// difference between a copy in a directory the user named and a write
    /// through a link somebody else left there.
    #[test]
    fn a_symlink_at_the_name_is_refused_rather_than_followed() {
        let dir = tempfile::tempdir().expect("a temporary directory");
        let elsewhere = dir.path().join("elsewhere");
        std::fs::write(&elsewhere, b"somebody else's file").expect("the fixture");
        let link = dir.path().join(spool_file_name());
        std::os::unix::fs::symlink(&elsewhere, &link).expect("the symlink");

        let opened = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NOCTTY)
            .mode(0o600)
            .open(&link);
        assert!(opened.is_err(), "the create followed a symlink");
        assert_eq!(
            std::fs::read(&elsewhere).expect("the target is still there"),
            b"somebody else's file",
            "the file the link pointed at was written through"
        );
    }

    /// The free-space arms of the cap, with the free figure injected.
    #[test]
    fn the_cap_arms_are_each_reached() {
        let dir = Path::new("/spool");
        let least = SPOOL_FLOOR + SPOOL_RESERVE;

        let err = cap_from_free(dir, least - 1).expect_err("below the least is refused");
        assert_eq!(err.kind(), io::ErrorKind::StorageFull);
        let said = err.to_string();
        assert!(said.contains(&(least - 1).to_string()), "{said}");
        assert!(said.contains(&least.to_string()), "{said}");

        let cap = cap_from_free(dir, least).expect("exactly the least is accepted");
        assert_eq!(cap.bytes, SPOOL_FLOOR);
        assert!(matches!(cap.bound, Bound::FreeSpace));

        let free = SPOOL_CEILING / 2;
        let cap = cap_from_free(dir, free).expect("between floor and ceiling");
        assert_eq!(cap.bytes, free - SPOOL_RESERVE, "a reserve is left unspent");
        assert!(matches!(cap.bound, Bound::FreeSpace));

        for free in [SPOOL_CEILING + SPOOL_RESERVE, SPOOL_CEILING * 4] {
            let cap = cap_from_free(dir, free).expect("at or above the ceiling");
            assert_eq!(cap.bytes, SPOOL_CEILING);
            assert!(matches!(cap.bound, Bound::Ceiling));
        }
    }

    /// The cap is the smaller of the two bounds, and says which one it is.
    ///
    /// A temporary directory is on a filesystem of unknown size, so the
    /// assertion is the relation rather than a number: whichever bound won,
    /// the cap is that bound's figure and the sentence names that bound.
    #[test]
    fn the_cap_is_the_smaller_bound_and_names_it() {
        let dir = tempfile::tempdir().expect("a temporary directory");
        let cap = cap_for(dir.path()).expect("a measurable filesystem");
        let free = free_space(dir.path()).expect("free space");
        assert_eq!(
            cap.bytes,
            free.saturating_sub(SPOOL_RESERVE).min(SPOOL_CEILING)
        );
        assert_eq!(
            cap.bound,
            if free.saturating_sub(SPOOL_RESERVE) < SPOOL_CEILING {
                Bound::FreeSpace
            } else {
                Bound::Ceiling
            }
        );
        assert!(
            cap.bound.why().len() > 10,
            "the bound has no clause to put in a refusal"
        );
    }

    /// The deadline for a pour is the cap at the floor throughput, plus the
    /// window every other reply gets.
    ///
    /// Asserted as the arithmetic rather than as a constant, because the
    /// point of deriving it is that the number moves with the cap: a spool
    /// directory with a gigabyte free does not get a bound sized for sixteen.
    #[test]
    fn the_pour_deadline_is_derived_from_the_cap() {
        assert_eq!(
            pour_deadline(SPOOL_CEILING),
            DEFAULT_REPLY_TIMEOUT + Duration::from_secs(16 * 1024),
        );
        assert_eq!(
            pour_deadline(1024 * 1024 * 1024),
            DEFAULT_REPLY_TIMEOUT + Duration::from_secs(1024),
        );
        assert!(
            pour_deadline(SPOOL_CEILING) > pour_deadline(SPOOL_CEILING / 2),
            "a larger cap does not buy a longer pour"
        );
    }

    /// An object the source says is over the cap is refused with both
    /// numbers, whose limit it is, and nothing about the fetcher.
    #[test]
    fn the_refusal_for_an_oversized_object_names_the_cap_and_the_size() {
        let why = too_large(
            "https://example.org/disk.qcow2",
            Path::new("/var/tmp"),
            20_401_094_656,
            &Cap {
                bytes: SPOOL_CEILING,
                bound: Bound::Ceiling,
            },
        );
        assert!(why.contains("20401094656"), "{why}");
        assert!(why.contains(&SPOOL_CEILING.to_string()), "{why}");
        assert!(why.contains("16 GiB"), "{why}");
        assert!(why.contains("/var/tmp"), "{why}");
        assert!(
            !why.contains("sandbox") && !why.contains("system call") && !why.contains("killed"),
            "an object that is too large was described as a sandbox failure: {why}"
        );
    }

    /// Three figures that agree are the copy being the object, and nothing
    /// is said about it.
    #[test]
    fn three_figures_that_agree_are_accepted() {
        assert_eq!(agree("https://example.org/d.img", 4096, 4096, 4096), Ok(()));
    }

    /// Any disagreement is a failure naming all three figures and which of
    /// them was measured.
    ///
    /// Every combination, because the failure that matters -- a short file
    /// parsed as a complete image -- is reached by whichever of the three is
    /// the odd one out, and a check that compared only two of them would let
    /// one of these through.
    #[test]
    fn any_disagreement_is_a_failure_naming_the_measurement() {
        for (declared, written, measured) in [
            // The source said more than arrived, and the fetcher agrees with
            // the file: a body that stopped early.
            (8192u64, 4096u64, 4096u64),
            // The file is short of what both of the others say: the case a
            // comparison of the first two would miss entirely.
            (8192, 8192, 4096),
            // The fetcher claims a count the file contradicts.
            (4096, 8192, 4096),
            // The file holds more than the source said it would.
            (4096, 4096, 8192),
        ] {
            let why = agree("https://example.org/d.img", declared, written, measured)
                .expect_err("figures that disagree are not one object");
            assert!(why.contains(&declared.to_string()), "{why}");
            assert!(why.contains(&written.to_string()), "{why}");
            assert!(why.contains(&measured.to_string()), "{why}");
            assert!(why.contains("instar measured"), "{why}");
        }
    }

    /// The whole of this work in one test: a server that serves no range, one
    /// request, and the object's bytes read back out of a local file.
    ///
    /// The bytes are compared rather than the length, because a copy of the
    /// right size and the wrong content would pass a length check; and the
    /// connection count is asserted because one request is the property the
    /// whole design rests on -- the copy is what pins the object, and a
    /// second request would be a second object.
    #[test]
    fn a_range_less_source_is_read_once_into_a_copy() {
        const LEN: usize = 300 * 1024;
        let image = image_bytes(LEN);
        let server = WholeBodyServer::start(image.clone(), true).expect("a loopback server");
        let dir = tempfile::tempdir().expect("a spool directory");
        let spool = SpoolFile::create(dir.path()).expect("a spool file");
        let cap = cap_for(dir.path()).expect("a measurable filesystem");
        let source = pouring_fetcher(&server, cap.bytes).expect("a fetcher on the whole body");
        assert_eq!(
            source.capacity(),
            LEN as u64,
            "the length the source declared did not reach the privileged side"
        );

        let mut opened = pour_into(source, spool, &cap, "http://test/image.raw", false)
            .expect("the body is poured out");
        assert_eq!(opened.device_size, LEN as u64);
        assert_eq!(opened.apparent_size, LEN as u64);
        assert_eq!(
            opened.disk_size, None,
            "the copy's own allocation was reported as the image's"
        );
        let mut back = vec![0u8; LEN];
        opened
            .backing
            .read_at(0, &mut back)
            .expect("the copy reads as a local file");
        assert_eq!(back, image, "the copy is not the object");
        assert_eq!(
            server.connections(),
            1,
            "a source read once was fetched over more than one connection"
        );

        // The copy lasts as long as the store reading it, and no longer.
        assert_eq!(entries(dir.path()), 1);
        drop(opened);
        assert_eq!(
            entries(dir.path()),
            0,
            "the copy outlived the store that owns it"
        );
    }

    /// An object the source says is larger than may be written is refused
    /// before anything is poured, by a sentence naming both numbers.
    #[test]
    fn an_object_over_the_cap_is_refused_before_anything_is_written() {
        const LEN: usize = 128 * 1024;
        let server = WholeBodyServer::start(image_bytes(LEN), true).expect("a loopback server");
        let dir = tempfile::tempdir().expect("a spool directory");
        let spool = SpoolFile::create(dir.path()).expect("a spool file");
        let spooled = spool.path().to_path_buf();
        let cap = Cap {
            bytes: 4096,
            bound: Bound::Ceiling,
        };
        let source = pouring_fetcher(&server, cap.bytes).expect("a fetcher on the whole body");

        // The check `open_spooled_input` makes, asserted on the figures this
        // rig can produce: the whole function needs a resolver, and the only
        // address a server can be bound to is one the policy refuses.
        let declared = source.capacity();
        assert!(declared > cap.bytes);
        let why = too_large("http://test/image.raw", dir.path(), declared, &cap);
        assert!(why.contains(&LEN.to_string()), "{why}");
        assert!(why.contains("4096"), "{why}");
        drop(source);

        drop(spool);
        assert!(
            !spooled.exists(),
            "a refused run left its copy behind: {}",
            spooled.display()
        );
    }

    /// A fetcher the size limit killed is not reported as a sandbox failure.
    ///
    /// This is the phase's named risk, reached deliberately: the pouring is
    /// asked for with a cap the object does not fit, which is the one thing
    /// `open_spooled_input` refuses before it starts, so the kernel really
    /// does kill the fetcher and the sentence really is the one a user would
    /// read. What is asserted is the sentence, not the exit status.
    #[test]
    fn a_fetcher_stopped_by_the_size_limit_is_not_called_a_policy_violation() {
        // Past the 8 MiB floor the kernel limit is given, whatever the cap.
        const LEN: usize = 12 * 1024 * 1024;
        let server = WholeBodyServer::start(image_bytes(LEN), true).expect("a loopback server");
        let dir = tempfile::tempdir().expect("a spool directory");
        let spool = SpoolFile::create(dir.path()).expect("a spool file");
        let spooled = spool.path().to_path_buf();
        let cap = Cap {
            bytes: 4096,
            bound: Bound::Ceiling,
        };
        let source = pouring_fetcher(&server, cap.bytes).expect("a fetcher on the whole body");

        let why = refusal(
            pour_into(source, spool, &cap, "http://test/image.raw", false),
            "an object past the limit was poured out",
        );
        assert!(
            why.contains("4096") && why.contains("http://test/image.raw"),
            "the refusal names neither the limit nor the source: {why}"
        );
        assert!(
            why.contains(&LEN.to_string()),
            "the refusal does not say how large the source claimed the object is: {why}"
        );
        assert!(
            why.contains("nothing is wrong with it"),
            "the refusal does not say the limit stopped the fetcher: {why}"
        );
        assert!(
            !why.contains("sandbox")
                && !why.contains("system call")
                && !why.contains("bug in instar"),
            "the size limit doing its job was reported as a confinement failure: {why}"
        );
        assert!(
            !spooled.exists(),
            "a failed pour left its copy behind: {}",
            spooled.display()
        );
    }

    /// A source that never said how large the object is is refused by naming
    /// the header, and nothing is written.
    #[test]
    fn a_source_with_no_content_length_is_refused_by_name() {
        const LEN: usize = 64 * 1024;
        let server = WholeBodyServer::start(image_bytes(LEN), false).expect("a loopback server");
        let dir = tempfile::tempdir().expect("a spool directory");
        let spool = SpoolFile::create(dir.path()).expect("a spool file");
        let spooled = spool.path().to_path_buf();
        let cap = cap_for(dir.path()).expect("a measurable filesystem");
        let source = pouring_fetcher(&server, cap.bytes).expect("a fetcher on the whole body");
        assert_eq!(
            source.capacity(),
            0,
            "a source that declared no length was given one"
        );

        let why = refusal(
            pour_into(source, spool, &cap, "http://test/image.raw", false),
            "a body of unknown length was poured out",
        );
        assert!(
            why.contains("Content-Length"),
            "the refusal does not name the header the source left out: {why}"
        );
        assert!(
            !spooled.exists(),
            "a refused pour left a copy behind: {}",
            spooled.display()
        );
    }
}
