//! What the host side reads about an input, and how an input is opened.
//!
//! Three things about an image do not come out of the image: the name it is
//! reported under, how much space it occupies, and -- for a VMDK descriptor
//! -- which sibling files its extents are. Every one of them is a read of the
//! input's path, and a remote input has no path. This module is where each of
//! them is answered for an input that has one and refused by name for an
//! input that has not, so that `run_info` wires a remote input in rather than
//! growing a second copy of every read.
//!
//! # Why the three are answered differently
//!
//! The *name* is a presentation question and has an answer for every input:
//! the path, or the URL the request was built from, which is what `qemu-img`
//! prints for a remote source too.
//!
//! The *size* splits in two. The apparent size -- the length of the image --
//! arrives over the protocol as the capacity the fetcher advertised, measured
//! by its own probe, so it is known for a remote input and is taken from the
//! protocol even when there is a local file to stat. The allocation is not:
//! `st_blocks` is a property of a file on a filesystem, nothing a byte server
//! reports stands in for it, and a server cannot be asked how sparse its copy
//! of a file is. So the allocation is an `Option`, `None` for a remote input,
//! and the printer renders what is missing rather than being handed a zero
//! that would read as an image occupying nothing.
//!
//! The *extents* cannot be answered at all. A monolithicFlat descriptor names
//! its extents as paths relative to the descriptor, and resolving one against
//! a URL would mean fetching a second remote object, deciding what the
//! backing allowlist means for a URL, and doing both inside a preflight whose
//! whole job is to refuse an image before a VM starts. So it is refused by
//! name.

use std::io;
use std::io::Read;

use fetch_protocol::MAX_TRUST_ANCHOR_LEN;

use super::address::Allowance;
use super::{connect, InputSource};
use crate::backing::{input_byte_length, BackingStore};
use crate::chain::ResolvedVmdkDescriptor;
use shared::format_detection::VMDK_DESCRIPTOR_MAGIC;

/// The environment variable naming an extra trust anchor for an `https`
/// input, as a file holding one DER-encoded certificate.
///
/// Read here, by the privileged side, because the fetcher can open no path at
/// all: its Landlock ruleset denies the filesystem outright, so an anchor
/// supplied by an operator or minted by a test has to arrive over the
/// protocol as bytes. DER rather than PEM so that this side does no parsing
/// -- it reads a file and passes it on, and what validates the certificate is
/// the TLS stack inside the sandbox.
const TRUST_ANCHOR_VAR: &str = "INSTAR_FETCH_TRUST_ANCHOR";

/// The name an input is reported under.
///
/// For a path, and for a `file://` URL, it is the path: the printer
/// canonicalises it, so a URL naming a local file and the path it names
/// produce the same output down to the byte. For a remote input it is the URL
/// as the parse understood it **with its query replaced by a fixed marker**,
/// because a query is where a signed URL carries its credential.
///
/// # Why the redacting one is the default
///
/// A remote input's name reaches a dozen failure messages, and a failure
/// message is the text somebody pastes into a bug report or an issue tracker
/// without thinking about what is in it. The two names could as easily have
/// been spelled the other way round, with the plain one here and the safe one
/// asked for by a longer name; this way round is deliberate, because then a
/// site added later that reaches for the obvious name gets the safe one, and
/// a leak needs somebody to type [`input_display_unredacted`] on an error
/// path rather than merely to not know this exists.
///
/// What survives is the scheme, the host and the path, so a message still
/// names the input the user gave it. A message that identifies nothing would
/// be a worse failure than one that identifies too much.
pub fn input_display(source: &InputSource) -> String {
    match source {
        InputSource::Path(path) | InputSource::FileUrl(path) => path.to_string_lossy().into_owned(),
        InputSource::Url(target) => target.redacted_url(),
    }
}

/// The name an input is reported under in a **result**: the whole URL,
/// query and all.
///
/// For a result that names its own subject, and for nothing else. Two of
/// the four callers are `qemu-img` output parity, which prints a remote
/// source's URL: `info`'s `image:` line and `map`'s extent rows. The other
/// two are instar's own -- the `filename` member `check --output json` and
/// `bench --output json` each emit, which `qemu-img` has no equivalent of
/// and which `docs/bench.md` documents as the image "as given". All four
/// are the answer to a question the user asked about one specific URL, and
/// a report naming a different string from the one they passed is a report
/// their tooling cannot match up with the request it made.
///
/// A result goes to stdout, which is why the asymmetry is principled rather
/// than lazy: stdout is what was asked for, and stderr is a failure report
/// that travels. Named the long way round on purpose -- calling this is a
/// deliberate act, and a call to it on a path that can fail is a bug.
pub fn input_display_unredacted(source: &InputSource) -> String {
    match source {
        InputSource::Path(path) | InputSource::FileUrl(path) => path.to_string_lossy().into_owned(),
        InputSource::Url(target) => target.url(),
    }
}

/// Resolve a VMDK monolithicFlat descriptor's extents, if the input is one.
///
/// The guest info operation parses descriptor text itself, but it cannot make
/// the security-sensitive rejections -- the backing allowlist, multi-extent,
/// parent hints, a non-zero offset -- because each of those touches the host
/// filesystem. Doing it here means an unsupported descriptor fails cleanly
/// before a VM is started rather than quietly producing misleading output,
/// and the resolved descriptor is threaded into the output so each flat
/// extent appears as its own child entry, matching `qemu-img`.
///
/// A remote input that turns out to be a descriptor is refused, for the
/// reason in the module comment. It is refused on what the bytes are and not
/// on what the URL looks like, which is why `opened` is a parameter: the
/// first bytes of a remote input can only be read through the fetcher that
/// is already serving it, and an input refused because its request target
/// ended in `.vmdk` would be a guess about somebody else's naming.
pub fn vmdk_flat_preflight(
    source: &InputSource,
    opened: &mut OpenedInput,
) -> Result<Option<ResolvedVmdkDescriptor>, String> {
    let path = match source {
        InputSource::Path(path) | InputSource::FileUrl(path) => path.as_path(),
        InputSource::Url(target) => {
            return if reads_as_vmdk_descriptor(&mut opened.backing) {
                Err(format!(
                    "instar cannot read {} because it is a VMDK descriptor, whose extents are \
                     sibling files named relative to the descriptor: resolving them means \
                     reading further objects, and which of them may be read is a question about \
                     a filesystem. Pass a local path",
                    target.origin()
                ))
            } else {
                Ok(None)
            };
        }
    };
    if !crate::chain::peek_is_vmdk_descriptor(path).unwrap_or(false) {
        return Ok(None);
    }
    let security_config = crate::config::load_config().config.security;
    crate::chain::resolve_vmdk_flat_descriptor(path, &security_config)
        .map(Some)
        .map_err(|err| format!("error resolving VMDK descriptor: {err}"))
}

/// Whether the first bytes of `backing` are a VMDK descriptor's.
///
/// A read that fails is not a descriptor: the same convention the path-based
/// peek follows, and for the same reason -- an input instar cannot read at
/// all fails in format detection, which says something about the input, and
/// not in a preflight, which would say something about VMDK.
///
/// Public because this is the only way to ask the question of an input with
/// no path. `measure` and `map` both refuse a descriptor source outright,
/// and for a local input they ask `peek_is_vmdk_descriptor` of the path
/// before anything is opened; for a remote one the question can only be put
/// to the bytes, through the fetcher already serving them, so both reach it
/// here rather than each reading a head of its own.
pub fn reads_as_vmdk_descriptor(backing: &mut BackingStore) -> bool {
    // Sized from the magic so the two cannot drift apart, and read whole so
    // that a short object is a failed read rather than a prefix match.
    let mut head = vec![0u8; VMDK_DESCRIPTOR_MAGIC.len()];
    backing.read_at(0, &mut head).is_ok() && head == VMDK_DESCRIPTOR_MAGIC
}

/// An opened input: its bytes, its size as the device sees it, and what the
/// host side could measure about it.
pub struct OpenedInput {
    /// Where the bytes come from. For a remote input this owns the fetcher,
    /// and the fetcher is reaped when the device holding this is dropped.
    pub backing: BackingStore,
    /// The size the virtio device advertises to the guest.
    ///
    /// Taken from the protocol for every input a fetcher serves, and not from
    /// a length stat'ed on this side: it is the only size a fetcher reading
    /// from somewhere other than a local file can report, so taking it from
    /// the protocol while there is still a local file to check it against is
    /// what keeps this honest.
    pub device_size: u64,
    /// The image's apparent size: its length, as reported for `file length`.
    pub apparent_size: u64,
    /// The image file's allocation in bytes, or `None` for an input whose
    /// allocation cannot be measured because it is not a file on this
    /// machine.
    pub disk_size: Option<u64>,
}

/// Open `source` for the `info` operation, and measure what the host can.
///
/// A URL is served by a fetcher, started here, before this call's VM opens
/// `/dev/kvm`: a child cannot inherit a descriptor its parent has not opened
/// yet. `compare` calls this twice, so its second fetcher starts after the
/// first call's `/dev/kvm` handle has dropped; close-on-exec is the backstop
/// there. The fetcher is
/// owned by the store from here on, and the store by the device, so whichever
/// way the caller returns -- an error out of the middle of it, or a panic in
/// the vCPU loop -- the child is waited for as the device is dropped.
///
/// `spool` is the directory `--spool` named, and it changes only what an
/// `http` or `https` input does: the whole object is read into a file there
/// before anything else happens, and what comes back is a store over that
/// file. A path and a `file://` URL ignore it, because both are already a
/// local file and copying one would be a slower way to read it. So a script
/// that passes the flag for whatever input it is given is not refused for the
/// inputs that do not need it.
pub fn open_info_input(
    source: &InputSource,
    verbose: bool,
    spool: Option<&std::path::Path>,
) -> Result<OpenedInput, Box<dyn std::error::Error>> {
    match source {
        InputSource::Path(path) => {
            let metadata = std::fs::metadata(path)?;
            // Not `metadata.len()`: a device node carries no length in its
            // stat, and answering zero for one is issue #1030.
            let apparent_size = input_byte_length(path)?;
            Ok(OpenedInput {
                backing: BackingStore::open(path, true, None, false)?,
                device_size: apparent_size,
                apparent_size,
                disk_size: Some(allocation(&metadata)),
            })
        }
        InputSource::FileUrl(path) => {
            let metadata = std::fs::metadata(path)?;
            let fetcher = super::spawn_file_fetcher(path, verbose)?;
            let capacity = fetcher.capacity();
            Ok(OpenedInput {
                backing: BackingStore::open_remote(fetcher),
                device_size: capacity,
                apparent_size: metadata.len(),
                disk_size: Some(allocation(&metadata)),
            })
        }
        InputSource::Url(target) => {
            let (allowance, warning) = Allowance::from_environment();
            if let Some(warning) = warning {
                eprintln!("{warning}");
            }
            let (anchor, notice) = trust_anchor()?;
            if let Some(notice) = notice {
                eprintln!("{notice}");
            }
            if let Some(dir) = spool {
                return Ok(super::spool::open_spooled_input(
                    target, allowance, &anchor, verbose, dir,
                )?);
            }
            let fetcher = connect::spawn_remote_fetcher(
                target,
                allowance,
                &anchor,
                verbose,
                connect::Reading::Windowed,
            )?;
            let capacity = fetcher.capacity();
            Ok(OpenedInput {
                backing: BackingStore::open_remote(fetcher),
                device_size: capacity,
                // The probe measured it, and it is the only length anybody
                // has: a server reports the size of the object it is serving
                // and nothing about how it stores it.
                apparent_size: capacity,
                disk_size: None,
            })
        }
    }
}

/// One file's allocation in bytes, from metadata already read.
///
/// `st_blocks` is in 512-byte units whatever the filesystem's block size is,
/// which is what makes a sparse file's allocation smaller than its length and
/// is the figure `qemu-img` reports as the disk size.
fn allocation(metadata: &std::fs::Metadata) -> u64 {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        metadata.blocks() * 512
    }
    // Rounded up to a sector, which is the closest a platform with no
    // allocation to report can come to one.
    #[cfg(not(unix))]
    {
        metadata.len().div_ceil(512) * 512
    }
}

/// The extra trust anchor this run was given, and the line to print about it.
///
/// The notice is returned rather than printed for the reason
/// [`Allowance::from_environment`]'s is, and it is printed for the mirror of
/// that reason: the loopback variable widens what instar will *dial* and says
/// so at any verbosity, and this one narrows what instar will *trust* --
/// replacing the compiled-in roots rather than adding to them -- so a run
/// whose public source now fails verification should say why in the same
/// breath.
///
/// The read is bounded here rather than left to the wire format. The variable
/// names a path an operator chose, so it can name `/dev/zero` or a pipe
/// something keeps writing to, and an unbounded read of either exhausts
/// memory long before [`MAX_TRUST_ANCHOR_LEN`] would be consulted in
/// `OpenRequest::from_parts`. Reading one byte past the bound is what
/// distinguishes a file that fits from one that does not, and refusing it
/// here is what makes the refusal a sentence naming the variable rather than
/// one naming an open-request field.
///
/// What the bound does not cover is the `open` itself: a FIFO with no writer
/// blocks there, before a byte is read, and no read limit reaches that. It is
/// left alone because the privileged side blocking on a path its own operator
/// named is not a boundary this process defends -- the same variable could
/// name a path on a dead NFS mount -- and because a timeout here would be a
/// second deadline with nothing to measure it against.
fn trust_anchor() -> io::Result<(Vec<u8>, Option<String>)> {
    trust_anchor_at(std::env::var_os(TRUST_ANCHOR_VAR).as_deref())
}

/// The anchor one value of the variable gives, and the line to print about it.
///
/// Split from [`trust_anchor`] for the reason
/// [`Allowance::from_value`](super::address::Allowance) is: so that each
/// refusal is testable without a test mutating the environment of every other
/// test in the process.
fn trust_anchor_at(value: Option<&std::ffi::OsStr>) -> io::Result<(Vec<u8>, Option<String>)> {
    let Some(path) = value else {
        return Ok((Vec::new(), None));
    };
    let path = std::path::PathBuf::from(path);
    let unreadable = |err: io::Error| {
        io::Error::new(
            err.kind(),
            format!(
                "instar cannot read the trust anchor named by {TRUST_ANCHOR_VAR}, {}: {err}",
                path.display()
            ),
        )
    };
    let file = std::fs::File::open(&path).map_err(unreadable)?;
    let mut anchor = Vec::new();
    file.take(MAX_TRUST_ANCHOR_LEN as u64 + 1)
        .read_to_end(&mut anchor)
        .map_err(unreadable)?;
    if anchor.len() > MAX_TRUST_ANCHOR_LEN {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "the trust anchor named by {TRUST_ANCHOR_VAR}, {}, is longer than \
                 {MAX_TRUST_ANCHOR_LEN} bytes, so it is not the single DER certificate this \
                 expects",
                path.display()
            ),
        ));
    }
    // An empty file is refused rather than passed on, because empty is the
    // protocol's spelling of "no anchor": letting it through would leave the
    // compiled-in roots in place while the operator believed they had
    // replaced them, which is the one misreading of this variable that fails
    // silently instead of failing a TLS session.
    if anchor.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "the trust anchor named by {TRUST_ANCHOR_VAR}, {}, is empty, so it is not the \
                 single DER certificate this expects",
                path.display()
            ),
        ));
    }
    Ok((
        anchor,
        Some(format!(
            "instar: {TRUST_ANCHOR_VAR} is set, so this run trusts only the certificate in {} and \
             none of the compiled-in public roots",
            path.display()
        )),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fetch::classify_input;

    /// A path and the `file://` URL naming it report the same name, which is
    /// what makes their output identical; a remote input reports its URL,
    /// because it has nothing else.
    #[test]
    fn an_input_is_named_by_its_path_or_by_its_url() {
        for named in [input_display, input_display_unredacted] {
            assert_eq!(
                named(&classify_input("/images/disk.qcow2").expect("a path")),
                "/images/disk.qcow2"
            );
            assert_eq!(
                named(&classify_input("file:///images/disk.qcow2").expect("a file URL")),
                "/images/disk.qcow2"
            );
            // A default port and an empty path are canonicalised rather than
            // echoed, because the parse is what the request was built from.
            assert_eq!(
                named(&classify_input("http://example.org:80").expect("a URL")),
                "http://example.org/"
            );
        }
    }

    /// The name a message uses has no query in it, and the name a result
    /// uses has the whole one: the same input, named two ways, and which
    /// function was called is the only difference between them.
    #[test]
    fn a_remote_input_is_named_without_its_query_unless_it_is_asked_for() {
        let source = classify_input("https://example.org/d.qcow2?sig=SECRET").expect("a URL");
        assert_eq!(
            input_display(&source),
            "https://example.org/d.qcow2?<redacted>"
        );
        assert_eq!(
            input_display_unredacted(&source),
            "https://example.org/d.qcow2?sig=SECRET"
        );
    }

    /// The descriptor preflight refuses a remote input that is a descriptor,
    /// and says what cannot be done rather than failing as a missing file.
    #[test]
    fn the_vmdk_preflight_refuses_a_remote_descriptor_by_name() {
        let dir = tempfile::tempdir().expect("a temporary directory");
        let path = dir.path().join("flat.vmdk");
        std::fs::write(&path, b"# Disk DescriptorFile\nversion=1\n").expect("the fixture");
        let mut opened = OpenedInput {
            backing: BackingStore::open(&path, true, None, false).expect("the fixture opens"),
            device_size: 0,
            apparent_size: 0,
            disk_size: None,
        };
        let source = classify_input("https://example.org/flat.vmdk").expect("a URL");
        let why = vmdk_flat_preflight(&source, &mut opened).expect_err("refused");
        assert!(why.contains("VMDK descriptor"), "{why}");
        assert!(why.contains("Pass a local path"), "{why}");
        // The sentence names the input and not the request target, which can
        // be eight kilobytes of somebody else's text.
        assert!(why.contains("https://example.org"), "{why}");
        assert!(!why.contains("flat.vmdk"), "{why}");
    }

    /// A remote input that is not a descriptor is not refused, which is every
    /// ordinary image and the case a refusal must not break.
    #[test]
    fn the_vmdk_preflight_passes_a_remote_input_that_is_not_a_descriptor() {
        let dir = tempfile::tempdir().expect("a temporary directory");
        let path = dir.path().join("plain.img");
        std::fs::write(&path, [0u8; 512]).expect("the fixture is written");
        let mut opened = OpenedInput {
            backing: BackingStore::open(&path, true, None, false).expect("the fixture opens"),
            device_size: 512,
            apparent_size: 512,
            disk_size: None,
        };
        let source = classify_input("http://example.org/plain.img").expect("a URL");
        assert!(vmdk_flat_preflight(&source, &mut opened)
            .expect("not a descriptor")
            .is_none());
    }

    /// An unset variable is no anchor and no notice: the compiled-in roots
    /// are what an ordinary run trusts, and it says nothing about them.
    #[test]
    fn no_variable_is_no_anchor_and_no_notice() {
        let (anchor, notice) = trust_anchor_at(None).expect("no variable is not a failure");
        assert!(anchor.is_empty(), "{anchor:?}");
        assert!(notice.is_none(), "{notice:?}");
    }

    /// A readable certificate-sized file is passed on, and the run says that
    /// it replaced the public roots rather than added to them. The notice is
    /// the point of the test: an operator who leaves this set has no other
    /// way to find out why a public source stopped verifying.
    #[test]
    fn an_anchor_that_fits_is_read_and_announced() {
        let dir = tempfile::tempdir().expect("a temporary directory");
        let path = dir.path().join("anchor.der");
        std::fs::write(&path, [0x30u8; 1024]).expect("the fixture is written");
        let (anchor, notice) = trust_anchor_at(Some(path.as_os_str())).expect("a readable anchor");
        assert_eq!(anchor.len(), 1024);
        let notice = notice.expect("a run that narrows its trust says so");
        assert!(notice.contains(TRUST_ANCHOR_VAR), "{notice}");
        assert!(
            notice.contains("none of the compiled-in public roots"),
            "{notice}"
        );
    }

    /// A file one byte past the bound is refused here, where the sentence can
    /// name the variable, rather than by the wire format, where it would name
    /// an open-request field.
    #[test]
    fn an_oversized_anchor_is_refused_by_the_variable_that_named_it() {
        let dir = tempfile::tempdir().expect("a temporary directory");
        let path = dir.path().join("anchor.der");
        std::fs::write(&path, vec![0x30u8; MAX_TRUST_ANCHOR_LEN + 1])
            .expect("the fixture is written");
        let why = trust_anchor_at(Some(path.as_os_str())).expect_err("refused");
        assert_eq!(why.kind(), io::ErrorKind::InvalidData, "{why}");
        let why = why.to_string();
        assert!(why.contains(TRUST_ANCHOR_VAR), "{why}");
        assert!(why.contains("longer than"), "{why}");
    }

    /// Exactly the bound is accepted, which is what makes the refusal above a
    /// bound rather than an off-by-one.
    #[test]
    fn an_anchor_of_exactly_the_bound_is_accepted() {
        let dir = tempfile::tempdir().expect("a temporary directory");
        let path = dir.path().join("anchor.der");
        std::fs::write(&path, vec![0x30u8; MAX_TRUST_ANCHOR_LEN]).expect("the fixture is written");
        let (anchor, _) = trust_anchor_at(Some(path.as_os_str())).expect("at the bound");
        assert_eq!(anchor.len(), MAX_TRUST_ANCHOR_LEN);
    }

    /// A file with no end is refused rather than read to one.
    ///
    /// This is the case the bound exists for, and the only one that
    /// distinguishes a bounded read from a length check: an oversized regular
    /// file is caught by either, while `/dev/zero` read to the end never
    /// returns at all. A regression here does not fail this test, it hangs
    /// it, which is why the mutation harness counts a timeout as a kill.
    #[test]
    fn an_endless_anchor_is_refused_rather_than_read_to_the_end() {
        let why = trust_anchor_at(Some(std::ffi::OsStr::new("/dev/zero")))
            .expect_err("refused")
            .to_string();
        assert!(why.contains(TRUST_ANCHOR_VAR), "{why}");
        assert!(why.contains("longer than"), "{why}");
    }

    /// An empty file is refused rather than read as no anchor at all, which
    /// is the one misreading of this variable that would otherwise leave the
    /// public roots in place without a word.
    #[test]
    fn an_empty_anchor_is_refused_rather_than_read_as_none() {
        let dir = tempfile::tempdir().expect("a temporary directory");
        let path = dir.path().join("anchor.der");
        std::fs::write(&path, b"").expect("the fixture is written");
        let why = trust_anchor_at(Some(path.as_os_str())).expect_err("refused");
        let why = why.to_string();
        assert!(why.contains(TRUST_ANCHOR_VAR), "{why}");
        assert!(why.contains("is empty"), "{why}");
    }

    /// A path that cannot be opened names both the variable and the file, as
    /// it did before the read was bounded.
    #[test]
    fn an_unreadable_anchor_names_the_variable_and_the_file() {
        let dir = tempfile::tempdir().expect("a temporary directory");
        let path = dir.path().join("absent.der");
        let why = trust_anchor_at(Some(path.as_os_str()))
            .expect_err("refused")
            .to_string();
        assert!(why.contains(TRUST_ANCHOR_VAR), "{why}");
        assert!(why.contains("absent.der"), "{why}");
    }

    /// A path that is not a descriptor resolves to nothing, as it always has.
    #[test]
    fn the_vmdk_preflight_passes_a_path_that_is_not_a_descriptor() {
        let dir = tempfile::tempdir().expect("a temporary directory");
        let path = dir.path().join("plain.img");
        std::fs::write(&path, [0u8; 512]).expect("the fixture is written");
        let mut opened = OpenedInput {
            backing: BackingStore::open(&path, true, None, false).expect("the fixture opens"),
            device_size: 512,
            apparent_size: 512,
            disk_size: Some(512),
        };
        let source = classify_input(path.to_str().expect("a UTF-8 path")).expect("a path");
        assert!(vmdk_flat_preflight(&source, &mut opened)
            .expect("not a descriptor")
            .is_none());
    }
}
