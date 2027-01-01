//! Which argument of which operation may name a URL, and the refusal for
//! every one that may not.
//!
//! [`classify_input`](super::classify_input) says what kind of thing a string
//! is; this module says whether that kind is allowed where it was typed. The
//! two questions are separate because the first has one answer for the whole
//! tool and the second has a different answer for each of the seventeen
//! subcommands -- and, for three of them, a different answer depending on
//! which flags were given.
//!
//! # The axis is "does the operation write the bytes behind this argument"
//!
//! Not "is the operation read-only", which would exclude `convert` -- the
//! case the whole remote feature exists for. An operation that reads an input
//! and writes a *separate* local output accepts a URL on the input and
//! refuses one on the output. What is refused is a URL instar would have to
//! write to, and a URL naming an image some operation modifies in place.
//!
//! Four consequences are forced by the command line rather than chosen:
//! `compare` takes two inputs, so a verdict belongs to an argument and not to
//! an operation; `check` writes to the image it checked when `--repair` is
//! given, so its verdict depends on a flag; `bench` writes to the image it
//! benches when `-w` is given, so its verdict depends on a flag too; and
//! `snapshot`'s modes are flags on one argument struct, so the reading mode
//! is `--list` with none of `--apply`, `--create` or `--delete`.
//!
//! # Why one exhaustive match
//!
//! [`verdicts`] matches on [`Commands`] with no `_` arm and no `..` rest
//! pattern, so a subcommand added to that enum does not compile until
//! somebody has said what its image arguments do with their bytes. The
//! failure being designed out is the silent one: an operation that writes
//! quietly accepting a URL because nobody remembered to classify it. A check
//! in each operation's own input-opening preamble would be less code and
//! would put that question in sixteen places to forget.
//!
//! The limit is worth stating: the match catches a new *subcommand*, not a
//! new *flag*. A flag that makes a reading operation write has to pass
//! through [`verdicts`] to be resolved, and whoever reviews it sees this
//! table in the diff, but nothing here forces them to look.
//!
//! # Why the gate takes resolved arguments
//!
//! Two of the arguments classified here cannot be found by reading an
//! argument struct. `dd` captures `operands: Vec<String>` verbatim, so its
//! `if=` and `of=` exist only once the operands are parsed, which is why the
//! `dd` arm parses them; the parse is pure string handling, so nothing is
//! opened by it. And the field named `output` is the report format,
//! `human` or `json`, on eleven subcommands and a path on only `copy` and
//! `convert`, so a check keyed to the field's name would refuse legitimate
//! report formats and miss `dd` altogether. Every verdict here is keyed to
//! what the argument is for.
//!
//! # What an accepted argument means
//!
//! That this policy does not refuse it, and nothing more. Serving a URL is
//! the operation's own work: it classifies its argument and opens it through
//! a fetcher, as `run_info` does. An operation that has not been wired for a
//! remote input still fails the way it always has when given one.

use std::borrow::Cow;

use super::{classify_input, InputSource};
use crate::cli::Commands;
use crate::parse_dd_operands;

/// What an operation does with the bytes behind one of its image-bearing
/// arguments.
#[derive(Debug, PartialEq, Eq)]
enum Verdict {
    /// Reads them and never writes them, so a URL names something a fetcher
    /// can serve.
    ///
    /// The subcommand is carried because an accepted argument still has a
    /// refusal of its own to speak: [`check_input_file_type`] names the
    /// operation that cannot read the file, and an accepted argument is
    /// exactly one instar reads.
    Accept { op: &'static str },
    /// Refuses a URL, for a reason that will not change.
    Refuse(Refusal),
}

/// Why a URL is refused for one argument, and of which operation.
///
/// Every reason here is permanent. None of them is waiting on work elsewhere,
/// so no sentence says a URL is not accepted "yet": instar never writes to a
/// URL, an in-place modification writes to the image it names, and a backing
/// reference stays local whatever its origin.
///
/// The in-place reason is deliberately about writing and not about a network.
/// `file://` is a URL with no network behind it, so "an in-place modification
/// cannot be done over a network" would be false for the one scheme that
/// resolves locally, and a refusal has to be true of every URL it is shown
/// for. Every sentence also ends in the same `pass a local path`, which the
/// tests enforce: a refusal is read in a terminal beside the others, and the
/// shape is what makes the set legible.
#[derive(Debug, PartialEq, Eq)]
enum Refusal {
    /// The operation modifies, in place, the image the argument names.
    InPlace { op: &'static str },
    /// The operation writes the image the argument names into existence.
    Creates { op: &'static str },
    /// The argument says where the operation's output goes.
    Output { op: &'static str, arg: &'static str },
    /// The argument references a backing or base image.
    Backing { op: &'static str, arg: &'static str },
    /// The operation repairs the image the argument names.
    Repair,
    /// A second image, read beside the one the operation modifies in place.
    SecondImage { op: &'static str, arg: &'static str },
    /// The argument names an image's external data file, which holds the
    /// image's own content and is written where the image is.
    DataFile { op: &'static str },
}

impl Refusal {
    /// The sentence shown to the user.
    ///
    /// Each one names the subcommand, in the `subcommand: message` shape the
    /// rest of the tool uses, says what cannot be done and gives the reason
    /// it cannot, and ends with what to pass instead.
    fn sentence(&self) -> String {
        match *self {
            Self::InPlace { op } => format!(
                "{op}: instar cannot modify an image given as a URL, because {op} writes \
                 to the image and instar writes only to a local file; pass a local path"
            ),
            Self::Creates { op } => format!(
                "{op}: instar cannot create an image at a URL, because {op} writes the image it \
                 names and instar never writes to a URL; pass a local path"
            ),
            Self::Output { op, arg } => format!(
                "{op}: instar cannot write {arg} to a URL, because instar never writes to a \
                 URL; pass a local path"
            ),
            Self::Backing { op, arg } => format!(
                "{op}: instar cannot use a URL as {arg}, because every backing reference stays \
                 local whatever its origin; pass a local path"
            ),
            Self::Repair => "check: instar cannot repair an image over a URL, because a repair \
                 writes to the image it checked; pass a local path"
                .to_string(),
            Self::SecondImage { op, arg } => format!(
                "{op}: instar cannot read {arg} over a URL, because {op} modifies an image in \
                 place and no argument of an in-place modification may name a URL; pass a local \
                 path"
            ),
            Self::DataFile { op } => format!(
                "{op}: instar cannot put an image's external data file at a URL, because the \
                 data file holds the image's own content and instar writes only to a local \
                 file; pass a local path"
            ),
        }
    }
}

impl Verdict {
    /// The subcommand that reads the bytes behind this argument, or `None`
    /// if it only writes them.
    ///
    /// The distinction exists because the two directions fail differently on
    /// the same file. Opening a FIFO read-only waits for a writer with no
    /// timeout, so a read of one hangs; opening one read-write returns at
    /// once, so a write to one fails at the first `ftruncate` or sector
    /// write and leaves the node alone, which `tests/test_create.py` pins
    /// for three formats. Only the reading direction needs refusing here.
    ///
    /// Every in-place modification reads its target before it writes it --
    /// that is what the host-side probes in `main.rs` do -- so it reads, and
    /// so does a repair and the second image beside one. A backing reference
    /// is read even where it is later written to, as `commit --base` is.
    fn reads(&self) -> Option<&'static str> {
        match *self {
            Self::Accept { op } => Some(op),
            Self::Refuse(Refusal::InPlace { op }) => Some(op),
            Self::Refuse(Refusal::Repair) => Some("check"),
            Self::Refuse(Refusal::Backing { op, .. }) => Some(op),
            // An external data file holds the image's own content, so a
            // subcommand that reads the image reads it too; `create` is the
            // one that writes it instead, and a write to a FIFO fails by
            // itself. Every parser rejects the key today, so settling the
            // direction here is what stops an implementation of it reaching
            // the blocking open this gate exists to close.
            Self::Refuse(Refusal::DataFile { op }) if op != "create" => Some(op),
            Self::Refuse(Refusal::DataFile { .. }) => None,
            Self::Refuse(Refusal::SecondImage { op, .. }) => Some(op),
            Self::Refuse(Refusal::Creates { .. }) | Self::Refuse(Refusal::Output { .. }) => None,
        }
    }
}

/// One classified argument: the string the user typed, and its verdict.
type Classified<'a> = (Cow<'a, str>, Verdict);

/// An argument whose bytes the operation only reads.
fn accept<'a>(op: &'static str, arg: &'a str) -> Classified<'a> {
    (Cow::Borrowed(arg), Verdict::Accept { op })
}

/// An argument that may not name a URL, with the refusal if it does.
fn refuse(arg: &str, refusal: Refusal) -> Classified<'_> {
    (Cow::Borrowed(arg), Verdict::Refuse(refusal))
}

/// Every `-o KEY=VALUE` key whose value is a path.
///
/// One list for the whole tool, because a key is path-shaped whatever
/// subcommand it is given to, and because the gate's design claim -- that a
/// new input path cannot slip past unclassified -- held only for subcommands
/// and not for these keys (issue #1167). `every_path_shaped_key_is_classified`
/// is what keeps the list honest: it reads the option parsers' own key
/// literals, so a key added there has to appear here or say why it is not a
/// path.
///
/// `data_file` is on every parser's reject list today, so it reaches no
/// open. It is classified anyway: the gate exists to be exhaustive before a
/// key is implemented, not after. `data_file_raw` is not here because it
/// names no file -- see `NOT_IMAGE_PATHS`.
const PATH_SHAPED_OPTION_KEYS: &[&str] = &["backing_file", "data_file"];

/// Every path-shaped `-o` value one subcommand was given, classified.
///
/// The values are merged over the command line's own flags after it has
/// parsed -- `-o backing_file=` over `--backing` -- so the reference an
/// operation ends up using is not known to the gate unless it reads the
/// option list too.
fn option_arguments<'a>(op: &'static str, options: &'a [String]) -> Vec<Classified<'a>> {
    let mut classified = Vec::new();
    for key in PATH_SHAPED_OPTION_KEYS {
        for value in option_values(options, key) {
            classified.push(refuse(
                value,
                if *key == "backing_file" {
                    Refusal::Backing {
                        op,
                        arg: "a backing reference",
                    }
                } else {
                    Refusal::DataFile { op }
                },
            ));
        }
    }
    classified
}

/// Every value given for `key` in a list of `-o KEY=VALUE,...` options.
///
/// Splits the way the option parsers do -- on commas, then on the first `=`,
/// with whitespace trimmed from the piece and the key but not the value --
/// and takes every occurrence rather than the last, so a URL anywhere in the
/// list is seen whichever of them the parser lets win.
fn option_values<'a>(options: &'a [String], key: &'a str) -> impl Iterator<Item = &'a str> {
    options
        .iter()
        .flat_map(|option| option.split(','))
        .filter_map(|piece| piece.trim().split_once('='))
        .filter(move |(k, _)| k.trim() == key)
        .map(|(_, value)| value)
}

/// Every image-bearing argument of one subcommand, with its verdict.
///
/// Arguments that name no image are absent: a report format, a size, a
/// snapshot name, a bitmap name, a format override, and the credential paths
/// (`--qcow2-password-file`, `--luks-passphrase-file`), which are not images
/// and whose own handling is a separate question.
///
/// The value is a [`Cow`] because `dd`'s two arguments are produced by a
/// parse rather than read out of its argument struct, so they are owned here
/// while every other subcommand's are borrowed.
fn verdicts(command: &Commands) -> Vec<Classified<'_>> {
    match command {
        Commands::Info(args) => vec![accept("info", &args.input)],
        Commands::Copy(args) => vec![
            accept("copy", &args.input),
            refuse(
                &args.output,
                Refusal::Output {
                    op: "copy",
                    arg: "the output image",
                },
            ),
        ],
        // A repair writes to the image it checked, so the same argument is
        // read-only or not depending on one flag.
        Commands::Check(args) => vec![if args.repair.is_none() {
            accept("check", &args.input)
        } else {
            refuse(&args.input, Refusal::Repair)
        }],
        Commands::Compare(args) => vec![
            accept("compare", &args.image1),
            accept("compare", &args.image2),
        ],
        Commands::Convert(args) => vec![
            accept("convert", &args.input),
            refuse(
                &args.output,
                Refusal::Output {
                    op: "convert",
                    arg: "the output image",
                },
            ),
        ],
        // `if=` and `of=` are operands, not fields, so they exist only after
        // the parse. Operands that do not parse name no image to classify,
        // and `run_dd` parses them again and reports the error itself, so a
        // failed parse here classifies nothing rather than speaking for it.
        Commands::Dd(args) => match parse_dd_operands(
            &args.operands,
            args.input_format.clone(),
            args.output_format.clone(),
        ) {
            Ok(parsed) => vec![
                (Cow::Owned(parsed.input), Verdict::Accept { op: "dd" }),
                (
                    Cow::Owned(parsed.output),
                    Verdict::Refuse(Refusal::Output {
                        op: "dd",
                        arg: "of=",
                    }),
                ),
            ],
            Err(_) => Vec::new(),
        },
        // `--size` measures a size with no image at all, and takes `-o` to
        // describe the layout it is measuring for either way.
        Commands::Measure(args) => {
            let mut classified = match args.input.as_deref() {
                Some(input) => vec![accept("measure", input)],
                None => Vec::new(),
            };
            classified.extend(option_arguments("measure", &args.option));
            classified
        }
        Commands::Create(args) => {
            let mut classified = vec![refuse(&args.filename, Refusal::Creates { op: "create" })];
            if let Some(backing) = args.backing.as_deref() {
                classified.push(refuse(
                    backing,
                    Refusal::Backing {
                        op: "create",
                        arg: "a backing reference",
                    },
                ));
            }
            classified.extend(option_arguments("create", &args.option));
            classified
        }
        Commands::Resize(args) => vec![refuse(&args.filename, Refusal::InPlace { op: "resize" })],
        Commands::Rebase(args) => vec![
            refuse(&args.filename, Refusal::InPlace { op: "rebase" }),
            refuse(
                &args.backing,
                Refusal::Backing {
                    op: "rebase",
                    arg: "a backing reference",
                },
            ),
        ],
        Commands::Commit(args) => {
            // `--base` names the backing file the overlay is committed into,
            // which `commit` writes to as well as reads.
            let mut classified = vec![refuse(&args.filename, Refusal::InPlace { op: "commit" })];
            if let Some(base) = args.base.as_deref() {
                classified.push(refuse(
                    base,
                    Refusal::Backing {
                        op: "commit",
                        arg: "the base image",
                    },
                ));
            }
            classified
        }
        Commands::Amend(args) => {
            let mut classified = vec![refuse(&args.filename, Refusal::InPlace { op: "amend" })];
            classified.extend(option_arguments("amend", &args.option));
            classified
        }
        Commands::Bitmap(args) => {
            // `--merge` takes bitmap names in the same image, not paths;
            // `--source-file` is the one second image `bitmap` names.
            let mut classified = vec![refuse(&args.filename, Refusal::InPlace { op: "bitmap" })];
            if let Some(source) = args.source_file.as_deref() {
                classified.push(refuse(
                    source,
                    Refusal::SecondImage {
                        op: "bitmap",
                        arg: "the source image",
                    },
                ));
            }
            classified
        }
        // Several images, each read -- unless `-w` is given, which runs a
        // write test against the image the user named. A write test writes
        // sector-sized buffers into the image in place, so `-w` is an
        // in-place modification and refuses for the same reason `resize`
        // does, while a read test accepts.
        Commands::Bench(args) => args
            .filename
            .iter()
            .map(|f| {
                if args.write {
                    refuse(f, Refusal::InPlace { op: "bench" })
                } else {
                    accept("bench", f)
                }
            })
            .collect(),
        Commands::Map(args) => vec![accept("map", &args.input)],
        Commands::Snapshot(args) => {
            let lists_only =
                args.list && args.apply.is_none() && args.create.is_none() && args.delete.is_none();
            vec![if lists_only {
                accept("snapshot", &args.filename)
            } else {
                refuse(&args.filename, Refusal::InPlace { op: "snapshot" })
            }]
        }
        // `config` reads and validates configuration files. It names no
        // image, and takes an arm of its own so that this match stays
        // exhaustive.
        Commands::Config(_) => Vec::new(),
    }
}

/// Whether an argument names a URL rather than a path.
///
/// [`classify_input`] returns a path for every argument without a
/// `scheme://` prefix, so anything else is a URL here: a `file://` URL, an
/// `http` or `https` URL, a scheme instar does not serve, and a URL whose own
/// parse failed. A refused argument is refused whatever its scheme and
/// whether or not the rest of it is well formed, so the parse's verdict is
/// not consulted -- and an argument with no scheme at all reaches the
/// operation exactly as it was typed.
fn names_a_url(arg: &str) -> bool {
    !matches!(classify_input(arg), Ok(InputSource::Path(_)))
}

/// Refuse the first argument of this subcommand that names a URL where a URL
/// is not allowed.
///
/// Consulted once, after the command line has parsed, before anything is
/// opened, any VM is started and any fetcher is spawned -- which is what
/// makes an output URL refused rather than written to. `https://host/out.img`
/// is the relative path `https:/host/out.img`, and the writers open their
/// output with `create(true).truncate(true)`, so an output reaching an open
/// would create a file the user never named.
///
/// The refusal is an ordinary error: it reaches the user as the `Error:` line
/// and exit 1, like any other usage failure.
pub fn check_url_scope(command: &Commands) -> Result<(), String> {
    for (arg, verdict) in verdicts(command) {
        if let Verdict::Refuse(refusal) = verdict {
            if names_a_url(&arg) {
                return Err(refusal.sentence());
            }
        }
    }
    Ok(())
}

/// Refuse an argument this subcommand reads that names a file type it cannot
/// read.
///
/// Consulted beside [`check_url_scope`], for the same reason and in the same
/// place: before anything is opened. A FIFO given to any command that sizes
/// its input used to block the host inside `open`, with no output and no
/// timeout, before one line of format code ran (#1173) -- and that open is
/// reached three times over for a local path, through `input_byte_length`,
/// `BackingStore::open` and `peek_is_vmdk_descriptor`, with the in-place
/// probes in `main.rs` a fourth, so a guard at any one of them moves the
/// hang rather than closing it. The gate is the one place where every
/// subcommand's own arguments are already enumerated, so it is the one place
/// the question can be asked once.
///
/// `O_NONBLOCK` is not an alternative here, only a complement: it makes the
/// open return, and a FIFO with no writer then measures as a zero-length
/// image, which is a wrong answer reported as a success. The guards inside
/// the chain code use it because a path an *image* named cannot reach this
/// gate; the type refusal is what an argument gets.
///
/// A relative backing reference is stat'ed where the operation will open it:
/// joined onto the directory of the image the command creates or modifies,
/// which is how `create`, `rebase` and `commit` each resolve one. Skipping it
/// instead left `rebase -b base.qcow2 overlay.qcow2` hanging on a FIFO beside
/// the overlay -- the #1173 failure this gate exists to close -- because only
/// `create` refuses a non-regular file on its own.
///
/// A path that cannot be stat'ed is left alone. A missing input is the
/// operation's own error to report, and saying so here would make the gate
/// speak for every absent file in the tool.
pub fn check_input_file_type(command: &Commands) -> Result<(), String> {
    let classified = verdicts(command);
    // The image a relative backing reference is relative to. Every
    // subcommand that takes such a reference names exactly one image it
    // creates or modifies, and resolves the reference against that image's
    // directory; `measure -o backing_file=` is the one classified reference
    // with no such image, and every parser rejects that key.
    let anchor = classified.iter().find_map(|(arg, verdict)| match verdict {
        Verdict::Refuse(Refusal::Creates { .. }) | Verdict::Refuse(Refusal::InPlace { .. }) => {
            Some(std::path::PathBuf::from(arg.as_ref()))
        }
        _ => None,
    });
    for (arg, verdict) in &classified {
        let Some(op) = verdict.reads() else { continue };
        if names_a_url(arg) {
            continue;
        }
        let mut path = std::path::PathBuf::from(arg.as_ref());
        if matches!(verdict, Verdict::Refuse(Refusal::Backing { .. })) && !path.is_absolute() {
            // `Path::parent` of a bare filename is the empty path, which
            // joins to the reference itself and so stats it in the cwd --
            // the same file the operation's own `unwrap_or(".")` reaches.
            let Some(dir) = anchor.as_deref().and_then(std::path::Path::parent) else {
                continue;
            };
            path = dir.join(&path);
        }
        let Ok(metadata) = std::fs::metadata(&path) else {
            continue;
        };
        if let Some((kind, clause)) = crate::backing::unreadable_file_type(&metadata) {
            return Err(format!(
                "{op}: instar cannot read '{}', because it is {kind}: it holds no image, and \
                 {clause}; pass a regular file or a device node",
                crate::escape::terminal_safe_path(&path)
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::Cli;
    use clap::Parser;
    use std::collections::{BTreeMap, BTreeSet};
    use std::fs;
    use std::path::{Path, PathBuf};

    /// The command line as clap resolves it, which is what the gate sees.
    ///
    /// Built by parsing an argv rather than by filling in an argument struct:
    /// the structs have up to twenty-five fields, and more usefully, `dd`'s
    /// operands and `snapshot`'s mode flags only mean what they mean after
    /// clap has run.
    fn command(argv: &[String]) -> Commands {
        Cli::try_parse_from(argv)
            .unwrap_or_else(|e| panic!("the test argv {argv:?} does not parse: {e}"))
            .command
    }

    /// An argv with `IMAGE` replaced by `image` everywhere.
    fn argv(template: &[&str], image: &str) -> Vec<String> {
        template
            .iter()
            .map(|token| token.replace("IMAGE", image))
            .collect()
    }

    /// Every subcommand, with every one of its image-bearing arguments set to
    /// `IMAGE`, and every mode of the two subcommands whose verdict depends
    /// on one.
    ///
    /// This is the inventory the whole-table tests iterate, so a subcommand
    /// or an argument missing from it is untested. `covers_every_subcommand`
    /// is what keeps the first half of that honest.
    const EVERY_ARGUMENT: &[&[&str]] = &[
        &["instar", "info", "IMAGE"],
        &["instar", "copy", "IMAGE", "IMAGE"],
        &["instar", "check", "IMAGE"],
        &["instar", "check", "--repair", "leaks", "IMAGE"],
        &["instar", "compare", "IMAGE", "IMAGE"],
        &["instar", "convert", "IMAGE", "IMAGE"],
        &["instar", "dd", "if=IMAGE", "of=IMAGE"],
        &["instar", "measure", "IMAGE"],
        &["instar", "measure", "--size", "1G"],
        &["instar", "create", "IMAGE", "1G"],
        &["instar", "create", "--backing", "IMAGE", "IMAGE", "1G"],
        &[
            "instar",
            "create",
            "-f",
            "qcow2",
            "-o",
            "backing_file=IMAGE",
            "IMAGE",
            "1G",
        ],
        &["instar", "resize", "IMAGE", "+1G"],
        &["instar", "rebase", "--backing", "IMAGE", "IMAGE"],
        &["instar", "commit", "IMAGE"],
        &["instar", "commit", "--base", "IMAGE", "IMAGE"],
        &["instar", "amend", "IMAGE", "-o", "compat=1.1"],
        &["instar", "bitmap", "--add", "IMAGE", "bmap"],
        &[
            "instar",
            "bitmap",
            "--merge",
            "other",
            "--source-file",
            "IMAGE",
            "IMAGE",
            "bmap",
        ],
        &["instar", "bench", "IMAGE"],
        &["instar", "bench", "IMAGE", "IMAGE", "IMAGE"],
        &["instar", "map", "IMAGE"],
        &["instar", "snapshot", "--list", "IMAGE"],
        &["instar", "snapshot", "--apply", "snap", "IMAGE"],
        &["instar", "snapshot", "--create", "snap", "IMAGE"],
        &["instar", "snapshot", "--delete", "snap", "IMAGE"],
        &["instar", "config"],
    ];

    /// Path-shaped keys that name something that is not an image the gates
    /// classify, with the reason each is exempt from both of them.
    ///
    /// `luks_passphrase_file` and `qcow2_password_file` are credential paths
    /// rather than images: they name a file holding a passphrase, and
    /// `verdicts` excludes them by name in its own documentation. For
    /// [`check_url_scope`] the reason is that instar reads such a file and
    /// never serves it over a fetcher. For [`check_input_file_type`] the
    /// reason is different, because these are host-read paths and
    /// `--luks-passphrase-file <fifo>` does wait for a writer: a passphrase
    /// piped in rather than left on disk is a deliberate way to pass a
    /// secret, so the wait is the operator asking for it on a flag they
    /// typed, not a hang on a file an image named. They are clap flags
    /// rather than `-o` keys, so no verdict speaks for them either way.
    ///
    /// `data_file_raw` is exempt from both for a third reason: in qcow2's
    /// option schema it is an on/off toggle saying whether the external data
    /// file holds the raw image, not the name of one. Classifying it as a
    /// path would stat `data_file_raw=on` as the relative path `on` and
    /// refuse `data_file_raw=https://...` with a sentence about putting an
    /// image's external data file at a URL, which is the wrong answer for a
    /// boolean. The file itself arrives as `data_file`, which is classified.
    const NOT_IMAGE_PATHS: &[&str] = &[
        "luks_passphrase_file",
        "qcow2_password_file",
        "data_file_raw",
    ];

    /// Every `.rs` file at or below `dir`. Anything unreadable fails the
    /// test, because a file left out is a key nothing classifies.
    fn rust_sources(dir: &Path) -> Vec<PathBuf> {
        let unreadable =
            |path: &Path, e: std::io::Error| -> ! { panic!("cannot read {}: {e}", path.display()) };
        let mut sources = Vec::new();
        for entry in fs::read_dir(dir).unwrap_or_else(|e| unreadable(dir, e)) {
            let path = entry.unwrap_or_else(|e| unreadable(dir, e)).path();
            // Unlike `Path::is_dir`, this reports an error rather than `false`.
            if fs::metadata(&path)
                .unwrap_or_else(|e| unreadable(&path, e))
                .is_dir()
            {
                sources.extend(rust_sources(&path));
            } else if path.extension().is_some_and(|extension| extension == "rs") {
                sources.push(path);
            }
        }
        sources
    }

    /// Every string literal in `source` that is named like a key for a path.
    ///
    /// Each candidate is found by its ending and read backwards to its
    /// opening quote; pairing quotes from the top is only as correct as
    /// its phase, and one escaped quote reads everything wrong while
    /// passing. `_path` and `_dir` are scanned so a first key named that
    /// way arrives classified.
    fn path_shaped_literals(source: &str) -> Vec<&str> {
        let mut literals = Vec::new();
        for suffix in ["_file\"", "_file_raw\"", "_path\"", "_dir\""] {
            for (at, _) in source.match_indices(suffix) {
                let close = at + suffix.len() - 1;
                let open = source[..close]
                    .rfind(|c: char| !(c.is_ascii_lowercase() || c == '_' || c.is_ascii_digit()))
                    .map_or(0, |i| i + 1);
                if open > 0 && source.as_bytes()[open - 1] == b'"' {
                    literals.push(&source[open..close]);
                }
            }
        }
        literals
    }

    /// The path-shaped literals in `source` that neither list names.
    fn unclassified_keys(source: &str) -> Vec<&str> {
        path_shaped_literals(source)
            .into_iter()
            .filter(|key| !PATH_SHAPED_OPTION_KEYS.contains(key) && !NOT_IMAGE_PATHS.contains(key))
            .collect()
    }

    #[test]
    fn an_unknown_path_shaped_key_is_unclassified() {
        let source = r#"match key { "backing_file" | "data_file_raw" | "journal_file" => {} }"#;
        assert_eq!(unclassified_keys(source), ["journal_file"]);
    }

    #[test]
    fn every_path_shaped_key_is_classified() {
        // A new input path must not slip past unclassified. `verdicts` is an
        // exhaustive match, but `-o` keys are string literals in parsers the
        // compiler cannot check (issue #1167), so they are read back out of
        // the source: a key must be classified here or named as not a path.
        //
        // Every literal in the crate is scanned, since nothing tells a
        // parser's key from a clap `conflicts_with_all` name and reading too
        // much is the safe direction. This file is the exception: it spells
        // out the classified keys, so reading it would let the "scan found"
        // assertion pass with no parser read at all.
        let root = Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/src"));
        let this_file = root.join("fetch/scope.rs");
        let (skipped, scanned): (Vec<PathBuf>, Vec<PathBuf>) = rust_sources(root)
            .into_iter()
            .partition(|path| *path == this_file);
        assert_eq!(
            skipped.len(),
            1,
            "no file matched {}, so the file to skip has moved",
            this_file.display()
        );
        assert!(
            scanned.len() > 1,
            "only {} file(s) read under {}",
            scanned.len(),
            root.display()
        );

        let mut found: BTreeSet<String> = BTreeSet::new();
        let mut unclassified: BTreeMap<String, BTreeSet<&Path>> = BTreeMap::new();
        for path in &scanned {
            let source = fs::read_to_string(path)
                .unwrap_or_else(|e| panic!("cannot read {}: {e}", path.display()));
            let file = path.strip_prefix(root).unwrap_or(path);
            found.extend(path_shaped_literals(&source).into_iter().map(String::from));
            for key in unclassified_keys(&source) {
                unclassified
                    .entry(key.to_string())
                    .or_default()
                    .insert(file);
            }
        }

        for known in PATH_SHAPED_OPTION_KEYS {
            assert!(
                found.contains(*known),
                "the scan found no {known:?} in the crate, so it is not reading literals"
            );
        }

        assert!(
            unclassified.is_empty(),
            "path-shaped option keys the scope gate does not classify, by file: \
             {unclassified:?}. Add each to PATH_SHAPED_OPTION_KEYS, or to \
             NOT_IMAGE_PATHS with its reason."
        );
    }

    #[test]
    fn a_data_file_url_is_refused_for_every_subcommand_that_takes_one() {
        // `create -o data_file=<URL>` met no verdict at all before: the gate
        // read one key out of the option list and this was not it.
        for (argv, op) in [
            (
                vec![
                    "instar",
                    "create",
                    "-o",
                    "data_file=https://host/d.raw",
                    "i.qcow2",
                    "1G",
                ],
                "create",
            ),
            (
                vec![
                    "instar",
                    "measure",
                    "-o",
                    "data_file=https://host/d.raw",
                    "i.qcow2",
                ],
                "measure",
            ),
            (
                vec![
                    "instar",
                    "amend",
                    "-o",
                    "data_file=https://host/d.raw",
                    "i.qcow2",
                ],
                "amend",
            ),
        ] {
            let argv: Vec<String> = argv.into_iter().map(String::from).collect();
            let sentence = check_url_scope(&command(&argv))
                .expect_err(&format!("{op} accepted a URL as its data file"));
            assert!(sentence.starts_with(&format!("{op}: ")), "{sentence}");
            assert!(sentence.contains("external data file"), "{sentence}");
            assert!(sentence.ends_with("pass a local path"), "{sentence}");
        }
    }

    #[test]
    fn an_option_backing_file_url_is_still_refused_as_a_backing_reference() {
        // The key that was already classified keeps its own sentence: a
        // backing reference is refused because it stays local, not because
        // instar would have to write it.
        let argv: Vec<String> = [
            "instar",
            "create",
            "-o",
            "backing_file=https://host/b.qcow2",
            "i.qcow2",
            "1G",
        ]
        .into_iter()
        .map(String::from)
        .collect();
        let sentence = check_url_scope(&command(&argv)).expect_err("a backing URL is refused");
        assert!(sentence.contains("as a backing reference"), "{sentence}");
    }

    /// Make a FIFO at `path`, the file type the gate exists to refuse.
    fn mkfifo(path: &std::path::Path) {
        let as_c = std::ffi::CString::new(path.as_os_str().as_encoded_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(as_c.as_ptr(), 0o600) }, 0);
    }

    /// A FIFO that unlinks itself, for the one test that cannot put its node
    /// in a `TempDir`.
    ///
    /// Removing it on the success path alone is not enough: a node left in
    /// the source tree by a panicking run makes every later run's `mkfifo`
    /// fail with `EEXIST`, so one failure poisons the suite until somebody
    /// deletes the file by hand.
    struct FifoInCwd(std::path::PathBuf);

    impl FifoInCwd {
        fn new(name: &str) -> Self {
            let path = std::path::PathBuf::from(name);
            mkfifo(&path);
            Self(path)
        }
    }

    impl Drop for FifoInCwd {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }

    /// Argvs in [`EVERY_ARGUMENT`] whose every `IMAGE` is a file instar
    /// writes rather than reads, so a FIFO there is not this gate's business.
    ///
    /// `create` writes the image it names and `measure --size` and `config`
    /// name no image at all. Everything else in the inventory reads at least
    /// one of its arguments, which is why the test asserts against this list
    /// rather than a list of what must be refused: a subcommand added to the
    /// inventory has to refuse a FIFO unless somebody says here why it does
    /// not.
    const WRITES_EVERY_ARGUMENT: &[&[&str]] = &[
        &["instar", "measure", "--size", "1G"],
        &["instar", "create", "IMAGE", "1G"],
        &["instar", "config"],
    ];

    #[test]
    fn every_subcommand_that_reads_an_argument_refuses_a_fifo() {
        let tmp = tempfile::TempDir::new().unwrap();
        let fifo = tmp.path().join("image.vmdk");
        mkfifo(&fifo);
        let fifo = fifo.to_str().unwrap();

        for template in EVERY_ARGUMENT {
            let command = command(&argv(template, fifo));
            let verdict = check_input_file_type(&command);
            if WRITES_EVERY_ARGUMENT.contains(template) {
                assert!(
                    verdict.is_ok(),
                    "{template:?} refused a FIFO it only writes"
                );
            } else {
                let sentence = verdict.expect_err(&format!("{template:?} accepted a FIFO"));
                assert!(sentence.contains("a named pipe"), "{sentence}");
                assert!(
                    sentence.contains("would hang rather than fail"),
                    "{sentence}"
                );
            }
        }
    }

    #[test]
    fn a_regular_file_and_a_device_node_pass_the_file_type_gate() {
        // The gate refuses two file types and must leave every other one
        // alone. A character device is the one that would break a documented
        // use if it were caught by a blanket regular-file test: instar reads
        // device nodes, and `input_byte_length` exists because a device
        // carries no length in its stat.
        let tmp = tempfile::TempDir::new().unwrap();
        let image = tmp.path().join("image.qcow2");
        std::fs::write(&image, b"not really an image").unwrap();

        for path in [image.to_str().unwrap(), "/dev/null"] {
            let argv = argv(&["instar", "info", "IMAGE"], path);
            assert!(check_input_file_type(&command(&argv)).is_ok(), "{path}");
        }
    }

    #[test]
    fn a_data_file_is_gated_in_the_direction_the_subcommand_opens_it() {
        // `data_file` is classified before it is implemented, so the file
        // type gate has to cover it in the direction an implementation would
        // open it: `amend` and `measure` read the image's content out of it,
        // `create` writes the content into it. A write to a FIFO returns and
        // fails on its own, which is why only the reading direction is here.
        let tmp = tempfile::TempDir::new().unwrap();
        let fifo = tmp.path().join("data.raw");
        mkfifo(&fifo);
        let as_option = format!("data_file={}", fifo.to_str().unwrap());

        for op in ["amend", "measure"] {
            let argv: Vec<String> = ["instar", op, "-o", &as_option, "i.qcow2"]
                .iter()
                .map(|token| token.to_string())
                .collect();
            let sentence = check_input_file_type(&command(&argv))
                .expect_err(&format!("{op} accepted a FIFO as its data file"));
            assert!(sentence.contains("a named pipe"), "{sentence}");
        }

        let argv: Vec<String> = ["instar", "create", "-o", &as_option, "i.qcow2", "1G"]
            .iter()
            .map(|token| token.to_string())
            .collect();
        assert!(check_input_file_type(&command(&argv)).is_ok());
    }

    #[test]
    fn a_relative_backing_reference_is_not_stat_ed_against_the_cwd() {
        // The operation resolves a relative backing reference against the
        // output image's directory, so a FIFO of that name in the cwd is not
        // the file it will open.
        let name = format!("scope-test-relative-backing-{}.qcow2", std::process::id());
        let _fifo = FifoInCwd::new(&name);
        let tmp = tempfile::TempDir::new().unwrap();
        let out = tmp.path().join("out.qcow2");
        let argv: Vec<String> = ["instar", "create", "-b", &name, out.to_str().unwrap(), "1G"]
            .iter()
            .map(|token| token.to_string())
            .collect();
        let verdict = check_input_file_type(&command(&argv));
        assert!(verdict.is_ok(), "{verdict:?}");
    }

    #[test]
    fn a_relative_backing_reference_is_judged_beside_the_image() {
        // `rebase -b base.qcow2 overlay.qcow2` opens `base.qcow2` beside the
        // overlay, and a FIFO there hung the host with no output: the gate
        // used to skip every relative reference, so only `create`, which
        // refuses a non-regular file itself, was covered. Each subcommand is
        // asserted rather than one standing for the others, because the
        // directory the reference is joined onto is read out of a different
        // argument for each of them.
        for op in ["rebase", "commit", "create"] {
            let tmp = tempfile::TempDir::new().unwrap();
            let image = tmp.path().join("overlay.qcow2");
            mkfifo(&tmp.path().join("base.qcow2"));
            let mut argv = vec![
                "instar".to_string(),
                op.to_string(),
                "-b".to_string(),
                "base.qcow2".to_string(),
                image.to_str().unwrap().to_string(),
            ];
            if op == "create" {
                argv.push("1G".to_string());
            }
            let sentence = check_input_file_type(&command(&argv))
                .expect_err(&format!("{op} accepted a FIFO as its backing"));
            assert!(sentence.contains("a named pipe"), "{op}: {sentence}");
        }
    }

    #[test]
    fn a_socket_is_refused_as_itself() {
        // A socket reaches the same blocking open as a FIFO and is named
        // separately, because "a named pipe" shown for a socket sends the
        // reader looking at the wrong thing.
        let tmp = tempfile::TempDir::new().unwrap();
        let socket = tmp.path().join("image.qcow2");
        let _bound = std::os::unix::net::UnixListener::bind(&socket).unwrap();

        let argv = argv(&["instar", "info", "IMAGE"], socket.to_str().unwrap());
        let sentence = check_input_file_type(&command(&argv)).expect_err("a socket is refused");
        assert!(sentence.contains("a socket"), "{sentence}");
        assert!(
            sentence.contains("cannot be opened for reading at all"),
            "{sentence}"
        );
        assert!(!sentence.contains("waits for a writer"), "{sentence}");
    }

    #[test]
    fn an_absent_input_is_left_to_the_operation() {
        // The gate stats and says nothing about a path it cannot stat. A
        // refusal here would speak for every missing file in the tool, and
        // the operations already report their own.
        let tmp = tempfile::TempDir::new().unwrap();
        let argv = argv(
            &["instar", "info", "IMAGE"],
            tmp.path().join("gone.qcow2").to_str().unwrap(),
        );
        assert!(check_input_file_type(&command(&argv)).is_ok());
    }

    #[test]
    fn a_url_is_left_to_the_url_gate() {
        // A URL names no local path, and `https://host/image.qcow2` read as
        // one is the relative path `https:/host/image.qcow2`, which this
        // gate must not stat and must not refuse on behalf of the other.
        let argv = argv(&["instar", "info", "IMAGE"], "https://host/image.qcow2");
        assert!(check_input_file_type(&command(&argv)).is_ok());
    }

    /// The subcommand's name, as its `Debug` form opens.
    fn subcommand_name(command: &Commands) -> String {
        let debug = format!("{command:?}");
        debug
            .split('(')
            .next()
            .expect("a Debug form has a first field")
            .to_string()
    }

    /// The gate's verdict on one argv, or the refusal it produced.
    fn gate(template: &[&str], image: &str) -> Result<(), String> {
        check_url_scope(&command(&argv(template, image)))
    }

    /// The refusal one argv produces, or a failure saying it produced none.
    fn refusal(template: &[&str], image: &str) -> String {
        match gate(template, image) {
            Err(sentence) => sentence,
            Ok(()) => panic!("{template:?} with {image} was not refused"),
        }
    }

    /// Every argv in [`EVERY_ARGUMENT`], with every refused argument's
    /// sentence.
    fn every_refusal() -> Vec<String> {
        let mut sentences = Vec::new();
        for template in EVERY_ARGUMENT {
            for image in ["https://host/image.qcow2", "file:///images/x.qcow2"] {
                if let Err(sentence) = gate(template, image) {
                    sentences.push(sentence);
                }
            }
        }
        assert!(
            !sentences.is_empty(),
            "the table refuses nothing, so the refusal tests prove nothing"
        );
        sentences
    }

    /// A string with no scheme reaches the operation untouched, for every
    /// argument of every subcommand.
    ///
    /// This is the regression that would break all seventeen operations
    /// rather than only the remote feature, so it is checked for the whole
    /// table and not for a sample of it.
    #[test]
    fn a_plain_path_is_accepted_for_every_argument() {
        for image in [
            "disk.qcow2",
            "./nested/disk.qcow2",
            "../disk.qcow2",
            "/var/lib/instar/disk.qcow2",
            "weird:name.qcow2",
            "c:disk.qcow2",
        ] {
            for template in EVERY_ARGUMENT {
                assert_eq!(
                    gate(template, image),
                    Ok(()),
                    "{template:?} refused the plain path {image}"
                );
            }
        }
    }

    /// The inventory the other tests iterate names all seventeen
    /// subcommands, so none of them is silently untested.
    #[test]
    fn covers_every_subcommand() {
        let mut seen: Vec<String> = EVERY_ARGUMENT
            .iter()
            .map(|template| subcommand_name(&command(&argv(template, "image.qcow2"))))
            .collect();
        seen.sort();
        seen.dedup();
        assert_eq!(
            seen,
            vec![
                "Amend", "Bench", "Bitmap", "Check", "Commit", "Compare", "Config", "Convert",
                "Copy", "Create", "Dd", "Info", "Map", "Measure", "Rebase", "Resize", "Snapshot",
            ]
        );
    }

    /// `--spool` exists on exactly the subcommands that may be given a URL
    /// to read, and on no others.
    ///
    /// The set is taken from this table rather than written out again,
    /// because a flag whose availability is maintained by hand beside a
    /// policy that is maintained by a match would drift from it: a
    /// subcommand that gains a readable image argument would gain the right
    /// to be handed a URL and lose the flag that makes a range-less one
    /// readable, with nothing failing.
    ///
    /// Which *argument* of a subcommand accepts a URL is finer than clap can
    /// express, so a mode that refuses one -- `check --repair`, `bench -w`,
    /// `snapshot --create` -- still carries the flag. That is deliberate and
    /// costs nothing: the URL is refused before the flag could act on it.
    #[test]
    fn the_spool_flag_is_on_every_subcommand_that_may_read_a_url() {
        let dir = tempfile::tempdir().expect("a spool directory");
        let spool = dir.path().to_str().expect("a UTF-8 path");

        let mut reads_a_url: BTreeMap<String, bool> = BTreeMap::new();
        for template in EVERY_ARGUMENT {
            let command = command(&argv(template, "image.qcow2"));
            let accepts = verdicts(&command)
                .iter()
                .any(|(_, verdict)| matches!(verdict, Verdict::Accept { .. }));
            *reads_a_url
                .entry(subcommand_name(&command))
                .or_insert(false) |= accepts;
        }

        for template in EVERY_ARGUMENT {
            let plain = argv(template, "image.qcow2");
            let name = subcommand_name(&command(&plain));
            let mut with_spool = plain.clone();
            with_spool.push("--spool".to_string());
            with_spool.push(spool.to_string());
            let parsed = Cli::try_parse_from(&with_spool).is_ok();
            assert_eq!(
                parsed, reads_a_url[&name],
                "{with_spool:?} parses as {parsed} but {name} reading a URL is \
                 {}",
                reads_a_url[&name]
            );
        }
    }

    /// The flag's argument is checked where it is typed, so a directory that
    /// cannot be written is refused before a name is resolved.
    #[test]
    fn a_spool_directory_that_cannot_be_used_is_refused_by_the_parse() {
        let dir = tempfile::tempdir().expect("a temporary directory");
        let absent = dir.path().join("not-here");
        let err = Cli::try_parse_from([
            "instar",
            "info",
            "--spool",
            absent.to_str().expect("a UTF-8 path"),
            "https://example.org/disk.qcow2",
        ])
        .expect_err("a directory that is not there is not a spool directory")
        .to_string();
        assert!(err.contains("not-here"), "{err}");
    }

    /// The agreed table, argument by argument: which arguments each
    /// subcommand classifies, in order, and whether each is accepted.
    #[test]
    fn the_table_classifies_the_agreed_arguments() {
        let cases: &[(&[&str], &[(&str, bool)])] = &[
            (&["instar", "info", "in.img"], &[("in.img", true)]),
            (
                &["instar", "copy", "in.img", "out.img"],
                &[("in.img", true), ("out.img", false)],
            ),
            (&["instar", "check", "in.img"], &[("in.img", true)]),
            (
                &["instar", "check", "--repair", "all", "in.img"],
                &[("in.img", false)],
            ),
            (
                &["instar", "compare", "one.img", "two.img"],
                &[("one.img", true), ("two.img", true)],
            ),
            (
                &["instar", "convert", "in.img", "out.img"],
                &[("in.img", true), ("out.img", false)],
            ),
            (
                &["instar", "dd", "bs=4k", "if=in.img", "of=out.img"],
                &[("in.img", true), ("out.img", false)],
            ),
            (&["instar", "measure", "in.img"], &[("in.img", true)]),
            (&["instar", "measure", "--size", "1G"], &[]),
            (
                &["instar", "create", "new.img", "1G"],
                &[("new.img", false)],
            ),
            (
                &["instar", "create", "--backing", "base.img", "new.img", "1G"],
                &[("new.img", false), ("base.img", false)],
            ),
            (
                &[
                    "instar",
                    "create",
                    "-f",
                    "qcow2",
                    "-o",
                    "backing_file=base.img",
                    "new.img",
                    "1G",
                ],
                &[("new.img", false), ("base.img", false)],
            ),
            (
                &["instar", "resize", "disk.img", "+1G"],
                &[("disk.img", false)],
            ),
            (
                &["instar", "rebase", "--backing", "base.img", "over.img"],
                &[("over.img", false), ("base.img", false)],
            ),
            (&["instar", "commit", "over.img"], &[("over.img", false)]),
            (
                &["instar", "commit", "--base", "base.img", "over.img"],
                &[("over.img", false), ("base.img", false)],
            ),
            (
                &["instar", "amend", "disk.img", "-o", "compat=1.1"],
                &[("disk.img", false)],
            ),
            (
                &["instar", "bitmap", "--add", "disk.img", "bmap"],
                &[("disk.img", false)],
            ),
            (
                &[
                    "instar",
                    "bitmap",
                    "--merge",
                    "other",
                    "--source-file",
                    "src.img",
                    "disk.img",
                    "bmap",
                ],
                &[("disk.img", false), ("src.img", false)],
            ),
            (
                &["instar", "bench", "one.img", "two.img", "three.img"],
                &[("one.img", true), ("two.img", true), ("three.img", true)],
            ),
            (&["instar", "map", "in.img"], &[("in.img", true)]),
            (
                &["instar", "snapshot", "--list", "disk.img"],
                &[("disk.img", true)],
            ),
            (
                &["instar", "snapshot", "--apply", "snap", "disk.img"],
                &[("disk.img", false)],
            ),
            (
                &["instar", "snapshot", "--create", "snap", "disk.img"],
                &[("disk.img", false)],
            ),
            (
                &["instar", "snapshot", "--delete", "snap", "disk.img"],
                &[("disk.img", false)],
            ),
            (&["instar", "config"], &[]),
        ];

        for (template, expected) in cases {
            let parsed = command(&argv(template, "unused"));
            let actual: Vec<(String, bool)> = verdicts(&parsed)
                .into_iter()
                .map(|(arg, verdict)| (arg.into_owned(), matches!(verdict, Verdict::Accept { .. })))
                .collect();
            let expected: Vec<(String, bool)> = expected
                .iter()
                .map(|(arg, accept)| ((*arg).to_string(), *accept))
                .collect();
            assert_eq!(actual, expected, "{template:?}");
        }
    }

    #[test]
    fn an_in_place_modification_refuses_a_url_and_says_why() {
        for (template, op) in [
            (&["instar", "resize", "IMAGE", "+1G"][..], "resize"),
            (
                &["instar", "rebase", "--backing", "b.img", "IMAGE"][..],
                "rebase",
            ),
            (&["instar", "commit", "IMAGE"][..], "commit"),
            (
                &["instar", "amend", "IMAGE", "-o", "compat=1.1"][..],
                "amend",
            ),
            (
                &["instar", "bitmap", "--add", "IMAGE", "bmap"][..],
                "bitmap",
            ),
        ] {
            let sentence = refusal(template, "https://host/image.qcow2");
            assert!(
                sentence.starts_with(&format!("{op}: ")),
                "the refusal does not name {op}: {sentence}"
            );
            assert!(
                sentence.contains("instar writes only to a local file"),
                "the refusal does not give the reason: {sentence}"
            );
            assert!(sentence.ends_with("pass a local path"), "{sentence}");
        }
    }

    /// Each of `snapshot`'s three mutating modes refuses, by name.
    #[test]
    fn each_mutating_snapshot_mode_refuses_a_url() {
        for mode in ["--apply", "--create", "--delete"] {
            let sentence = refusal(
                &["instar", "snapshot", mode, "snap", "IMAGE"],
                "https://h/x",
            );
            assert!(
                sentence.starts_with("snapshot: ")
                    && sentence.contains("instar writes only to a local file"),
                "{mode}: {sentence}"
            );
        }
    }

    #[test]
    fn snapshot_list_accepts_a_url() {
        assert_eq!(
            gate(&["instar", "snapshot", "--list", "IMAGE"], "https://h/x"),
            Ok(())
        );
    }

    #[test]
    fn check_accepts_a_url_and_refuses_one_under_repair() {
        assert_eq!(gate(&["instar", "check", "IMAGE"], "https://h/x"), Ok(()));
        for mode in ["leaks", "all"] {
            let sentence = refusal(
                &["instar", "check", "--repair", mode, "IMAGE"],
                "https://h/x",
            );
            assert_eq!(
                sentence,
                "check: instar cannot repair an image over a URL, because a repair writes to the \
                 image it checked; pass a local path"
            );
        }
        // `--repair` with no mode defaults to `leaks`, and has to be refused
        // the same way: the flag's presence is what matters, not its value.
        let sentence = refusal(&["instar", "check", "IMAGE", "--repair"], "https://h/x");
        assert!(
            sentence.starts_with("check: instar cannot repair"),
            "{sentence}"
        );
    }

    /// `bench` reads its image, and writes it under `-w`.
    ///
    /// The table agreed before this module was written accepted every
    /// `bench` argument unconditionally, on the reading that `bench` is a
    /// read-only operation. `-w` makes it write sector-sized buffers into
    /// the image the user named, in place, which is the one outcome the
    /// scope policy exists to refuse -- so the verdict depends on the flag,
    /// exactly as `check`'s depends on `--repair`.
    #[test]
    fn bench_accepts_a_url_and_refuses_one_under_a_write_test() {
        assert_eq!(gate(&["instar", "bench", "IMAGE"], "https://h/x"), Ok(()));
        let sentence = refusal(&["instar", "bench", "-w", "IMAGE"], "https://h/x");
        assert_eq!(
            sentence,
            "bench: instar cannot modify an image given as a URL, because bench writes to the \
             image and instar writes only to a local file; pass a local path"
        );
    }

    #[test]
    fn create_refuses_the_image_it_writes() {
        let sentence = refusal(&["instar", "create", "IMAGE", "1G"], "https://host/new.img");
        assert_eq!(
            sentence,
            "create: instar cannot create an image at a URL, because create writes the image it \
             names and instar never writes to a URL; pass a local path"
        );
    }

    #[test]
    fn a_backing_reference_on_the_command_line_refuses_a_url() {
        for template in [
            &["instar", "create", "--backing", "IMAGE", "new.img", "1G"][..],
            &["instar", "rebase", "--backing", "IMAGE", "over.img"][..],
        ] {
            let sentence = refusal(template, "https://host/base.qcow2");
            assert!(
                sentence.contains("cannot use a URL as a backing reference")
                    && sentence.contains("every backing reference stays local whatever its origin"),
                "{sentence}"
            );
        }
        let sentence = refusal(
            &["instar", "commit", "--base", "IMAGE", "over.img"],
            "https://host/base.qcow2",
        );
        assert!(
            sentence.starts_with("commit: instar cannot use a URL as the base image"),
            "{sentence}"
        );
    }

    #[test]
    fn a_backing_option_refuses_a_url_with_the_same_sentence_as_the_flag() {
        let flag = refusal(
            &["instar", "create", "--backing", "IMAGE", "new.img", "1G"],
            "https://host/base.qcow2?sig=SUPERSECRET",
        );
        for option in [
            "backing_file=IMAGE",
            "cluster_size=64k,backing_file=IMAGE",
            " backing_file =IMAGE,backing_fmt=qcow2",
        ] {
            let sentence = refusal(
                &[
                    "instar", "create", "-f", "qcow2", "-o", option, "new.img", "1G",
                ],
                "https://host/base.qcow2?sig=SUPERSECRET",
            );
            assert_eq!(sentence, flag, "-o {option}");
            assert!(!sentence.contains("SUPERSECRET"), "{sentence}");
        }
    }

    #[test]
    fn a_url_backing_option_is_refused_even_when_the_flag_names_a_path() {
        let sentence = refusal(
            &[
                "instar",
                "create",
                "-f",
                "qcow2",
                "-b",
                "local.img",
                "-o",
                "backing_file=IMAGE",
                "new.img",
                "1G",
            ],
            "https://host/base.qcow2",
        );
        assert!(
            sentence.contains("cannot use a URL as a backing reference"),
            "{sentence}"
        );
    }

    #[test]
    fn a_local_backing_option_is_not_refused() {
        let command = command(&argv(
            &[
                "instar",
                "create",
                "-f",
                "qcow2",
                "-o",
                "backing_file=base.img",
                "new.img",
                "1G",
            ],
            "unused",
        ));
        assert_eq!(check_url_scope(&command), Ok(()));
    }

    #[test]
    fn bitmaps_source_image_refuses_a_url() {
        let sentence = refusal(
            &[
                "instar",
                "bitmap",
                "--merge",
                "other",
                "--source-file",
                "IMAGE",
                "disk.img",
                "bmap",
            ],
            "https://host/src.qcow2",
        );
        assert_eq!(
            sentence,
            "bitmap: instar cannot read the source image over a URL, because bitmap modifies an \
             image in place and no argument of an in-place modification may name a URL; pass a \
             local path"
        );
    }

    /// An output URL is refused with the input accepted, which is the shape
    /// the three image-writing operations share.
    #[test]
    fn an_output_url_is_refused_while_the_input_is_accepted() {
        let sentence = check_url_scope(&command(&argv(
            &["instar", "convert", "in.qcow2", "https://h/out.img"],
            "unused",
        )))
        .expect_err("an output URL is refused");
        assert_eq!(
            sentence,
            "convert: instar cannot write the output image to a URL, because instar never \
             writes to a URL; pass a local path"
        );

        let sentence = check_url_scope(&command(&argv(
            &["instar", "copy", "in.qcow2", "https://h/out.img"],
            "unused",
        )))
        .expect_err("an output URL is refused");
        assert!(
            sentence.starts_with("copy: instar cannot write the output image"),
            "{sentence}"
        );

        // `dd`'s operands are parsed by the gate, so `of=` is reached even
        // though `DdArgs` holds nothing but a vector of strings.
        let sentence = check_url_scope(&command(&argv(
            &["instar", "dd", "if=in.qcow2", "of=https://h/out.img"],
            "unused",
        )))
        .expect_err("an output URL is refused");
        assert_eq!(
            sentence,
            "dd: instar cannot write of= to a URL, because instar never writes to a URL; pass a \
             local path"
        );
    }

    /// A URL as `dd`'s `if=` passes the gate while the same URL as `of=` does
    /// not, which is the pair a gate reading `DdArgs` could not tell apart.
    #[test]
    fn dd_distinguishes_its_input_from_its_output() {
        assert_eq!(
            gate(
                &["instar", "dd", "if=IMAGE", "of=out.img"],
                "https://h/in.img"
            ),
            Ok(())
        );
        assert!(gate(
            &["instar", "dd", "if=in.img", "of=IMAGE"],
            "https://h/out.img"
        )
        .is_err());
    }

    /// Operands the gate cannot parse are left to `run_dd`, which parses them
    /// again and reports the error itself.
    #[test]
    fn dd_with_unparsable_operands_is_left_to_the_operation() {
        for operands in [
            &["instar", "dd", "nonsense"][..],
            &["instar", "dd", "if=in.img"][..],
            &["instar", "dd", "if=in.img", "of=out.img", "bs=0"][..],
        ] {
            let argv: Vec<String> = operands.iter().map(|s| (*s).to_string()).collect();
            assert_eq!(check_url_scope(&command(&argv)), Ok(()), "{operands:?}");
        }
    }

    /// `bench` takes several images and accepts a URL in any position.
    #[test]
    fn bench_accepts_a_url_among_several_images() {
        let argv: Vec<String> = [
            "instar",
            "bench",
            "one.img",
            "https://h/two.img",
            "three.img",
        ]
        .iter()
        .map(|s| (*s).to_string())
        .collect();
        assert_eq!(check_url_scope(&command(&argv)), Ok(()));
    }

    /// The report format is not an image. Eleven subcommands have a field
    /// called `output` that holds `human` or `json`, and a gate keyed to that
    /// name would have refused them.
    #[test]
    fn a_report_format_is_not_classified() {
        for template in [
            &["instar", "check", "--output", "json", "IMAGE"][..],
            &["instar", "map", "--output", "json", "IMAGE"][..],
            &["instar", "resize", "--output", "json", "IMAGE", "+1G"][..],
        ] {
            let parsed = command(&argv(template, "disk.img"));
            let args: Vec<String> = verdicts(&parsed)
                .into_iter()
                .map(|(arg, _)| arg.into_owned())
                .collect();
            assert_eq!(args, vec!["disk.img".to_string()], "{template:?}");
        }
    }

    /// A `file://` URL classifies as it always has, and is accepted wherever
    /// an image is read. It is still a URL, so it is refused wherever a URL
    /// is: `resize` has never opened one, and saying so is better than the
    /// missing-file error the literal string produces.
    #[test]
    fn a_file_url_is_accepted_as_an_input_and_refused_elsewhere() {
        assert_eq!(
            gate(&["instar", "info", "IMAGE"], "file:///images/x.qcow2"),
            Ok(())
        );
        assert_eq!(
            classify_input("file:///images/x.qcow2"),
            Ok(InputSource::FileUrl(std::path::PathBuf::from(
                "/images/x.qcow2"
            )))
        );
        assert!(gate(
            &["instar", "resize", "IMAGE", "+1G"],
            "file:///images/x.qcow2"
        )
        .is_err());
    }

    /// A refused argument is refused whatever the scheme, including one the
    /// tool does not serve and one whose own parse fails, because the verdict
    /// does not depend on the URL being usable.
    #[test]
    fn a_refused_argument_refuses_every_scheme() {
        for image in [
            "https://host/x.img",
            "http://host/x.img",
            "file:///x.img",
            "s3://bucket/x.img",
            "nbd://host/x",
            "http://",
            "ftp://host/x.img",
        ] {
            let sentence = refusal(&["instar", "resize", "IMAGE", "+1G"], image);
            assert!(sentence.starts_with("resize: "), "{image}: {sentence}");
        }
    }

    /// Nothing here is waiting on work somewhere else, so no refusal says a
    /// URL is not accepted "yet".
    #[test]
    fn no_refusal_defers_to_later_work() {
        for sentence in every_refusal() {
            assert!(!sentence.contains("yet"), "{sentence}");
        }
    }

    /// Every refusal names its subcommand, gives a reason, and says what to
    /// pass instead.
    #[test]
    fn every_refusal_names_the_operation_and_the_reason() {
        for sentence in every_refusal() {
            let (op, rest) = sentence
                .split_once(": ")
                .unwrap_or_else(|| panic!("the refusal names no operation: {sentence}"));
            assert!(
                [
                    "amend", "bitmap", "check", "commit", "convert", "copy", "create", "dd",
                    "rebase", "resize", "snapshot",
                ]
                .contains(&op),
                "{op} is not a subcommand: {sentence}"
            );
            assert!(rest.contains("because "), "{sentence}");
            assert!(sentence.ends_with("pass a local path"), "{sentence}");
        }
    }
}
