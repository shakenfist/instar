//! Creating the VMDK subformats whose files the host makes itself:
//! `monolithicFlat`, `twoGbMaxExtentFlat` and `twoGbMaxExtentSparse`.
//!
//! A descriptor and its extents are host files, so naming the extents
//! beside the descriptor, making them, writing the descriptor last and
//! undoing a create that fails part-way all happen here. `run_create`
//! dispatches here for each of the three.
//!
//! The two flat subformats are written entirely on the host, because a
//! flat extent has no format in it to emit. A split sparse image does:
//! every one of its extents is a sparse VMDK in its own right, so the
//! host lays the extent files out as one device, the guest writes each
//! extent's header and grain directories through it, and the host
//! finishes the files and names them in the descriptor afterwards. That
//! is the one create where both sides write part of the same image.

use std::path::Path;

use crate::created_files::{CreatedOutputCleanup, CreatedOutputFiles};
use crate::escape::terminal_safe_path;
use crate::image_format::{IMAGE_FORMAT_UNKNOWN, IMAGE_FORMAT_VMDK4};
use crate::output_extents::{layout_output_extents, OutputExtentRequest, OutputExtentTable};
use crate::size::parse_memory_size;
use crate::{render_create_success, CreateArgs};

/// How a VMDK names the extent files that sit beside its descriptor,
/// and how many of them there are.
///
/// Every flat subformat puts its extents in the output's own directory
/// and derives each name from the output's own stem, so one derivation
/// serves them all and only the suffix and the count differ. A second
/// derivation would be a second name-safety predicate to keep in step
/// with this one, which is how the two descriptor builders came to
/// disagree about their `ddb.*` lines.
#[derive(Debug, Clone, Copy)]
enum VmdkExtentNaming {
    /// `monolithicFlat`: one extent, named `<prefix>-flat<postfix>`.
    MonolithicFlat,
    /// A split subformat: one extent per `layout.extent_count`, named
    /// `<prefix>-f<NNN><postfix>` for a flat layout and
    /// `<prefix>-s<NNN><postfix>` for a sparse one, where `NNN` is the
    /// one-based extent number zero-padded to at least three digits.
    /// `vmdk::build_split_descriptor` writes those same names from the
    /// same stem, which is why the stem is returned alongside them.
    Split(vmdk::SplitLayout),
}

impl VmdkExtentNaming {
    /// The subformat's name, for a refusal that has to say which
    /// create path refused.
    fn subformat(&self) -> &'static str {
        match self {
            Self::MonolithicFlat => "monolithicFlat",
            Self::Split(layout) => match layout.kind {
                vmdk::SplitKind::Flat => "twoGbMaxExtentFlat",
                vmdk::SplitKind::Sparse => "twoGbMaxExtentSparse",
            },
        }
    }

    /// How many extent files this naming yields.
    fn extent_count(&self) -> u64 {
        match self {
            Self::MonolithicFlat => 1,
            Self::Split(layout) => layout.extent_count,
        }
    }

    /// What goes between the stem's prefix and its extension for
    /// extent `index`, counted from zero.
    fn suffix(&self, index: u64) -> Vec<u8> {
        match self {
            Self::MonolithicFlat => b"-flat".to_vec(),
            Self::Split(layout) => {
                let tag = match layout.kind {
                    vmdk::SplitKind::Flat => 'f',
                    vmdk::SplitKind::Sparse => 's',
                };
                format!("-{tag}{:03}", index.saturating_add(1)).into_bytes()
            }
        }
    }
}

/// The extent file names a VMDK create derives from its output path.
///
/// `prefix` and `postfix` are the decomposed stem, which is what
/// `vmdk::build_split_descriptor` names its extents from; the split
/// writer passes them straight through to it.
#[derive(Debug)]
pub(super) struct VmdkExtentPaths {
    /// The output's base name up to its last `.`, without the
    /// directory.
    pub(super) prefix: Vec<u8>,
    /// The output's extension including its dot, or empty when the
    /// base name holds no dot.
    pub(super) postfix: Vec<u8>,
    /// One entry per extent in extent order: the path to write, and
    /// the name the descriptor records for it.
    pub(super) extents: Vec<(std::path::PathBuf, String)>,
}

/// Name the extent files of a flat VMDK the way qemu does.
///
/// qemu (`filename_decompose`, `block/vmdk.c:2279-2316`, and the `"%s-flat%s"`
/// format in `vmdk_co_do_create`, `:2599`, qemu 7.0.0) takes the basename
/// after the last `/`, splits it at its last `.`, and writes
/// `<prefix><suffix><postfix>` in the output's directory. The output's own
/// extension is kept, a name with no dot gets a bare suffix, and a
/// leading dot is the split point (`.hid` with monolithicFlat's `-flat`
/// gives `-flat.hid`). qemu also looks for `\` and then `:` when there is
/// no `/`; neither is a path separator on the hosts instar runs on, so
/// they are not split on. The split subformats number their extents from
/// the same decomposition, so the same split point serves every
/// subformat.
///
/// The descriptor records each name as a quoted string on a line of UTF-8
/// text, so a name that is not UTF-8, or that holds a `"`, CR or LF, is
/// refused rather than written: it would name a file other than the
/// extent, or end the quoted string and add descriptor lines of its own.
/// qemu writes such names verbatim. `op` prefixes the refusal, which
/// names the subformat that refused.
///
/// Nothing here bounds the extent count, and the work is one allocation
/// per extent: a caller deriving the count from a virtual size must
/// bound the size before it asks.
fn vmdk_extent_paths(
    output: &Path,
    naming: VmdkExtentNaming,
    op: &str,
) -> Result<VmdkExtentPaths, String> {
    use std::os::unix::ffi::{OsStrExt, OsStringExt};

    let bytes = output.as_os_str().as_bytes();
    let base_start = bytes.iter().rposition(|&b| b == b'/').map_or(0, |i| i + 1);
    let (dir, base) = bytes.split_at(base_start);
    let (prefix, postfix) = match base.iter().rposition(|&b| b == b'.') {
        Some(i) => base.split_at(i),
        None => (base, &base[base.len()..]),
    };

    let count = naming.extent_count();
    // The capacity hint is clamped so that an unbounded count cannot
    // ask for an unbounded allocation up front; the loop still derives
    // every name it was asked for.
    let hint = count.min(vmdk::MAX_EXTENTS as u64) as usize;
    let mut extents = Vec::with_capacity(hint);
    for index in 0..count {
        let suffix = naming.suffix(index);
        let mut name = Vec::with_capacity(base.len() + suffix.len());
        name.extend_from_slice(prefix);
        name.extend_from_slice(&suffix);
        name.extend_from_slice(postfix);
        let recordable = std::str::from_utf8(&name)
            .ok()
            .filter(|n| !n.contains(['"', '\r', '\n']));
        let Some(recorded) = recordable else {
            return Err(format!(
                "{}: vmdk {} cannot record the extent name {:?} in its descriptor \
                 (it must be UTF-8 without '\"', CR or LF)",
                op,
                naming.subformat(),
                String::from_utf8_lossy(&name)
            ));
        };
        let recorded = recorded.to_string();
        let mut path = dir.to_vec();
        path.extend_from_slice(&name);
        extents.push((
            std::path::PathBuf::from(std::ffi::OsString::from_vec(path)),
            recorded,
        ));
    }

    Ok(VmdkExtentPaths {
        prefix: prefix.to_vec(),
        postfix: postfix.to_vec(),
        extents,
    })
}

/// Name the one extent file of a monolithicFlat VMDK, for create and
/// convert, which both have exactly one.
///
/// Returns the extent's path and the name the descriptor records for
/// it. `vmdk_extent_paths` does the deriving and the refusing.
pub(super) fn vmdk_flat_extent_path(
    output: &Path,
    op: &str,
) -> Result<(std::path::PathBuf, String), String> {
    let derived = vmdk_extent_paths(output, VmdkExtentNaming::MonolithicFlat, op)?;
    derived
        .extents
        .into_iter()
        .next()
        .ok_or_else(|| format!("internal error: {op}: monolithicFlat derived no extent name"))
}

/// Cut a split VMDK into extents and derive their names, refusing a
/// size instar cannot write, before anything is opened.
///
/// Returns the extent layout the descriptor and the extent lengths come
/// from, and the derived names. Nothing here is one writer's policy:
/// every caller that writes a split image refuses these two sizes, and
/// refuses them here rather than part-way through a write that has
/// already made files.
///
/// A size needing more extents than the guest's extent table holds.
/// That table is a fixed array of `vmdk::MAX_EXTENTS` entries, so an
/// image with more extents is one instar's own reader declines; writing
/// it would produce output no part of instar can read back, and would
/// leave the differential fuzzer blind above the cap. The limit is
/// instar's own: qemu-img has none, and writes a split image of any
/// size it can express.
///
/// A zero virtual size, which lays out zero extents and would emit a
/// descriptor with no extent lines at all. The reader refuses that too.
pub(super) fn vmdk_split_layout_and_paths(
    output: &Path,
    virtual_size: u64,
    kind: vmdk::SplitKind,
    op: &str,
) -> Result<(vmdk::SplitLayout, VmdkExtentPaths), String> {
    let layout = vmdk::split_layout(virtual_size, kind);
    let naming = VmdkExtentNaming::Split(layout);
    let subformat = naming.subformat();

    if layout.extent_count == 0 {
        return Err(format!(
            "{op}: a vmdk {subformat} image of {virtual_size} bytes has no extents, and a \
             descriptor with no extent lines is one instar cannot read; refusing to write \
             an image with nothing in it"
        ));
    }
    if layout.extent_count > vmdk::MAX_EXTENTS as u64 {
        return Err(format!(
            "{op}: a vmdk {subformat} image of {virtual_size} bytes needs {} extents, more \
             than the {} the guest's extent table holds; the table is a fixed array, so \
             instar could not read such an image back and refuses to write one (the limit \
             is instar's own, not qemu's)",
            layout.extent_count,
            vmdk::MAX_EXTENTS
        ));
    }

    let paths = vmdk_extent_paths(output, naming, op)?;
    Ok((layout, paths))
}

/// Plan a split VMDK create: the cutting every writer shares, plus the
/// one refusal that is create's alone.
///
/// A derived extent path that already exists. The descriptor is the
/// path the user named and create has always overwritten it, but
/// `<stem>-f001<ext>` and its siblings are instar's invention, and
/// truncating a file nobody named is not something to do on instar's
/// word alone. qemu-img truncates them in place, so this is a
/// deliberate divergence, and the cost is that re-running a failed
/// create means removing the extents by hand. It is create's and not a
/// property of the subformat: a writer whose contract is to truncate
/// the output it was given calls `vmdk_split_layout_and_paths` and does
/// not come through here.
///
/// The existence test is advisory against anyone else who can write to
/// the output's directory, as the cleanup helpers' test is: between the
/// stat and the create they could put a file at the path. The output
/// path and its directory are the invoking user's choice, which puts
/// that party outside the untrusted-image threat model this project
/// defends. A dangling symlink counts as present, because creating
/// through one writes to a file the user never named.
///
/// Every derived path is tested before this returns, so a create
/// refused for any of the three reasons has made nothing.
fn vmdk_split_create_plan(
    output: &Path,
    virtual_size: u64,
    kind: vmdk::SplitKind,
    op: &str,
) -> Result<(vmdk::SplitLayout, VmdkExtentPaths), String> {
    let (layout, paths) = vmdk_split_layout_and_paths(output, virtual_size, kind, op)?;
    let subformat = VmdkExtentNaming::Split(layout).subformat();

    for (path, _) in &paths.extents {
        if std::fs::symlink_metadata(path).is_ok() {
            return Err(format!(
                "{op}: the vmdk {subformat} extent '{}' already exists; instar derived that \
                 path rather than being given it and will not overwrite it, so nothing has \
                 been written",
                terminal_safe_path(path)
            ));
        }
    }

    Ok((layout, paths))
}

/// Why [`open_vmdk_split_extents`] stopped.
#[derive(Debug)]
pub(super) enum SplitOpenError {
    /// Refused before any file was opened, so nothing was made. The
    /// message is ready to show.
    ///
    /// Which arm a failure of the store constructor becomes is decided
    /// by the record of what was opened rather than by the error: the
    /// constructor makes every refusal that needs no file before it
    /// opens the first one, so an empty record means nothing was made.
    /// That keeps the two arms meaning what they say however many
    /// pre-open refusals the constructor grows, and it is not a thing
    /// the error kind could answer -- a member's extension fails with
    /// `EINVAL` on a FIFO, which is the same kind a refused argument
    /// carries and happens only after a file has been created.
    Refused(String),
    /// A member's open or extension failed. The error is returned as it
    /// came, errno included, because a caller that recognises `EFBIG`
    /// reads it from there; files this call made are named in the
    /// record the caller passed in.
    Io(std::io::Error),
}

/// Open the extent files of a split VMDK output as one writable store.
///
/// The cut, the derived names and the table are the caller's, already
/// made and already bounded. An opener that derived them itself would
/// be deciding one writer's contract for every writer: create refuses a
/// derived extent that already exists, convert empties it in place as
/// qemu-img does, and a refusal made down here would reach whichever of
/// them opened its extents through this function. So no refusal of that
/// kind is made here, and the two paths cannot come to open a store
/// differently, because there is only one opener and it makes no
/// policy.
///
/// What is decided here is that the readings of the output this call
/// was handed agree before a file is touched. `open_concatenated_rw`
/// extends each member to its declared length, which shortens a file
/// that was longer, and a loop that opened as it went would leave the
/// earlier members behind when it refused a later one, which nothing
/// would then remove.
///
/// `table` is the laid-out output extent table, and it is the only
/// thing this call takes a length or a size from: the store's member
/// lengths are the table's reserved runs, and the part of the virtual
/// disk the image covers is the table's own spans. Taking a
/// `virtual_size` beside the runs would be a second derivation of the
/// extent spans, so a caller that computed either twice could open a
/// store whose boundaries are not the ones the guest resolves against
/// -- and both halves would be internally consistent, so nothing
/// afterwards could notice.
///
/// `layout` is checked against the table extent by extent for the same
/// reason, because `SplitLayout` is the only thing that may say how a
/// split image is cut (its own constructor is the single derivation of
/// the extent size and the CHS geometry) and a table describing some
/// other cutting is a caller bug rather than an image to write. The
/// check is what makes the two agreeing a fact rather than a
/// convention, and it is what the caller gets for deriving them itself.
///
/// Each member is recorded in `opened` as it is reached, so on `Io` the
/// caller removes what this call made with `remove_created`. On
/// `Refused` nothing was opened and nothing was recorded, and that
/// holds for the store constructor's own refusals too: they are told
/// apart from its I/O failures by whether the record grew, so a
/// reserved length the extent table could not describe comes back as
/// `Refused` with a message ready to show rather than as a raw errno.
/// A laid-out table cannot carry such a run, so that arm is now reached
/// only by a table assembled from parts in a test; it is kept because
/// the two arms mean different things to a caller rendering them.
pub(super) fn open_vmdk_split_extents(
    layout: &vmdk::SplitLayout,
    paths: &VmdkExtentPaths,
    table: &OutputExtentTable,
    op: &str,
    opened: &mut CreatedOutputFiles,
) -> Result<crate::backing::BackingStore, SplitOpenError> {
    // The size the image describes is the part of the virtual disk its
    // extents cover, which is the sum of the spans the descriptor will
    // state for them. The layout refused a run whose end overflowed and
    // a span is never longer than its run, so this sum held once
    // already; it is checked again rather than assumed, because the
    // assumption is about another function's refusals.
    let virtual_size = table
        .extents()
        .iter()
        .try_fold(0u64, |total, extent| total.checked_add(extent.virtual_span))
        .ok_or_else(|| {
            SplitOpenError::Refused(format!(
                "internal error: {op}: an output extent table whose spans do not fit one \
                 disk's address space"
            ))
        })?;

    if layout.extent_count != table.extents().len() as u64 {
        return Err(SplitOpenError::Refused(format!(
            "internal error: {op}: an output extent table of {} extents for a vmdk image \
             of {virtual_size} bytes, which is cut into {}",
            table.extents().len(),
            layout.extent_count
        )));
    }
    for (index, extent) in table.extents().iter().enumerate() {
        let span = layout.sectors_of_extent(index as u64) * shared::VMDK_SECTOR_SIZE;
        if span != extent.virtual_span {
            return Err(SplitOpenError::Refused(format!(
                "internal error: {op}: output extent {index} covers {} bytes of the \
                 virtual disk where this image's extent {index} is {span} bytes",
                extent.virtual_span
            )));
        }
    }

    let files: Vec<std::path::PathBuf> =
        paths.extents.iter().map(|(path, _)| path.clone()).collect();
    // The runs come from the table and from nowhere else, so the
    // boundaries this store refuses to write across are the boundaries
    // the guest is handed.
    let members = table
        .members(&files)
        .map_err(|e| SplitOpenError::Refused(format!("internal error: {op}: {e}")))?;
    // The constructor's own refusals -- an empty list, a count past the
    // table, a reserved length no extent table could describe -- all
    // return before it opens anything, so they are refusals in this
    // enum's sense and not I/O failures. What distinguishes them is the
    // record: if it grew, a file was made and the caller has something
    // to remove. Deciding it that way rather than by error kind is what
    // keeps `Refused` true to its documentation as the constructor
    // grows refusals, and the kind could not answer it anyway, since a
    // member's extension fails `InvalidInput` on a FIFO after creating
    // it.
    let recorded_before = opened.opened.len();
    let attempt = crate::backing::BackingStore::open_concatenated_rw(&members, opened);
    let store = attempt.map_err(|e| {
        if opened.opened.len() == recorded_before {
            SplitOpenError::Refused(format!("{op}: {e}"))
        } else {
            SplitOpenError::Io(e)
        }
    })?;
    Ok(store)
}

/// The monolithicFlat descriptor naming `extent_name`, for create and
/// convert. The builder reports the length it needs whatever the buffer, so
/// it is measured first and the buffer sized to fit.
pub(super) fn vmdk_flat_descriptor(capacity_sectors: u64, extent_name: &str) -> Vec<u8> {
    let needed = vmdk::build_flat_descriptor(&mut [], 0, capacity_sectors, extent_name.as_bytes());
    let mut text = vec![0u8; needed];
    let written =
        vmdk::build_flat_descriptor(&mut text, 0, capacity_sectors, extent_name.as_bytes());
    debug_assert_eq!(written, needed);
    text
}

/// The split descriptor naming the extents derived from `prefix` and
/// `postfix`, for create. As with the monolithicFlat descriptor, the
/// builder reports the length it needs whatever the buffer, so it is
/// measured first and the buffer sized to fit.
///
/// Both passes cost one iteration per extent, so the caller must have
/// bounded `layout.extent_count` before it measures.
fn vmdk_split_descriptor(layout: &vmdk::SplitLayout, prefix: &[u8], postfix: &[u8]) -> Vec<u8> {
    let needed = vmdk::build_split_descriptor(&mut [], 0, layout, prefix, postfix);
    let mut text = vec![0u8; needed];
    let written = vmdk::build_split_descriptor(&mut text, 0, layout, prefix, postfix);
    debug_assert_eq!(written, needed);
    text
}

/// The split descriptor for an output whose extents are finished: the
/// text to write once, and only once, every extent file is at its final
/// length and on disk.
///
/// The token is the point of this door. A descriptor is the only part of
/// a split image that says what the other parts are, so one that exists
/// must never name a set of extents that is not there -- and that
/// ordering is a compile-time matter here rather than a comment asking
/// for discipline, because a [`FinalisedExtents`] can only come from a
/// `finish_extents` that trimmed and synced every member of the output's
/// store. An output whose extent write or whose finalise failed yields
/// no token, so there is nothing to build a descriptor from, and what a
/// failure leaves on disk is a set of files rather than an image.
///
/// The token is also read rather than merely required: an output that
/// finished a different number of extents from the number this
/// descriptor would name is a mistake no later check would catch, since
/// both halves would be internally consistent.
///
/// The limit of the guarantee, stated once so it is not mistaken for
/// more: a private field makes the token unforgeable, but nothing can
/// make a function ask for one. `vmdk_split_descriptor` above is still
/// callable directly, as the host-only flat writer calls it, so a
/// descriptor written on this path without coming through here is
/// something review has to catch rather than the compiler.
pub(super) fn vmdk_split_descriptor_for_finished_extents(
    layout: &vmdk::SplitLayout,
    paths: &VmdkExtentPaths,
    finished: &crate::backing::FinalisedExtents,
    op: &str,
) -> Result<Vec<u8>, String> {
    if finished.extent_count() != paths.extents.len() {
        return Err(format!(
            "internal error: {op}: a descriptor naming {} extents for an output of {} \
             finished extents",
            paths.extents.len(),
            finished.extent_count()
        ));
    }
    Ok(vmdk_split_descriptor(layout, &paths.prefix, &paths.postfix))
}

/// Whether `args` (with `-o` applied) asks for a monolithicFlat VMDK.
pub(super) fn is_vmdk_flat_create(args: &CreateArgs) -> bool {
    args.target_format == "vmdk" && args.subformat == "monolithicFlat"
}

/// Whether `args` (with `-o` applied) asks for a twoGbMaxExtentFlat VMDK.
pub(super) fn is_vmdk_split_flat_create(args: &CreateArgs) -> bool {
    args.target_format == "vmdk" && args.subformat == "twoGbMaxExtentFlat"
}

/// Whether `args` (with `-o` applied) asks for a twoGbMaxExtentSparse
/// VMDK.
pub(super) fn is_vmdk_split_sparse_create(args: &CreateArgs) -> bool {
    args.target_format == "vmdk" && args.subformat == "twoGbMaxExtentSparse"
}

/// The options a twoGbMaxExtentSparse VMDK cannot take.
///
/// A backing file, because instar writes no differencing split image:
/// the descriptor this writer emits carries no parent fields, and an
/// extent of a split image has nowhere to record one either, so a
/// backing reference would be dropped in silence and a full image
/// delivered where a differencing one was asked for. The split flat
/// writer refuses one for its own reasons and the create operation
/// refuses one again on the guest side, which makes this the first of
/// three opinions rather than the only one.
///
/// Without a backing file the size has to be given, and saying so here
/// rather than leaving it to the generic check is what gets `-b` alone
/// the refusal about the backing file instead of one about the size.
///
/// Everything else this subformat takes, it takes as the other sparse
/// subformats do. `grain_size` is accepted: qemu-img exposes no grain
/// option for vmdk at any subformat, so there is no parity to break,
/// and instar's own monolithicSparse accepts one -- refusing it here
/// would make instar's subformats disagree with each other over an
/// option they all implement. `zeroed_grain` is accepted and ignored,
/// and `preallocation` is the no-op the common check already makes it
/// for every vmdk.
pub(super) fn validate_vmdk_split_sparse_create_args(
    args: &CreateArgs,
) -> Result<(), Box<dyn std::error::Error>> {
    if args.backing.is_some() {
        return Err("create: vmdk twoGbMaxExtentSparse cannot have a backing file".into());
    }
    if args.size.is_none() {
        return Err("create: vmdk twoGbMaxExtentSparse requires SIZE".into());
    }
    Ok(())
}

/// The options a flat VMDK, single extent or split, cannot take.
///
/// qemu refuses a backing file ("Flat image can't have backing file") and
/// `zeroed_grain=on` ("Flat image can't enable zeroed grain"), at
/// `block/vmdk.c:2428-2437` in qemu 7.0.0. A grain size means nothing for
/// a flat extent, so it is refused rather than ignored. Without a backing
/// file the size must be given. `preallocation=metadata` is refused by the
/// common preallocation check.
pub(super) fn validate_vmdk_flat_create_args(
    args: &CreateArgs,
) -> Result<(), Box<dyn std::error::Error>> {
    let name = args.subformat.as_str();
    if args.backing.is_some() {
        return Err(format!("create: vmdk {name} cannot have a backing file").into());
    }
    if args.size.is_none() {
        return Err(format!("create: vmdk {name} requires SIZE").into());
    }
    if args.zeroed_grain {
        return Err(format!("create: vmdk {name} cannot enable zeroed_grain").into());
    }
    if args.grain_size != 0 {
        return Err(format!(
            "create: vmdk {name} has no grains, so it takes no grain size (got {})",
            args.grain_size
        )
        .into());
    }
    Ok(())
}

/// Host-side monolithicFlat VMDK creation: a sparse raw extent and the
/// text descriptor that names it.
///
/// The extent is the requested size rounded up to a whole sector, as qemu
/// writes it (a 1000-byte request gives a 1024-byte extent and `RW 2
/// FLAT`). qemu only truncates the extent, under every preallocation mode,
/// so `falloc` and `full` allocate nothing here either; that is why
/// `create_raw_finalize` is not used. The extent is named by
/// `vmdk_flat_extent_path`, as convert names it, and the descriptor is the
/// one convert writes.
///
/// The arguments were validated before this runs, so nothing is opened
/// for a refused command. Once a file has been opened (and so
/// truncated), any failure removes the files this call created, and
/// leaves the ones that were already there -- see `CreatedOutputFiles`.
/// A symlink is followed when opened, and counts as the path being
/// taken, so the link stays and the file it points at is left
/// truncated.
pub(super) fn run_create_vmdk_flat(args: &CreateArgs) -> Result<(), Box<dyn std::error::Error>> {
    let size_str = args
        .size
        .as_ref()
        .ok_or("create: vmdk monolithicFlat requires SIZE")?;
    let virtual_size = parse_memory_size(size_str)?
        .checked_next_multiple_of(512)
        .ok_or("create: SIZE is too large")?;

    let descriptor_path = Path::new(&args.filename);
    let (extent_path, extent_name) = vmdk_flat_extent_path(descriptor_path, "create")?;
    let mut opened = CreatedOutputFiles::default();
    let result = write_vmdk_flat(
        descriptor_path,
        &extent_path,
        &extent_name,
        virtual_size,
        &mut opened,
    );
    let descriptor_len = match result {
        Ok(n) => n,
        Err(e) => {
            opened.remove_created();
            return Err(e);
        }
    };

    render_create_success(args, virtual_size, descriptor_len, descriptor_len, 0);
    Ok(())
}

/// Write a monolithicFlat VMDK for `run_create_vmdk_flat`, returning the
/// descriptor's length. Every file is opened through `opened`, which
/// records which of them this run created so the caller can remove
/// exactly those on failure.
fn write_vmdk_flat(
    descriptor_path: &Path,
    extent_path: &Path,
    extent_name: &str,
    virtual_size: u64,
    opened: &mut CreatedOutputFiles,
) -> Result<u64, Box<dyn std::error::Error>> {
    use std::io::Write;

    let render = |path: &Path| path.display().to_string();
    let mut descriptor = opened.open(descriptor_path, render)?;
    let extent = opened.open(extent_path, render)?;

    extent.set_len(virtual_size).map_err(|e| {
        format!(
            "create: ftruncate '{}' failed: {}",
            extent_path.display(),
            e
        )
    })?;

    let text = vmdk_flat_descriptor(virtual_size / 512, extent_name);
    descriptor.write_all(&text).map_err(|e| {
        format!(
            "create: write '{}' failed: {}",
            descriptor_path.display(),
            e
        )
    })?;

    extent
        .sync_all()
        .map_err(|e| format!("create: sync '{}' failed: {}", extent_path.display(), e))?;
    descriptor
        .sync_all()
        .map_err(|e| format!("create: sync '{}' failed: {}", descriptor_path.display(), e))?;
    Ok(text.len() as u64)
}

/// Host-side twoGbMaxExtentFlat VMDK creation: one sparse raw extent per
/// extent the layout calls for, and the text descriptor that names them
/// all.
///
/// Every extent is the length `SplitLayout` gives it -- a full 2 GiB for
/// all but the last -- and nothing is written into any of them, so the
/// image costs its descriptor and a set of holes, exactly as the
/// single-extent subformat does for its one extent. qemu only truncates
/// a flat extent under every preallocation mode, so `falloc` and `full`
/// allocate nothing here either.
///
/// `vmdk_split_create_plan` does all the refusing, before a file is
/// opened, so nothing is created for a command that will be refused.
/// Once a file has been opened (and so truncated), any failure removes
/// the files this call created, and leaves the ones that were already
/// there -- see `CreatedOutputFiles`. The plan has already refused a
/// pre-existing extent, so the descriptor is the only file a split
/// create can find in place.
pub(super) fn run_create_vmdk_split_flat(
    args: &CreateArgs,
) -> Result<(), Box<dyn std::error::Error>> {
    let size_str = args
        .size
        .as_ref()
        .ok_or("create: vmdk twoGbMaxExtentFlat requires SIZE")?;
    let requested = parse_memory_size(size_str)?;

    let descriptor_path = Path::new(&args.filename);
    let (layout, paths) =
        vmdk_split_create_plan(descriptor_path, requested, vmdk::SplitKind::Flat, "create")?;
    // The size the image describes, which is the request rounded up to a
    // whole sector as the single-extent path rounds it. The plan bounds
    // the extent count, so this is at most 128 GiB and cannot overflow.
    let virtual_size = layout.total_sectors * 512;

    let mut opened = CreatedOutputFiles::default();
    let result = write_vmdk_split_flat(descriptor_path, &layout, &paths, &mut opened);
    let descriptor_len = match result {
        Ok(n) => n,
        Err(e) => {
            opened.remove_created();
            return Err(e);
        }
    };

    render_create_success(args, virtual_size, descriptor_len, descriptor_len, 0);
    Ok(())
}

/// Write a twoGbMaxExtentFlat VMDK for `run_create_vmdk_split_flat`,
/// returning the descriptor's length. Every file is opened through
/// `opened`, which records which of them this run created so the caller
/// can remove exactly those on failure.
///
/// Every extent is written and `fsync`ed before the descriptor is
/// created, which is the reverse of the single-extent order and is
/// deliberate. The descriptor is the only part of a split image that
/// says what the other parts are, so one that exists should never name
/// a set of extents that is not on disk. Ordering it last leaves extent
/// files with no descriptor as the only half-state a failure can
/// produce, and nothing reads those.
///
/// That holds for a create that fails, which is what the ordering is
/// for. It does not extend to a host crash: the containing directory is
/// never `fsync`ed, so the descriptor's directory entry and the
/// extents' can reach stable storage in either order, and a power loss
/// can leave a descriptor naming extents whose names are not there yet.
/// The single-extent writer has the same gap, and qemu-img promises no
/// more.
fn write_vmdk_split_flat(
    descriptor_path: &Path,
    layout: &vmdk::SplitLayout,
    paths: &VmdkExtentPaths,
    opened: &mut CreatedOutputFiles,
) -> Result<u64, Box<dyn std::error::Error>> {
    use std::io::Write;

    for (index, (extent_path, _)) in paths.extents.iter().enumerate() {
        let extent = opened.open(extent_path, terminal_safe_path)?;
        // The extent is a hole of this length, not this many bytes
        // written. The plan bounds the count at 64 extents of 2 GiB, so
        // the multiplication cannot overflow.
        let length = layout.sectors_of_extent(index as u64) * 512;
        extent.set_len(length).map_err(|e| {
            format!(
                "create: ftruncate '{}' failed: {}",
                terminal_safe_path(extent_path),
                e
            )
        })?;
        extent.sync_all().map_err(|e| {
            format!(
                "create: sync '{}' failed: {}",
                terminal_safe_path(extent_path),
                e
            )
        })?;
    }

    let text = vmdk_split_descriptor(layout, &paths.prefix, &paths.postfix);
    let mut descriptor = opened.open(descriptor_path, terminal_safe_path)?;
    descriptor.write_all(&text).map_err(|e| {
        format!(
            "create: write '{}' failed: {}",
            terminal_safe_path(descriptor_path),
            e
        )
    })?;
    descriptor.sync_all().map_err(|e| {
        format!(
            "create: sync '{}' failed: {}",
            terminal_safe_path(descriptor_path),
            e
        )
    })?;
    Ok(text.len() as u64)
}

/// The `CreateConfig::vmdk_subformat` number for this subformat, as
/// the `-o subformat` and `--subformat` parsers assign it and the
/// create operation routes it. Named so that the one place the host
/// asks the guest for a split sparse image does not do it with a bare
/// `3`.
const SPLIT_SPARSE_SUBFORMAT: u8 = 3;

/// Host-side twoGbMaxExtentSparse VMDK creation: one sparse VMDK per
/// extent the layout calls for, written by the guest through a device
/// those files sit behind, and the text descriptor that names them.
///
/// This is the one create where the host and the guest each write part
/// of the same image. The host decides how the virtual disk is cut,
/// how much room each extent's file is given and where on the device it
/// starts; the guest writes each extent's header and its two grain
/// directories; and the host writes the descriptor afterwards. The
/// order is forced rather than chosen:
///
/// 1. Cut the image and derive the extent names, which is where the
///    extent-count ceiling, a zero size, a name no descriptor could
///    quote and a derived path that already exists are all refused --
///    before a file is opened.
/// 2. Ask for one extent per cut, each stating the room its metadata
///    needs, and lay them out. The layout is the only thing that says
///    where an extent's file begins on the device, and the table it
///    returns carries the device's capacity and sector size with it, so
///    the store, the page the guest reads and the device itself are
///    three readings of one value.
/// 3. Open the extent files as that one device.
/// 4. Run the guest, which is given the table and nothing else to find
///    the extents by.
/// 5. Trim every extent to the length its own metadata ends at and sync
///    it. A fresh extent of this subformat *is* its metadata -- no grain
///    is allocated -- so that length is known before the guest runs and
///    is not measured afterwards. Left at the run it was opened with,
///    each extent would claim about 2.15 GB where qemu's claims a few
///    hundred kilobytes, and the descriptor would name extents a
///    thousand times longer than qemu's.
/// 6. Write the descriptor, which is the only part of the image that
///    says what the other parts are and so is written last, through a
///    door that cannot be opened without the proof that step 5
///    happened.
///
/// Any failure removes what this run created and keeps what it found,
/// which is create's rule throughout and the opposite of convert's
/// deliberate parity with qemu-img's partial output.
pub(super) fn run_create_vmdk_split_sparse(
    args: &CreateArgs,
    verbose: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    use std::io::Write;

    let size_str = args
        .size
        .as_ref()
        .ok_or("create: vmdk twoGbMaxExtentSparse requires SIZE")?;
    let requested = parse_memory_size(size_str)?;
    let descriptor_path = Path::new(&args.filename);

    // How the image is cut and what its extents are called, with every
    // refusal create makes -- the extent ceiling, a zero size, a name no
    // descriptor could quote and a derived path that already exists --
    // made here, before a file is opened. This is the one cut: the
    // extents are asked for from it, the opener checks the table against
    // it, and the descriptor states it.
    let (cut, paths) = vmdk_split_create_plan(
        descriptor_path,
        requested,
        vmdk::SplitKind::Sparse,
        "create",
    )?;

    // The grain every extent is written with, resolved from the shared
    // default so that the room reserved here is the room the guest's
    // own geometry asks for. The arguments were validated first, so the
    // grain is a power of two in 4 KiB..=64 KiB and the division into
    // sectors is exact.
    let grain_size = if args.grain_size == 0 {
        vmdk::DEFAULT_GRAIN_SIZE
    } else {
        u64::from(args.grain_size)
    };
    let grain_size_sectors = grain_size / shared::VMDK_SECTOR_SIZE;

    // One geometry per extent, which answers two questions with one
    // computation: how much room beyond its span the extent's file
    // needs, and what length that file ends at. The guest computes the
    // same geometry from the same three inputs and checks the run it
    // was given against it, so a host that reserved for some other
    // geometry is refused rather than written into.
    let mut geometries = Vec::with_capacity(cut.extent_count as usize);
    let mut requests = Vec::with_capacity(cut.extent_count as usize);
    for index in 0..cut.extent_count {
        let span_sectors = cut.sectors_of_extent(index);
        let geometry = vmdk::sparse_geometry(
            span_sectors,
            grain_size_sectors,
            vmdk::DEFAULT_NUM_GTES_PER_GT,
        )
        .map_err(|e| {
            format!(
                "internal error: create: vmdk twoGbMaxExtentSparse extent {index} of \
                 {span_sectors} sectors has no sparse geometry at a grain of \
                 {grain_size} bytes: {e:?}"
            )
        })?;
        requests.push(OutputExtentRequest {
            virtual_span: span_sectors * shared::VMDK_SECTOR_SIZE,
            kind: crate::chain::VmdkExtentKind::Sparse,
            metadata_length: geometry.metadata_len_bytes,
        });
        geometries.push(geometry);
    }

    // The sector size is the output device's, which create forces to
    // 512 and the table then rounds every run up to.
    let table = layout_output_extents(&requests, u64::from(args.sector_size))?;

    // Armed before the first file is opened, so every return below
    // removes what this run created.
    let mut cleanup = CreatedOutputCleanup::new();
    let opened = open_vmdk_split_extents(&cut, &paths, &table, "create", cleanup.files());
    let store = match opened {
        Ok(store) => store,
        Err(SplitOpenError::Refused(message)) => return Err(message.into()),
        Err(SplitOpenError::Io(e)) => {
            return Err(crate::image_lock::open_failure(
                || {
                    format!(
                        "create: opening the vmdk twoGbMaxExtentSparse extents of '{}' failed",
                        terminal_safe_path(descriptor_path)
                    )
                },
                &e,
            )
            .into())
        }
    };
    // The size the image describes: the request rounded up to a whole
    // sector, as every other create rounds it. The plan bounds the
    // extent count, so this is at most 128 GiB.
    let virtual_size = cut.total_sectors * shared::VMDK_SECTOR_SIZE;

    let (core_code, operation_code) = crate::load_create_guest_code()?;
    let (_stub_input, stub_backing) = crate::open_create_stub_input(args.sector_size)?;
    let (result, output_device) = crate::run_create_guest(
        &core_code,
        &operation_code,
        args,
        IMAGE_FORMAT_VMDK4,
        crate::create_config_flags(args),
        virtual_size,
        args.cluster_size,
        args.refcount_bits,
        SPLIT_SPARSE_SUBFORMAT,
        0, // no vhd subformat travels with a vmdk target
        args.grain_size,
        args.block_size,
        stub_backing,
        u64::from(args.sector_size),
        &[], // a backing file is refused for this subformat
        IMAGE_FORMAT_UNKNOWN,
        store,
        crate::CreateOutputDevice::Extents(&table),
        verbose,
    )?;
    if result.error != crate::CREATE_RESULT_ERROR_OK {
        return Err(format!(
            "create failed: {}",
            crate::create_error_message(result.error, IMAGE_FORMAT_VMDK4)
        )
        .into());
    }

    // A fresh extent's file ends where its metadata does, at every size
    // and every grain, because nothing in an empty image allocates a
    // grain. `metadata_len_bytes` is the header's own `overhead` in
    // bytes, which is what qemu-img leaves each extent at.
    let true_lengths: Vec<Option<u64>> = geometries
        .iter()
        .map(|geometry| Some(geometry.metadata_len_bytes))
        .collect();
    let finished = {
        // The guest has stopped: the I/O thread is joined and the vCPU
        // loop is over before the device comes back, so this is the only
        // hand on the store the extents were written through -- which is
        // the store that knows whether any of those writes failed.
        let mut device = output_device.lock().expect("lock poisoned");
        device.backing_mut().finish_extents(&true_lengths)
    }
    .map_err(|e| {
        format!(
            "create: finishing the vmdk twoGbMaxExtentSparse extents of '{}' failed: {}",
            terminal_safe_path(descriptor_path),
            e
        )
    })?;

    let text = vmdk_split_descriptor_for_finished_extents(&cut, &paths, &finished, "create")?;
    let mut descriptor = cleanup.files().open(descriptor_path, terminal_safe_path)?;
    descriptor.write_all(&text).map_err(|e| {
        format!(
            "create: write '{}' failed: {}",
            terminal_safe_path(descriptor_path),
            e
        )
    })?;
    descriptor.sync_all().map_err(|e| {
        format!(
            "create: sync '{}' failed: {}",
            terminal_safe_path(descriptor_path),
            e
        )
    })?;

    // The bytes written are the guest's extent metadata and the
    // descriptor together, since both are this image's metadata. The
    // file size is the descriptor's, which is the file the user named;
    // a split image has no single file to report a length for, and the
    // flat subformat reports its descriptor's for the same reason.
    render_create_success(
        args,
        virtual_size,
        result
            .metadata_bytes_written
            .saturating_add(text.len() as u64),
        text.len() as u64,
        result.resolved_unit_size,
    );
    cleanup.succeeded();
    Ok(())
}

#[cfg(test)]
mod vmdk_flat_extent_path_tests {
    //! Unit tests for `vmdk_flat_extent_path`. Integration coverage against
    //! the host qemu-img lives in `tests/test_convert.py`.
    use super::*;
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;
    use std::path::PathBuf;

    /// Assert `output` gives the extent path `extent`, and that the descriptor
    /// records the final component of `extent`.
    fn check(output: &str, extent: &str) {
        let (path, name) = vmdk_flat_extent_path(Path::new(output), "test").unwrap();
        assert_eq!(path, PathBuf::from(extent));
        assert_eq!(name, extent.rsplit('/').next().unwrap());
    }

    #[test]
    fn vmdk_extension_is_kept() {
        check("out.vmdk", "out-flat.vmdk");
    }

    #[test]
    fn other_extension_is_kept() {
        check("out.img", "out-flat.img");
    }

    #[test]
    fn no_extension_gets_a_bare_suffix() {
        check("out", "out-flat");
    }

    #[test]
    fn leading_dot_is_the_split_point() {
        check(".hid", "-flat.hid");
    }

    #[test]
    fn split_is_at_the_last_dot() {
        check("a.b.c", "a.b-flat.c");
    }

    #[test]
    fn trailing_dot_is_kept() {
        check("x.", "x-flat.");
    }

    #[test]
    fn extent_stays_in_the_outputs_directory() {
        check("dir/sub/x.y", "dir/sub/x-flat.y");
        check("/abs/noext", "/abs/noext-flat");
    }

    #[test]
    fn dots_in_directories_are_ignored() {
        check("d.ir/out", "d.ir/out-flat");
    }

    #[test]
    fn backslash_and_colon_are_not_separators() {
        check("a\\b.vmdk", "a\\b-flat.vmdk");
        check("a:b.vmdk", "a:b-flat.vmdk");
    }

    /// Assert `output` is refused, naming `op` and the offending name.
    fn refused(output: &[u8], shown: &str) {
        let err = vmdk_flat_extent_path(Path::new(OsStr::from_bytes(output)), "op").unwrap_err();
        assert!(err.starts_with("op: "), "{err}");
        assert!(err.contains(shown), "{err} should show {shown}");
    }

    #[test]
    fn non_utf8_basename_is_refused() {
        refused(b"d/\xff\xfe.img", "\"\u{fffd}\u{fffd}-flat.img\"");
    }

    #[test]
    fn descriptor_breaking_characters_are_refused() {
        refused(b"a\"b.vmdk", r#""a\"b-flat.vmdk""#);
        refused(b"a\nb.vmdk", r#""a\nb-flat.vmdk""#);
        refused(b"a\rb.vmdk", r#""a\rb-flat.vmdk""#);
    }

    #[test]
    fn non_utf8_and_quotes_in_directories_are_allowed() {
        // Only the basename is recorded; the directory never reaches the
        // descriptor.
        let out = Path::new(OsStr::from_bytes(b"\xff\"/out.vmdk"));
        let (path, name) = vmdk_flat_extent_path(out, "op").unwrap();
        assert_eq!(path.as_os_str().as_bytes(), b"\xff\"/out-flat.vmdk");
        assert_eq!(name, "out-flat.vmdk");
    }
}

#[cfg(test)]
mod vmdk_split_extent_paths_tests {
    //! Unit tests for the split half of `vmdk_extent_paths`, and for the
    //! three things `vmdk_split_create_plan` refuses before a file can be
    //! opened. End-to-end coverage against qemu's pinned descriptors
    //! lives in the Python suite.
    use super::*;
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;
    use std::path::PathBuf;
    use tempfile::TempDir;

    /// Bytes in every extent but the last.
    const EXTENT_BYTES: u64 = vmdk::SPLIT_EXTENT_SECTORS * 512;
    /// The largest image the guest's extent table can describe: 128 GiB.
    const MAX_BYTES: u64 = vmdk::MAX_EXTENTS as u64 * EXTENT_BYTES;

    /// Derive the flat split names for `output` at `bytes`. No bound is
    /// applied: the deriver has none, which is why the plan has them.
    fn derived(output: &str, bytes: u64) -> VmdkExtentPaths {
        let layout = vmdk::split_layout(bytes, vmdk::SplitKind::Flat);
        vmdk_extent_paths(Path::new(output), VmdkExtentNaming::Split(layout), "test").unwrap()
    }

    /// The names the descriptor would record, in extent order.
    fn names(paths: &VmdkExtentPaths) -> Vec<&str> {
        paths.extents.iter().map(|(_, n)| n.as_str()).collect()
    }

    #[test]
    fn the_stem_is_the_decomposition_the_emitter_takes() {
        let paths = derived("dir/out.vmdk", EXTENT_BYTES);
        assert_eq!(paths.prefix, b"out");
        assert_eq!(paths.postfix, b".vmdk");

        let bare = derived("dir/out", EXTENT_BYTES);
        assert_eq!(bare.prefix, b"out");
        assert_eq!(bare.postfix, b"");
    }

    #[test]
    fn one_extent_is_numbered_from_one() {
        let paths = derived("dir/out.vmdk", EXTENT_BYTES);
        assert_eq!(names(&paths), ["out-f001.vmdk"]);
        assert_eq!(paths.extents[0].0, PathBuf::from("dir/out-f001.vmdk"));
    }

    #[test]
    fn two_extents_are_numbered_in_order() {
        let paths = derived("out.vmdk", EXTENT_BYTES + 1);
        assert_eq!(names(&paths), ["out-f001.vmdk", "out-f002.vmdk"]);
    }

    #[test]
    fn the_tables_worth_of_extents_derives_every_name() {
        let paths = derived("out.vmdk", MAX_BYTES);
        assert_eq!(paths.extents.len(), 64);
        assert_eq!(names(&paths)[0], "out-f001.vmdk");
        assert_eq!(names(&paths)[63], "out-f064.vmdk");
    }

    /// The deriver does not enforce the extent ceiling, so that there is
    /// one place that does and one message to read.
    #[test]
    fn one_extent_past_the_table_still_derives() {
        let paths = derived("out.vmdk", MAX_BYTES + 1);
        assert_eq!(paths.extents.len(), 65);
        assert_eq!(names(&paths)[64], "out-f065.vmdk");
    }

    #[test]
    fn a_sparse_layout_is_tagged_s() {
        let layout = vmdk::split_layout(EXTENT_BYTES, vmdk::SplitKind::Sparse);
        let paths = vmdk_extent_paths(
            Path::new("out.vmdk"),
            VmdkExtentNaming::Split(layout),
            "test",
        )
        .unwrap();
        assert_eq!(names(&paths), ["out-s001.vmdk"]);
    }

    #[test]
    fn extents_stay_in_the_outputs_directory() {
        let paths = derived("/abs/d.ir/out", EXTENT_BYTES + 1);
        assert_eq!(paths.extents[0].0, PathBuf::from("/abs/d.ir/out-f001"));
        assert_eq!(paths.extents[1].0, PathBuf::from("/abs/d.ir/out-f002"));
        assert_eq!(names(&paths), ["out-f001", "out-f002"]);
    }

    /// The same predicate monolithicFlat uses, naming the subformat that
    /// refused rather than monolithicFlat's name.
    #[test]
    fn a_name_the_descriptor_cannot_quote_is_refused() {
        let layout = vmdk::split_layout(EXTENT_BYTES, vmdk::SplitKind::Flat);
        let outputs: [&[u8]; 4] = [b"a\"b.vmdk", b"a\nb.vmdk", b"a\rb.vmdk", b"\xff\xfe.img"];
        for output in outputs {
            let err = vmdk_extent_paths(
                Path::new(OsStr::from_bytes(output)),
                VmdkExtentNaming::Split(layout),
                "op",
            )
            .unwrap_err();
            assert!(err.starts_with("op: vmdk twoGbMaxExtentFlat "), "{err}");
            assert!(err.contains("UTF-8 without"), "{err}");
        }
    }

    /// Plan a flat split create of `bytes` into `dir`.
    fn plan(dir: &Path, bytes: u64) -> Result<(vmdk::SplitLayout, VmdkExtentPaths), String> {
        vmdk_split_create_plan(
            &dir.join("out.vmdk"),
            bytes,
            vmdk::SplitKind::Flat,
            "create",
        )
    }

    /// The three readings of a flat split output the opener takes: the
    /// cut, the names derived from it, and the laid-out extent table.
    ///
    /// Derived the way a writer whose contract is to truncate its output
    /// derives them -- through the shared function, without create's
    /// pre-existing-path refusal -- so a test can hand the opener an
    /// output whose extents are already on disk and see what the opener
    /// itself does with them.
    fn output(dir: &Path, bytes: u64) -> (vmdk::SplitLayout, VmdkExtentPaths, OutputExtentTable) {
        let (layout, paths) = vmdk_split_layout_and_paths(
            &dir.join("out.vmdk"),
            bytes,
            vmdk::SplitKind::Flat,
            "test",
        )
        .expect("the size lays out");
        (layout, paths, table(bytes))
    }

    /// The laid-out output extent table for a flat split image of
    /// `bytes`: one request per extent of the layout, each covering the
    /// span that extent covers.
    ///
    /// The opener takes nothing else, so this is where every figure the
    /// store and the descriptor are built from comes from. The device
    /// sector is 512 here, which is the one create uses, so each run is
    /// its extent's span exactly.
    fn table(bytes: u64) -> OutputExtentTable {
        let layout = vmdk::split_layout(bytes, vmdk::SplitKind::Flat);
        let requests: Vec<OutputExtentRequest> = (0..layout.extent_count)
            .map(|index| OutputExtentRequest {
                virtual_span: layout.sectors_of_extent(index) * 512,
                kind: crate::chain::VmdkExtentKind::Flat,
                metadata_length: 0,
            })
            .collect();
        layout_output_extents(&requests, 512).expect("the layout's own extents lay out")
    }

    /// One flat output extent, for a table a test assembles from parts
    /// rather than laying out.
    ///
    /// Only the refusals that a laid-out table cannot reach need one of
    /// these, and each says in its own comment why it builds the table
    /// by hand.
    fn hand_built(
        device_offset: u64,
        reserved_length: u64,
        virtual_span: u64,
    ) -> shared::OutputExtent {
        shared::OutputExtent {
            device_offset,
            reserved_length,
            virtual_span,
            kind: shared::OutputExtent::KIND_FLAT,
            _reserved: 0,
        }
    }

    /// The opener itself refuses no pre-existing extent, so a writer
    /// whose contract is to truncate the output it was given gets a
    /// store over the file that was there -- the same answer qemu-img's
    /// convert gives, measured. A second link kept to the extent is what
    /// shows the file was truncated in place rather than replaced, and
    /// reading the run back is what shows it was *emptied*: a member
    /// merely extended would leave the old bytes showing through every
    /// part of the run the writer skips, which for a sparse source is
    /// most of the image.
    ///
    /// Create's refusal of the same case has not gone anywhere: the two
    /// tests of it now run the create driver, where that contract lives
    /// (`a_pre_existing_third_extent_refuses_before_the_first_is_opened`
    /// and `a_dangling_symlink_extent_refuses_before_any_member_is_opened`).
    #[test]
    fn the_opener_empties_a_pre_existing_extent_in_place() {
        let dir = TempDir::new().unwrap();
        let second = dir.path().join("out-f002.vmdk");
        std::fs::write(&second, b"somebody else's data").unwrap();
        let kept = dir.path().join("kept");
        std::fs::hard_link(&second, &kept).unwrap();
        let mut opened = CreatedOutputFiles::default();

        let (layout, paths, table) = output(dir.path(), EXTENT_BYTES + 1);
        open_vmdk_split_extents(&layout, &paths, &table, "convert", &mut opened)
            .expect("an extent that is already there is the caller's business, not the opener's");

        assert_eq!(
            std::fs::metadata(&kept).unwrap().len(),
            table.extents()[1].reserved_length,
            "the extent was replaced rather than truncated in place"
        );
        // Read bounded rather than whole: the run is two gigabytes.
        let mut head = [0xffu8; 20];
        std::io::Read::read_exact(&mut std::fs::File::open(&kept).unwrap(), &mut head).unwrap();
        assert_eq!(
            head, [0u8; 20],
            "the extent kept what it held, so a hole in the image would read it back"
        );
        assert_eq!(
            opened.opened.iter().map(|(_, c)| *c).collect::<Vec<_>>(),
            [true, false],
            "the record says which extents this call made, which is what a caller \
             cleaning up reads"
        );
    }

    /// A count past the guest's extent table is refused before a table
    /// for it can exist, so the opener's own ceiling is unreachable
    /// rather than untested: the two limits are the same number, and
    /// the layout is the first of them to be reached.
    #[test]
    fn a_count_the_table_cannot_hold_is_refused_with_nothing_opened() {
        let dir = TempDir::new().unwrap();
        let too_many: Vec<OutputExtentRequest> = (0..shared::MAX_OUTPUT_EXTENTS + 1)
            .map(|_| OutputExtentRequest {
                virtual_span: EXTENT_BYTES,
                kind: crate::chain::VmdkExtentKind::Flat,
                metadata_length: 0,
            })
            .collect();
        assert!(
            layout_output_extents(&too_many, 512).is_err(),
            "an extent past the guest's table must be refused before an opener could be \
             handed one"
        );

        // And the plan the opener runs refuses the same size on its own
        // account, with the message that names instar's limit.
        let err = plan(dir.path(), MAX_BYTES + 1).unwrap_err();
        assert!(err.contains("extent table holds"), "{err}");
        assert!(!dir.path().join("out-f001.vmdk").exists());
    }

    /// A table that cuts the image some other way than `SplitLayout`
    /// does is a caller bug, not an image to write: the descriptor
    /// states the layout's spans and the store is opened from the
    /// table's runs, so the two cuttings must be one cutting.
    #[test]
    fn a_table_that_disagrees_with_the_layout_is_refused_with_nothing_opened() {
        let dir = TempDir::new().unwrap();

        // Two extents whose spans sum to less than one, so the layout
        // cuts the image into one extent and the table names two.
        let count = OutputExtentTable::from_parts(
            vec![hand_built(0, 1024, 1024), hand_built(1024, 512, 512)],
            1536,
            512,
        );
        let mut opened = CreatedOutputFiles::default();
        let (layout, paths, _) = output(dir.path(), 1536);
        let err = open_vmdk_split_extents(&layout, &paths, &count, "create", &mut opened)
            .err()
            .expect("a table of the wrong extent count must be refused");
        let SplitOpenError::Refused(message) = err else {
            panic!("expected a refusal, got {err:?}");
        };
        assert!(message.contains("which is cut into 1"), "{message}");
        assert!(opened.opened.is_empty(), "nothing was opened");

        // The same total cut differently: two extents of the right
        // count whose boundary is not where the layout puts it.
        let spans = OutputExtentTable::from_parts(
            vec![
                hand_built(0, EXTENT_BYTES - 512, EXTENT_BYTES - 512),
                hand_built(EXTENT_BYTES - 512, EXTENT_BYTES + 512, EXTENT_BYTES + 512),
            ],
            2 * EXTENT_BYTES,
            512,
        );
        let (layout, paths, _) = output(dir.path(), 2 * EXTENT_BYTES);
        let err = open_vmdk_split_extents(&layout, &paths, &spans, "create", &mut opened)
            .err()
            .expect("a table whose boundary is elsewhere must be refused");
        let SplitOpenError::Refused(message) = err else {
            panic!("expected a refusal, got {err:?}");
        };
        assert!(message.contains("output extent 0"), "{message}");
        assert!(message.contains(&EXTENT_BYTES.to_string()), "{message}");
        assert!(opened.opened.is_empty(), "nothing was opened");
        assert!(!dir.path().join("out-f001.vmdk").exists());
    }

    /// A refusal the store constructor makes is a `Refused`, with the
    /// operation's name on it, because nothing was opened for it. The
    /// enum's two arms say "nothing was made" and "a member's open or
    /// extension failed", and a caller rendering the second shows a raw
    /// errno, so a pre-open refusal arriving as `Io` would be the enum
    /// contradicting its own documentation.
    ///
    /// The table is assembled from parts because every refusal the
    /// store constructor makes before it opens a file -- an empty list,
    /// a count past the guest's table, a run of no bytes, a run that is
    /// not whole sectors -- is now something a laid-out table cannot
    /// carry. The arm still has to mean what it says, so the test
    /// reaches it the only way left.
    #[test]
    fn a_reserved_length_no_extent_table_could_describe_is_refused() {
        let dir = TempDir::new().unwrap();
        let mut opened = CreatedOutputFiles::default();

        // The spans the layout cuts EXTENT_BYTES + 1 into, so the
        // opener's own agreement check passes and the store constructor
        // is what refuses the second extent's empty run.
        let unsound = OutputExtentTable::from_parts(
            vec![
                hand_built(0, EXTENT_BYTES, EXTENT_BYTES),
                hand_built(EXTENT_BYTES, 0, 512),
            ],
            EXTENT_BYTES,
            512,
        );

        let (layout, paths, _) = output(dir.path(), EXTENT_BYTES + 1);
        let err = open_vmdk_split_extents(&layout, &paths, &unsound, "create", &mut opened)
            .err()
            .expect("a run of no bytes must be refused");

        let SplitOpenError::Refused(message) = err else {
            panic!("expected a refusal, got {err:?}");
        };
        assert!(message.starts_with("create: "), "{message}");
        assert!(message.contains("reserves no bytes"), "{message}");
        assert!(opened.opened.is_empty(), "nothing was recorded as opened");
        assert!(!dir.path().join("out-f001.vmdk").exists());
    }

    /// The other side of the same decision: a failure once a member has
    /// been reached is an `Io`, errno intact, and the record names the
    /// member so the caller can clean up. Deciding the arm by the
    /// record is what tells this apart from the refusal above, and the
    /// error kind could not, because both are `InvalidInput` on some
    /// path.
    #[test]
    fn a_member_that_cannot_be_opened_is_an_io_failure() {
        let dir = TempDir::new().unwrap();
        // A directory that does not exist, so no derived path is
        // present to be refused and the failure happens at the open.
        let missing = dir.path().join("no-such-directory").join("out.vmdk");
        let mut opened = CreatedOutputFiles::default();

        let (layout, paths) =
            vmdk_split_layout_and_paths(&missing, EXTENT_BYTES + 1, vmdk::SplitKind::Flat, "test")
                .expect("the size lays out");
        let err = open_vmdk_split_extents(
            &layout,
            &paths,
            &table(EXTENT_BYTES + 1),
            "create",
            &mut opened,
        )
        .err()
        .expect("a member in a missing directory cannot be opened");

        let SplitOpenError::Io(e) = err else {
            panic!("expected an I/O failure, got {err:?}");
        };
        assert_eq!(e.kind(), std::io::ErrorKind::NotFound);
        assert_eq!(
            opened.opened.len(),
            1,
            "the member reached is recorded, which is how the arm was chosen"
        );
    }

    #[test]
    fn a_clear_directory_opens_every_derived_extent_and_records_them() {
        let dir = TempDir::new().unwrap();
        let mut opened = CreatedOutputFiles::default();
        let (layout, paths, table) = output(dir.path(), EXTENT_BYTES + 1);

        let store = open_vmdk_split_extents(&layout, &paths, &table, "create", &mut opened)
            .expect("nothing is in the way");

        assert_eq!(layout.extent_count, 2);
        // The store is the device the table was laid out in, which is
        // the only way a write the host routes lands where the guest
        // resolved it. Asserted against the table rather than a literal,
        // because a literal is a third place the figure is written down.
        assert_eq!(store.size(), table.device_capacity());
        let recorded: Vec<_> = opened.opened.iter().map(|(p, c)| (p.clone(), *c)).collect();
        let expected: Vec<_> = paths
            .extents
            .iter()
            .map(|(p, _)| (p.clone(), true))
            .collect();
        assert_eq!(recorded, expected);
        for (index, (path, _)) in paths.extents.iter().enumerate() {
            assert_eq!(
                std::fs::metadata(path).unwrap().len(),
                table.extents()[index].reserved_length,
                "extent {index} was not extended to the run the table gives it"
            );
        }
    }

    /// The descriptor comes out of a finished output, and names the
    /// extents that were finished. The ordering the token enforces is
    /// what the test spells: there is no way to reach the text without
    /// first having finalised the store.
    #[test]
    fn a_descriptor_for_finished_extents_names_them() {
        let dir = TempDir::new().unwrap();
        let mut opened = CreatedOutputFiles::default();

        let (layout, paths, table) = output(dir.path(), EXTENT_BYTES + 1);
        let mut store = open_vmdk_split_extents(&layout, &paths, &table, "create", &mut opened)
            .expect("nothing is in the way");

        let finished = store
            .finish_extents(&[None, None])
            .expect("two members finalise");
        let text = vmdk_split_descriptor_for_finished_extents(&layout, &paths, &finished, "create")
            .expect("the token counts the extents the descriptor names");

        let text = String::from_utf8(text).expect("a descriptor is text");
        assert!(text.contains("out-f001.vmdk"), "{text}");
        assert!(text.contains("out-f002.vmdk"), "{text}");
    }

    /// A token from an output of a different size cannot be used to
    /// vouch for this descriptor, so the one thing the token carries is
    /// read rather than merely demanded.
    #[test]
    fn a_descriptor_naming_more_extents_than_were_finished_is_refused() {
        let dir = TempDir::new().unwrap();
        let (layout, paths) = plan(dir.path(), EXTENT_BYTES + 1).expect("two extents");

        let mut elsewhere = crate::backing::BackingStore::open_concatenated_rw(
            &[(dir.path().join("elsewhere"), 512)],
            &mut CreatedOutputFiles::default(),
        )
        .expect("one member opens");
        let finished = elsewhere
            .finish_extents(&[None])
            .expect("one member finalises");

        let err = vmdk_split_descriptor_for_finished_extents(&layout, &paths, &finished, "create")
            .unwrap_err();
        assert!(err.starts_with("internal error: create: "), "{err}");
        assert!(err.contains('1') && err.contains('2'), "{err}");
    }

    #[test]
    fn exactly_the_table_s_worth_is_accepted() {
        let dir = TempDir::new().unwrap();
        let (layout, paths) = plan(dir.path(), MAX_BYTES).expect("128 GiB is 64 extents");
        assert_eq!(layout.extent_count, 64);
        assert_eq!(paths.extents.len(), 64);
    }

    #[test]
    fn one_byte_past_the_table_is_refused() {
        let dir = TempDir::new().unwrap();
        let err = plan(dir.path(), MAX_BYTES + 1).unwrap_err();
        assert!(err.starts_with("create: "), "{err}");
        assert!(err.contains("needs 65 extents"), "{err}");
        assert!(
            err.contains("the 64 the guest's extent table holds"),
            "{err}"
        );
        assert!(err.contains(&format!("{} bytes", MAX_BYTES + 1)), "{err}");
        assert!(err.contains("fixed array"), "{err}");
        assert!(err.contains("not qemu's"), "{err}");
        assert!(
            !dir.path().join("out.vmdk").exists(),
            "the refusal opened the descriptor"
        );
        assert!(
            !dir.path().join("out-f001.vmdk").exists(),
            "the refusal opened an extent"
        );
    }

    #[test]
    fn a_zero_size_is_refused_with_its_own_message() {
        let dir = TempDir::new().unwrap();
        let err = plan(dir.path(), 0).unwrap_err();
        assert!(err.starts_with("create: "), "{err}");
        assert!(err.contains("has no extents"), "{err}");
        assert!(err.contains("no extent lines"), "{err}");
        assert!(!err.contains("extent table holds"), "{err}");
        assert!(
            !dir.path().join("out.vmdk").exists(),
            "the refusal created the descriptor"
        );
    }

    #[test]
    fn a_derived_extent_that_exists_is_refused_by_name() {
        let dir = TempDir::new().unwrap();
        let clash = dir.path().join("out-f002.vmdk");
        std::fs::write(&clash, b"mine").unwrap();
        let later = dir.path().join("out-f003.vmdk");
        std::fs::write(&later, b"also mine").unwrap();

        let err = plan(dir.path(), 5 * EXTENT_BYTES).unwrap_err();
        assert!(err.starts_with("create: "), "{err}");
        assert!(err.contains("out-f002.vmdk"), "{err}");
        assert!(
            !err.contains("out-f003.vmdk"),
            "only the first is named: {err}"
        );
        assert!(err.contains("already exists"), "{err}");
        assert!(err.contains("nothing has been written"), "{err}");

        assert_eq!(std::fs::read(&clash).unwrap(), b"mine");
        assert!(
            !dir.path().join("out.vmdk").exists(),
            "the refusal created the descriptor"
        );
        assert!(
            !dir.path().join("out-f001.vmdk").exists(),
            "the refusal created an extent"
        );
    }

    /// Creating through a dangling symlink would write a file the user
    /// never named, so a link counts as the path being taken.
    #[test]
    fn a_dangling_symlink_at_a_derived_path_is_refused() {
        let dir = TempDir::new().unwrap();
        let link = dir.path().join("out-f001.vmdk");
        std::os::unix::fs::symlink(dir.path().join("gone"), &link).unwrap();
        let err = plan(dir.path(), EXTENT_BYTES).unwrap_err();
        assert!(err.contains("out-f001.vmdk"), "{err}");
        assert!(err.contains("already exists"), "{err}");
    }

    /// The asymmetry is deliberate: the descriptor is the path the user
    /// typed, and create's help text has always promised to overwrite it.
    #[test]
    fn a_pre_existing_descriptor_is_not_refused() {
        let dir = TempDir::new().unwrap();
        std::fs::write(dir.path().join("out.vmdk"), b"old").unwrap();
        plan(dir.path(), EXTENT_BYTES).expect("the named descriptor is the user's to lose");
    }
}

#[cfg(test)]
mod vmdk_split_flat_writer_tests {
    //! Unit tests for the host-side twoGbMaxExtentFlat writer: the length
    //! it gives each extent, the descriptor bytes it writes, and that no
    //! descriptor exists until every extent does.
    //!
    //! And for the create driver above it, which is where create's refusal
    //! of a derived extent that is already on disk now has to be proved:
    //! the refusal is the create *contract*, not a property of opening a
    //! split store, so the tests of it run the driver end to end rather
    //! than the opener the two subformats share with convert.
    //!
    //! The extents are holes, so every length here is an apparent length.
    //! An allocated length or a disk-usage figure would be a property of
    //! the filesystem the test happens to run on, not of the writer.
    //! Comparison against qemu's own descriptors lives in the Python
    //! suite, which has the pinned cases.
    use super::*;
    use crate::cli::{Cli, Commands};
    use std::path::PathBuf;
    use tempfile::TempDir;

    /// Bytes in every extent but the last.
    const EXTENT_BYTES: u64 = vmdk::SPLIT_EXTENT_SECTORS * 512;
    /// The largest image the guest's extent table can describe: 128 GiB.
    const MAX_BYTES: u64 = vmdk::MAX_EXTENTS as u64 * EXTENT_BYTES;
    const GIB: u64 = 1024 * 1024 * 1024;

    /// Plan a flat split create of `bytes` into `dir`, for a writer test
    /// that is not about the refusals.
    fn plan(dir: &Path, bytes: u64) -> (vmdk::SplitLayout, VmdkExtentPaths) {
        vmdk_split_create_plan(
            &dir.join("out.vmdk"),
            bytes,
            vmdk::SplitKind::Flat,
            "create",
        )
        .expect("the plan accepts this size")
    }

    /// The length the file claims, which for a hole-bearing extent is
    /// the only length that is the writer's business.
    fn apparent_len(path: &Path) -> u64 {
        std::fs::metadata(path)
            .unwrap_or_else(|e| panic!("{}: {e}", path.display()))
            .len()
    }

    /// `instar create -f vmdk --subformat twoGbMaxExtentFlat OUTPUT SIZE`
    /// as clap parses it, which is what the driver is handed.
    fn create_args(output: &Path, size: &str) -> CreateArgs {
        use clap::Parser;
        let cli = Cli::try_parse_from([
            "instar".as_ref(),
            "create".as_ref(),
            "-f".as_ref(),
            "vmdk".as_ref(),
            "--subformat".as_ref(),
            "twoGbMaxExtentFlat".as_ref(),
            output.as_os_str(),
            size.as_ref(),
        ])
        .expect("clap parse");
        match cli.command {
            Commands::Create(args) => args,
            other => panic!("expected Create, got {other:?}"),
        }
    }

    /// The refusal that matters most, through the driver that owns it: a
    /// derived extent that already exists is refused, is left byte for
    /// byte as it was, and no earlier extent was created -- so the
    /// refusal ran for every derived path before the driver opened a
    /// file.
    ///
    /// Through `run_create_vmdk_split_flat` rather than through the plan
    /// it calls, because what is being proved is the order the driver
    /// does things in. The plan's own message is tested beside it, where
    /// the wording is the subject; a driver that planned after it wrote
    /// would pass that test and fail this one.
    #[test]
    fn a_pre_existing_third_extent_refuses_before_the_first_is_opened() {
        let dir = TempDir::new().unwrap();
        let descriptor = dir.path().join("out.vmdk");
        let third = dir.path().join("out-f003.vmdk");
        std::fs::write(
            &third,
            b"somebody else's data, longer than a sector would be shortened",
        )
        .unwrap();
        let before = std::fs::read(&third).unwrap();

        let err = run_create_vmdk_split_flat(&create_args(&descriptor, "5G"))
            .unwrap_err()
            .to_string();

        assert!(err.starts_with("create: "), "{err}");
        assert!(err.contains("out-f003.vmdk"), "{err}");
        assert!(err.contains("already exists"), "{err}");
        assert_eq!(
            std::fs::read(&third).unwrap(),
            before,
            "the existing extent was touched"
        );
        assert!(
            !dir.path().join("out-f001.vmdk").exists(),
            "the first extent must not have been created"
        );
        assert!(
            !dir.path().join("out-f002.vmdk").exists(),
            "the second extent must not have been created"
        );
        assert!(
            !descriptor.exists(),
            "the descriptor must not have been created"
        );
    }

    /// Creating through a dangling symlink would write a file the user
    /// never named, so the driver refuses a link at a derived path
    /// before it opens any extent, and the link is left unwritten.
    #[test]
    fn a_dangling_symlink_extent_refuses_before_any_member_is_opened() {
        let dir = TempDir::new().unwrap();
        let descriptor = dir.path().join("out.vmdk");
        let second = dir.path().join("out-f002.vmdk");
        std::os::unix::fs::symlink(dir.path().join("nowhere"), &second).unwrap();

        let err = run_create_vmdk_split_flat(&create_args(&descriptor, "3G"))
            .unwrap_err()
            .to_string();

        assert!(err.contains("out-f002.vmdk"), "{err}");
        assert!(err.contains("already exists"), "{err}");
        assert!(
            !dir.path().join("out-f001.vmdk").exists(),
            "the first extent must not have been created"
        );
        assert!(
            !dir.path().join("nowhere").exists(),
            "the link was written through"
        );
        assert!(
            !descriptor.exists(),
            "the descriptor must not have been created"
        );
    }

    #[test]
    fn each_extent_is_as_long_as_the_layout_says() {
        let dir = TempDir::new().unwrap();
        let descriptor = dir.path().join("out.vmdk");
        let (layout, paths) = plan(dir.path(), 5 * GIB);
        let mut opened = CreatedOutputFiles::default();
        write_vmdk_split_flat(&descriptor, &layout, &paths, &mut opened).unwrap();

        let lengths: Vec<u64> = paths.extents.iter().map(|(p, _)| apparent_len(p)).collect();
        assert_eq!(lengths, [2 * GIB, 2 * GIB, GIB]);
        for (index, length) in lengths.iter().enumerate() {
            assert_eq!(*length, layout.sectors_of_extent(index as u64) * 512);
        }
    }

    #[test]
    fn the_descriptor_is_the_emitters_bytes() {
        let dir = TempDir::new().unwrap();
        let descriptor = dir.path().join("out.vmdk");
        let (layout, paths) = plan(dir.path(), 5 * GIB);
        let mut opened = CreatedOutputFiles::default();
        let reported = write_vmdk_split_flat(&descriptor, &layout, &paths, &mut opened).unwrap();

        let needed = vmdk::build_split_descriptor(&mut [], 0, &layout, b"out", b".vmdk");
        let mut expected = vec![0u8; needed];
        vmdk::build_split_descriptor(&mut expected, 0, &layout, b"out", b".vmdk");

        let on_disk = std::fs::read(&descriptor).unwrap();
        assert_eq!(on_disk, expected);
        assert_eq!(reported, expected.len() as u64);
        // Measuring first sized the buffer exactly: a buffer sized by
        // guess would leave trailing zeros or a truncated last line.
        assert!(
            on_disk.ends_with(b"ddb.toolsVersion = \"2147483647\"\n"),
            "{}",
            String::from_utf8_lossy(&on_disk)
        );
    }

    /// Sixty-four extents is the most the guest's extent table holds, and
    /// all of them are holes: this writes no bytes at all.
    #[test]
    fn a_tables_worth_of_extents_is_all_written() {
        let dir = TempDir::new().unwrap();
        let descriptor = dir.path().join("out.vmdk");
        let (layout, paths) = plan(dir.path(), MAX_BYTES);
        let mut opened = CreatedOutputFiles::default();
        write_vmdk_split_flat(&descriptor, &layout, &paths, &mut opened).unwrap();

        assert_eq!(paths.extents.len(), vmdk::MAX_EXTENTS);
        for (path, _) in &paths.extents {
            assert_eq!(apparent_len(path), EXTENT_BYTES);
        }
        assert!(apparent_len(&descriptor) > 0);
        // Every extent, then the descriptor: the order the files were
        // opened in, which is the order they were created in.
        assert_eq!(opened.opened.len(), vmdk::MAX_EXTENTS + 1);
        assert_eq!(opened.opened[vmdk::MAX_EXTENTS].0, descriptor);
    }

    /// The descriptor is the only part of a split image that says what
    /// the other parts are, so it must not exist until they do. A
    /// directory in the way of the second extent fails the write
    /// part-way through, which is the half-state the ordering is for.
    #[test]
    fn no_descriptor_is_created_until_every_extent_is() {
        let dir = TempDir::new().unwrap();
        let descriptor = dir.path().join("out.vmdk");
        let (layout, paths) = plan(dir.path(), 3 * EXTENT_BYTES);
        std::fs::create_dir(&paths.extents[1].0).unwrap();

        let mut opened = CreatedOutputFiles::default();
        let err = write_vmdk_split_flat(&descriptor, &layout, &paths, &mut opened)
            .unwrap_err()
            .to_string();
        assert!(err.starts_with("create: open "), "{err}");
        assert!(err.contains("out-f002.vmdk"), "{err}");
        assert!(
            !descriptor.exists(),
            "the descriptor outlived a write that never finished its extents"
        );
        assert!(!paths.extents[2].0.exists(), "a later extent was opened");
        assert_eq!(
            opened.opened,
            vec![(PathBuf::from(&paths.extents[0].0), true)]
        );
        assert_eq!(apparent_len(&paths.extents[0].0), EXTENT_BYTES);
    }
}
