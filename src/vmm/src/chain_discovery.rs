//! The walk from an image to its backing files, and what that walk refuses.
//! A run of the sandboxed `info` operation describes each image on the way,
//! except a VMDK descriptor, which the host reads itself.
//!
//! The rules a path read out of an image is held to are in `chain`. Printing
//! a chain that has been found, and opening its files as devices, do not
//! belong here.

use std::path::Path;

use log::debug;

use crate::backing::PathOrigin;
use crate::chain::{
    check_chain_depth, check_circular_reference, is_windows_reference,
    peek_is_vmdk_descriptor_from, resolve_vmdk_flat_descriptor_from, validate_backing_path,
    BackingChain, ChainError, ChainImage, DifferencingComposition, ExternalDataFile, ImageFormat,
};
use crate::config;
use crate::escape::{terminal_safe, terminal_safe_path};
use crate::info_probe::execute_info_operation_measured;
use crate::sector_rounding::sector_rounded_length;

/// What the caller will do with the chain it asks for.
///
/// This says nothing about differencing VHD or VHDX parents. Whether
/// one of those is resolved is decided per call, by the
/// [`DifferencingComposition`] argument beside this one: two callers
/// that both attach devices and launch a guest can disagree about it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ChainUse {
    /// The caller goes on to attach the chain as virtio devices and
    /// launch a guest.
    Compose,
    /// The caller attaches the chain and launches a guest that reads
    /// only the top image: the ancestor slots are populated and never
    /// read. `commit` walks its backing's ancestors this way. An
    /// ancestor's external data file is not resolved here, for the same
    /// reason a differencing parent is not: nothing reads through these
    /// slots, so resolving one could only turn a command that works
    /// into a path error. [`ChainUse::Compose`] does resolve one at any
    /// depth (issue #806).
    ComposeTopOnly,
    /// The caller only prints the chain and returns.
    Report,
}

/// What the walk does with the parent reference it has just read out
/// of an image's header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ParentWalk {
    /// Resolve the parent under the allowlist and depth rules and
    /// carry on from it; a failure is an error.
    Resolve,
    /// Resolve it by the same rules, but treat a failure as the end of
    /// the listing rather than as an error.
    ResolveOrEndListing,
    /// Leave the reference recorded but unresolved, and stop the walk.
    RecordWithoutResolving,
}

/// Why a reporting walk could not resolve a differencing parent.
///
/// A reporting caller prints the chain and returns; it opens nothing
/// beyond what it has already listed. So an unresolvable parent ends
/// the listing rather than failing the command, and the reason is
/// named on stderr so a user with a broken chain learns which of these
/// happened. A composing caller never constructs one of these: it
/// propagates every error instead.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum UnresolvedParent {
    /// The reference is written in Windows convention -- a drive-letter
    /// path (absolute or drive-relative) or a `\\`-rooted UNC or volume
    /// path. VHDX reports the `absolute_win32_path` and `volume_path`
    /// locator keys verbatim, by design, and there is no correct way to
    /// turn one into a host path: a drive letter names a volume this
    /// host has no mapping for. Rewriting one into POSIX convention
    /// would invent a host path and then hand that invention to the
    /// allowlist check, so the walk stops instead.
    WindowsPath,
    /// The reference carries a URL scheme. A reference inside an image
    /// is data its author chose, so a scheme there is never a request
    /// instar honours: only an input the operator names on the command
    /// line is ever fetched. Named rather than left as
    /// [`UnresolvedParent::Unresolvable`] because the refusal knows
    /// exactly why, and reporting it as a generic failure would throw
    /// that away -- the same reasoning as
    /// [`UnresolvedParent::WindowsPath`].
    SchemeReference,
    /// The reference resolved to a path outside the backing file
    /// allowlist. The check ran and rejected it; nothing was opened.
    OutsideAllowlist,
    /// The reference names no file on this host.
    NotFound,
    /// Following the reference would exceed the maximum chain depth.
    TooDeep,
    /// The reference points back at an image already in the chain.
    Circular,
    /// The reference names something that could not be resolved for
    /// any other reason -- a permission error on a path component, say.
    Unresolvable,
}

impl UnresolvedParent {
    /// The stderr phrasing for this reason.
    ///
    /// Each one is distinct, because callers and tests need to tell
    /// them apart: a chain that stopped because the allowlist rejected
    /// the parent and a chain that stopped because resolution quietly
    /// failed produce the same one-image listing, and only the reason
    /// says which happened.
    fn describe(self) -> &'static str {
        match self {
            UnresolvedParent::WindowsPath => {
                "is written in Windows convention and cannot be resolved on this host"
            }
            UnresolvedParent::SchemeReference => {
                "carries a URL scheme, which instar never fetches from inside an image"
            }
            UnresolvedParent::OutsideAllowlist => "is outside the backing file allowlist",
            UnresolvedParent::NotFound => "was not found",
            UnresolvedParent::TooDeep => "would exceed the maximum backing chain depth",
            UnresolvedParent::Circular => "is already in the chain (circular reference)",
            UnresolvedParent::Unresolvable => "could not be resolved",
        }
    }
}

/// The stderr line a reporting walk prints when it stops at a
/// differencing parent it cannot use, or `None` when the caller is not
/// a reporting one and the condition must be an error instead.
///
/// The fail-soft already covers *resolving* a differencing parent;
/// this extends it by one step, to a parent that resolved and then
/// turned out to be unusable. The argument is the same one: `info`
/// reports and refuses nothing, so a listing must not become a
/// non-zero exit because a parent was replaced by the wrong file. The
/// listing ends at the child, whose own line still prints the
/// reference it named, and the reason goes to stderr.
///
/// `what` completes the sentence "the parent ...", and is already
/// terminal-safe at every call site.
fn differencing_listing_stops(
    chain_use: ChainUse,
    differencing_child: Option<&Path>,
    parent: &Path,
    what: &str,
) -> Option<String> {
    let child = differencing_child?;
    if chain_use != ChainUse::Report {
        return None;
    }
    Some(format!(
        "instar: backing chain stops at {}: its parent {} {}",
        terminal_safe_path(child),
        terminal_safe_path(parent),
        what
    ))
}

/// Resolve a differencing parent for a caller that only reports the
/// chain, classifying each failure rather than propagating it.
///
/// `depth_after_child` is the chain length with the child already
/// pushed, which is exactly what the next iteration's depth check
/// would see; checking it here turns the walk's own limit into a
/// termination reason instead of an error.
fn resolve_reported_parent(
    child: &Path,
    reference: &str,
    security_config: &config::SecurityConfig,
    depth_after_child: usize,
    seen_paths: &[std::path::PathBuf],
) -> Result<std::path::PathBuf, UnresolvedParent> {
    if is_windows_reference(reference) {
        return Err(UnresolvedParent::WindowsPath);
    }
    if check_chain_depth(depth_after_child, security_config).is_err() {
        return Err(UnresolvedParent::TooDeep);
    }
    let resolved =
        validate_backing_path(child, reference, security_config).map_err(|e| match e {
            ChainError::BackingFileNotAllowed { .. } => UnresolvedParent::OutsideAllowlist,
            ChainError::BackingFileNotFound(_) => UnresolvedParent::NotFound,
            // Mapped from the refusal rather than re-tested here, so the
            // one place that decides what a scheme is stays the one place.
            ChainError::SchemeReference { .. } => UnresolvedParent::SchemeReference,
            _ => UnresolvedParent::Unresolvable,
        })?;
    if check_circular_reference(&resolved, seen_paths).is_err() {
        return Err(UnresolvedParent::Circular);
    }
    Ok(resolved)
}

/// Decide what one hop of the walk does with the parent it just found.
///
/// `leaving_vhd_family` is true when the image whose header named this
/// parent is itself a VHD or VHDX. It is split out of
/// `discover_backing_chain` so the policy can be asserted without a
/// KVM guest -- that function runs the sandboxed info operation once
/// per chain member. The reasoning behind each answer is at the call
/// site, where the alternatives are visible together.
fn classify_parent_walk(
    chain_use: ChainUse,
    differencing_composition: DifferencingComposition,
    leaving_vhd_family: bool,
) -> ParentWalk {
    if !leaving_vhd_family {
        return ParentWalk::Resolve;
    }
    match chain_use {
        // A reporting caller resolves the parent whatever the operation
        // behind it could do with one, because it has no refusal to
        // make contingent on the parent's presence.
        ChainUse::Report => ParentWalk::ResolveOrEndListing,
        ChainUse::Compose | ChainUse::ComposeTopOnly => match differencing_composition {
            DifferencingComposition::Supported => ParentWalk::Resolve,
            DifferencingComposition::Unsupported => ParentWalk::RecordWithoutResolving,
        },
    }
}

/// Discover the complete backing file chain for an image.
///
/// This function iteratively runs the sandboxed info operation to discover
/// the complete backing file chain. All format parsing happens in the KVM
/// guest; this function only coordinates the discovery and validates paths.
///
/// # Arguments
///
/// * `top_image` - Path to the top-level image
/// * `sector_size` - Sector size for virtio-block devices
/// * `security_config` - Security configuration with path allowlist
/// * `chain_use` - What the caller will do with the discovered chain
/// * `differencing_composition` - Whether the calling operation can
///   read a differencing VHD or VHDX child against its parent
///
/// # Returns
///
/// A BackingChain containing all images from top to base, or an error.
pub(crate) fn discover_backing_chain(
    top_image: &Path,
    top_origin: PathOrigin,
    sector_size: u32,
    security_config: &config::SecurityConfig,
    chain_use: ChainUse,
    differencing_composition: DifferencingComposition,
) -> Result<BackingChain, ChainError> {
    let mut chain = BackingChain::new(top_origin);
    let mut seen_paths: Vec<std::path::PathBuf> = Vec::new();
    // An argument is canonicalised because the operator spells it as they
    // like and the walk joins relative references onto the directory it
    // resolves to. A walked top is not: the allowlist walk already returned
    // a physical, symlink-free absolute path, so canonicalising it again can
    // only change the answer when a component was replaced by a symlink
    // since the walk proved it -- the second, symlink-following resolution
    // the origin discipline exists to remove (issue #660). `commit` with no
    // `-b` reaches here with a walked top, and the entry pushed below is
    // what `open_chain_devices` attaches, so following a planted link here
    // would attach a file the backing allowlist never admitted.
    let mut current = match top_origin {
        PathOrigin::Walked => top_image.to_path_buf(),
        PathOrigin::Argument => top_image.canonicalize().map_err(|e| {
            ChainError::PathResolutionError(format!("{}: {}", top_image.display(), e))
        })?,
    };
    // Set when the hop that produced `current` left a differencing VHD
    // or VHDX, to that child's own format and path. The VHD and VHDX
    // specifications require a differencing child's parent to be the
    // same format as the child, and the walk never checked: a VHD child
    // whose parent file had been replaced by a qcow2 was listed as
    // having a qcow2 parent, and `convert` of that chain exited 0
    // (issue #608). Carrying the link is what lets the next iteration
    // judge the parent it is about to examine.
    let mut differencing_child: Option<(std::path::PathBuf, ImageFormat)> = None;
    // `current` is the path the operator named until the first hop, and a
    // reference read out of an image after it. Each reassignment below sets
    // this, rather than it being derived from how far the walk has got,
    // because the walk has three ways to take a hop and a count would have
    // to agree with all of them.
    let mut origin = top_origin;

    loop {
        // Check for circular references
        check_circular_reference(&current, &seen_paths)?;

        // Check chain depth
        check_chain_depth(chain.len(), security_config)?;

        seen_paths.push(current.clone());

        // VMDK flat descriptor short-circuit: a descriptor is pure ASCII
        // text with no binary magic, so the guest info operation has no
        // parse path for it. The host detects it, resolves the flat extent
        // files against the backing allowlist and builds the chain entry
        // directly; a parentFileNameHint continues the walk.
        //
        // `Ok(false)` has to mean "not a descriptor", never "could not be
        // looked at", so a walked path reports its failure rather than
        // flattening it: this peek is the first `openat2` of such a path,
        // and a kernel without the call, a seccomp policy blocking it and
        // a symlink planted since the walk all answer here. An argument
        // keeps the flattening, because the same open is made again below.
        let is_descriptor = match peek_is_vmdk_descriptor_from(&current, origin) {
            Ok(answer) => answer,
            Err(_) if origin == PathOrigin::Argument => false,
            Err(e) => return Err(ChainError::IoError(e)),
        };
        if is_descriptor {
            let resolved = resolve_vmdk_flat_descriptor_from(&current, security_config, origin)?;
            debug!(
                "VMDK descriptor resolved: {} -> {} extent(s) ({} bytes virtual)",
                terminal_safe_path(&current),
                resolved.extents.len(),
                resolved.virtual_size
            );

            chain.push(ChainImage {
                path: current.clone(),
                format: ImageFormat::VmdkDescriptor,
                virtual_size: resolved.virtual_size,
                // The length of the descriptor the resolution above read,
                // not of a fresh open of the same name: one resolution, and
                // no failure flattened to a zero that reads as an empty
                // descriptor.
                actual_size: resolved.descriptor_size,
                cluster_size: 0,
                backing_file_raw: resolved.parent_hint.clone(),
                flags: 0,
                external_data_files: resolved
                    .extents
                    .iter()
                    .map(|e| ExternalDataFile {
                        path: e.path.clone(),
                        extent_size: e.extent_size,
                        vmdk_extent_kind: Some(e.kind),
                        // The extent is measured once, here, and every
                        // later pass lays the device out from this
                        // number. A failure is carried rather than
                        // reported: resolution has already established
                        // that the file exists, nothing that only
                        // describes the image needs its length, and the
                        // attachment that does names both files when it
                        // refuses.
                        file_length: std::fs::metadata(&e.path)
                            .map(|m| m.len())
                            .map_err(|err| err.to_string()),
                        sparse_header: e.sparse_header.clone(),
                    })
                    .collect(),
            });

            // If the descriptor has a parent hint, continue
            // chain discovery with the parent image.
            if let Some(ref hint) = resolved.parent_hint {
                current = validate_backing_path(&current, hint, security_config)?;
                origin = PathOrigin::Walked;
                continue;
            }
            break;
        }

        // Run the sandboxed info operation
        // Always use secure mode (unsafe_quirks=false) for backing chain discovery
        //
        // Past a differencing link, a reporting walk ends the listing
        // rather than the command, as it already does for a parent it
        // could not resolve. `info` reports and refuses nothing, and a
        // parent that resolved but cannot be described is the same kind
        // of dead end as one that did not resolve.
        let described = execute_info_operation_measured(&current, sector_size, false, origin);
        let (info_result, measured_size) = match described {
            Ok(result) => result,
            // A sandbox that could not start is never a dead end in the
            // image, so it skips the fail-soft arm entirely and fails
            // the command. Ending the listing here would report instar's
            // own breakage as the chain's shape (issue #982).
            Err(e) if e.is_sandbox_failure() => {
                return Err(ChainError::InfoOperationFailed(e.to_string()));
            }
            Err(e) => {
                if let Some(reason) = differencing_listing_stops(
                    chain_use,
                    differencing_child
                        .as_ref()
                        .map(|(child, _)| child.as_path()),
                    &current,
                    &format!(
                        "could not be described by the info operation: {}",
                        terminal_safe(&e.to_string())
                    ),
                ) {
                    eprintln!("{reason}");
                    break;
                }
                return Err(ChainError::InfoOperationFailed(e.to_string()));
            }
        };

        // Refuse detected-but-unsupported input formats instead of
        // silently reading them as raw. The guest info op can *name* and
        // *size* formats that instar has no read path for (qed, vdi, and
        // the newly detected parallels/bochs/cloop/dmg);
        // `ImageFormat::from_str` collapses every such string to `Unknown`,
        // and the guest chain reader's default arm would then read those
        // bytes as raw — emitting the container header plus zero padding in
        // place of the virtual-disk content. Gate on the info-reported
        // string *before* the `from_str` -> `Unknown` collapse so any
        // future detect-only format is refused automatically. Because this
        // runs once per chain position, mid-chain backing files (e.g. a
        // qcow2 whose backing file is a qed image) are refused identically.
        //
        // `iso` is deliberately exempt: this is qemu parity, not an
        // oversight. An ISO's container bytes *are* its virtual-disk
        // content, so reading it as raw is semantically correct, and
        // qemu-img (which has no iso driver) converts ISOs as raw
        // routinely — refusing them would be a parity regression, not a
        // safety fix. `raw`/`unknown` stay pass-through so genuinely
        // unidentifiable input keeps its secure-mode partition-gate
        // behaviour.
        if matches!(
            ImageFormat::from_str(&info_result.format),
            ImageFormat::Unknown
        ) && !matches!(info_result.format.as_str(), "raw" | "unknown" | "iso")
        {
            if let Some(reason) = differencing_listing_stops(
                chain_use,
                differencing_child
                    .as_ref()
                    .map(|(child, _)| child.as_path()),
                &current,
                &format!(
                    "is {}, a format detected but not supported for reading",
                    terminal_safe(&info_result.format)
                ),
            ) {
                eprintln!("{reason}");
                break;
            }
            return Err(ChainError::UnsupportedInputFormat(
                info_result.format.clone(),
            ));
        }

        // Get actual filesystem size for the chain config. The guest
        // info operation may report actual_size=0 for non-QCOW2 formats
        // (by design), but the chain config needs the real file size so
        // format readers can locate structures relative to EOF (e.g.
        // streamOptimized VMDK footer).
        //
        // A failure to measure is reported rather than read as a zero
        // length: a raw or unknown member's virtual size is derived from
        // this below, and a member wrongly measured as empty converts to
        // an empty image. Measured by seeking, because a device node's
        // stat says zero (#1045). The length is the probe's own, from the
        // descriptor it read, not a further look at the name.
        let file_size = measured_size;
        let actual_size = if info_result.actual_size > 0 {
            info_result.actual_size
        } else {
            file_size
        };

        // A QCOW2 external data file is discovered and attached at any
        // depth in the chain, not only at its top: the device table
        // places each one directly after its owner and writes that
        // slot's index into the owner's `data_device_idx`, which is the
        // arrangement the top image has always had (issue #806). Each
        // path comes out of a header parsed inside the sandbox.
        //
        // A reporting caller still attaches only the top image's. It
        // reads no member's content, so a backing's data file would
        // occupy a device slot nothing reads, and resolving it would let
        // a data file outside the allowlist turn a chain listing into an
        // error -- `info --chain` is how an operator diagnoses a chain
        // they cannot otherwise open, so it keeps describing one it
        // would refuse to read.
        let mut data_files = Vec::new();
        if chain.images.is_empty() || chain_use == ChainUse::Compose {
            if let Some(ref data_path) = info_result.external_data_file {
                let data_resolved = validate_backing_path(&current, data_path, security_config)?;
                let data_size = std::fs::metadata(&data_resolved)
                    .map(|m| m.len())
                    .unwrap_or(0);
                debug!(
                    "External data file validated: {} -> {}",
                    terminal_safe(data_path),
                    terminal_safe_path(&data_resolved)
                );
                data_files.push(ExternalDataFile {
                    path: data_resolved,
                    extent_size: data_size,
                    vmdk_extent_kind: None,
                    file_length: Ok(data_size),
                    sparse_header: None,
                });
            }
        }

        // Build chain image entry
        let image_format = ImageFormat::from_str(&info_result.format);
        // A raw or unknown image has no header stating a virtual size,
        // so the guest reports the capacity of the virtio device it was
        // handed, which the VMM padded up to the input sector size
        // (64 KiB). The file's own length rounded up to a 512-byte
        // sector is what qemu-img reports and what every caller of the
        // chain needs: convert sized a 1536-byte raw source's output at
        // 65536 bytes while `instar info`, which applies this rule for
        // itself when it prints, said 1536 for the same file.
        let virtual_size = if matches!(image_format, ImageFormat::Raw | ImageFormat::Unknown) {
            sector_rounded_length(file_size).ok_or_else(|| ChainError::UnroundableLength {
                image: current.clone(),
                length: file_size,
            })?
        } else {
            info_result.virtual_size
        };
        // A differencing child's parent must be the same format as the
        // child. Checked here, before the member is listed or attached:
        // listing a qcow2 as a VHD's parent misdescribes the chain, and
        // composing one reads a qcow2's bytes through the VHD parent
        // arm, which exited 0 on a chain no reader should accept.
        if let Some((child, child_format)) = &differencing_child {
            if image_format != *child_format {
                if let Some(reason) = differencing_listing_stops(
                    chain_use,
                    Some(child.as_path()),
                    &current,
                    &format!(
                        "is {image_format}, and a differencing {child_format} \
                         child's parent must be {child_format} too"
                    ),
                ) {
                    eprintln!("{reason}");
                    break;
                }
                return Err(ChainError::DifferencingParentFormat {
                    child: child.clone(),
                    child_format: child_format.to_string(),
                    parent: current.clone(),
                    parent_format: image_format.to_string(),
                });
            }
        }

        let chain_image = ChainImage {
            path: current.clone(),
            format: image_format,
            virtual_size,
            actual_size,
            cluster_size: info_result.cluster_size,
            backing_file_raw: info_result.backing_file.clone(),
            flags: info_result.flags,
            external_data_files: data_files,
        };

        chain.push(chain_image);

        // Check for backing file
        match info_result.backing_file {
            Some(backing_path) => {
                // A differencing VHD or VHDX parent is resolved only for
                // a caller that is going to read it. Three things decide
                // that: whether this caller reports the chain or composes
                // it, whether the hop being taken leaves a VHD-family
                // image, and -- for a composing caller -- whether the
                // operation behind the call can read a differencing child
                // against its parent at all.
                //
                // That third input is why the same gate now answers
                // differently for different commands, and it is why the
                // capability is stated at each call site rather than read
                // off the caller's kind. `convert` (and `dd` through it),
                // `compare`, `bench` and `rebase` read a differencing
                // child through the guest chain walker, so they state
                // `DifferencingComposition::Supported` and their parent is
                // resolved under the same allowlist and depth rules a
                // qcow2 or VMDK chain has always taken. What the guest
                // then makes of the chain is the guest's decision; this
                // gate only settles whether the parent reaches it.
                //
                // `commit` and `check` state `Unsupported`. `check`'s
                // guest op refuses a differencing source by name before
                // any parent matters, and `commit`'s guest ignores the
                // ancestor slots the host populates for it altogether, so
                // neither of them would ever open the parent. Their
                // reference stays in `backing_file_raw` -- so it is still
                // reported -- and is never resolved.
                //
                // The argument for that second group is the invariant this
                // gate exists to hold, and nothing here weakens it. For an
                // operation that is not going to read the parent,
                // resolving it could only change *which* failure the user
                // sees, never whether the read succeeds -- and it would
                // make that failure worse, because the outcome would become
                // contingent on the parent's presence. The same
                // differencing image would give the typed refusal when its
                // parent happened to sit beside it and a path error when it
                // did not. A refusal that depends on a file instar is not
                // going to read is not a refusal, so an operation that will
                // not read the parent must never resolve it -- and the only
                // way to know which operations those are is for each call
                // to say which it is.
                //
                // A reporting caller has no refusal to make contingent, so
                // it resolves the parent under the same allowlist and depth
                // rules qcow2 and VMDK chains already take -- but it treats
                // a failure as the end of the listing rather than as an
                // error. `info` reports and refuses nothing, so a missing,
                // disallowed, too-deep or unresolvable parent must not turn
                // a listing into a non-zero exit; the walk stops at the last
                // image it did resolve, the unresolved reference stays in
                // that image's `backing_file_raw` so it is still printed,
                // and the reason goes to stderr. Nothing is weakened by
                // this: the allowlist check still runs and still rejects,
                // and no rejected path is ever opened.
                //
                // The fail-soft is confined to a reporting caller's VHD
                // and VHDX hops. A qcow2 or VMDK chain still errors on an
                // unresolvable parent for every caller, reporting ones
                // included, because those formats compose: a listing that
                // quietly stopped short would disagree with what the very
                // next `convert` of the same image does, and the error is
                // the older, tested behaviour of both `info --chain` and
                // every operation beside it. Now that a `convert` of a
                // differencing VHD or VHDX resolves its parent, that
                // disagreement does exist for them too -- `info --chain`
                // ends the listing where a `convert` of the same image
                // errors on the unresolvable reference. It is left that way
                // on purpose: `info` must not turn a listing into a
                // non-zero exit, and the listing still prints the
                // reference it could not follow, so a user sees the same
                // broken link either way.
                //
                // It is confined per *hop*, not per chain, because the
                // test below reads the format of the image being examined
                // -- the one whose header named this parent. So a VHD
                // parent that has a differencing parent of its own keeps
                // failing soft, and a qcow2 reached through a VHD link
                // reverts to hard errors from that point on. A chain is
                // therefore not uniformly soft or hard; each step takes
                // the policy of the image it is leaving.
                let leaving_vhd_family =
                    matches!(image_format, ImageFormat::Vhd | ImageFormat::Vhdx);

                // Only a VHD-family hop carries the same-format
                // requirement, so every other hop clears it: a qcow2
                // reached through a VHD link has whatever parent its own
                // header names, and that is not a differencing link.
                //
                // "Leaving a VHD-family image that named a parent" is
                // exactly "leaving a differencing image", which is what
                // lets the refusal call the child differencing: the info
                // operation reports a VHD parent only when the footer's
                // disk type is differencing (4), and a VHDX parent only
                // when `HasParent` is set, so no other VHD or VHDX reaches
                // this hop.
                differencing_child = if leaving_vhd_family {
                    Some((current.clone(), image_format))
                } else {
                    None
                };

                match classify_parent_walk(chain_use, differencing_composition, leaving_vhd_family)
                {
                    // A composing caller whose operation does not read a
                    // differencing parent: the reference is recorded but
                    // never resolved.
                    ParentWalk::RecordWithoutResolving => {
                        debug!(
                            "Differencing {} parent recorded but not resolved \
                             (this operation does not compose a differencing chain): {}",
                            terminal_safe(&info_result.format),
                            terminal_safe(&backing_path)
                        );
                        break;
                    }
                    // Reporting caller, differencing VHD or VHDX: resolve
                    // it, and end the listing rather than the command if
                    // that cannot be done.
                    ParentWalk::ResolveOrEndListing => {
                        match resolve_reported_parent(
                            &current,
                            &backing_path,
                            security_config,
                            chain.len(),
                            &seen_paths,
                        ) {
                            Ok(backing_resolved) => {
                                current = backing_resolved;
                                origin = PathOrigin::Walked;
                            }
                            Err(reason) => {
                                eprintln!(
                                    "instar: backing chain stops at {}: parent '{}' {}",
                                    terminal_safe_path(&current),
                                    terminal_safe(&backing_path),
                                    reason.describe()
                                );
                                break;
                            }
                        }
                    }
                    // Every hop that leaves a non-VHD-family image, and
                    // every VHD or VHDX hop taken by an operation that
                    // composes one: validate and resolve the backing file
                    // path, and propagate any error.
                    ParentWalk::Resolve => {
                        let backing_resolved =
                            validate_backing_path(&current, &backing_path, security_config)?;
                        current = backing_resolved;
                        origin = PathOrigin::Walked;
                    }
                }
            }
            None => {
                // No backing file - end of chain
                break;
            }
        }
    }

    Ok(chain)
}

/// Refuse a backing reference, given as an argument, that is written in
/// Windows convention.
///
/// `create -b` and `rebase -b` are the two ways to put a backing
/// reference into an image, and the reference they record is the string
/// the operator typed. Chain discovery refuses such a string when it
/// reads one back: a drive-letter or UNC reference names no file on a
/// POSIX host, `qemu-img` reads everything before the first colon as a
/// protocol name and refuses it, and instar will not open a POSIX file
/// of that literal name instead. So an image carrying one cannot be
/// opened by either tool, and authoring one here would be writing an
/// image whose chain nothing can walk (issue #980).
///
/// This is stricter than `qemu-img`, which writes the reference and
/// leaves the failure for whoever opens the image next. The refusal is
/// at the argument rather than at what gets recorded, because a VHD or
/// VHDX parent locator *is* a Windows path -- the guest renders the
/// POSIX reference into one -- so the recorded bytes are not the test.
pub(crate) fn refuse_windows_backing_argument(
    op: &str,
    reference: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    if is_windows_reference(reference) {
        return Err(format!(
            "{op}: backing reference '{}' is written in Windows convention, which names \
             no file on this host; it would record a reference that instar and qemu-img \
             both refuse to follow when reading the image, so it is refused here instead",
            terminal_safe(reference)
        )
        .into());
    }
    Ok(())
}

#[cfg(test)]
mod differencing_parent_classification_tests {
    //! Tests for the classification helpers that decide how one hop of
    //! a walk treats a differencing VHD/VHDX parent, all of them
    //! exercised without opening a KVM guest: `classify_parent_walk`,
    //! `is_windows_reference`, `resolve_reported_parent`, and
    //! the `UnresolvedParent` reasons they produce.
    //! `discover_backing_chain` itself runs the sandboxed info
    //! operation once per chain member, so what it does with each
    //! classification -- and whether a composed read then succeeds --
    //! is left to the Python integration tests.
    use super::*;
    use tempfile::TempDir;

    fn default_security_config() -> config::SecurityConfig {
        config::SecurityConfig::default()
    }

    // --- ChainUse -----------------------------------------------------

    #[test]
    fn chain_use_variants_are_copy_and_distinct() {
        let compose = ChainUse::Compose;
        let top_only = ChainUse::ComposeTopOnly;
        let report = ChainUse::Report;
        // `Copy`: reading `compose` again after this binding must not
        // be a move.
        let compose_again = compose;
        assert_eq!(compose, compose_again);
        assert_ne!(compose, report);
        assert_ne!(compose, top_only);
        assert_ne!(top_only, report);
    }

    // --- classify_parent_walk -----------------------------------------

    #[test]
    fn a_composing_caller_resolves_a_differencing_parent_only_when_it_composes() {
        // Two callers that both attach devices and launch a guest take
        // opposite answers on the same hop. That is the whole point of
        // carrying the capability per call: `ChainUse` cannot tell them
        // apart, and before it existed both were refused the parent.
        assert_eq!(
            classify_parent_walk(ChainUse::Compose, DifferencingComposition::Supported, true),
            ParentWalk::Resolve
        );
        assert_eq!(
            classify_parent_walk(
                ChainUse::Compose,
                DifferencingComposition::Unsupported,
                true
            ),
            ParentWalk::RecordWithoutResolving
        );
    }

    #[test]
    fn a_supported_differencing_hop_resolves_exactly_as_a_qcow2_hop_does() {
        // `Supported` must not invent a third kind of resolution: a
        // composing caller that can read the parent takes the same hard
        // Resolve a qcow2 or VMDK hop has always taken, so a missing
        // parent is an error rather than a silently short chain.
        assert_eq!(
            classify_parent_walk(ChainUse::Compose, DifferencingComposition::Supported, true),
            classify_parent_walk(ChainUse::Compose, DifferencingComposition::Supported, false)
        );
    }

    #[test]
    fn the_capability_is_inert_off_a_vhd_family_hop() {
        // `Unsupported` must not stop a qcow2 or VMDK walk short. The
        // policy is per hop, so a non-VHD-family hop resolves for every
        // caller and every capability.
        for composition in [
            DifferencingComposition::Supported,
            DifferencingComposition::Unsupported,
        ] {
            assert_eq!(
                classify_parent_walk(ChainUse::Compose, composition, false),
                ParentWalk::Resolve
            );
            assert_eq!(
                classify_parent_walk(ChainUse::Report, composition, false),
                ParentWalk::Resolve
            );
        }
    }

    #[test]
    fn a_reporting_caller_ignores_the_composition_capability() {
        // Why `run_info` can state `Unsupported` honestly -- it composes
        // nothing -- and still resolve the parent: a reporting caller
        // refuses nothing, so it has no refusal to make contingent on
        // the parent's presence, and the capability never reaches the
        // decision.
        for composition in [
            DifferencingComposition::Supported,
            DifferencingComposition::Unsupported,
        ] {
            assert_eq!(
                classify_parent_walk(ChainUse::Report, composition, true),
                ParentWalk::ResolveOrEndListing
            );
        }
    }

    // --- is_windows_reference ---------------------------------

    #[test]
    fn windows_reference_true_cases() {
        assert!(is_windows_reference(r"C:\images\parent.vhdx"));
        assert!(is_windows_reference(r"z:\p.vhdx"));
        assert!(is_windows_reference(
            r"\\?\Volume{12345678-1234-1234-1234-123456789abc}\p.vhdx"
        ));
        assert!(is_windows_reference(r"\\server\share\p.vhdx"));
        // Boundary: the shortest possible drive-letter root.
        assert!(is_windows_reference(r"C:\"));
        // Either separator after the drive letter. This spelling used
        // to be classified relative, and so was joined onto the
        // image's directory -- the #899 hazard, reached by the form
        // qemu-img refuses for exactly the same reason it refuses the
        // backslash one.
        assert!(is_windows_reference("C:/images/base.qcow2"));
        assert!(is_windows_reference("z:/p.vhdx"));
        assert!(is_windows_reference("C:/"));
        // Drive-relative: nothing after the colon is a separator.
        // qemu-img reads `C` as a protocol name for these exactly as it
        // does for the two spellings above, so they name no file here
        // either. They used to be classified relative and joined onto
        // the image's directory (#1046).
        assert!(is_windows_reference("C:base.qcow2"));
        assert!(is_windows_reference("C:relative"));
        assert!(is_windows_reference("C:"));
    }

    #[test]
    fn windows_reference_false_cases() {
        assert!(!is_windows_reference("parent.vhdx"));
        assert!(!is_windows_reference("../sub/parent.vhdx"));
        assert!(!is_windows_reference("/abs/parent.vhdx"));
        assert!(!is_windows_reference(""));
        // Shorter than a drive letter and its colon.
        assert!(!is_windows_reference("C"));
        assert!(!is_windows_reference("ab"));
        // The colon has to be the second byte.
        assert!(!is_windows_reference("base:C.qcow2"));
        // A digit is not a drive letter.
        assert!(!is_windows_reference(r"1:\foo"));
        // Two letters before the colon is not a single-letter drive.
        assert!(!is_windows_reference(r"CC:\foo"));
        // A semicolon is not a colon.
        assert!(!is_windows_reference(r"C;\foo"));
        // The check is byte-based, not character-based: a non-ASCII
        // lead byte must not be mistaken for a drive letter.
        assert!(!is_windows_reference("\u{e9}:\\foo"));
    }

    // --- resolve_reported_parent: Windows-absolute classification ------

    #[test]
    fn windows_absolute_parent_is_classified_not_missing() {
        let tmp = TempDir::new().unwrap();
        let child = tmp.path().join("child.vhdx");
        std::fs::write(&child, b"").unwrap();
        let config = default_security_config();

        // The reference cannot exist on this host and is not under any
        // allowlist entry either; if either of those checks ran first
        // the result would be NotFound or OutsideAllowlist instead.
        let result = resolve_reported_parent(&child, r"C:\images\parent.vhdx", &config, 0, &[]);

        assert_eq!(result, Err(UnresolvedParent::WindowsPath));
    }

    /// A scheme-carrying reference is classified as such, not as a
    /// missing file.
    ///
    /// The refusal that produces this knows exactly why it refused, and
    /// `info` reports the classification rather than the error, so a
    /// mapping that fell through to `Unresolvable` would report "could
    /// not be resolved" for a reference whose problem is named. The
    /// reference also names no file on this host, so a classification
    /// by filesystem check would say `NotFound` instead.
    #[test]
    fn scheme_carrying_parent_is_classified_as_a_scheme_not_missing() {
        let tmp = TempDir::new().unwrap();
        let child = tmp.path().join("child.qcow2");
        std::fs::write(&child, b"").unwrap();
        let config = default_security_config();

        let result = resolve_reported_parent(&child, "http://host/base.qcow2", &config, 0, &[]);

        assert_eq!(result, Err(UnresolvedParent::SchemeReference));
        assert_eq!(
            UnresolvedParent::SchemeReference.describe(),
            "carries a URL scheme, which instar never fetches from inside an image"
        );
    }

    #[test]
    fn windows_check_precedes_depth_and_filesystem_checks() {
        let tmp = TempDir::new().unwrap();
        let child = tmp.path().join("child.vhdx");
        std::fs::write(&child, b"").unwrap();
        // A depth limit that fails immediately: if the depth check ran
        // before the Windows check, this would report TooDeep instead.
        let config = config::SecurityConfig {
            max_chain_depth: Some(0),
            ..Default::default()
        };

        let result = resolve_reported_parent(&child, r"C:\images\parent.vhdx", &config, 0, &[]);

        assert_eq!(result, Err(UnresolvedParent::WindowsPath));
    }

    // --- resolve_reported_parent: each other reason --------------------

    #[test]
    fn parent_outside_allowlist_is_classified_as_such() {
        let child_dir = TempDir::new().unwrap();
        let other_dir = TempDir::new().unwrap();
        let child = child_dir.path().join("child.vhdx");
        std::fs::write(&child, b"").unwrap();
        // Exists, but under `other_dir`, not the child's own directory
        // -- the only entry the default allowlist grants.
        let outside = other_dir.path().join("parent.vhdx");
        std::fs::write(&outside, b"").unwrap();
        let config = default_security_config();

        let result = resolve_reported_parent(&child, outside.to_str().unwrap(), &config, 0, &[]);

        assert_eq!(result, Err(UnresolvedParent::OutsideAllowlist));
    }

    #[test]
    fn missing_parent_is_classified_not_found() {
        let tmp = TempDir::new().unwrap();
        let child = tmp.path().join("child.vhdx");
        std::fs::write(&child, b"").unwrap();
        let config = default_security_config();

        let result = resolve_reported_parent(&child, "does-not-exist.vhdx", &config, 0, &[]);

        assert_eq!(result, Err(UnresolvedParent::NotFound));
    }

    #[test]
    fn depth_at_the_limit_is_classified_too_deep() {
        let tmp = TempDir::new().unwrap();
        let child = tmp.path().join("child.vhdx");
        std::fs::write(&child, b"").unwrap();
        let config = config::SecurityConfig {
            max_chain_depth: Some(1),
            ..Default::default()
        };

        // depth_after_child already at the limit: the next hop would
        // exceed it. The reference need not exist -- the depth check
        // runs before any filesystem access.
        let result = resolve_reported_parent(&child, "parent.vhdx", &config, 1, &[]);

        assert_eq!(result, Err(UnresolvedParent::TooDeep));
    }

    #[test]
    fn already_seen_parent_is_classified_circular() {
        let tmp = TempDir::new().unwrap();
        let child = tmp.path().join("child.vhdx");
        std::fs::write(&child, b"").unwrap();
        let parent = tmp.path().join("parent.vhdx");
        std::fs::write(&parent, b"").unwrap();
        let config = default_security_config();
        let seen = vec![parent.canonicalize().unwrap()];

        let result = resolve_reported_parent(&child, "parent.vhdx", &config, 0, &seen);

        assert_eq!(result, Err(UnresolvedParent::Circular));
    }

    // --- UnresolvedParent::describe -------------------------------------

    #[test]
    fn describe_strings_are_distinct_and_nonempty() {
        let variants = [
            UnresolvedParent::WindowsPath,
            UnresolvedParent::SchemeReference,
            UnresolvedParent::OutsideAllowlist,
            UnresolvedParent::NotFound,
            UnresolvedParent::TooDeep,
            UnresolvedParent::Circular,
            UnresolvedParent::Unresolvable,
        ];
        let descriptions: Vec<&'static str> = variants.iter().map(|v| v.describe()).collect();

        for d in &descriptions {
            assert!(!d.is_empty());
        }

        let unique: std::collections::HashSet<&str> = descriptions.iter().copied().collect();
        assert_eq!(
            unique.len(),
            descriptions.len(),
            "describe() strings must be distinct: {descriptions:?}"
        );
    }
}

#[cfg(test)]
mod walked_top_tests {
    //! What discovery does with a top image whose path was read out of
    //! another image rather than typed by the operator.
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn a_walked_top_is_not_resolved_again_by_chain_discovery() {
        // `commit` with no `-b` hands chain discovery the path
        // `validate_backing_write_target` proved, so the walk's finding is
        // all that stands behind the entry this pushes and the device
        // `open_chain_devices` then attaches. Canonicalising it here would
        // be the second, symlink-following resolution of the proved name,
        // and would attach whatever a component replaced between the two
        // (issue #660). A symlink at the proved path is therefore refused
        // rather than followed -- and refused by this function, not by the
        // guest probe several steps later, because the peek is the first
        // open of the path and `Ok(false)` from it has to mean "not a
        // descriptor" and not "could not be looked at".
        let tmp = TempDir::new().unwrap();
        let dir = tmp.path().canonicalize().unwrap();
        let real = dir.join("base.qcow2");
        std::fs::write(&real, vec![0u8; 512]).unwrap();
        let planted = dir.join("proved.qcow2");
        std::os::unix::fs::symlink(&real, &planted).unwrap();

        let err = discover_backing_chain(
            &planted,
            PathOrigin::Walked,
            512,
            &config::SecurityConfig::default(),
            ChainUse::ComposeTopOnly,
            DifferencingComposition::Unsupported,
        )
        .expect_err("a symlink at a proved path is not followed");
        assert!(
            matches!(err, ChainError::IoError(_)),
            "the peek reports its own open failure rather than the guest \
             probe reporting it later: {err}"
        );
        let text = err.to_string();
        assert!(text.contains("symbolic link"), "{text}");
        assert!(
            text.contains(&planted.display().to_string()),
            "names the path it refused: {text}"
        );

        // The same file named as an argument still opens through the link,
        // so the refusal is the origin and not the symlink.
        assert!(
            peek_is_vmdk_descriptor_from(&planted, PathOrigin::Argument).is_ok(),
            "an operator-typed path is opened as spelled"
        );
    }
}
