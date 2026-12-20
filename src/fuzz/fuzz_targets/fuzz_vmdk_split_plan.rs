//! Coverage-guided fuzzing for the split VMDK extent layout and its
//! descriptor emitter.
//!
//! `split_layout` and `build_split_descriptor` are pure functions in
//! the `vmdk` crate, and `plan_vmdk` in `crates/create` is not the way
//! in: it refuses both split subformats, because split create writes
//! several files from a host-plus-guest path rather than one
//! `MetadataPlan` of metadata writes. So the emitter is fuzzed where
//! it lives.
//!
//! The oracle is the round trip rather than a pinned image: emit a
//! descriptor, read it back with `parse_descriptor_extents`, and
//! require the extent count and every per-extent sector count to agree
//! with the `SplitLayout` that produced them. That needs no qemu, no
//! pinned baseline and no file on disk, and it is the one check
//! neither side's unit tests can make — a writer and a reader of the
//! same descriptor disagreeing is invisible to tests that exercise
//! only one of them.
//!
//! Both documented refusals are outcomes, not failures. A layout of
//! zero extents emits a descriptor with no extent lines, which the
//! parser refuses as `NoExtents`; past `MAX_EXTENTS` extents the
//! descriptor is well formed but still beyond what the guest
//! configuration page can carry, for `TooManyExtents`. Each is
//! asserted against the layout that must produce it, so a refusal
//! arriving for the wrong layout is a crash.
//!
//! **The virtual size is bounded, and must stay bounded.** Both of the
//! emitter's passes cost one iteration per extent, measuring as well
//! as writing, and nothing inside it bounds the extent count: a size
//! of `u64::MAX` yields 2^33 extents and hours of work in the
//! measuring call alone. An unbounded draw would not crash, it would
//! hang, and CI files a libFuzzer timeout as a crash against whatever
//! input was in hand. The envelope here is a little above
//! `MAX_EXTENTS`, which is enough to reach the parser's refusal from
//! above without ever leaving the microsecond range.
//!
//! Extent names are drawn from a safe alphabet on purpose. The
//! emitter copies `prefix` and `postfix` verbatim into a quoted field
//! and documents that refusing a name which is not UTF-8 or that
//! holds a `"`, CR or LF is the caller's obligation — the host's
//! `vmdk_flat_extent_path` is where that rule lives. Feeding such a
//! name here would assert the opposite of the contract.

#![no_main]
use libfuzzer_sys::fuzz_target;

use vmdk::{
    ExtentAccess, ExtentKind, ExtentParseError, SplitKind, SplitLayout, MAX_EXTENTS,
    SPLIT_EXTENT_SECTORS, SPLIT_HEADS, SPLIT_SECTORS_PER_TRACK,
};

/// Bytes the header draw needs: eight for the raw size, one for the
/// layout kind and the draw mode, one for the name length, and one for
/// the write offset.
const HEADER_BYTES: usize = 11;

/// Sector size every VMDK length in a descriptor is counted in.
const SECTOR: u64 = 512;

/// The extent count the drawn virtual size is capped at: a little
/// above `MAX_EXTENTS`, so the parser's `TooManyExtents` refusal is
/// reached from above while the emitter's per-extent passes stay
/// trivial.
const EXTENT_ENVELOPE: u64 = 70;

/// The largest virtual size drawn, in bytes.
const MAX_VIRTUAL_SIZE: u64 = EXTENT_ENVELOPE * SPLIT_EXTENT_SECTORS * SECTOR;

/// What the half-sized buffer is filled with before the emitter writes
/// into it. Not ASCII, so never a byte of a descriptor.
const SENTINEL: u8 = 0xaa;

/// Longest extent-name prefix drawn.
const MAX_NAME_BYTES: usize = 24;

/// Characters an extent name is built from. None of them is a `"`, a
/// CR or an LF, so every name drawn is one the emitter's caller
/// contract allows.
const NAME_ALPHABET: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789-_. ";

/// Extensions drawn for the extent files, including none at all: the
/// emitter copies the postfix verbatim and the parser has to read back
/// whatever that leaves in the quoted field.
const POSTFIXES: [&[u8]; 4] = [b".vmdk", b".VMDK", b".img", b""];

fuzz_target!(|data: &[u8]| {
    if data.len() < HEADER_BYTES {
        return;
    }

    let raw = u64::from_le_bytes(data[0..8].try_into().unwrap());
    let selector = data[8];
    let kind = if selector & 1 == 0 {
        SplitKind::Sparse
    } else {
        SplitKind::Flat
    };

    // Two draw modes. A size drawn flat across the envelope explores
    // the interior; one built from a whole number of extents plus a
    // small signed delta lands on and beside the extent boundary,
    // which is where the last-extent and cylinder arithmetic changes
    // answer and which a flat draw reaches only by accident.
    let virtual_size_bytes = if selector & 2 == 0 {
        raw % (MAX_VIRTUAL_SIZE + 1)
    } else {
        let extents = (raw & 0x7f) % (EXTENT_ENVELOPE + 1);
        let delta = ((raw >> 8) % (2 * SECTOR + 1)) as i64 - SECTOR as i64;
        let base = extents * SPLIT_EXTENT_SECTORS * SECTOR;
        base.saturating_add_signed(delta).min(MAX_VIRTUAL_SIZE)
    };

    let layout = vmdk::split_layout(virtual_size_bytes, kind);
    check_layout(&layout, virtual_size_bytes);

    let prefix = draw_name(data[9], &data[HEADER_BYTES..]);
    let postfix = POSTFIXES[(selector >> 2) as usize % POSTFIXES.len()];
    // A non-zero start offset is how the host composes a descriptor
    // into a buffer it has already begun, so the emitter is measured
    // and written at one as well as at zero.
    let offset = (data[10] % 8) as usize;

    let needed = vmdk::build_split_descriptor(&mut [], offset, &layout, &prefix, postfix);

    let mut buf = vec![0u8; offset + needed];
    let written = vmdk::build_split_descriptor(&mut buf, offset, &layout, &prefix, postfix);
    assert_eq!(
        written, needed,
        "the measuring pass sized {needed} bytes and the writing pass wrote {written}",
    );

    // The emitter has snprintf semantics: the length it reports is the
    // full length whatever buffer it was given, so a short buffer must
    // report the same as an empty one. It is not a prefix of the full
    // emit, because a field that would cross the end is skipped whole
    // rather than cut. What does hold is that every byte it wrote is
    // the full emit's byte at that index, and nothing before `offset`
    // is touched. The sentinel cannot be mistaken for a written byte:
    // every part of the descriptor is ASCII.
    let mut truncated = vec![SENTINEL; offset + needed / 2];
    let short_report =
        vmdk::build_split_descriptor(&mut truncated, offset, &layout, &prefix, postfix);
    assert_eq!(
        short_report, needed,
        "a half-sized buffer reported {short_report} bytes, an empty one {needed}",
    );
    for (index, byte) in truncated.iter().enumerate() {
        let allowed = *byte == SENTINEL || (index >= offset && *byte == buf[index]);
        assert!(
            allowed,
            "the half-sized emit wrote {byte:#04x} at {index}, which the full emit did not",
        );
    }

    let text = std::str::from_utf8(&buf[offset..offset + written])
        .expect("the emitter built a descriptor that is not UTF-8 from UTF-8 parts");
    check_round_trip(text, &layout, &prefix, postfix);
});

/// Build an extent-name prefix of up to `MAX_NAME_BYTES` from the
/// fuzzer's bytes, mapped into `NAME_ALPHABET`. The length varies so
/// that the descriptor's length varies with something other than the
/// extent count, which is what the measuring pass has to track.
fn draw_name(length_byte: u8, pool: &[u8]) -> Vec<u8> {
    let want = (length_byte as usize) % (MAX_NAME_BYTES + 1);
    let mut name = Vec::with_capacity(want);
    for idx in 0..want {
        let source = pool.get(idx).copied().unwrap_or(idx as u8);
        name.push(NAME_ALPHABET[source as usize % NAME_ALPHABET.len()]);
    }
    name
}

/// What the layout must say about itself whatever size produced it.
fn check_layout(layout: &SplitLayout, virtual_size_bytes: u64) {
    // The two restating assertions (this one and `cylinders` below) pin the
    // sector rounding and the absence of a 65535 cylinder clamp; the tiling
    // and bounds checks are the independent oracle.
    assert_eq!(
        layout.total_sectors,
        virtual_size_bytes.div_ceil(SECTOR),
        "total_sectors does not round the virtual size up to a sector",
    );
    assert_eq!(layout.heads, SPLIT_HEADS, "heads is not the fixed geometry");
    assert_eq!(
        layout.sectors, SPLIT_SECTORS_PER_TRACK,
        "sectors per track is not the fixed geometry",
    );
    assert!(
        layout.last_extent_sectors <= SPLIT_EXTENT_SECTORS,
        "the last extent holds {} sectors, more than a full extent ({SPLIT_EXTENT_SECTORS})",
        layout.last_extent_sectors,
    );
    // Emitted as `ddb.geometry.cylinders`, and deliberately unclamped.
    assert_eq!(
        layout.cylinders,
        layout.total_sectors / (SPLIT_HEADS as u64 * SPLIT_SECTORS_PER_TRACK as u64),
        "cylinders is not the truncated sectors-per-cylinder quotient",
    );
    assert_eq!(
        layout.sectors_of_extent(layout.extent_count),
        0,
        "an index past the last extent reported a sector count",
    );

    // Every sector of the disk lands in exactly one extent: no short
    // extent in the middle, no zero-length extent on the end, and
    // nothing left over.
    let mut summed = 0u64;
    for index in 0..layout.extent_count {
        let sectors = layout.sectors_of_extent(index);
        assert!(sectors > 0, "extent {index} of {} is empty", layout.extent_count);
        summed += sectors;
    }
    assert_eq!(
        summed, layout.total_sectors,
        "the extents hold {summed} sectors and the disk is {}",
        layout.total_sectors,
    );
}

/// The round trip: what the parser reads back must be the layout that
/// was written, or the documented refusal for a layout that cannot be
/// read back at all.
fn check_round_trip(text: &str, layout: &SplitLayout, prefix: &[u8], postfix: &[u8]) {
    let (expected_kind, tag) = match layout.kind {
        SplitKind::Sparse => (ExtentKind::Sparse, "s"),
        SplitKind::Flat => (ExtentKind::Flat, "f"),
    };
    // Both come from the safe alphabet and the fixed postfixes.
    let prefix = std::str::from_utf8(prefix).expect("a drawn prefix is ASCII");
    let postfix = std::str::from_utf8(postfix).expect("a postfix is ASCII");

    match vmdk::parse_descriptor_extents(text) {
        Ok(parsed) => {
            assert!(
                layout.extent_count > 0 && layout.extent_count <= MAX_EXTENTS as u64,
                "a layout of {} extents was read back rather than refused",
                layout.extent_count,
            );
            assert_eq!(
                parsed.len() as u64,
                layout.extent_count,
                "the descriptor reads back as {} extents and the layout has {}",
                parsed.len(),
                layout.extent_count,
            );
            for (index, extent) in parsed.iter().enumerate() {
                assert_eq!(
                    extent.size_sectors,
                    layout.sectors_of_extent(index as u64),
                    "extent {index} reads back as {} sectors and the layout has {}",
                    extent.size_sectors,
                    layout.sectors_of_extent(index as u64),
                );
                assert_eq!(extent.kind, expected_kind, "extent {index}: wrong storage kind");
                assert_eq!(extent.access, ExtentAccess::Rw, "extent {index}: wrong access mode");
                // One-based and padded to at least three digits, so the
                // thousandth extent is `-s1000`: the rule the differential
                // fuzzer's info normaliser matches extent names by.
                let expected_name = format!("{prefix}-{tag}{:03}{postfix}", index + 1);
                assert_eq!(
                    extent.filename, expected_name,
                    "extent {index} reads back under the wrong name",
                );
                assert_eq!(
                    extent.offset_sectors, 0,
                    "extent {index} starts {} sectors into its own file",
                    extent.offset_sectors,
                );
            }
        }
        Err(ExtentParseError::NoExtents) => assert_eq!(
            layout.extent_count, 0,
            "a {}-extent descriptor was refused as holding none",
            layout.extent_count,
        ),
        Err(ExtentParseError::TooManyExtents) => assert!(
            layout.extent_count > MAX_EXTENTS as u64,
            "a {}-extent descriptor was refused as holding more than MAX_EXTENTS ({MAX_EXTENTS})",
            layout.extent_count,
        ),
        Err(other) => panic!(
            "the emitter wrote a {}-extent descriptor its own parser refuses: {other:?}",
            layout.extent_count,
        ),
    }
}
