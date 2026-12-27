//! Text descriptor builders, and the exact-text tests that pin them.

use crate::{format_u64, format_u64_padded, SplitKind, SplitLayout};

/// A write cursor over a descriptor buffer.
///
/// Every builder here measures as well as writes: called with a buffer
/// too small -- an empty one, for a caller sizing its allocation --
/// it writes nothing past the end and still returns the length the
/// descriptor needs. So a put past the end advances the cursor without
/// writing, rather than refusing or truncating.
struct DescriptorCursor<'a> {
    buf: &'a mut [u8],
    pos: usize,
}

impl<'a> DescriptorCursor<'a> {
    fn new(buf: &'a mut [u8], offset: usize) -> Self {
        DescriptorCursor { buf, pos: offset }
    }

    fn put(&mut self, bytes: &[u8]) {
        let end = self.pos.saturating_add(bytes.len());
        if let Some(dst) = self.buf.get_mut(self.pos..end) {
            dst.copy_from_slice(bytes);
        }
        self.pos = end;
    }

    fn put_u64(&mut self, val: u64) {
        let mut digits = [0u8; 20];
        let formatted = format_u64(val, &mut digits);
        let end = self.pos.saturating_add(formatted.len());
        if let Some(dst) = self.buf.get_mut(self.pos..end) {
            dst.copy_from_slice(formatted);
        }
        self.pos = end;
    }

    /// Bytes written since `offset`.
    fn written(&self, offset: usize) -> usize {
        self.pos.saturating_sub(offset)
    }
}

/// Write the opening lines every descriptor shares, through the blank
/// line that separates them from the extent description.
///
/// `parent_cid` of `None` writes the `ffffffff` sentinel, which is what
/// a descriptor with no parent records. `parent_file_name_hint` adds
/// the line that names the parent; a descriptor without a parent omits
/// it rather than writing it empty.
fn put_descriptor_header(
    cursor: &mut DescriptorCursor,
    create_type: &[u8],
    parent_cid: Option<u32>,
    parent_file_name_hint: Option<&[u8]>,
) {
    cursor.put(b"# Disk DescriptorFile\n");
    cursor.put(b"version=1\n");
    cursor.put(b"CID=fffffffe\n");
    cursor.put(b"parentCID=");
    match parent_cid {
        None => cursor.put(b"ffffffff"),
        Some(cid) => {
            let mut hex = [0u8; 8];
            cursor.put(format_u32_hex8(cid, &mut hex));
        }
    }
    cursor.put(b"\n");
    cursor.put(b"createType=\"");
    cursor.put(create_type);
    cursor.put(b"\"\n");
    if let Some(hint) = parent_file_name_hint {
        cursor.put(b"parentFileNameHint=\"");
        cursor.put(hint);
        cursor.put(b"\"\n");
    }
    cursor.put(b"\n");
}

/// The extent name instar writes for a sparse single-extent VMDK,
/// whatever the output file is really called (#823).
const SPARSE_EXTENT_NAME: &[u8] = b"output.vmdk";

/// What distinguishes one single-extent descriptor from another.
///
/// `monolithicSparse`, `streamOptimized` and `monolithicFlat` differ
/// only in these fields; everything else about the three is the same
/// text, which is why they are one builder.
struct SingleExtentDescriptor<'a> {
    create_type: &'a [u8],
    parent_cid: Option<u32>,
    parent_file_name_hint: Option<&'a [u8]>,
    capacity_sectors: u64,
    /// `None` is a sparse extent, stored under [`SPARSE_EXTENT_NAME`];
    /// `Some(name)` is a flat extent, stored in `name` from offset zero.
    flat_filename: Option<&'a [u8]>,
}

/// Build a one-extent descriptor into `buf` at `offset`. Returns the
/// number of bytes the descriptor needs, written or not.
fn build_single_extent_descriptor(
    buf: &mut [u8],
    offset: usize,
    spec: &SingleExtentDescriptor,
) -> usize {
    let mut cursor = DescriptorCursor::new(buf, offset);

    put_descriptor_header(
        &mut cursor,
        spec.create_type,
        spec.parent_cid,
        spec.parent_file_name_hint,
    );

    cursor.put(b"# Extent description\n");
    cursor.put(b"RW ");
    cursor.put_u64(spec.capacity_sectors);
    match spec.flat_filename {
        None => {
            cursor.put(b" SPARSE \"");
            cursor.put(SPARSE_EXTENT_NAME);
            cursor.put(b"\"\n");
        }
        Some(name) => {
            cursor.put(b" FLAT \"");
            cursor.put(name);
            cursor.put(b"\" 0\n");
        }
    }
    cursor.put(b"\n# The Disk Data Base\n");
    cursor.put(b"#DDB\n");

    cursor.written(offset)
}

/// Build a streamOptimized descriptor into `buf` starting at `offset`.
/// Returns the number of bytes written.
pub fn build_streamoptimized_descriptor(
    buf: &mut [u8],
    offset: usize,
    capacity_sectors: u64,
) -> usize {
    build_single_extent_descriptor(
        buf,
        offset,
        &SingleExtentDescriptor {
            create_type: b"streamOptimized",
            parent_cid: None,
            parent_file_name_hint: None,
            capacity_sectors,
            flat_filename: None,
        },
    )
}

/// Build a monolithicSparse descriptor into `buf` starting at
/// `offset`. Returns the number of bytes written.
///
/// The descriptor contains the minimum fields needed for
/// interoperability: version, CID, parentCID, createType, and
/// an extent description.
pub fn build_descriptor(buf: &mut [u8], offset: usize, capacity_sectors: u64) -> usize {
    build_single_extent_descriptor(
        buf,
        offset,
        &SingleExtentDescriptor {
            create_type: b"monolithicSparse",
            parent_cid: None,
            parent_file_name_hint: None,
            capacity_sectors,
            flat_filename: None,
        },
    )
}

/// Build a monolithicSparse or streamOptimized descriptor that names a
/// backing file. Returns the number of bytes written.
///
/// `parent_cid` carries the parent's own `CID` where the caller could
/// read it; `None` writes the `0xdeadbeef` sentinel, for a backing file
/// in a format that has no CID or whose descriptor would not parse.
/// Note that this is not the same `None` as the header's: a descriptor
/// naming a parent never writes the no-parent sentinel.
pub fn build_descriptor_with_backing(
    buf: &mut [u8],
    offset: usize,
    capacity_sectors: u64,
    stream_optimized: bool,
    parent_path: &[u8],
    parent_cid: Option<u32>,
) -> usize {
    build_single_extent_descriptor(
        buf,
        offset,
        &SingleExtentDescriptor {
            create_type: if stream_optimized {
                b"streamOptimized"
            } else {
                b"monolithicSparse"
            },
            parent_cid: Some(parent_cid.unwrap_or(0xdead_beef)),
            parent_file_name_hint: Some(parent_path),
            capacity_sectors,
            flat_filename: None,
        },
    )
}

/// Build a monolithicFlat descriptor into `buf` starting at
/// `offset`. Returns the number of bytes written.
///
/// `flat_filename` is the bare filename of the flat extent file
/// (e.g. `b"output-flat.vmdk"`). The descriptor is written as
/// pure ASCII text -- no binary header is needed for flat images.
pub fn build_flat_descriptor(
    buf: &mut [u8],
    offset: usize,
    capacity_sectors: u64,
    flat_filename: &[u8],
) -> usize {
    build_single_extent_descriptor(
        buf,
        offset,
        &SingleExtentDescriptor {
            create_type: b"monolithicFlat",
            parent_cid: None,
            parent_file_name_hint: None,
            capacity_sectors,
            flat_filename: Some(flat_filename),
        },
    )
}

/// Format a `u32` as a fixed-width eight-character lowercase hex
/// string, which is how qemu-img writes `CID` and `parentCID`.
///
/// Shared with `create` and `rebase`, which each carried a copy: one
/// building a descriptor, one rewriting an existing descriptor's
/// `parentCID` line, both having to agree with what a reader parses.
pub fn format_u32_hex8(val: u32, buf: &mut [u8; 8]) -> &[u8] {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    for (i, slot) in buf.iter_mut().enumerate() {
        let nibble = (val >> ((7 - i) * 4)) & 0xf;
        *slot = HEX[nibble as usize];
    }
    &buf[..]
}

/// Build a `twoGbMaxExtentSparse` or `twoGbMaxExtentFlat` descriptor into
/// `buf` starting at `offset`. Returns the number of bytes the descriptor
/// needs.
///
/// Like the other descriptor builders this has `snprintf` semantics: the
/// cursor advances past the end of the buffer but bytes are copied only
/// when they fit, so the return value is the full length whatever buffer
/// was given. Call it once with an empty slice to measure, allocate, and
/// call it again to write. That matters more here than for the
/// single-extent descriptors, because the length grows with the number of
/// extents and is not bounded by a constant.
///
/// Extent files are named `<prefix>-s<NNN><postfix>` for a sparse layout
/// and `<prefix>-f<NNN><postfix>` for a flat one, where `NNN` is the
/// one-based extent number zero-padded to at least three digits. `prefix`
/// is the base name without extension (e.g. `b"image"`) and `postfix` is
/// the extension including its dot (e.g. `b".vmdk"`). The geometry is
/// taken from `layout`, and the `CID` is a fixed value rather than the
/// random one qemu writes, so output is reproducible.
///
/// `prefix` and `postfix` are copied verbatim into a quoted field on a
/// newline-terminated line, so the caller must reject a name that is not
/// UTF-8 or that holds a `"`, CR or LF: such a name would name a file
/// other than the extent, or close the quote and add descriptor lines of
/// its own. `vmdk_flat_extent_path` in the host already refuses exactly
/// those for the single-extent subformat, and is the rule to follow.
///
/// Both passes cost one iteration per extent, measuring as well as
/// writing, and nothing here bounds `layout.extent_count`: a virtual
/// size of `u64::MAX` yields 2^33 extents and hours of work in the
/// measuring call alone. A caller must bound the virtual size before it
/// measures, not only before it writes. That matters most for a size
/// derived from an image rather than from an argument.
///
/// Two further bounds are the caller's, and both are narrower than the
/// cost bound. A layout of zero extents emits a descriptor with no
/// extent lines at all, which `parse_descriptor_extents` refuses as
/// `NoExtents`, so a caller must refuse a zero virtual size rather than
/// write a descriptor instar cannot read. And past `MAX_EXTENTS`
/// extents the descriptor is well formed but still unreadable here, for
/// `TooManyExtents`: the read side is capped by the guest configuration
/// page and the write side is not, so a caller that wants its own
/// output readable must bound `extent_count` at `MAX_EXTENTS`.
pub fn build_split_descriptor(
    buf: &mut [u8],
    offset: usize,
    layout: &SplitLayout,
    prefix: &[u8],
    postfix: &[u8],
) -> usize {
    let mut cursor = DescriptorCursor::new(buf, offset);

    // `trailer` closes the quoted name and ends the line: a flat extent
    // line carries the start offset qemu writes, a sparse one does not.
    let (create_type, keyword, tag, trailer): (&[u8], &[u8], &[u8], &[u8]) = match layout.kind {
        SplitKind::Sparse => (b"twoGbMaxExtentSparse", b" SPARSE \"", b"-s", b"\"\n"),
        SplitKind::Flat => (b"twoGbMaxExtentFlat", b" FLAT \"", b"-f", b"\" 0\n"),
    };

    put_descriptor_header(&mut cursor, create_type, None, None);
    cursor.put(b"# Extent description\n");

    let mut num_buf = [0u8; 20];
    let mut index = 0u64;
    while index < layout.extent_count {
        cursor.put(b"RW ");
        cursor.put_u64(layout.sectors_of_extent(index));
        cursor.put(keyword);
        cursor.put(prefix);
        cursor.put(tag);
        // index < extent_count <= 2^33, so index + 1 cannot overflow.
        cursor.put(format_u64_padded(index + 1, 3, &mut num_buf));
        cursor.put(postfix);
        cursor.put(trailer);
        index += 1;
    }

    cursor.put(b"\n# The Disk Data Base\n");
    cursor.put(b"#DDB\n\n");
    cursor.put(b"ddb.virtualHWVersion = \"4\"\n");
    cursor.put(b"ddb.geometry.cylinders = \"");
    cursor.put_u64(layout.cylinders);
    cursor.put(b"\"\n");
    cursor.put(b"ddb.geometry.heads = \"");
    cursor.put_u64(layout.heads as u64);
    cursor.put(b"\"\n");
    cursor.put(b"ddb.geometry.sectors = \"");
    cursor.put_u64(layout.sectors as u64);
    cursor.put(b"\"\n");
    cursor.put(b"ddb.adapterType = \"ide\"\n");
    cursor.put(b"ddb.toolsVersion = \"2147483647\"\n");

    cursor.written(offset)
}

/// The exact bytes each single-extent descriptor shape must carry.
///
/// Four builders and five shapes were written out longhand before they
/// shared a core, so these expectations are transcribed from the text
/// those four emitted rather than from what the shared core produces.
/// That is what makes them an oracle: a core that agreed with itself
/// but not with the descriptors already in the wild would fail here.
#[cfg(test)]
mod descriptor_text {
    use super::*;

    /// Comfortably larger than any descriptor here; `no_std`, so the
    /// caller owns the buffer.
    const CAP: usize = 1024;

    /// Render a descriptor into `buf`, measuring first, so the test
    /// also proves the measure pass agrees with the write pass.
    fn render(buf: &mut [u8; CAP], build: impl Fn(&mut [u8]) -> usize) -> &str {
        let needed = build(&mut []);
        assert!(needed <= CAP, "descriptor needs {needed} bytes");
        let written = build(&mut buf[..needed]);
        assert_eq!(needed, written, "measured length differs from written");
        core::str::from_utf8(&buf[..needed]).expect("descriptors are ASCII")
    }

    #[test]
    fn monolithic_sparse() {
        let mut buf = [0u8; CAP];
        let text = render(&mut buf, |b| build_descriptor(b, 0, 4_194_304));
        assert_eq!(
            "# Disk DescriptorFile\n\
             version=1\n\
             CID=fffffffe\n\
             parentCID=ffffffff\n\
             createType=\"monolithicSparse\"\n\
             \n\
             # Extent description\n\
             RW 4194304 SPARSE \"output.vmdk\"\n\
             \n\
             # The Disk Data Base\n\
             #DDB\n",
            text
        );
    }

    #[test]
    fn stream_optimized() {
        let mut buf = [0u8; CAP];
        let text = render(&mut buf, |b| build_streamoptimized_descriptor(b, 0, 2048));
        assert_eq!(
            "# Disk DescriptorFile\n\
             version=1\n\
             CID=fffffffe\n\
             parentCID=ffffffff\n\
             createType=\"streamOptimized\"\n\
             \n\
             # Extent description\n\
             RW 2048 SPARSE \"output.vmdk\"\n\
             \n\
             # The Disk Data Base\n\
             #DDB\n",
            text
        );
    }

    #[test]
    fn monolithic_flat_names_its_extent_and_its_offset() {
        let mut buf = [0u8; CAP];
        let text = render(&mut buf, |b| {
            build_flat_descriptor(b, 0, 2048, b"output-flat.vmdk")
        });
        assert_eq!(
            "# Disk DescriptorFile\n\
             version=1\n\
             CID=fffffffe\n\
             parentCID=ffffffff\n\
             createType=\"monolithicFlat\"\n\
             \n\
             # Extent description\n\
             RW 2048 FLAT \"output-flat.vmdk\" 0\n\
             \n\
             # The Disk Data Base\n\
             #DDB\n",
            text
        );
    }

    /// A parent's own CID, where the caller could read it. The hint
    /// line follows `createType` and comes before the blank line,
    /// which is the order `rebase`'s descriptor rewriter depends on:
    /// it scans for `CID=` and inserts the parent lines after it.
    #[test]
    fn backing_file_with_the_parents_cid() {
        let mut buf = [0u8; CAP];
        let text = render(&mut buf, |b| {
            build_descriptor_with_backing(b, 0, 1024, false, b"../parent.vmdk", Some(0x1234_abcd))
        });
        assert_eq!(
            "# Disk DescriptorFile\n\
             version=1\n\
             CID=fffffffe\n\
             parentCID=1234abcd\n\
             createType=\"monolithicSparse\"\n\
             parentFileNameHint=\"../parent.vmdk\"\n\
             \n\
             # Extent description\n\
             RW 1024 SPARSE \"output.vmdk\"\n\
             \n\
             # The Disk Data Base\n\
             #DDB\n",
            text
        );
    }

    /// No readable CID falls back to the sentinel, and never to the
    /// no-parent `ffffffff`: a descriptor naming a parent must not
    /// claim to have none.
    #[test]
    fn backing_file_without_a_readable_cid() {
        let mut buf = [0u8; CAP];
        let text = render(&mut buf, |b| {
            build_descriptor_with_backing(b, 0, 1024, true, b"parent.vmdk", None)
        });
        assert!(text.contains("parentCID=deadbeef\n"), "{text}");
        assert!(text.contains("createType=\"streamOptimized\"\n"), "{text}");
        assert!(!text.contains("ffffffff"), "{text}");
    }

    /// A buffer one byte short still reports the length needed, which
    /// is how a caller sizes its allocation, and writes nothing past
    /// its end.
    ///
    /// It does not write nothing: a chunk that fits is written whole
    /// and a chunk that would overflow is skipped **entirely**, rather
    /// than contributing the part that fits. So a buffer one byte
    /// short of the whole descriptor is short of the final `#DDB`
    /// line, all five bytes of it, and the four bytes it could have
    /// held are left alone. That is why a caller measures first rather
    /// than checking the return value against the buffer it passed.
    #[test]
    fn a_short_buffer_reports_the_length_and_stays_in_bounds() {
        const LAST_CHUNK: &[u8] = b"#DDB\n";

        let needed = build_descriptor(&mut [], 0, 4_194_304);
        let mut buf = [0xAAu8; CAP];
        let short = needed - 1;
        assert_eq!(needed, build_descriptor(&mut buf[..short], 0, 4_194_304));

        assert!(
            buf[short..].iter().all(|&byte| byte == 0xAA),
            "wrote past the end of the buffer"
        );
        assert!(buf[..short].starts_with(b"# Disk DescriptorFile\n"));

        let skipped_at = needed - LAST_CHUNK.len();
        assert!(
            buf[..skipped_at].ends_with(b"# The Disk Data Base\n"),
            "the chunk before the skipped one is missing"
        );
        assert!(
            buf[skipped_at..].iter().all(|&byte| byte == 0xAA),
            "a chunk that did not fit was written in part"
        );
    }

    /// Writing at an offset reports only the descriptor's own length,
    /// and leaves what came before it alone.
    #[test]
    fn an_offset_is_not_counted_in_the_length() {
        let needed = build_descriptor(&mut [], 0, 64);
        let mut buf = [0xAAu8; CAP];
        assert_eq!(needed, build_descriptor(&mut buf, 512, 64));
        assert!(
            buf[..512].iter().all(|&byte| byte == 0xAA),
            "the prefix was written to"
        );
        assert_eq!(b'#', buf[512]);
    }

    /// The hex formatter `create` and `rebase` both used to carry.
    #[test]
    fn cid_hex_is_eight_lowercase_digits() {
        let mut buf = [0u8; 8];
        assert_eq!(b"00000000", format_u32_hex8(0, &mut buf));
        assert_eq!(b"ffffffff", format_u32_hex8(0xffff_ffff, &mut buf));
        assert_eq!(b"deadbeef", format_u32_hex8(0xdead_beef, &mut buf));
        assert_eq!(b"0000000f", format_u32_hex8(0xf, &mut buf));
    }
}
