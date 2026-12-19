//! Coverage-guided fuzzing for the multi-extent VMDK descriptor parser.
//!
//! `fuzz_vmdk_header` covers the binary header and the older key=value
//! descriptor walk; neither of those reaches `parse_descriptor_extents`
//! or `parse_extent_line`, which are the read side of every
//! multi-extent descriptor instar opens and had inline unit tests only.
//!
//! The same text is fed twice: once as `String::from_utf8_lossy`, so
//! arbitrary bytes reach the parser with their invalid sequences
//! replaced, and once through `str::from_utf8` so that an input which
//! is already valid UTF-8 is parsed as the exact bytes libFuzzer chose
//! rather than as a replaced copy. The two differ wherever the input
//! holds a multi-byte sequence: lossy substitution changes the byte
//! length of a filename slice, which is what the quoted-field scan
//! measures.
//!
//! Three properties are asserted on top of the absence of a panic:
//!
//!   1. A successful parse holds at most `MAX_EXTENTS` extents, every
//!      index below `len()` yields one, and `get(len())` yields none.
//!      `ParsedExtents` hands out slices borrowed from the descriptor
//!      text, so every accessor is walked — including the filename,
//!      which is read byte by byte — to put a miscounted slice in
//!      front of the sanitiser rather than leaving it to a later
//!      caller.
//!   2. The two entry points agree. Re-parsing each extent-shaped line
//!      on its own must give field for field what the whole-descriptor
//!      walk recorded for it, so a line the collection accepted cannot
//!      be one `parse_extent_line` refuses, and the positional fields
//!      cannot shift between the two paths.
//!   3. A `ZERO` extent is the only kind allowed an empty filename.
//!      That is the parser's own documented rule, and the shape most
//!      likely to hand a caller a name it then opens.
//!
//! Every error is a valid outcome: the parser is strict by design, so
//! libFuzzer's oracle here is the properties above plus the panic.

#![no_main]
use libfuzzer_sys::fuzz_target;

use vmdk::{ExtentKind, ParsedExtents, MAX_EXTENTS};

fuzz_target!(|data: &[u8]| {
    let lossy = String::from_utf8_lossy(data);
    exercise(&lossy);

    if let Ok(text) = std::str::from_utf8(data) {
        exercise(text);
    }
});

/// Parse `text` through both entry points and check the three
/// properties the module comment states.
fn exercise(text: &str) {
    let parsed = match vmdk::parse_descriptor_extents(text) {
        Ok(parsed) => parsed,
        Err(_) => {
            // A refused descriptor still has its lines handed to the
            // single-line entry point, which is reachable on its own
            // and must not panic on a line the collection walk never
            // got to.
            for line in extent_lines(text) {
                let _ = vmdk::parse_extent_line(line);
            }
            return;
        }
    };

    check_accessors(&parsed);
    check_line_agreement(text, &parsed);
}

/// Property 1: the collection's bounds and its borrowed slices.
fn check_accessors(parsed: &ParsedExtents<'_>) {
    let count = parsed.len();
    assert!(
        count <= MAX_EXTENTS,
        "parsed {count} extents, above MAX_EXTENTS ({MAX_EXTENTS})",
    );
    assert_eq!(parsed.is_empty(), count == 0, "is_empty disagrees with len {count}");
    assert!(
        parsed.get(count).is_none(),
        "get({count}) yielded an extent past the parsed count",
    );
    assert_eq!(parsed.iter().count(), count, "iter() yielded a different count to len()");

    for idx in 0..count {
        let extent = parsed
            .get(idx)
            .unwrap_or_else(|| panic!("get({idx}) yielded nothing below the parsed count {count}"));

        // Read every field, and the filename byte by byte. The sum
        // goes through `black_box` so the reads survive optimisation:
        // a slice whose bounds escaped the descriptor text has to be
        // touched to fault, and an unread loop is a loop the compiler
        // may delete.
        std::hint::black_box((extent.access, extent.size_sectors, extent.offset_sectors));
        let mut name_bytes = 0usize;
        for byte in extent.filename.as_bytes() {
            name_bytes = name_bytes.wrapping_add(*byte as usize);
        }
        std::hint::black_box(name_bytes);

        // Property 3: only a ZERO extent may have no backing file.
        if extent.filename.is_empty() {
            assert_eq!(
                extent.kind,
                ExtentKind::Zero,
                "extent {idx} has no filename but is not a ZERO extent",
            );
        }
    }
}

/// Property 2: `parse_extent_line` agrees with the whole-descriptor
/// walk, line for line and field for field.
fn check_line_agreement(text: &str, parsed: &ParsedExtents<'_>) {
    assert_eq!(
        extent_lines(text).count(),
        parsed.len(),
        "the descriptor's extent lines and the parsed count disagree",
    );

    for (idx, line) in extent_lines(text).enumerate() {
        let extent = parsed
            .get(idx)
            .unwrap_or_else(|| panic!("extent line {idx} has no entry in a successful parse"));
        let single = vmdk::parse_extent_line(line).unwrap_or_else(|err| {
            panic!("extent line {idx} parsed in the descriptor walk but alone gives {err:?}")
        });

        assert_eq!(single.access, extent.access, "extent {idx}: access differs");
        assert_eq!(single.size_sectors, extent.size_sectors, "extent {idx}: size differs");
        assert_eq!(single.kind, extent.kind, "extent {idx}: kind differs");
        assert_eq!(single.filename, extent.filename, "extent {idx}: filename differs");
        assert_eq!(single.offset_sectors, extent.offset_sectors, "extent {idx}: offset differs");
    }
}

/// The lines `parse_descriptor_extents` treats as extent lines,
/// trimmed as it trims them. A second statement of the parser's own
/// selection rule, so that a line it starts or stops treating as an
/// extent shows up as a disagreement rather than passing unnoticed.
fn extent_lines(text: &str) -> impl Iterator<Item = &str> {
    text.lines().map(str::trim).filter(|line| {
        if line.is_empty() || line.starts_with('#') {
            return false;
        }
        matches!(
            line.split_ascii_whitespace().next(),
            Some("RW") | Some("RDONLY") | Some("NOACCESS")
        )
    })
}
