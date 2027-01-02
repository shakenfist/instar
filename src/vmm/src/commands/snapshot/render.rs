//! How `instar snapshot -l` prints a listing: qemu-img's table, in the
//! layout of the version being matched, or JSON.
//!
//! Reading the snapshot table happens in the guest, and launching that
//! guest belongs in the parent module.

use guest_protocol::guest_;

use crate::escape::{json_escape, terminal_safe};
use crate::size::format_size_human;
use crate::version;

/// Output format selector for [`SnapshotRenderer`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SnapshotOutputFormat {
    Human,
    Json,
}

/// Streaming renderer for `instar snapshot -l` output.
///
/// Human mode is byte-exact against `qemu-img snapshot -l` as
/// produced by qemu-img 10.0.8 (the v10 `dump_one_snapshot`
/// layout: column titles `VM_SIZE` / `VM_CLOCK` with underscores;
/// widths 7/16/8/19/15/10; uniform single-space separators;
/// 4-digit hours in the clock; `"--"` literal for absent
/// `icount`). The `Snapshot list:` prefix and the header row are
/// emitted lazily on the first `emit_snapshot` so an empty list
/// produces no output (also matching qemu-img).
///
/// JSON mode is an instar extension; field names mirror qemu's
/// QMP `SnapshotInfo` (kebab-case `vm-state-size`, `vm-clock`).
pub(super) struct SnapshotRenderer<'a, W: std::io::Write> {
    writer: &'a mut W,
    output_format: SnapshotOutputFormat,
    /// True until the first entry is emitted in human mode. Drives
    /// lazy header emission.
    first_entry_emitted: bool,
    /// True until the first JSON object is emitted. Drives the
    /// `,\n` inter-object separator.
    first_entry_json: bool,
    /// The qemu-img output profile being emulated. Drives the
    /// human-mode column layout, which qemu-img changed in 9.0.
    profile: version::OutputProfile,
}

impl<'a, W: std::io::Write> SnapshotRenderer<'a, W> {
    pub(super) fn new(
        writer: &'a mut W,
        output_format: &str,
        profile: &version::OutputProfile,
    ) -> Self {
        let fmt = match output_format {
            "json" => SnapshotOutputFormat::Json,
            _ => SnapshotOutputFormat::Human,
        };
        Self {
            writer,
            output_format: fmt,
            first_entry_emitted: false,
            first_entry_json: true,
            profile: profile.clone(),
        }
    }

    /// Write the format-specific opening (JSON only). Human mode
    /// holds the `Snapshot list:` prefix until the first emit so
    /// an empty list produces no output, matching qemu-img.
    pub(super) fn begin(&mut self) -> std::io::Result<()> {
        match self.output_format {
            SnapshotOutputFormat::Human => Ok(()),
            SnapshotOutputFormat::Json => write!(self.writer, "["),
        }
    }

    /// Write one snapshot record. Human mode lazily writes the
    /// `Snapshot list:` prefix and the header row on the first
    /// call. JSON mode writes one comma-separated object per
    /// snapshot.
    pub(super) fn emit_snapshot(
        &mut self,
        entry: &guest_::SnapshotEntryMessage,
    ) -> std::io::Result<()> {
        match self.output_format {
            SnapshotOutputFormat::Human => {
                let modern = self.profile.snapshot_underscored_columns;

                if !self.first_entry_emitted {
                    writeln!(self.writer, "Snapshot list:")?;
                    if modern {
                        writeln!(
                            self.writer,
                            "{:<7} {:<16} {:>8} {:>19} {:>15} {:>10}",
                            "ID", "TAG", "VM_SIZE", "DATE", "VM_CLOCK", "ICOUNT"
                        )?;
                    } else {
                        // Pre-9.0 qemu concatenates the fields with no
                        // separators at different widths, so this is a
                        // whole second layout rather than a title swap.
                        //
                        // The widths were derived by growing a tag past
                        // the field boundary against real qemu 8.2.2,
                        // not read off a sample row: 16/9 and 18/7
                        // render identically for every tag short enough
                        // to fit, and only diverge once the TAG column
                        // overflows and its padding disappears.
                        writeln!(
                            self.writer,
                            "{:<10}{:<16}{:>9}{:>20}{:>13}{:>11}",
                            "ID", "TAG", "VM SIZE", "DATE", "VM CLOCK", "ICOUNT"
                        )?;
                    }
                    self.first_entry_emitted = true;
                }

                let date_sec: u64 = ((entry.date_sec_hi as u64) << 32) | (entry.date_sec_lo as u64);
                let date_str = format_qemu_snapshot_date_local(date_sec);
                let vm_size_str = format_size_human(entry.vm_state_size, true);
                let clock_str = if modern {
                    format_qemu_snapshot_clock(entry.vm_clock_nsec)
                } else {
                    format_qemu_snapshot_clock_legacy(entry.vm_clock_nsec)
                };
                let icount_str = if entry.icount == u64::MAX {
                    "--".to_string()
                } else {
                    entry.icount.to_string()
                };

                // ID and TAG are left-justified to a minimum field
                // width measured in BYTES, matching qemu's C
                // printf("%-7s"/"%-16s"). Rust's `{:<7}` counts
                // chars, which diverges for multibyte UTF-8 names.
                // The right-aligned columns carry ASCII-only
                // generated strings, so `{:>N}` is safe there. The
                // reasoning is width-independent, so both layouts pad
                // the same way — only the widths differ.
                let (id_width, tag_width) = if modern {
                    (7usize, 16usize)
                } else {
                    (10usize, 16usize)
                };
                // Both columns are read from the image's snapshot table,
                // so they are escaped first and padded by the byte
                // length of what is actually printed, as above.
                let id = terminal_safe(&entry.id);
                let name = terminal_safe(&entry.name);
                let id_pad = " ".repeat(id_width.saturating_sub(id.len()));
                let tag_pad = " ".repeat(tag_width.saturating_sub(name.len()));

                if modern {
                    writeln!(
                        self.writer,
                        "{}{} {}{} {:>8} {:>19} {:>15} {:>10}",
                        id, id_pad, name, tag_pad, vm_size_str, date_str, clock_str, icount_str
                    )
                } else {
                    writeln!(
                        self.writer,
                        "{}{}{}{}{:>9}{:>20}{:>13}{:>11}",
                        id, id_pad, name, tag_pad, vm_size_str, date_str, clock_str, icount_str
                    )
                }
            }
            SnapshotOutputFormat::Json => {
                if !self.first_entry_json {
                    writeln!(self.writer, ",")?;
                } else {
                    writeln!(self.writer)?;
                }
                self.first_entry_json = false;

                let date_sec: u64 = ((entry.date_sec_hi as u64) << 32) | (entry.date_sec_lo as u64);
                let clock_sec: u64 = entry.vm_clock_nsec / 1_000_000_000;
                let clock_nsec: u64 = entry.vm_clock_nsec % 1_000_000_000;
                let icount_field = if entry.icount == u64::MAX {
                    "null".to_string()
                } else {
                    entry.icount.to_string()
                };

                write!(
                    self.writer,
                    "{{ \"id\": \"{}\", \"name\": \"{}\", \
                     \"vm-state-size\": {}, \
                     \"date\": {{ \"seconds\": {}, \"nanoseconds\": {} }}, \
                     \"vm-clock\": {{ \"seconds\": {}, \"nanoseconds\": {} }}, \
                     \"icount\": {} }}",
                    json_escape(&entry.id),
                    json_escape(&entry.name),
                    entry.vm_state_size,
                    date_sec,
                    entry.date_nsec,
                    clock_sec,
                    clock_nsec,
                    icount_field
                )
            }
        }
    }

    /// Write the format-specific closing. JSON mode emits `]\n`
    /// (closing bracket + newline) matching the empty-list shape
    /// `[]\n`. Human mode is a no-op — the last row's `writeln!`
    /// already produced its trailing newline.
    pub(super) fn finish(&mut self) -> std::io::Result<()> {
        match self.output_format {
            SnapshotOutputFormat::Human => Ok(()),
            SnapshotOutputFormat::Json => {
                if !self.first_entry_json {
                    writeln!(self.writer)?;
                }
                writeln!(self.writer, "]")
            }
        }
    }
}

/// Format the snapshot VM clock as `HHHH:MM:SS.mmm`.
///
/// qemu-img 10.0.8 emits 4-digit hours (zero-padded), 2-digit
/// minutes and seconds, and 3-digit milliseconds. The minutes
/// and seconds fields wrap inside the hour / minute (a 90-second
/// clock prints as `0000:01:30.000`, not `0000:00:90.000`).
fn format_qemu_snapshot_clock(vm_clock_nsec: u64) -> String {
    let total_ms: u64 = vm_clock_nsec / 1_000_000;
    let ms: u64 = total_ms % 1000;
    let total_s: u64 = total_ms / 1000;
    let s: u64 = total_s % 60;
    let total_m: u64 = total_s / 60;
    let m: u64 = total_m % 60;
    let h: u64 = total_m / 60;
    format!("{:04}:{:02}:{:02}.{:03}", h, m, s, ms)
}

/// Format the snapshot VM clock as `HH:MM:SS.mmm` for qemu-img
/// before 9.0.
///
/// Identical to [`format_qemu_snapshot_clock`] except that the hour
/// field is 2-digit rather than 4-digit — qemu widened it in 9.0
/// alongside the column-layout change. Hours are not wrapped at 100:
/// qemu's `%02d` is a minimum width, so a clock past 99 hours simply
/// prints wider, and this mirrors that.
fn format_qemu_snapshot_clock_legacy(vm_clock_nsec: u64) -> String {
    let total_ms: u64 = vm_clock_nsec / 1_000_000;
    let ms: u64 = total_ms % 1000;
    let total_s: u64 = total_ms / 1000;
    let s: u64 = total_s % 60;
    let total_m: u64 = total_s / 60;
    let m: u64 = total_m % 60;
    let h: u64 = total_m / 60;
    format!("{:02}:{:02}:{:02}.{:03}", h, m, s, ms)
}

/// Format a snapshot creation timestamp as
/// `YYYY-MM-DD HH:MM:SS` in local time, matching qemu-img's
/// `strftime("%Y-%m-%d %H:%M:%S", localtime(&date_sec))`.
///
/// A zero `date_sec` is fed through `localtime_r` like any other
/// value and renders the Unix epoch in local time, exactly as
/// qemu does. (An earlier early-return rendered a blank DATE
/// column for this hand-crafted-only input; it was removed for
/// byte-parity — see docs/snapshot.md.)
fn format_qemu_snapshot_date_local(date_sec: u64) -> String {
    // SAFETY: `localtime_r` writes a fully-initialised `tm` into
    // the stack-allocated buffer when given a valid time_t; we
    // pass a stack reference and the kernel-provided tzdata is
    // process-wide TLS, so no locking is required. `strftime`
    // reads the same `tm` and writes at most `buf.len()` bytes
    // into our stack buffer. Both calls are guaranteed not to
    // touch memory outside the values we pass.
    let t: libc::time_t = date_sec as libc::time_t;
    let mut tm: libc::tm = unsafe { std::mem::zeroed() };
    let mut buf = [0u8; 32];
    let written = unsafe {
        if libc::localtime_r(&t, &mut tm).is_null() {
            return String::new();
        }
        let fmt = b"%Y-%m-%d %H:%M:%S\0";
        libc::strftime(
            buf.as_mut_ptr() as *mut libc::c_char,
            buf.len(),
            fmt.as_ptr() as *const libc::c_char,
            &tm,
        )
    };
    if written == 0 {
        return String::new();
    }
    // `strftime`'s return value excludes the trailing nul.
    String::from_utf8_lossy(&buf[..written]).into_owned()
}

#[cfg(test)]
mod snapshot_renderer_tests {
    //! Unit tests for `SnapshotRenderer` in both output formats, and for
    //! the two clock formats.
    use super::*;

    // ================================================================
    // SnapshotRenderer tests.
    //
    // Human-mode fixtures are byte-exact against qemu-img 10.0.8's
    // `dump_one_snapshot` output (column titles `VM_SIZE`/`VM_CLOCK`
    // with underscores; widths 7/16/8/19/15/10; uniform single
    // separators; 4-digit hours; `"--"` for absent icount).
    // ================================================================

    fn snap(
        id: &str,
        name: &str,
        date_sec_hi: u32,
        date_sec_lo: u32,
        date_nsec: u32,
        vm_clock_nsec: u64,
        vm_state_size: u64,
        icount: u64,
    ) -> guest_::SnapshotEntryMessage {
        let msg = guest_protocol::snapshot_entry_message(
            id,
            name,
            0, // l1_table_offset
            0, // l1_size
            date_sec_hi,
            date_sec_lo,
            date_nsec,
            vm_clock_nsec,
            vm_state_size,
            0, // disk_size
            icount,
            0, // extra_data_size
        );
        match msg.payload {
            Some(guest_::GuestMessage_::Payload::SnapshotEntry(e)) => e,
            _ => panic!("snapshot_entry_message must wrap a SnapshotEntry payload"),
        }
    }

    /// Render human mode as the given qemu-img version would. The
    /// column layout changed in 9.0, so every human expectation below
    /// is version-specific.
    fn render_snapshot_human_as(
        entries: &[guest_::SnapshotEntryMessage],
        major: u32,
        minor: u32,
    ) -> Vec<u8> {
        let mut buf: Vec<u8> = Vec::new();
        {
            let profile = version::OutputProfile::for_version(version::Version::new(major, minor));
            let mut r = SnapshotRenderer::new(&mut buf, "human", &profile);
            r.begin().unwrap();
            for e in entries {
                r.emit_snapshot(e).unwrap();
            }
            r.finish().unwrap();
        }
        buf
    }

    fn render_snapshot_human(entries: &[guest_::SnapshotEntryMessage]) -> Vec<u8> {
        let mut buf: Vec<u8> = Vec::new();
        {
            let mut r = SnapshotRenderer::new(&mut buf, "human", &version::OutputProfile::newest());
            r.begin().unwrap();
            for e in entries {
                r.emit_snapshot(e).unwrap();
            }
            r.finish().unwrap();
        }
        buf
    }

    fn render_snapshot_json(entries: &[guest_::SnapshotEntryMessage]) -> Vec<u8> {
        let mut buf: Vec<u8> = Vec::new();
        {
            let mut r = SnapshotRenderer::new(&mut buf, "json", &version::OutputProfile::newest());
            r.begin().unwrap();
            for e in entries {
                r.emit_snapshot(e).unwrap();
            }
            r.finish().unwrap();
        }
        buf
    }

    #[test]
    fn snapshot_human_empty_list_emits_no_output() {
        // qemu-img produces zero output when nb_snapshots == 0
        // (it returns before the `Snapshot list:` prefix). instar
        // matches.
        let out = render_snapshot_human(&[]);
        assert!(out.is_empty(), "expected empty output, got {:?}", out);
    }

    #[test]
    fn snapshot_json_empty_list_emits_brackets() {
        // Empty JSON list: opening `[`, no entries, then `]\n`.
        let out = render_snapshot_json(&[]);
        assert_eq!(out, b"[]\n");
    }

    #[test]
    fn snapshot_human_single_snapshot_byte_exact() {
        // Reference fixture captured from `TZ=UTC qemu-img snapshot
        // -l` against a freshly-created qcow2 with one snapshot
        // (captured by a list-mode smoke test):
        // qemu-img 10.0.8 columns: 7/16/8/19/15/10 with single
        // space separators, VM_SIZE/VM_CLOCK underscores, 4-digit
        // hours, `--` for absent icount.
        //
        // date_sec=0 renders the epoch in local time (19 bytes
        // under any TZ), so the row shape is deterministic even
        // though the DATE text is TZ-dependent; this test asserts
        // only the TZ-independent parts of the row. The
        // date_sec_zero test below pins the DATE column itself
        // under TZ=UTC.
        let e = snap("1", "snap1", 0, 0, 0, 0, 0, 0);
        let out = render_snapshot_human(&[e]);
        let text = String::from_utf8(out).unwrap();
        // Prefix and header are present.
        assert!(text.starts_with("Snapshot list:\n"), "got: {:?}", text);
        assert!(
            text.contains(
                "ID      TAG               VM_SIZE                DATE        VM_CLOCK     ICOUNT"
            ),
            "header column titles do not match qemu-img v10 layout: {:?}",
            text
        );
        // Data row uses uniform separators and renders `0` (not `--`) for
        // present icount.
        assert!(
            text.contains("1       snap1                 0 B"),
            "row: {:?}",
            text
        );
        assert!(text.contains("0000:00:00.000"), "clock: {:?}", text);
        assert!(text.ends_with("          0\n"), "icount tail: {:?}", text);
    }

    #[test]
    fn snapshot_human_escapes_hostile_tag() {
        // A snapshot tag is image data: ESC must not reach the
        // terminal, a newline must not start a forged row, and the
        // padding is measured on the escaped text so the columns
        // after the tag still line up.
        let e = snap("1\x1b", "a\x1b[2J\nb", 0, 0, 0, 0, 0, 0);
        let text = String::from_utf8(render_snapshot_human(&[e])).unwrap();
        assert!(!text.contains('\x1b'), "raw ESC in: {text:?}");
        assert_eq!(text.lines().count(), 3, "forged row in: {text:?}");
        assert!(
            text.contains("1\\u{1b} a\\u{1b}[2J\\nb         0 B"),
            "row: {text:?}"
        );
    }

    #[test]
    fn snapshot_json_escapes_hostile_tag() {
        let e = snap("1", "a\x1b\"\u{202e}b", 0, 0, 0, 0, 0, 0);
        let text = String::from_utf8(render_snapshot_json(&[e])).unwrap();
        assert!(
            text.contains("\"name\": \"a\\u001b\\\"\\u202eb\""),
            "json: {text:?}"
        );
    }

    #[test]
    fn snapshot_human_pre_9_0_header_byte_exact() {
        // Captured from instar-testdata's static qemu-img builds:
        // every version from 6.0.0 through 8.2.2 emits this header,
        // and 9.0.0 onwards emits the underscored one. The fields are
        // concatenated with NO separators at widths 10/16/9/20/13/11,
        // giving a 79-character line against the modern layout's 80.
        let e = snap("9999", "short", 0, 0, 0, 0, 0, 0);
        let out = render_snapshot_human_as(&[e], 8, 2);
        let text = String::from_utf8(out).unwrap();
        assert!(text.starts_with("Snapshot list:\n"), "got: {:?}", text);

        let header = text.lines().nth(1).unwrap();
        assert_eq!(
            header,
            "ID        TAG               VM SIZE                DATE     VM CLOCK     ICOUNT"
        );
        assert_eq!(header.len(), 79, "pre-9.0 header is 79 bytes");

        // ID padded to 10, TAG to 16, then VM SIZE right-aligned in
        // 9 — 11 + 6 = 17 spaces sit between "short" and "0 B".
        // (10/18/7 gives the same 17 here; only an overflowing tag
        // tells the two splits apart.)
        assert!(
            text.contains("9999      short                 0 B"),
            "row: {:?}",
            text
        );
        // 2-digit hours below 9.0, not the 4-digit `0000:00:00.000`.
        assert!(text.contains(" 00:00:00.000"), "clock: {:?}", text);
        assert!(!text.contains("0000:00:00.000"), "clock: {:?}", text);
        assert!(text.ends_with("          0\n"), "icount tail: {:?}", text);
    }

    #[test]
    fn snapshot_human_overflowing_tag_pins_the_column_widths() {
        // A tag longer than the TAG field is the ONLY input that
        // distinguishes the real pre-9.0 widths (10/16/9/...) from the
        // 18/7 split that renders identically for every tag that fits:
        // 16+9 == 18+7. Once the tag overflows, its padding vanishes
        // and only the VM SIZE width remains, so the gap collapses to
        // 6 characters ("      0 B") under either layout.
        //
        // Measured against real qemu 8.2.2 and 9.0.0 by growing a tag
        // from 1 to 40 characters; both saturate at a 6-character gap.
        for (major, minor) in [(8, 2), (9, 0)] {
            let long_tag = "a".repeat(40);
            let out =
                render_snapshot_human_as(&[snap("1", &long_tag, 0, 0, 0, 0, 0, 0)], major, minor);
            let text = String::from_utf8(out).unwrap();
            let row = text.lines().nth(2).unwrap();
            assert!(
                row.contains(&format!("{long_tag}      0 B")),
                "{major}.{minor}: an overflowing tag must be followed by \
                 exactly six spaces before the VM SIZE column; got {row:?}"
            );
        }
    }

    #[test]
    fn snapshot_human_layout_switches_at_9_0() {
        // The boundary itself: 8.2 is the last old-layout version and
        // 9.0 the first new one. Measured, not inferred.
        let old = String::from_utf8(render_snapshot_human_as(
            &[snap("1", "snap1", 0, 0, 0, 0, 0, 0)],
            8,
            2,
        ))
        .unwrap();
        assert!(old.contains("VM SIZE"), "8.2 uses spaces: {:?}", old);
        assert!(!old.contains("VM_SIZE"), "8.2 uses spaces: {:?}", old);

        let new = String::from_utf8(render_snapshot_human_as(
            &[snap("1", "snap1", 0, 0, 0, 0, 0, 0)],
            9,
            0,
        ))
        .unwrap();
        assert!(new.contains("VM_SIZE"), "9.0 uses underscores: {:?}", new);
        assert!(!new.contains("VM SIZE"), "9.0 uses underscores: {:?}", new);
    }

    #[test]
    fn snapshot_legacy_clock_is_two_digit_hours() {
        // 90 seconds wraps into the minute field in both layouts; the
        // only difference is the hour width.
        assert_eq!(
            format_qemu_snapshot_clock_legacy(90_000_000_000),
            "00:01:30.000"
        );
        assert_eq!(format_qemu_snapshot_clock(90_000_000_000), "0000:01:30.000");
        // Past 9 hours the legacy field is still 2-digit.
        assert_eq!(
            format_qemu_snapshot_clock_legacy(36_000_000_000_000),
            "10:00:00.000"
        );
    }

    #[test]
    fn snapshot_human_two_snapshots_byte_exact() {
        // Two entries, deterministic vm_state_size and clock to
        // pin the per-row format.
        let e1 = snap("1", "first", 0, 0, 0, 0, 0, 0);
        let e2 = snap("2", "second", 0, 0, 0, 0, 0, 0);
        let out = render_snapshot_human(&[e1, e2]);
        let text = String::from_utf8(out).unwrap();
        // Prefix + header + 2 data rows = 4 lines.
        assert_eq!(text.matches('\n').count(), 4, "got: {:?}", text);
        assert!(text.contains("1       first"), "row 1: {:?}", text);
        assert!(text.contains("2       second"), "row 2: {:?}", text);
    }

    #[test]
    fn snapshot_json_two_snapshots_comma_separated() {
        let e1 = snap("1", "first", 0, 0, 0, 0, 0, 0);
        let e2 = snap("2", "second", 0, 0, 0, 0, 0, 0);
        let out = render_snapshot_json(&[e1, e2]);
        let text = String::from_utf8(out).unwrap();
        // Opening `[`, newline before first object, comma+newline
        // separator, newline before `]\n`.
        assert!(text.starts_with("[\n{"), "head: {:?}", text);
        assert!(text.contains("},\n{"), "separator: {:?}", text);
        assert!(text.ends_with("\n]\n"), "tail: {:?}", text);
        // Both ids present.
        assert!(text.contains("\"id\": \"1\""));
        assert!(text.contains("\"id\": \"2\""));
    }

    #[test]
    fn snapshot_human_date_sec_zero_renders_epoch() {
        // qemu feeds a zero `date_sec` through `localtime` and
        // renders the Unix epoch in local time; instar matches.
        // Pin TZ=UTC (the integration tests' convention for the
        // local-time DATE column) so the rendered string is
        // deterministic, and call tzset() so libc re-reads the
        // variable. (The libc crate does not expose tzset on
        // unix targets, so declare it directly.)
        extern "C" {
            fn tzset();
        }
        std::env::set_var("TZ", "UTC");
        // SAFETY: tzset() takes no arguments, touches only libc's
        // process-global timezone state, and is called here after
        // TZ is pinned so the subsequent localtime_r reads the
        // test's timezone rather than the host's.
        unsafe { tzset() };
        let e = snap("1", "x", 0, 0, 0, 0, 0, 0);
        let out = render_snapshot_human(&[e]);
        let text = String::from_utf8(out).unwrap();
        // Locate the data row (line 2, 0-indexed).
        let row = text.lines().nth(2).expect("expected data row");
        assert_eq!(row.len(), 80, "row width: {:?}", row);
        // Check DATE column slot (cols 35..54, 1-indexed -> bytes
        // 34..53): the epoch, rendered like any other timestamp.
        let date_slot = &row[34..53];
        assert_eq!(
            date_slot, "1970-01-01 00:00:00",
            "date_sec == 0 must render the epoch like qemu: {:?}",
            date_slot
        );
    }

    #[test]
    fn snapshot_human_icount_absent_emits_double_dash() {
        // qemu-img 10.0.8 renders absent icount as the literal
        // string "--", not as a blank cell.
        let e = snap("1", "x", 0, 0, 0, 0, 0, u64::MAX);
        let out = render_snapshot_human(&[e]);
        let text = String::from_utf8(out).unwrap();
        // The ICOUNT slot is the last 10 columns of the data row.
        // With "--" right-aligned in width 10, the row ends with
        // 8 spaces then "--" then newline.
        assert!(text.ends_with("        --\n"), "tail: {:?}", text);
    }

    #[test]
    fn snapshot_json_icount_absent_emits_null() {
        let e = snap("1", "x", 0, 0, 0, 0, 0, u64::MAX);
        let out = render_snapshot_json(&[e]);
        let text = String::from_utf8(out).unwrap();
        assert!(
            text.contains("\"icount\": null"),
            "JSON icount should be null: {:?}",
            text
        );
    }

    #[test]
    fn snapshot_human_long_id_shifts_later_columns_right() {
        // qemu-img's `%-7s` / `{:<7}` semantics treat the width as
        // a minimum: a long ID expands the column and shifts the
        // rest of the row right. The output remains parseable
        // (and matches qemu's behaviour for hand-crafted images
        // with long IDs).
        let e = snap("very-long-id", "name", 0, 0, 0, 0, 0, 0);
        let out = render_snapshot_human(&[e]);
        let text = String::from_utf8(out).unwrap();
        let row = text.lines().nth(2).expect("expected data row");
        // The ID is longer than 7, so the row is longer than 80.
        assert!(row.len() > 80, "row should expand: len={}", row.len());
        assert!(row.starts_with("very-long-id "), "id at head: {:?}", row);
    }

    #[test]
    fn snapshot_human_multibyte_name_pads_by_bytes() {
        // qemu's C printf("%-16s") pads the TAG column to a minimum
        // field width measured in BYTES; Rust's `{:<16}` counts
        // chars, which over-pads multibyte UTF-8 names (7 chars vs
        // 12 bytes here). Found by the snapshot differential
        // fuzzer's first smoke run: `snäp-名前` drew 9 pad spaces
        // from instar but 4 from qemu-img.
        let e = snap("1", "snäp-名前", 0, 0, 0, 0, 0, 0);
        let out = render_snapshot_human(&[e]);
        let text = String::from_utf8(out).unwrap();
        let row = text.lines().nth(2).expect("expected data row");
        // 1-byte ID + 6 pad + separator; 12-byte name + 4 pad +
        // separator; "0 B" right-aligned in 8.
        let expected_prefix = format!("1{}snäp-名前{}0 B", " ".repeat(7), " ".repeat(10));
        assert!(
            row.starts_with(&expected_prefix),
            "byte-padded row: {:?}",
            row
        );
    }

    #[test]
    fn snapshot_human_clock_format_four_digit_hours() {
        // qemu-img 10.0.8 emits 4-digit hours. Verify the helper
        // produces the documented format directly.
        assert_eq!(format_qemu_snapshot_clock(0), "0000:00:00.000");
        // 1 hour 2 minutes 3 seconds 456 milliseconds:
        let nsec: u64 = (3600 + 2 * 60 + 3) * 1_000_000_000 + 456 * 1_000_000;
        assert_eq!(format_qemu_snapshot_clock(nsec), "0001:02:03.456");
        // Overflow past 9999 hours still formats with at least
        // 4-digit hours.
        let big_nsec: u64 = 12345u64 * 3_600_000_000_000;
        assert_eq!(format_qemu_snapshot_clock(big_nsec), "12345:00:00.000");
    }
}
