//! Progress for an input whose bytes arrive over a socket rather than from a
//! local file.
//!
//! A local read returns in microseconds and needs no commentary. A remote one
//! is a round trip to a server, tens of thousands of them for an image of any
//! size, and a user watching a terminal has no way to tell a transfer that is
//! working from one that has stalled. This is the counter that answers that,
//! and the only output instar produces that is neither a result nor a
//! diagnostic.
//!
//! **What the number is.** It counts the bytes the privileged side served to
//! the guest from a remote input: every byte that crossed
//! `BackingStore::read_at`'s remote arm. That is deliberately *not* the number
//! of bytes pulled over HTTP, and the two differ in both directions. The
//! fetcher answers some reads out of its own cache with no network traffic at
//! all, so the count runs ahead of the wire; its readahead fetches whole
//! blocks around a read, so the wire runs ahead of the count. A read wholly
//! past the advertised capacity is answered with zeros without a round trip,
//! and is counted here too. Nothing in the fetch protocol carries a count of
//! bytes actually received, and inventing a field for one is a protocol
//! change, so the honest word for what this reports is "reading" and not
//! "fetching" -- the line says what was read, because that is what was
//! measured.
//!
//! It is a count of reads and not of ground covered, so it exceeds the
//! image's size routinely rather than exceptionally: a format reader re-reads
//! its metadata, and an L1 or L2 table read once per cluster it describes is
//! served every time. A converted image is a few tens of percent larger read
//! than it is on the server, and that is the display working rather than
//! failing. Counting distinct bytes instead would mean carrying a bitmap of
//! the whole image to answer a question nobody asked: what a user watching
//! wants to know is that bytes are still moving.
//!
//! **What the denominator is.** The capacity the fetcher advertised at init,
//! which is the size of the image and not a target. A streaming read pulls
//! only the bytes the image's metadata asks for, so a sparse image is read to
//! the end having touched a fraction of its capacity; a percentage computed
//! against that denominator would show a completely successful run finishing
//! at fifteen percent, which reads as a stall. The line therefore names the
//! denominator as the image's size and shows no percentage and no bar.

use std::collections::VecDeque;
use std::io::{IsTerminal, Write};
use std::time::{Duration, Instant};

use crate::size::format_size_human;

/// How long between redraws of the progress line.
///
/// Short enough that the rate reads as live rather than as a stale snapshot,
/// and long enough that a burst of reads served from the fetcher's cache --
/// which can be thousands in a second, none of them touching the network --
/// cannot turn the counter into the dominant cost of the transfer or the
/// terminal into a flicker. The throttle is on elapsed time rather than on a
/// byte count for the same reason: a byte threshold is crossed as fast as the
/// cache can be drained.
const DRAW_INTERVAL: Duration = Duration::from_millis(250);

/// How far back the displayed rate looks.
///
/// The instantaneous rate between two redraws is not worth printing: a 250 ms
/// window that happened to fall inside a cache-served burst reads as hundreds
/// of megabytes a second, and the next one, spent waiting on a cold block,
/// reads as nearly nothing. Averaging over twelve redraw intervals spans
/// several fill-and-drain cycles, so the figure a user reads is the rate the
/// transfer is actually sustaining, while still being short enough that a
/// genuine stall drags it visibly towards zero within a few seconds rather
/// than being diluted by minutes of healthy history. Three seconds is twelve
/// of them.
const RATE_WINDOW: Duration = Duration::from_secs(3);

/// Byte sizes here use instar's own formatting rather than `qemu-img`'s.
///
/// The `qemu_compat` rendering exists to reproduce `size_to_str`'s three
/// significant figures where instar is matching `qemu-img` output field for
/// field. There is nothing to match here -- `qemu-img` prints no line of this
/// shape -- and three significant figures renders a rate as `24.3 MiB/s` one
/// second and `243 MiB/s` the next with the same number of digits, which is
/// exactly the comparison a progress line exists to make easy. One decimal
/// place is the stabler read.
const QEMU_COMPAT_SIZES: bool = false;

/// Whether the progress line should be drawn over itself on stderr.
///
/// The decision, kept apart from the formatting so that the line can be
/// unit-tested without a terminal, and asked once rather than at each draw:
/// `is_terminal` is a syscall, and the answer cannot change during a run.
///
/// Two conditions. stderr must be a terminal, so that a redirected or piped
/// stderr -- every CI job, every test in this repository, every `2>log` --
/// stays exactly as it was before this existed. And the running commentary
/// must be off: with `--verbose` the same stderr is already carrying a
/// line-terminated debug trace, and a line redrawn with a carriage return
/// between two of those is smeared across both. A verbose run gets the same
/// text through `debug!` instead, where it is one record among the others.
fn redraws_on_stderr() -> bool {
    std::io::stderr().is_terminal() && !log::log_enabled!(log::Level::Debug)
}

/// Whether a line drawn last at `last_drawn` is due to be redrawn at `now`.
///
/// Separated from everything that reads a clock so that the throttle can be
/// tested against synthetic instants instead of by sleeping.
fn draw_is_due(now: Instant, last_drawn: Instant) -> bool {
    now.saturating_duration_since(last_drawn) >= DRAW_INTERVAL
}

/// Bytes a second, or `None` when the interval is too short to divide by.
///
/// A zero interval is reachable: the first read can land in the same tick as
/// the start, and a coarse clock makes that more likely rather than less. The
/// answer is that there is no rate yet, not an infinity.
fn bytes_per_second(bytes: u64, over: Duration) -> Option<f64> {
    let seconds = over.as_secs_f64();
    if seconds <= 0.0 {
        return None;
    }
    Some(bytes as f64 / seconds)
}

/// A rate rendered in the same units as a size, or nothing to append.
fn rate_suffix(rate: Option<f64>) -> String {
    match rate {
        // The rate is non-negative and finite by construction, so the cast
        // cannot be a surprise; it is saturating in either direction anyway.
        Some(rate) => format!(
            " at {}/s",
            format_size_human(rate as u64, QEMU_COMPAT_SIZES)
        ),
        None => String::new(),
    }
}

/// How long a transfer took, in the units a person would say it in.
///
/// Minutes and hours are spelled rather than printed as a decimal count of
/// seconds: a transfer that takes long enough to watch takes long enough that
/// `312.4s` has to be divided in the reader's head.
fn format_elapsed(elapsed: Duration) -> String {
    let seconds = elapsed.as_secs_f64();
    if seconds < 60.0 {
        return format!("{seconds:.1}s");
    }
    let whole = elapsed.as_secs();
    let (hours, minutes, secs) = (whole / 3600, (whole % 3600) / 60, whole % 60);
    if hours > 0 {
        format!("{hours}h{minutes:02}m{secs:02}s")
    } else {
        format!("{minutes}m{secs:02}s")
    }
}

/// The line drawn while bytes are still arriving.
///
/// `capacity` is the image's size rather than a target, and `bytes` can
/// exceed it: a read past the advertised capacity is answered with zeros and
/// counted like any other. The line stays truthful in that case because it
/// compares two named quantities instead of dividing one by the other.
fn progress_line(bytes: u64, capacity: u64, rate: Option<f64>) -> String {
    format!(
        "reading {} from a {} image{}",
        format_size_human(bytes, QEMU_COMPAT_SIZES),
        format_size_human(capacity, QEMU_COMPAT_SIZES),
        rate_suffix(rate)
    )
}

/// The one newline-terminated line left behind when the reading stops.
///
/// Past tense, because by the time it is printed the transfer is over, and
/// with the elapsed time, because the average rate is only meaningful beside
/// the interval it averages. That rate is over the whole operation and is a
/// different number from the windowed one the redrawn line carries.
fn final_line(bytes: u64, capacity: u64, elapsed: Duration, rate: Option<f64>) -> String {
    format!(
        "read {} from a {} image in {}{}",
        format_size_human(bytes, QEMU_COMPAT_SIZES),
        format_size_human(capacity, QEMU_COMPAT_SIZES),
        format_elapsed(elapsed),
        rate_suffix(rate)
    )
}

/// The byte counter for one remote input, and whatever it has drawn.
///
/// The state is per-source and needs no lock of its own. Every read reaches
/// it through `BackingStore::read_at`, which takes `&mut self`, and the store
/// lives inside the `Arc<Mutex<VirtioBlockDevice>>` the I/O threads share --
/// so the device mutex already serialises every path that can touch this, and
/// a second lock on the hot path would only re-acquire what the caller holds.
/// Plain fields behind the `&mut` are therefore both correct and free, which
/// is why the counter is here rather than in an atomic beside the client.
#[derive(Debug)]
pub struct ReadProgress {
    /// The size the fetcher advertised: the denominator, not a target.
    capacity: u64,
    /// When bytes could first have flowed, which is when the client attached.
    started: Instant,
    /// Bytes served to the guest from this input.
    bytes: u64,
    /// When the line was last drawn, seeded with the start so the first draw
    /// waits a whole interval and reports a rate over real elapsed time.
    last_drawn: Instant,
    /// `(when, bytes so far)` at each draw, trimmed to [`RATE_WINDOW`], for
    /// the windowed rate. One entry per draw rather than per read, so this
    /// grows to a dozen entries and no further.
    window: VecDeque<(Instant, u64)>,
    /// Whether the line is redrawn on stderr, from [`redraws_on_stderr`].
    redraw: bool,
    /// Width of the last line drawn, to pad over when the next one is shorter.
    drawn_width: usize,
    /// Whether a progress line has been put in front of the user at all.
    drew: bool,
    /// Whether the final line has been emitted, so that it cannot be twice.
    finished: bool,
}

impl ReadProgress {
    /// A counter for an input of `capacity` bytes, starting now.
    pub fn new(capacity: u64) -> Self {
        let started = Instant::now();
        let mut window = VecDeque::new();
        // Seeded so that the first draw has an interval to divide by.
        window.push_back((started, 0));
        Self {
            capacity,
            started,
            bytes: 0,
            last_drawn: started,
            window,
            redraw: redraws_on_stderr(),
            drawn_width: 0,
            drew: false,
            finished: false,
        }
    }

    /// Count `bytes` served to the guest, and redraw if one is due.
    ///
    /// The hot path is an addition and one clock read: the formatting, the
    /// windowing and the write all sit behind the throttle.
    pub fn record(&mut self, bytes: u64) {
        self.bytes = self.bytes.saturating_add(bytes);
        let now = Instant::now();
        if !draw_is_due(now, self.last_drawn) {
            return;
        }
        self.last_drawn = now;
        let rate = self.windowed_rate(now);
        self.sample(now);
        self.drew = true;
        self.emit(&progress_line(self.bytes, self.capacity, rate), false);
    }

    /// Close the progress display, once, if there was one.
    ///
    /// Conditional on a line having been drawn, which is what makes the
    /// display a matched pair -- nothing at all, or redraws followed by
    /// exactly one summary -- and what keeps the short reads quiet. Several
    /// of those happen on an ordinary command: the format probe and the
    /// backing-chain walk each open the input through a source of their own
    /// and read a few blocks through it, so a rule that announced every
    /// source that read a byte would print `read 64 KiB ...` twice before
    /// the transfer a user is actually waiting on had started. Nothing is
    /// lost by the silence: a read that finished inside one redraw interval
    /// finished before anybody could have wondered whether it would.
    pub fn finish(&mut self) {
        if self.finished || !self.drew {
            return;
        }
        self.finished = true;
        let elapsed = self.started.elapsed();
        let rate = bytes_per_second(self.bytes, elapsed);
        self.emit(&final_line(self.bytes, self.capacity, elapsed, rate), true);
    }

    /// The rate over the trailing [`RATE_WINDOW`], dropping what is older.
    fn windowed_rate(&mut self, now: Instant) -> Option<f64> {
        while self.window.len() > 1 {
            let Some((when, _)) = self.window.front() else {
                break;
            };
            if now.saturating_duration_since(*when) <= RATE_WINDOW {
                break;
            }
            self.window.pop_front();
        }
        let (when, then) = *self.window.front()?;
        bytes_per_second(
            self.bytes.saturating_sub(then),
            now.saturating_duration_since(when),
        )
    }

    /// Record where the counter stood at `now`, for the next window.
    fn sample(&mut self, now: Instant) {
        self.window.push_back((now, self.bytes));
    }

    /// Put `text` where the user will see it, as a redraw or as a log record.
    ///
    /// A redraw returns to the start of the line and pads over whatever a
    /// longer previous line left behind, rather than clearing with an escape
    /// sequence: a carriage return and spaces work on anything that is a
    /// terminal at all, and the one thing worse than no progress line is a
    /// control sequence printed literally. Write errors are dropped on the
    /// floor deliberately -- progress is not a result, and a transfer that
    /// succeeded must not be reported as failed because its commentary could
    /// not be printed.
    fn emit(&mut self, text: &str, last: bool) {
        if !self.redraw {
            log::debug!("{text}");
            return;
        }
        let width = text.chars().count();
        let mut out = String::with_capacity(text.len() + self.drawn_width + 2);
        out.push('\r');
        out.push_str(text);
        for _ in width..self.drawn_width {
            out.push(' ');
        }
        if last {
            out.push('\n');
        }
        self.drawn_width = if last { 0 } else { width };
        let mut stderr = std::io::stderr().lock();
        let _ = stderr.write_all(out.as_bytes());
        let _ = stderr.flush();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const KIB: u64 = 1024;
    const MIB: u64 = 1024 * KIB;
    const GIB: u64 = 1024 * MIB;

    #[test]
    fn a_transfer_that_has_not_started_names_both_sizes_and_no_rate() {
        assert_eq!(
            progress_line(0, 8 * GIB, None),
            "reading 0 B from a 8 GiB image"
        );
    }

    #[test]
    fn a_line_mid_transfer_carries_the_rate_and_no_percentage() {
        let line = progress_line(1288490189, 8 * GIB, Some(25.5 * MIB as f64));
        assert_eq!(line, "reading 1.2 GiB from a 8 GiB image at 25.5 MiB/s");
        assert!(!line.contains('%'), "a percentage came back: {line}");
    }

    #[test]
    fn the_final_line_is_past_tense_and_names_the_interval() {
        assert_eq!(
            final_line(
                1288490189,
                8 * GIB,
                Duration::from_secs(312),
                Some(26.2 * MIB as f64)
            ),
            "read 1.2 GiB from a 8 GiB image in 5m12s at 26.2 MiB/s"
        );
    }

    #[test]
    fn a_read_past_the_advertised_capacity_still_reads_truthfully() {
        // The client answers a read past the capacity with zeros, and those
        // bytes are counted, so the counter can exceed the denominator. The
        // line has to stay a true sentence rather than a figure over 100%.
        assert_eq!(
            progress_line(5 * MIB, 4 * MIB, Some(MIB as f64)),
            "reading 5 MiB from a 4 MiB image at 1 MiB/s"
        );
        assert_eq!(
            final_line(5 * MIB, 4 * MIB, Duration::from_secs(5), Some(MIB as f64)),
            "read 5 MiB from a 4 MiB image in 5.0s at 1 MiB/s"
        );
    }

    #[test]
    fn a_rate_over_no_elapsed_time_is_absent_rather_than_infinite() {
        assert_eq!(bytes_per_second(64 * KIB, Duration::ZERO), None);
        assert_eq!(rate_suffix(None), "");
        assert_eq!(
            final_line(64 * KIB, 4 * MIB, Duration::ZERO, None),
            "read 64 KiB from a 4 MiB image in 0.0s"
        );
    }

    #[test]
    fn a_rate_over_real_time_divides() {
        assert_eq!(
            bytes_per_second(2 * MIB, Duration::from_secs(2)),
            Some(MIB as f64)
        );
        assert_eq!(rate_suffix(Some(MIB as f64)), " at 1 MiB/s");
    }

    #[test]
    fn elapsed_time_is_spelled_in_the_units_a_person_would_say() {
        assert_eq!(format_elapsed(Duration::ZERO), "0.0s");
        assert_eq!(format_elapsed(Duration::from_millis(1500)), "1.5s");
        assert_eq!(format_elapsed(Duration::from_secs(59)), "59.0s");
        assert_eq!(format_elapsed(Duration::from_secs(60)), "1m00s");
        assert_eq!(format_elapsed(Duration::from_secs(312)), "5m12s");
        assert_eq!(format_elapsed(Duration::from_secs(3661)), "1h01m01s");
    }

    #[test]
    fn the_throttle_waits_a_whole_interval_before_redrawing() {
        // A synthetic clock, so that the decision is tested rather than the
        // scheduler's willingness to wake a sleeping thread on time.
        let drawn = Instant::now();
        assert!(!draw_is_due(drawn, drawn));
        assert!(!draw_is_due(drawn + DRAW_INTERVAL / 2, drawn));
        assert!(!draw_is_due(
            drawn + DRAW_INTERVAL - Duration::from_millis(1),
            drawn
        ));
        assert!(draw_is_due(drawn + DRAW_INTERVAL, drawn));
        assert!(draw_is_due(drawn + DRAW_INTERVAL * 100, drawn));
    }

    #[test]
    fn a_clock_that_went_backwards_does_not_force_a_redraw() {
        // `saturating_duration_since` rather than a subtraction that panics:
        // nothing here is worth a crash in an operation that is working.
        let now = Instant::now();
        assert!(!draw_is_due(now, now + DRAW_INTERVAL * 10));
    }

    #[test]
    fn a_burst_of_cache_hits_draws_once() {
        // The hot-path guard: the counter advances on every read, and the
        // formatting and writing happen only when the interval has passed.
        let mut progress = ReadProgress::new(4 * MIB);
        // Nothing in the suite should reach the real stderr, whether or not
        // the person running it happens to be sitting at a terminal.
        progress.redraw = false;
        let before = progress.last_drawn;
        for _ in 0..10_000 {
            progress.record(64 * KIB);
        }
        assert_eq!(progress.bytes, 10_000 * 64 * KIB);
        assert_eq!(
            progress.last_drawn, before,
            "ten thousand reads inside one interval redrew the line"
        );
    }

    #[test]
    fn the_final_line_closes_a_display_and_is_not_printed_without_one() {
        // A source nothing was read through, and a source read through
        // briefly enough that no line was ever drawn, both stay silent: the
        // format probe and the chain walk are the second case on every run.
        let mut nothing_read = ReadProgress::new(4 * MIB);
        nothing_read.redraw = false;
        nothing_read.finish();
        assert!(
            !nothing_read.finished,
            "a source that read nothing announced a transfer"
        );

        let mut read_briefly = ReadProgress::new(4 * MIB);
        read_briefly.redraw = false;
        read_briefly.record(64 * KIB);
        read_briefly.finish();
        assert!(
            !read_briefly.finished,
            "a read that finished inside one redraw interval still reported itself"
        );

        // One that did draw is closed, exactly once however often the hook
        // that closes it runs.
        let mut watched = ReadProgress::new(4 * MIB);
        watched.redraw = false;
        watched.record(64 * KIB);
        watched.last_drawn -= DRAW_INTERVAL;
        watched.record(64 * KIB);
        assert!(watched.drew, "an interval passed and nothing was drawn");
        watched.finish();
        assert!(watched.finished);
        watched.finish();
        assert!(watched.finished);
    }

    #[test]
    fn the_rate_window_keeps_only_what_is_recent() {
        let mut progress = ReadProgress::new(4 * MIB);
        let start = progress.started;
        // Samples a second apart over twice the window, as the draws would
        // leave them, then the rate computed at the end of that span.
        for second in 1..=24u64 {
            progress.bytes = second * MIB;
            progress.sample(start + Duration::from_secs(second));
        }
        let now = start + Duration::from_secs(24);
        let rate = progress.windowed_rate(now).expect("a rate");
        // Everything outside the window is gone, and the figure is the rate
        // over what is left rather than over the whole run.
        assert!(
            progress.window.len() <= RATE_WINDOW.as_secs() as usize + 1,
            "the window kept {} samples",
            progress.window.len()
        );
        assert!(
            (rate - MIB as f64).abs() < 1024.0,
            "a megabyte a second read as {rate}"
        );
    }
}
