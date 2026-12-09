//! The window cap, swept across every trace.
//!
//! The cap is a constant in the shipping fetcher. Here it is varied through a
//! test-only constructor so that the choice of its value rests on a table
//! rather than on the order things were written down in. Run with
//! `--nocapture` to print the table.

use super::*;

/// The caps swept, in blocks.
const CAPS: [u64; 6] = [4, 8, 16, 32, 64, 128];

/// Seconds one attempt may take before the fetcher gives up on it.
const ATTEMPT_SECONDS: f64 = 15.0;

/// The replay of `trace` through a cache whose window is capped at `cap`.
fn replay_capped(capacity: u64, trace: &[(u64, usize)], cap: u64) -> Measured {
    let rig = Rig::new(capacity);
    let source = CachingSource::with_window_cap(
        rig.open(),
        READ_LEN as u32,
        Limits::PRODUCTION.room_for_another_attempt(),
        cap,
    );
    measure(&rig, source, capacity, trace)
}

/// The slowest transfer, in KiB per second, that still finishes one full
/// window inside a single attempt: the throughput below which a well-behaved
/// but slow server trips the attempt timeout.
fn floor_kib_per_second(cap: u64) -> f64 {
    (cap * READ_LEN as u64) as f64 / 1024.0 / ATTEMPT_SECONDS
}

#[test]
fn sweep_the_window_cap_across_every_trace() {
    assert_eq!(
        Limits::PRODUCTION.attempt.as_secs_f64(),
        ATTEMPT_SECONDS,
        "the throughput column is computed from the production attempt timeout"
    );
    let traces: [(&str, u64, Vec<(u64, usize)>); 4] = [
        ("ascending", 131 * READ_LEN as u64, ascending_trace()),
        ("fragmented", FRAGMENTED_CAPACITY, fragmented_trace()),
        ("long", 256 * 1024 * 1024, long_sequential_trace()),
        (
            "revisit",
            L2_REVISIT_CAPACITY,
            small_cluster_revisit_trace(),
        ),
    ];

    let baselines: Vec<Measured> = traces
        .iter()
        .map(|(_, capacity, trace)| replay(*capacity, trace))
        .collect();
    let mut previous: Vec<usize> = vec![usize::MAX; traces.len()];

    for cap in CAPS {
        let mut row = format!(
            "cap {cap:>3} blocks ({:>5} KiB) floor {:>6.1} KiB/s |",
            cap * 64,
            floor_kib_per_second(cap)
        );
        for (at, (name, capacity, trace)) in traces.iter().enumerate() {
            let measured = replay_capped(*capacity, trace, cap);
            row.push_str(&format!(
                " {name} {} req {} B |",
                measured.requests, measured.bytes
            ));
            // The cost of over-fetch is a correctness matter: no cap may
            // ask for a byte more than the same trace asked for without a
            // cache, and a larger cap may never need more requests.
            assert!(
                measured.bytes <= baselines[at].bytes,
                "{name} at cap {cap} asked for more than the baseline"
            );
            assert!(measured.requests <= previous[at], "{name} at cap {cap}");
            previous[at] = measured.requests;
            // The two traces that must not rise: the fragmented one against
            // what it cost without a cache, and the revisiting one, whose
            // floor is the file, against the file.
            if *name == "fragmented" {
                assert_eq!(measured.bytes, baselines[at].bytes, "{name} at cap {cap}");
            }
            if *name == "revisit" {
                assert_eq!(
                    measured.bytes,
                    measured.floor_bytes(),
                    "{name} at cap {cap}"
                );
            }
            assert_eq!(measured.replacements, 0);
        }
        eprintln!("{row}");
    }
}
