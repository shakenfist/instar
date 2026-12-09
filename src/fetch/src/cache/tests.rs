//! Tests for the block cache and its readahead window.

use super::*;

/// The size of a cached block in most of these tests, which is the
/// protocol's default.
const UNIT: u32 = 65_536;

/// The byte an honest source has at `offset`. Every offset differs, so a
/// block served from the wrong place is caught by its contents rather
/// than by its length.
fn byte_at(offset: u64) -> u8 {
    (offset.wrapping_mul(31).wrapping_add(offset >> 11) & 0xff) as u8
}

/// A source that counts what it was asked for.
struct Counting {
    capacity: u64,
    /// Every read, as `(offset, bytes asked for)`, unclamped: what the
    /// cache asked for is the measurement, and what a source could serve
    /// is not.
    asked: Vec<(u64, usize)>,
    /// A read at or past this offset fails with [`Status::SourceChanged`].
    changes_at: Option<u64>,
    /// A read asking for more than this many bytes fails with
    /// [`Status::Timeout`], which is what a server too slow to deliver
    /// that much inside one attempt does.
    stalls_above: Option<usize>,
    /// Every read from this one onwards fails with [`Status::Timeout`],
    /// whatever it asks for: a server that stops answering.
    stalls_from: Option<usize>,
}

impl Counting {
    fn new(capacity: u64) -> Self {
        Self {
            capacity,
            asked: Vec::new(),
            changes_at: None,
            stalls_above: None,
            stalls_from: None,
        }
    }

    /// The same source, which reports the object changed from `offset`
    /// onwards.
    fn changing_at(capacity: u64, offset: u64) -> Self {
        Self {
            changes_at: Some(offset),
            ..Self::new(capacity)
        }
    }

    /// The same source, which times out on any read of more than `bytes`
    /// and answers anything up to it: a server fast enough for a block and
    /// too slow for a window.
    fn stalling_above(capacity: u64, bytes: usize) -> Self {
        Self {
            stalls_above: Some(bytes),
            ..Self::new(capacity)
        }
    }

    fn reads(&self) -> usize {
        self.asked.len()
    }
}

impl Source for Counting {
    fn capacity(&self) -> u64 {
        self.capacity
    }

    fn identity(&self) -> Identity {
        Identity::EntityTag
    }

    fn read_at(&mut self, buf: &mut [u8], offset: u64) -> Result<usize, Failure> {
        self.asked.push((offset, buf.len()));
        if self.changes_at.is_some_and(|at| offset >= at) {
            return Err(Failure::new(Status::SourceChanged, Class::SourceChanged));
        }
        if self.stalls_from.is_some_and(|from| self.asked.len() > from)
            || self.stalls_above.is_some_and(|most| buf.len() > most)
        {
            return Err(Failure::new(Status::Timeout, Class::Stalled));
        }
        let available = usize::try_from(self.capacity.saturating_sub(offset)).unwrap_or(0);
        let serve = available.min(buf.len());
        for (at, byte) in buf[..serve].iter_mut().enumerate() {
            *byte = byte_at(offset + at as u64);
        }
        Ok(serve)
    }
}

/// Room enough for a narrowed retry. These sources answer from memory, so
/// a fetch of one never uses a measurable part of it: what the bound on
/// narrowing does when it is reached has a test of its own.
const ROOM: Duration = Duration::from_secs(30);

/// A cache over `inner` holding blocks of `unit` bytes.
fn caching(inner: Counting, unit: u32) -> CachingSource<Counting> {
    CachingSource::new(inner, unit, ROOM)
}

/// The same with a stated bound on the bytes held.
fn caching_bounded(inner: Counting, unit: u32, bound: u64) -> CachingSource<Counting> {
    CachingSource::with_bound(inner, unit, ROOM, bound)
}

/// Read `len` bytes at `offset` and check they are the source's own.
fn read(source: &mut CachingSource<Counting>, offset: u64, len: usize) -> usize {
    let mut buf = vec![0u8; len];
    let read = source.read_at(&mut buf, offset).expect("the read succeeds");
    for (at, byte) in buf[..read].iter().enumerate() {
        assert_eq!(*byte, byte_at(offset + at as u64), "the byte at {at}");
    }
    read
}

/// The size and the pin are the wrapped source's: a cache in front of a
/// source must not change what the source says it is.
#[test]
fn the_capacity_and_the_identity_are_the_wrapped_sources() {
    let source = caching(Counting::new(1234), UNIT);
    assert_eq!(source.capacity(), 1234);
    assert_eq!(source.identity(), Identity::EntityTag);
}

/// A miss fetches, a hit does not, and the bytes are the same either
/// way. This is the whole of what the cache is for.
#[test]
fn a_block_read_twice_is_fetched_once() {
    let mut source = caching(Counting::new(4 * u64::from(UNIT)), UNIT);
    let len = UNIT as usize;

    assert_eq!(read(&mut source, 0, len), len);
    assert_eq!(source.inner.reads(), 1, "the first read is a miss");

    assert_eq!(read(&mut source, 0, len), len);
    assert_eq!(read(&mut source, 0, len), len);
    assert_eq!(source.inner.reads(), 1, "and the next two are hits");

    // A different block is a miss of its own, and does not disturb the
    // first.
    assert_eq!(read(&mut source, u64::from(UNIT), len), len);
    assert_eq!(source.inner.reads(), 2);
    assert_eq!(read(&mut source, 0, len), len);
    assert_eq!(source.inner.reads(), 2);
}

/// Reads smaller than a block are answered from the block that holds
/// them, so the first costs a fetch and the rest cost nothing.
#[test]
fn reads_smaller_than_a_block_share_one_fetch() {
    let mut source = caching(Counting::new(4 * u64::from(UNIT)), UNIT);
    let sector = 512;
    for sectors in 0..(UNIT as u64 / sector) {
        assert_eq!(read(&mut source, sectors * sector, sector as usize), 512);
    }
    assert_eq!(source.inner.reads(), 1, "one block, one fetch");
    assert_eq!(source.inner.asked[0], (0, UNIT as usize));
}

/// A read that spans two blocks comes back short, at the block boundary,
/// for the serving loop to finish. The bytes are still the right ones.
#[test]
fn a_read_spanning_two_blocks_stops_at_the_boundary() {
    let mut source = caching(Counting::new(4 * u64::from(UNIT)), UNIT);
    let offset = u64::from(UNIT) - 100;
    assert_eq!(read(&mut source, offset, UNIT as usize), 100);
    assert_eq!(
        read(&mut source, offset + 100, UNIT as usize),
        UNIT as usize
    );
    assert_eq!(source.inner.reads(), 2);
}

/// The cache unit is the negotiated block size, not a constant: a
/// negotiation that settled below the default must not make the cache
/// fetch more than a read can ask for.
///
/// The window is counted in those units too, so the second fetch here --
/// which continues the first and so is two blocks -- is two of the given
/// size and not two of the default.
#[test]
fn the_cache_unit_is_the_block_size_it_was_given() {
    let unit = 16_384;
    let mut source = caching(Counting::new(10 * u64::from(unit)), unit);
    assert_eq!(read(&mut source, 0, unit as usize), unit as usize);
    assert_eq!(
        read(&mut source, u64::from(unit), unit as usize),
        unit as usize
    );
    assert_eq!(
        source.inner.asked,
        vec![(0, unit as usize), (u64::from(unit), 2 * unit as usize)]
    );
}

/// A source whose length is not a whole number of blocks: the last block
/// is fetched as the bytes that exist, and the fetch asked for no more.
#[test]
fn a_fetch_of_the_ragged_tail_asks_only_for_the_bytes_that_exist() {
    let capacity = 2 * u64::from(UNIT) + 1000;
    let mut source = caching(Counting::new(capacity), UNIT);
    let tail = 2 * u64::from(UNIT);

    // Asked for a whole block, answered with the thousand bytes there
    // are, and the source was asked for a thousand.
    assert_eq!(read(&mut source, tail, UNIT as usize), 1000);
    assert_eq!(source.inner.asked, vec![(tail, 1000)]);

    // Still cached, and still a thousand.
    assert_eq!(read(&mut source, tail, UNIT as usize), 1000);
    assert_eq!(source.inner.reads(), 1);

    // Inside the tail block, served from what was fetched.
    assert_eq!(read(&mut source, tail + 500, UNIT as usize), 500);
    assert_eq!(source.inner.reads(), 1);

    // And a read at the end of the source is not a fetch at all.
    let mut buf = [0u8; 16];
    assert_eq!(source.read_at(&mut buf, capacity).expect("no bytes"), 0);
    assert_eq!(source.inner.reads(), 1);
}

/// The bound is enforced here rather than left to the allocator, because
/// a hostile server is what decides how many blocks a read pattern
/// touches. The block just fetched survives, the oldest does not.
///
/// Every other block, so that each read is a forward jump and the fetch
/// window stays at one block: what this measures is eviction, and a
/// window growing through it would hold blocks the test never read.
#[test]
fn the_cache_holds_no_more_than_its_bound() {
    let unit = 1024;
    let bound = 4 * u64::from(unit);
    let mut source = caching_bounded(Counting::new(64 * u64::from(unit)), unit, bound);

    // Eight blocks through a cache that holds four.
    for block in [0u64, 2, 4, 6, 8, 10, 12, 14] {
        assert_eq!(
            read(&mut source, block * u64::from(unit), unit as usize),
            1024
        );
    }
    assert_eq!(source.inner.reads(), 8);
    assert!(source.held <= bound, "{} bytes held", source.held);
    assert_eq!(source.blocks.len(), 4);
    assert_eq!(source.recency, vec![8, 10, 12, 14]);

    // The last four are hits; the first four were evicted and cost a
    // fetch again.
    for block in [8u64, 10, 12, 14] {
        assert_eq!(
            read(&mut source, block * u64::from(unit), unit as usize),
            1024
        );
    }
    assert_eq!(source.inner.reads(), 8);
    assert_eq!(read(&mut source, 0, unit as usize), 1024);
    assert_eq!(source.inner.reads(), 9);
    assert!(source.held <= bound, "{} bytes held", source.held);
}

/// Eviction is by use and not by arrival: a block read again outlives
/// one fetched after it.
///
/// Alternate blocks again, for the same reason as the test above.
#[test]
fn eviction_drops_the_least_recently_used_block() {
    let unit = 1024;
    let mut source = caching_bounded(Counting::new(64 * u64::from(unit)), unit, 2 * 1024);
    let at = |block: u64| block * u64::from(unit);

    assert_eq!(read(&mut source, at(0), unit as usize), 1024);
    assert_eq!(read(&mut source, at(2), unit as usize), 1024);
    // Returning to block 0 makes block 2 the oldest.
    assert_eq!(read(&mut source, at(0), unit as usize), 1024);
    assert_eq!(source.inner.reads(), 2);

    // A third block evicts block 2, so block 0 is still a hit.
    assert_eq!(read(&mut source, at(4), unit as usize), 1024);
    assert_eq!(read(&mut source, at(0), unit as usize), 1024);
    assert_eq!(source.inner.reads(), 3);
    assert_eq!(read(&mut source, at(2), unit as usize), 1024);
    assert_eq!(source.inner.reads(), 4);
}

/// The window doubles on each miss that carries on from the block the
/// last read came from, and stops at the cap.
///
/// The fetch lengths are asserted and not merely their number, because
/// what a readahead costs a server is the bytes a request asks for, and
/// a window of the wrong size has the right request count.
#[test]
fn the_window_doubles_on_a_sequential_read_and_stops_at_the_cap() {
    let unit = 1024;
    let blocks = 64;
    let mut source = caching(Counting::new(blocks * u64::from(unit)), unit);
    let at = |block: u64| block * u64::from(unit);

    for block in 0..blocks {
        assert_eq!(read(&mut source, at(block), unit as usize), 1024);
    }

    // One block, two, four, eight, then sixteen for as long as there is
    // a source: the misses are at blocks 0, 1, 3, 7, 15, 31, 47 and 63,
    // and the last of them is the ragged end of this source rather than
    // a window the cap cut down.
    assert_eq!(
        source.inner.asked,
        vec![
            (at(0), unit as usize),
            (at(1), 2 * unit as usize),
            (at(3), 4 * unit as usize),
            (at(7), 8 * unit as usize),
            (at(15), 16 * unit as usize),
            (at(31), 16 * unit as usize),
            (at(47), 16 * unit as usize),
            (at(63), unit as usize),
        ]
    );
}

/// The cap is the window's ceiling however long the run is, and it is
/// the constant rather than a number written at the fetch.
#[test]
fn the_window_never_grows_past_the_cap() {
    let unit = 1024;
    let blocks = 1024;
    let mut source = caching(Counting::new(blocks * u64::from(unit)), unit);

    for block in 0..blocks {
        assert_eq!(
            read(&mut source, block * u64::from(unit), unit as usize),
            1024
        );
    }

    let cap = MAX_WINDOW_BLOCKS * u64::from(unit);
    for &(offset, len) in &source.inner.asked {
        assert!(len as u64 <= cap, "a window of {len} bytes at {offset}");
    }
    // Five misses to reach the cap, covering the first 31 blocks, then
    // one for every sixteen blocks that are left.
    assert_eq!(source.inner.reads(), 5 + 63);
}

/// The reset matters more than the growth, so it is tested on the
/// mechanism and not only through a recorded trace: a scattered pattern
/// fetches one block per miss and nothing beside it.
///
/// A window that grew across a jump would fetch the blocks between the
/// reads, which is bytes transferred that nobody asked for -- a loss
/// dressed as a win, since every request count would improve.
#[test]
fn a_scattered_read_never_grows_the_window() {
    let unit = 1024;
    let mut source = caching(Counting::new(64 * u64::from(unit)), unit);

    // Forward jumps, backward jumps, a repeated block, and jumps of
    // exactly two blocks -- the closest a discontinuity comes to being
    // continuous.
    let blocks = [0u64, 5, 9, 4, 20, 19, 17, 2, 2, 40, 38];
    for block in blocks {
        assert_eq!(
            read(&mut source, block * u64::from(unit), unit as usize),
            1024
        );
    }

    // Eleven reads, one of them a repeat, so ten misses -- each of one
    // block exactly.
    assert_eq!(source.inner.reads(), 10);
    for &(offset, len) in &source.inner.asked {
        assert_eq!(len, unit as usize, "a window of {len} bytes at {offset}");
    }
}

/// The recorded fragmented access pattern, driven through the counting
/// source rather than a server: the window grows at its one contiguous
/// step and nowhere else, and the bytes fetched are the bytes read.
///
/// This is the pattern the whole design is constrained by. Blocks 1 and
/// 2 of the source are never read, and a window that reached them would
/// make the cache transfer more than the fetcher it replaced.
#[test]
fn the_fragmented_pattern_fetches_no_block_it_does_not_read() {
    let unit = 1024;
    let mut source = caching(Counting::new(64 * u64::from(unit)), unit);

    // The blocks a guest asked for while reading an 8 MiB qcow2 whose
    // ten clusters had been written out of order. Exactly one step is
    // contiguous, 3 to 4, so exactly one window is two blocks wide --
    // and block 5, which that window fetches early, is the last block
    // the pattern reads.
    let blocks = [0u64, 3, 4, 6, 10, 14, 8, 12, 9, 13, 7, 11, 5];
    for block in blocks {
        assert_eq!(
            read(&mut source, block * u64::from(unit), unit as usize),
            1024
        );
    }

    // Twelve requests for thirteen reads, and the bytes are the thirteen
    // blocks the pattern reads: nothing between the jumps was fetched.
    assert_eq!(source.inner.reads(), 12);
    let bytes: usize = source.inner.asked.iter().map(|&(_, len)| len).sum();
    assert_eq!(bytes, blocks.len() * unit as usize);
}

/// A grown window is put back to one block by a jump in either
/// direction, including the smallest forward jump there is.
#[test]
fn a_jump_in_either_direction_puts_the_window_back_to_one_block() {
    let unit = 1024;
    let mut source = caching(Counting::new(64 * u64::from(unit)), unit);
    let at = |block: u64| block * u64::from(unit);

    // Seven blocks in order grow the window to four: misses at 0 and 1,
    // then one window of four blocks on the miss at 3.
    for block in 0..7u64 {
        assert_eq!(read(&mut source, at(block), unit as usize), 1024);
    }
    assert_eq!(source.inner.asked.len(), 3);
    assert_eq!(source.inner.asked[2], (at(3), 4 * unit as usize));

    // A forward jump that skips one block, which is the subtlest
    // discontinuity there is: block 7 is both where the last window
    // ended and the block the run would have continued with, and
    // skipping it is what says the run is over.
    assert_eq!(read(&mut source, at(8), unit as usize), 1024);
    assert_eq!(source.inner.asked[3], (at(8), unit as usize));

    // And a backward jump, to a block that is not held.
    assert_eq!(read(&mut source, at(30), unit as usize), 1024);
    assert_eq!(read(&mut source, at(20), unit as usize), 1024);
    assert_eq!(source.inner.asked[4], (at(30), unit as usize));
    assert_eq!(source.inner.asked[5], (at(20), unit as usize));
    assert_eq!(source.inner.reads(), 6);
}

/// A window is clamped to the capacity like any other fetch, so a
/// sequential reader that reaches a ragged tail asks for the bytes that
/// are there and not for the window it had grown to.
#[test]
fn a_window_at_a_ragged_tail_asks_only_for_the_bytes_that_exist() {
    let unit = 1024;
    // Three blocks and a bit, so the window has doubled by the time the
    // tail is reached and the tail holds less than one block.
    let capacity = 3 * u64::from(unit) + 300;
    let mut source = caching(Counting::new(capacity), unit);
    let at = |block: u64| block * u64::from(unit);

    assert_eq!(read(&mut source, at(0), unit as usize), 1024);
    assert_eq!(read(&mut source, at(1), unit as usize), 1024);
    // The window of two blocks had already fetched block 2.
    assert_eq!(read(&mut source, at(2), unit as usize), 1024);
    assert_eq!(
        source.inner.asked,
        vec![(at(0), unit as usize), (at(1), 2 * unit as usize)]
    );

    // The miss at the tail continues the run, so the window would be
    // four blocks: the clamp makes it the 300 bytes that exist.
    assert_eq!(read(&mut source, at(3), unit as usize), 300);
    assert_eq!(source.inner.asked[2], (at(3), 300));
    assert_eq!(source.inner.reads(), 3);

    // And nothing past the end was invented: a read inside the tail is
    // served from what the clamped window fetched.
    assert_eq!(read(&mut source, at(3) + 100, unit as usize), 200);
    assert_eq!(source.inner.reads(), 3);
}

/// A bound smaller than a window does not cost the read its own block:
/// the window is held and then evicted down to the bound, and the block
/// the outstanding read is waiting for is the one that survives.
#[test]
fn a_window_larger_than_the_bound_keeps_the_block_the_read_wants() {
    let unit = 1024;
    let bound = 2 * u64::from(unit);
    let mut source = caching_bounded(Counting::new(64 * u64::from(unit)), unit, bound);
    let at = |block: u64| block * u64::from(unit);

    // Four blocks in order: the window reaches four on the miss at
    // block 3, which is twice what the cache may hold.
    for block in 0..4u64 {
        assert_eq!(read(&mut source, at(block), unit as usize), 1024);
    }
    assert_eq!(source.inner.asked[2], (at(3), 4 * unit as usize));

    assert!(source.held <= bound, "{} bytes held", source.held);
    assert!(source.blocks.contains_key(&3), "the block the read wanted");
    assert_eq!(read(&mut source, at(3), unit as usize), 1024);
    assert_eq!(source.inner.reads(), 3);
}

/// A bound smaller than one block keeps the block just fetched anyway.
/// Eviction says it drops blocks "however small the bound", and a cache
/// that evicted the block it was about to serve would fetch for every read
/// and hold nothing -- so the loop stops with one block left rather than
/// with the bound respected.
///
/// Only `with_bound` reaches this: the shipping bound is five hundred
/// times a block, so the bytes held can never come down to one block while
/// they still exceed it. The guard is for the claim rather than for the
/// shipping path, and this is the test of the claim.
///
/// Scattered blocks, so every fetch is one block and what is measured is
/// eviction rather than a window.
#[test]
fn a_bound_smaller_than_one_block_keeps_the_block_just_fetched() {
    let unit = 1024;
    let mut source = caching_bounded(Counting::new(64 * u64::from(unit)), unit, 512);
    let at = |block: u64| block * u64::from(unit);

    for block in [0u64, 5, 9] {
        assert_eq!(read(&mut source, at(block), unit as usize), 1024);
    }

    // One block held -- more than the bound allows -- and it is the block
    // the last read was served from.
    assert_eq!(source.recency, vec![9]);
    assert_eq!(source.held, u64::from(unit));
    assert_eq!(source.blocks.len(), 1);
    assert_eq!(source.inner.reads(), 3);
}

/// Nothing fetched from the object that was opened is served once the
/// source has been seen to change, even though it was fetched under the
/// same pin.
///
/// The pin makes that safe by construction -- a cached block was
/// conditional on the validator the open settled -- but "by
/// construction" is a claim, and this is the test of it.
#[test]
fn no_cached_block_is_served_after_the_source_changed() {
    let unit = 1024;
    let capacity = 8 * u64::from(unit);
    let mut source = caching(Counting::changing_at(capacity, 4096), unit);

    // Two blocks cached from the object that was opened.
    assert_eq!(read(&mut source, 0, unit as usize), 1024);
    assert_eq!(read(&mut source, u64::from(unit), unit as usize), 1024);

    // A read beyond the point where the source changes fails.
    let mut buf = vec![0u8; unit as usize];
    let failure = source.read_at(&mut buf, 4096).expect_err("refused");
    assert_eq!(failure.status, Status::SourceChanged);

    // And so does a read of a block that was already held: the cache is
    // emptied rather than drained.
    assert!(source.blocks.is_empty());
    assert_eq!(source.held, 0);
    for offset in [0, u64::from(unit)] {
        let failure = source.read_at(&mut buf, offset).expect_err("refused");
        assert_eq!(failure.status, Status::SourceChanged);
    }
    // No read reached the source after the failure: the refusal is this
    // cache's, and it did not ask again.
    assert_eq!(source.inner.reads(), 3);
}

/// A server fast enough for a block and too slow for a window: the window
/// that timed out is asked for again as the one block the read wanted, the
/// read succeeds, and every fetch after it is a single block.
///
/// The last part is what keeps the first part from being a loop. A window
/// that grew back would time out again, pay another attempt's wait for
/// nothing, and narrow again, every sixteen blocks for the length of the
/// source.
#[test]
fn a_window_that_timed_out_is_asked_for_again_as_the_block_the_read_wants() {
    let unit = 1024;
    let blocks = 20;
    let mut source = caching(
        Counting::stalling_above(blocks * u64::from(unit), unit as usize),
        unit,
    );
    let at = |block: u64| block * u64::from(unit);

    for block in 0..blocks {
        assert_eq!(read(&mut source, at(block), unit as usize), 1024);
    }

    // Block 0 is one block and arrives. Block 1 continues it, so the
    // window is two blocks, which this server cannot deliver -- and the
    // retry is block 1 alone, which it can.
    assert_eq!(source.inner.asked[0], (at(0), unit as usize));
    assert_eq!(source.inner.asked[1], (at(1), 2 * unit as usize));
    assert_eq!(source.inner.asked[2], (at(1), unit as usize));

    // One request for the timed-out window, and one per block: the window
    // never grew again, so nothing after the narrowing timed out and
    // nothing was narrowed twice.
    assert_eq!(source.inner.reads(), blocks as usize + 1);
    for &(offset, len) in &source.inner.asked[2..] {
        assert_eq!(len, unit as usize, "a window of {len} bytes at {offset}");
    }
}

/// A fetch that was already one block is not retried when it times out:
/// that is a server which is not answering, and asking it the same
/// question again would cost another attempt's wait to learn the same
/// thing.
///
/// Scattered blocks, so that every miss here is a one-block fetch: a miss
/// that follows on from the last one grows the window whether or not that
/// one was served, and a window is not what this is about.
#[test]
fn a_fetch_of_one_block_that_times_out_is_not_retried() {
    let unit = 1024;
    let mut source = caching(Counting::stalling_above(64 * u64::from(unit), 0), unit);
    let mut buf = vec![0u8; unit as usize];

    for (reads, block) in [0u64, 5, 9].iter().enumerate() {
        let failure = source
            .read_at(&mut buf, block * u64::from(unit))
            .expect_err("the server answers nothing");
        assert_eq!(failure.status, Status::Timeout);
        // One request each: the window is one block on the first miss and
        // never grows, because no miss was ever served.
        assert_eq!(source.inner.reads(), reads + 1);
    }
    for &(offset, len) in &source.inner.asked {
        assert_eq!(len, unit as usize, "a window of {len} bytes at {offset}");
    }
}

/// A window clamped to a ragged tail is already one request for the bytes
/// that exist, so a timeout on it is not narrowed however many blocks the
/// window had grown to: the narrowed request would be the same request.
#[test]
fn a_timed_out_fetch_clamped_to_the_tail_is_not_asked_for_twice() {
    let unit = 1024;
    // Three blocks and 300 bytes, read in order, by which point the window
    // has grown to four blocks -- and the server stops answering exactly
    // when the read reaches the tail.
    let capacity = 3 * u64::from(unit) + 300;
    let mut source = caching(
        Counting {
            stalls_from: Some(2),
            ..Counting::new(capacity)
        },
        unit,
    );
    let at = |block: u64| block * u64::from(unit);

    for block in 0..3u64 {
        assert_eq!(read(&mut source, at(block), unit as usize), 1024);
    }
    let mut buf = vec![0u8; unit as usize];
    let failure = source.read_at(&mut buf, at(3)).expect_err("stalls");
    assert_eq!(failure.status, Status::Timeout);

    // The window was four blocks and the request was the 300 bytes the
    // source has left, which is less than a block: nothing to narrow to.
    assert_eq!(
        source.inner.asked,
        vec![
            (at(0), unit as usize),
            (at(1), 2 * unit as usize),
            (at(3), 300),
        ]
    );
}

/// The narrowed fetch asks for the block the read wanted and for nothing
/// else, so a block the cache is already holding inside the window it lost
/// is not fetched a second time.
#[test]
fn narrowing_refetches_no_block_already_held() {
    let unit = 1024;
    let mut source = caching(
        Counting::stalling_above(64 * u64::from(unit), unit as usize),
        unit,
    );
    let at = |block: u64| block * u64::from(unit);

    // Block 7 first, then block 5, so that the window grown by the read of
    // block 6 reaches a block the cache already holds.
    assert_eq!(read(&mut source, at(7), unit as usize), 1024);
    assert_eq!(read(&mut source, at(5), unit as usize), 1024);
    assert_eq!(read(&mut source, at(6), unit as usize), 1024);
    assert_eq!(
        source.inner.asked,
        vec![
            (at(7), unit as usize),
            (at(5), unit as usize),
            (at(6), 2 * unit as usize),
            (at(6), unit as usize),
        ]
    );

    // And block 7 is still the block that was fetched first: the lost
    // window did not evict it, and the narrowing did not ask for it.
    assert_eq!(read(&mut source, at(7), unit as usize), 1024);
    assert_eq!(source.inner.reads(), 4);
}

/// A server that stops answering altogether after a window has grown: the
/// window times out, the narrowed retry times out too, and that is the
/// answer. The retry happens once.
#[test]
fn a_narrowed_fetch_that_also_times_out_ends_the_read() {
    let unit = 1024;
    let mut source = caching(
        Counting {
            // The third request and everything after it goes unanswered,
            // which is the narrowed retry and every read beyond it.
            stalls_from: Some(2),
            ..Counting::stalling_above(64 * u64::from(unit), unit as usize)
        },
        unit,
    );
    let at = |block: u64| block * u64::from(unit);

    assert_eq!(read(&mut source, at(0), unit as usize), 1024);

    let mut buf = vec![0u8; unit as usize];
    let failure = source.read_at(&mut buf, at(1)).expect_err("stalls");
    assert_eq!(failure.status, Status::Timeout);
    assert_eq!(
        source.inner.asked,
        vec![
            (at(0), unit as usize),
            (at(1), 2 * unit as usize),
            (at(1), unit as usize),
        ]
    );

    // And the next read costs one request and fails, rather than growing a
    // window to lose or narrowing anything again.
    let failure = source.read_at(&mut buf, at(2)).expect_err("stalls");
    assert_eq!(failure.status, Status::Timeout);
    assert_eq!(source.inner.asked[3], (at(2), unit as usize));
    assert_eq!(source.inner.reads(), 4);
}

/// A window that timed out with the read's time already spent is not
/// narrowed, because the retry would run under a bound of its own: one
/// read answering with two full-length calls into the source could
/// outlast the patience the privileged side is waiting with, which is a
/// worse failure than the timeout it would have answered with.
///
/// The room given here is none at all, which is what a read that has
/// spent its time has left. Deciding it on the clock rather than on a
/// sleep is what keeps this test instant and certain.
#[test]
fn a_window_that_timed_out_with_no_time_left_is_not_narrowed() {
    let unit = 1024;
    let mut source = CachingSource::new(
        Counting::stalling_above(64 * u64::from(unit), unit as usize),
        unit,
        Duration::ZERO,
    );
    let at = |block: u64| block * u64::from(unit);

    // The same server as the narrowing test: a block arrives, a window
    // does not. Here the window is the end of the read.
    assert_eq!(read(&mut source, at(0), unit as usize), 1024);
    let mut buf = vec![0u8; unit as usize];
    let failure = source.read_at(&mut buf, at(1)).expect_err("times out");
    assert_eq!(failure.status, Status::Timeout);
    assert_eq!(failure.class, Class::Stalled);
    assert_eq!(
        source.inner.asked,
        vec![(at(0), unit as usize), (at(1), 2 * unit as usize)]
    );
}

/// The room a narrowing needs is what the limits allow one more attempt,
/// rather than a number written in this file: a read is bounded over all
/// its calls into the source, and one attempt's worth of that bound is
/// what a retry needs to fit inside it.
#[test]
fn the_room_for_a_narrowing_comes_from_the_limits() {
    let limits = crate::remote::Limits::PRODUCTION;
    assert_eq!(
        limits.room_for_another_attempt(),
        limits.operation - limits.attempt
    );
    // And an operation no longer than one attempt leaves none, so nothing
    // is ever narrowed under limits that could not afford it.
    let tight = crate::remote::Limits {
        operation: limits.attempt,
        ..limits
    };
    assert_eq!(tight.room_for_another_attempt(), Duration::ZERO);
}

/// A failure that is not a timeout is not narrowed, however wide the fetch
/// was: a smaller request does not make a source that has changed the
/// source that was opened, and asking again would put a second request
/// between the failure and the answer.
#[test]
fn a_window_that_failed_for_another_reason_is_not_asked_for_again() {
    let unit = 1024;
    let capacity = 64 * u64::from(unit);
    let mut source = caching(Counting::changing_at(capacity, u64::from(unit)), unit);
    let at = |block: u64| block * u64::from(unit);

    // Block 0 arrives; the read of block 1 grows the window to two blocks
    // and the source reports it has changed.
    assert_eq!(read(&mut source, at(0), unit as usize), 1024);
    let mut buf = vec![0u8; unit as usize];
    let failure = source.read_at(&mut buf, at(1)).expect_err("refused");
    assert_eq!(failure.status, Status::SourceChanged);
    assert_eq!(
        source.inner.asked,
        vec![(at(0), unit as usize), (at(1), 2 * unit as usize)]
    );
}
