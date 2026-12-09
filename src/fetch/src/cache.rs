//! The blocks of a source held in memory, so that reading one twice costs
//! one fetch.
//!
//! A decorator over [`Source`] rather than something threaded through the
//! HTTP source, for two reasons. It is installed only where it is wanted --
//! a file source is already served by the kernel's page cache and gains
//! nothing from a second copy in this process -- and it is generic over the
//! thing it wraps, so hit, miss, eviction and the ragged tail are all
//! testable against a source that counts its reads, with no server, no TLS
//! and no sandbox in the way.
//!
//! # What a cached block is
//!
//! Exactly one protocol block, aligned to it: the unit comes from the block
//! size the init exchange settled on, which is what every read arriving over
//! the socket is bounded by. Matching it means a read is answered from one
//! cached block and no read spans two of them, so there is no partial-block
//! bookkeeping to get wrong. Taking the unit from the negotiated value
//! rather than from a constant matters because the negotiation can settle
//! below the default on a small datagram ceiling, and a cache unit larger
//! than a read would fetch bytes nobody asked for.
//!
//! A read smaller than the unit, which an explicit `--sector-size` below the
//! block size produces, is served from the block that holds it: the first
//! such read fetches the block and the rest are free. That coalescing is a
//! consequence of the unit rather than a feature of its own.
//!
//! # The fetch window, and why it grows only on sequential access
//!
//! A miss fetches one block while nothing is known about the access pattern,
//! and doubles the blocks it fetches -- to a ceiling -- on each miss that
//! carries on from the block the last read asked for. Any
//! discontinuity, forward or backward, puts it back to one block. A window
//! is one ranged request for consecutive blocks, so a reader going straight
//! through a source pays a round trip for every sixteenth block rather than
//! for each one.
//!
//! The growth is what the cache alone cannot do. An image whose clusters are
//! at least as large as a block is read once through, block by block, and
//! never returns: holding blocks that nobody asks for twice saves nothing
//! there, and only fetching ahead of the reader helps. The reset is what
//! keeps that honest. A reader that jumps around is transferring only the
//! blocks it reads, and a window that kept growing across jumps would fetch
//! the blocks between them -- driving the round-trip count down while
//! driving the bytes transferred up, which is a regression against the
//! reason a remote source is worth having. So the window grows only where
//! the next block is the one about to be asked for anyway, and over-fetch is
//! a correctness property here rather than a cost to be traded against
//! latency.
//!
//! Continuity is measured against the block the last read asked for and not
//! against the end of the last window. The two agree while a reader consumes
//! everything fetched, and differ exactly where it matters: a reader that
//! skips a block has left bytes of the window unread, so growing the window
//! there would fetch further blocks on the strength of a pattern that has
//! already broken.
//!
//! Asked for, and not successfully read: a miss whose fetch failed still
//! moves the position, so the miss after it can grow the window although the
//! read before it returned nothing. The access pattern is in the offsets a
//! reader asks for rather than in what the source managed to answer, and a
//! window grown over a source that is failing costs one request that fails --
//! after which the narrowing below holds the window at a single block.
//!
//! # What becomes of a window a server cannot carry
//!
//! One request is bounded in time, start to last byte, and a window makes one
//! request carry up to sixteen blocks. So the throughput a server has to
//! sustain to be read at all rises with the window -- sixteen times what one
//! block needs, at the ceiling. A server slower than that answers the first
//! few windows, while they are still small, and then runs out of time on one;
//! and because the bound is on the request rather than on the bytes, asking
//! again for the same window fails the same way. Left there, the readahead
//! would have made this process unable to read sources it could read before
//! the readahead existed, which is a correctness regression bought with a
//! throughput gain.
//!
//! So a fetch of more than one block that times out is retried once, as the
//! single block the outstanding read asked for, and the window is then held
//! at one block for the rest of the source. A slow server degrades to what it
//! cost when a fetch was always one block, rather than failing. It degrades
//! once: after a narrowing no fetch is ever wider than a block, so there is no
//! second window to lose and the retry cannot become a loop. A server that
//! answers nothing at all still fails, one attempt later, because one block is
//! the same test it faced before any of this.
//!
//! Holding the window down for the rest of the source costs something, and
//! the cost is worth stating rather than leaving for a reader to find. One
//! stretch of slowness disables the readahead for everything after it: a
//! reader that would have paid about two hundred and sixty requests for four
//! thousand blocks pays about four thousand of them if it narrows at block
//! fifty. It is accepted because that is exactly what the source cost before
//! there was a window, so nothing is lost that was not a gain this phase
//! added -- and because the alternative, halving the ceiling at each
//! narrowing so that a server which can carry eight blocks settles at eight,
//! is only better if the throughput that lost one window is representative of
//! the rest of the read. Nothing measured says it is. Halving is the
//! refinement to reach for if a source is ever seen to pay the whole of that
//! cost for a brief slow patch.
//!
//! The retry is also declined when the fetch that failed has already spent
//! the time the read had. A read is bounded twice, once per request and once
//! over all of a read's requests, pauses and replacement connections; and the
//! second bound is measured by each call into the source from its own start,
//! so a retry issued from here would run under a fresh bound of its own
//! rather than inside the one the read is already under. A window that failed
//! early leaves room for another attempt and is narrowed. One that failed
//! with the read's time all but spent is not, and the read answers with the
//! timeout it has, which is what it would have answered before the window
//! existed. The room is what the limits say it is rather than a number
//! written here, so it follows them if either of them changes.
//!
//! Only a timeout narrows, and only a fetch that really did ask for more than
//! one block -- a window clamped to a ragged tail is already a single request
//! for the bytes that exist, and asking for them again would be the same
//! request twice. Every other failure is returned as it is: a source that has
//! changed, a reply that could not be used, a connection that kept dropping
//! are all things a smaller request does not fix, and retrying them would put
//! a second request between the failure and the answer the privileged side
//! gets.
//!
//! # Why every fetch is clamped to the capacity
//!
//! The last block of a source whose length is not a whole number of blocks
//! holds only the bytes that exist, and this cache asks for only those. A
//! fetch rounded up to the unit would ask a server for bytes past the end of
//! the object, which a well-behaved server answers short and a strict one
//! refuses outright -- and either way the fetcher would be inventing a
//! length that the thing it is serving does not have. The serving loop
//! already turns a read that reaches past the end into a short reply, so
//! there is nothing here for an over-long fetch to be useful for.
//!
//! The same clamp bounds a window, and for the same reason: the last window
//! of a source is as short as the source is, however many blocks the growth
//! had reached.
//!
//! # The ordering invariant this cache must not break
//!
//! The fetcher does no work while no read is outstanding. Every HTTP request
//! it makes happens inside the call that answers a read request from the
//! privileged side, which is blocked waiting for the reply.
//!
//! That is what makes asking for a replacement connection safe. A
//! replacement is a request on the control socket followed by a blocking
//! wait for the descriptor that answers it, and the privileged side's client
//! answers such a request only from inside its own wait for a read reply. So
//! the request can only arrive while the peer is listening for it. The
//! readahead above makes a fetch bigger, and the narrowing makes a second one
//! smaller, but neither moves a fetch out of the read that needs it: a fetch
//! issued
//! outside an outstanding read -- in a thread, or after a reply had been
//! sent -- would break the invariant, because its replacement request
//! would reach a peer that is not listening, and if the peer had since sent
//! a read request of its own, this process would decode that request as the
//! reply it was waiting for and fail the read. Keeping every fetch inside an
//! outstanding read makes that impossible rather than guarded against, and
//! anything added here has to keep it that way.
//!
//! # What the cache does to pinning
//!
//! Nothing, by construction: every fetch the wrapped source makes is
//! conditional on the validator pinned when the source was opened, so a
//! cached block was fetched under the same pin as a fresh one. A source that
//! changed underneath a read fails that read, and this cache then drops
//! everything it holds and fails every later read the same way, so no block
//! fetched from the old object can be handed out after the new one has been
//! seen.

use std::collections::HashMap;
use std::time::{Duration, Instant};

use fetch_protocol::Status;

use crate::report::Class;
use crate::source::{Failure, Identity, Source};

/// The bytes the cache may hold at once.
///
/// A constant and not a flag, an environment variable or a configuration
/// key: the fetcher's command line is not user-facing, and a knob nobody has
/// asked for is a knob to keep working. Changing it is one line.
///
/// 32 MiB is chosen against what the access traces need rather than against
/// the host's memory: a conversion of a small-clustered qcow2 returns to the
/// same handful of blocks tens of times, and the whole working set of the
/// traces that do it is a few megabytes. The number also bounds what a
/// hostile server can make this process hold, which is why it is enforced
/// here and not left to the allocator.
const CACHE_BOUND: u64 = 32 * 1024 * 1024;

/// The most blocks one fetch may ask for, however sequential the access
/// pattern looks.
///
/// Sixteen blocks is 1 MiB at the negotiated default. Swept from 4 to 128
/// blocks, it is the smallest cap that takes a sequential read down by at
/// least eight times (8 blocks leaves the 131-read trace at 19 requests, 6.9
/// times fewer), and doubling it again only halves what is left on a long
/// read while doubling the throughput a server must sustain: one attempt is
/// bounded in time, so a window of N blocks needs N * 64 KiB per attempt
/// timeout, 68 KiB/s at sixteen. The cap also bounds what a mis-detected
/// pattern can fetch that nobody reads, once, before the next miss resets
/// the window.
const MAX_WINDOW_BLOCKS: u64 = 16;

/// A source whose blocks are kept after they are read.
pub struct CachingSource<S: Source> {
    /// The source the blocks come from.
    inner: S,
    /// The size of one cached block, which is the negotiated protocol block.
    unit: u64,
    /// The bytes the cache may hold.
    bound: u64,
    /// How long a fetch that failed may have taken for a narrowed retry of it
    /// to still fit inside the time one read is given. A fetch that took this
    /// long or longer is not narrowed, whatever it asked for.
    narrowing_room: Duration,
    /// The most blocks one fetch may ask for. Falls to one, for the rest of
    /// this source, when a window times out: a server that could not deliver
    /// a window inside one attempt is asked for single blocks from then on,
    /// which is what it would have been asked for had there been no readahead
    /// at all.
    max_window: u64,
    /// The blocks held, by block index.
    blocks: HashMap<u64, Box<[u8]>>,
    /// The indices held, least recently used first.
    recency: Vec<u64>,
    /// The bytes those blocks hold.
    held: u64,
    /// The blocks the next miss fetches: doubled on a miss that carries on
    /// from the last block read, back to one on any discontinuity.
    window: u64,
    /// The block the last read asked for, which is what the next miss is
    /// judged continuous against. `None` before the first read.
    previous: Option<u64>,
    /// Whether the source has been seen to change, after which nothing
    /// fetched from it is served again.
    changed: bool,
}

impl<S: Source> CachingSource<S> {
    /// Wrap `inner`, caching blocks of `block_size` bytes.
    ///
    /// `block_size` is the size the init exchange settled on, so that a
    /// cached block is exactly the block a read request can ask for.
    ///
    /// `narrowing_room` is how much of a read's time a fetch may have spent
    /// and still be retried as a single block. It is passed in rather than
    /// taken from a constant here because it belongs to the limits the source
    /// being wrapped is being read under, and a copy of it here could come to
    /// disagree with them.
    pub fn new(inner: S, block_size: u32, narrowing_room: Duration) -> Self {
        Self::with_bound(inner, block_size, narrowing_room, CACHE_BOUND)
    }

    /// Wrap `inner` with a stated bound, so that eviction can be exercised
    /// without a cache's worth of bytes.
    fn with_bound(inner: S, block_size: u32, narrowing_room: Duration, bound: u64) -> Self {
        Self {
            inner,
            // Never zero: a zero unit would divide by zero on the first
            // read. The negotiation cannot produce one, and this is cheaper
            // than a type that says so.
            unit: u64::from(block_size).max(1),
            bound,
            narrowing_room,
            max_window: MAX_WINDOW_BLOCKS,
            blocks: HashMap::new(),
            recency: Vec::new(),
            held: 0,
            window: 1,
            previous: None,
            changed: false,
        }
    }

    /// Wrap `inner` with a stated ceiling on the fetch window, so that a
    /// measurement can compare ceilings without the shipping path gaining a
    /// way to choose one.
    #[cfg(test)]
    pub(crate) fn with_window_cap(
        inner: S,
        block_size: u32,
        narrowing_room: Duration,
        max_window: u64,
    ) -> Self {
        let mut source = Self::new(inner, block_size, narrowing_room);
        source.max_window = max_window.max(1);
        source
    }

    /// The failure every read gets once the source has been seen to change.
    fn source_changed() -> Failure {
        Failure::new(Status::SourceChanged, Class::SourceChanged)
    }

    /// The block holding `index`, fetching a window that starts at it if it
    /// is not held.
    ///
    /// `None` means the source had no bytes there, which only a source that
    /// shrank below the capacity it advertised produces.
    fn block(&mut self, index: u64) -> Result<Option<&[u8]>, Failure> {
        // Every read moves the position the next miss is judged against,
        // whether it was a hit or a miss: a sequential reader's hits are the
        // blocks a window fetched for it, and a window that ignored them
        // would never see the run it had served.
        let continues = self
            .previous
            .is_some_and(|last| index == last.saturating_add(1));
        self.previous = Some(index);

        if !self.blocks.contains_key(&index) {
            self.window = if continues {
                self.window.saturating_mul(2).min(self.max_window)
            } else {
                1
            };
            let window = self.window;
            let started = Instant::now();
            if let Err(failure) = self.fetch(index, window) {
                // A window this server could not deliver in the time one
                // request is given, asked for again as the one block the
                // outstanding read is waiting for. Nothing else is retried; a
                // request that was already a single block is not; and neither
                // is one that took so long that a second would run past the
                // time this read has. The module documentation has all three.
                if failure.status != Status::Timeout
                    || self.span(index, window) <= self.unit
                    || started.elapsed() >= self.narrowing_room
                {
                    return Err(failure);
                }
                self.max_window = 1;
                self.window = 1;
                self.fetch(index, 1)?;
            }
        }
        if self.blocks.contains_key(&index) {
            self.touch(index);
        }
        Ok(self.blocks.get(&index).map(|block| &**block))
    }

    /// Read `blocks` consecutive blocks from `index` in one go and hold them.
    ///
    /// One read of the source for the whole window, because that is the
    /// point of a window: the thing a round trip is spent on is a request,
    /// not a byte. The window is clamped to the capacity, so a window at a
    /// ragged tail holds the bytes that exist and nothing is asked for past
    /// the end.
    fn fetch(&mut self, index: u64, blocks: u64) -> Result<(), Failure> {
        let start = index.saturating_mul(self.unit);
        let len = usize::try_from(self.span(index, blocks)).unwrap_or(usize::MAX);
        if len == 0 {
            return Ok(());
        }

        let mut window = vec![0u8; len];
        let mut filled = 0;
        while filled < len {
            let at = start.saturating_add(filled as u64);
            match self.inner.read_at(&mut window[filled..], at) {
                // The source ended earlier than its own capacity said, which
                // is a file truncated underneath the read.
                Ok(0) => break,
                Ok(read) => filled += read,
                Err(failure) => return Err(self.note(failure)),
            }
        }
        if filled == 0 {
            return Ok(());
        }
        window.truncate(filled);

        self.split(index, &window);
        // The block the outstanding read wants is made the most recently
        // used of the window before anything is dropped, so a bound smaller
        // than a window cannot evict the block that is about to be served.
        self.touch(index);
        self.evict();
        Ok(())
    }

    /// The bytes a fetch of `blocks` blocks from `index` asks the source for:
    /// the window, clamped to what the source has left.
    ///
    /// The clamp is why this is a function rather than a multiplication at
    /// each use. A window at a ragged tail is a request for the bytes that
    /// exist, which can be one block or fewer however many blocks the growth
    /// had reached, and whether a fetch asked for more than a block is what
    /// decides whether narrowing it would ask for anything different.
    fn span(&self, index: u64, blocks: u64) -> u64 {
        let start = index.saturating_mul(self.unit);
        let available = self.inner.capacity().saturating_sub(start);
        available.min(blocks.saturating_mul(self.unit))
    }

    /// Hold a window's bytes as the blocks they are, from `index` onwards.
    ///
    /// A trailing part-block is held as the bytes it has. That is the ragged
    /// tail of the source in the ordinary case, and a source that stopped
    /// short of its own capacity in the other; either way a read of it is
    /// answered short, which is what the serving loop above already handles.
    fn split(&mut self, index: u64, window: &[u8]) {
        let unit = usize::try_from(self.unit).unwrap_or(usize::MAX);
        for (at, bytes) in window.chunks(unit).enumerate() {
            self.hold(index.saturating_add(at as u64), bytes);
        }
    }

    /// Hold one block, keeping the bytes held and the recency order honest
    /// if the window overlapped a block that was already there.
    fn hold(&mut self, index: u64, bytes: &[u8]) {
        self.held = self.held.saturating_add(bytes.len() as u64);
        if let Some(stale) = self.blocks.insert(index, Box::from(bytes)) {
            // Replaced rather than added, so its bytes are not counted
            // twice, and it keeps the one place it already has in the
            // recency order rather than gaining a second.
            self.held = self.held.saturating_sub(stale.len() as u64);
            self.touch(index);
        } else {
            self.recency.push(index);
        }
    }

    /// Note a failure the source reported, dropping everything held if it
    /// says the source is no longer the one that was opened.
    fn note(&mut self, failure: Failure) -> Failure {
        if failure.status == Status::SourceChanged {
            self.blocks.clear();
            self.recency.clear();
            self.held = 0;
            self.changed = true;
        }
        failure
    }

    /// Make `index` the most recently used block.
    fn touch(&mut self, index: u64) {
        if let Some(at) = self.recency.iter().position(|&held| held == index) {
            self.recency.remove(at);
        }
        self.recency.push(index);
    }

    /// Drop least recently used blocks until the bound is respected.
    ///
    /// The block just fetched is never dropped, however small the bound: a
    /// cache that evicted the block it was about to serve would fetch for
    /// every read and hold nothing.
    fn evict(&mut self) {
        while self.held > self.bound && self.recency.len() > 1 {
            let oldest = self.recency.remove(0);
            if let Some(block) = self.blocks.remove(&oldest) {
                self.held = self.held.saturating_sub(block.len() as u64);
            }
        }
    }
}

impl<S: Source> Source for CachingSource<S> {
    fn capacity(&self) -> u64 {
        self.inner.capacity()
    }

    fn identity(&self) -> Identity {
        self.inner.identity()
    }

    fn read_at(&mut self, buf: &mut [u8], offset: u64) -> Result<usize, Failure> {
        if self.changed {
            return Err(Self::source_changed());
        }
        if buf.is_empty() || offset >= self.inner.capacity() {
            return Ok(0);
        }

        let index = offset / self.unit;
        let within = usize::try_from(offset - index * self.unit).unwrap_or(usize::MAX);
        let Some(block) = self.block(index)? else {
            return Ok(0);
        };
        let Some(available) = block.len().checked_sub(within) else {
            return Ok(0);
        };
        // Up to the end of the block and no further: a read that spans two
        // blocks comes back short, and the serving loop reads the rest. One
        // cached block answers one read is what keeps the bookkeeping to an
        // index and an offset within it.
        let take = available.min(buf.len());
        buf[..take].copy_from_slice(&block[within..within + take]);
        Ok(take)
    }
}

#[cfg(test)]
mod tests {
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
}
