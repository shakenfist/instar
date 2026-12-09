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
//! the request can only arrive while the peer is listening for it. A future
//! readahead that fetched outside an outstanding read -- in a thread, or
//! after a reply had been sent -- would break that: its replacement request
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

/// A source whose blocks are kept after they are read.
pub struct CachingSource<S: Source> {
    /// The source the blocks come from.
    inner: S,
    /// The size of one cached block, which is the negotiated protocol block.
    unit: u64,
    /// The bytes the cache may hold.
    bound: u64,
    /// The blocks held, by block index.
    blocks: HashMap<u64, Box<[u8]>>,
    /// The indices held, least recently used first.
    recency: Vec<u64>,
    /// The bytes those blocks hold.
    held: u64,
    /// Whether the source has been seen to change, after which nothing
    /// fetched from it is served again.
    changed: bool,
}

impl<S: Source> CachingSource<S> {
    /// Wrap `inner`, caching blocks of `block_size` bytes.
    ///
    /// `block_size` is the size the init exchange settled on, so that a
    /// cached block is exactly the block a read request can ask for.
    pub fn new(inner: S, block_size: u32) -> Self {
        Self::with_bound(inner, block_size, CACHE_BOUND)
    }

    /// Wrap `inner` with a stated bound, so that eviction can be exercised
    /// without a cache's worth of bytes.
    fn with_bound(inner: S, block_size: u32, bound: u64) -> Self {
        Self {
            inner,
            // Never zero: a zero unit would divide by zero on the first
            // read. The negotiation cannot produce one, and this is cheaper
            // than a type that says so.
            unit: u64::from(block_size).max(1),
            bound,
            blocks: HashMap::new(),
            recency: Vec::new(),
            held: 0,
            changed: false,
        }
    }

    /// The failure every read gets once the source has been seen to change.
    fn source_changed() -> Failure {
        Failure::new(Status::SourceChanged, Class::SourceChanged)
    }

    /// The block holding `index`, fetching it if it is not held.
    ///
    /// `None` means the source had no bytes there, which only a source that
    /// shrank below the capacity it advertised produces.
    fn block(&mut self, index: u64) -> Result<Option<&[u8]>, Failure> {
        if !self.blocks.contains_key(&index) {
            self.fetch(index)?;
        }
        if self.blocks.contains_key(&index) {
            self.touch(index);
        }
        Ok(self.blocks.get(&index).map(|block| &**block))
    }

    /// Read one block from the source and hold it.
    ///
    /// The fetch is clamped to the capacity, so a block at a ragged tail is
    /// held as the bytes that exist and nothing is asked for past the end.
    fn fetch(&mut self, index: u64) -> Result<(), Failure> {
        let start = index.saturating_mul(self.unit);
        let available = self.inner.capacity().saturating_sub(start);
        let len = usize::try_from(available.min(self.unit)).unwrap_or(usize::MAX);
        if len == 0 {
            return Ok(());
        }

        let mut block = vec![0u8; len];
        let mut filled = 0;
        while filled < len {
            let at = start.saturating_add(filled as u64);
            match self.inner.read_at(&mut block[filled..], at) {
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
        block.truncate(filled);

        self.held = self.held.saturating_add(filled as u64);
        self.blocks.insert(index, block.into_boxed_slice());
        self.recency.push(index);
        self.evict();
        Ok(())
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
    }

    impl Counting {
        fn new(capacity: u64) -> Self {
            Self {
                capacity,
                asked: Vec::new(),
                changes_at: None,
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
            let available = usize::try_from(self.capacity.saturating_sub(offset)).unwrap_or(0);
            let serve = available.min(buf.len());
            for (at, byte) in buf[..serve].iter_mut().enumerate() {
                *byte = byte_at(offset + at as u64);
            }
            Ok(serve)
        }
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
        let source = CachingSource::new(Counting::new(1234), UNIT);
        assert_eq!(source.capacity(), 1234);
        assert_eq!(source.identity(), Identity::EntityTag);
    }

    /// A miss fetches, a hit does not, and the bytes are the same either
    /// way. This is the whole of what the cache is for.
    #[test]
    fn a_block_read_twice_is_fetched_once() {
        let mut source = CachingSource::new(Counting::new(4 * u64::from(UNIT)), UNIT);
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
        let mut source = CachingSource::new(Counting::new(4 * u64::from(UNIT)), UNIT);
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
        let mut source = CachingSource::new(Counting::new(4 * u64::from(UNIT)), UNIT);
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
    #[test]
    fn the_cache_unit_is_the_block_size_it_was_given() {
        let unit = 16_384;
        let mut source = CachingSource::new(Counting::new(10 * u64::from(unit)), unit);
        assert_eq!(read(&mut source, 0, unit as usize), unit as usize);
        assert_eq!(
            read(&mut source, u64::from(unit), unit as usize),
            unit as usize
        );
        assert_eq!(
            source.inner.asked,
            vec![(0, unit as usize), (u64::from(unit), unit as usize)]
        );
    }

    /// A source whose length is not a whole number of blocks: the last block
    /// is fetched as the bytes that exist, and the fetch asked for no more.
    #[test]
    fn a_fetch_of_the_ragged_tail_asks_only_for_the_bytes_that_exist() {
        let capacity = 2 * u64::from(UNIT) + 1000;
        let mut source = CachingSource::new(Counting::new(capacity), UNIT);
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
    #[test]
    fn the_cache_holds_no_more_than_its_bound() {
        let unit = 1024;
        let bound = 4 * u64::from(unit);
        let mut source =
            CachingSource::with_bound(Counting::new(64 * u64::from(unit)), unit, bound);

        // Eight blocks through a cache that holds four.
        for block in 0..8u64 {
            assert_eq!(
                read(&mut source, block * u64::from(unit), unit as usize),
                1024
            );
        }
        assert_eq!(source.inner.reads(), 8);
        assert!(source.held <= bound, "{} bytes held", source.held);
        assert_eq!(source.blocks.len(), 4);
        assert_eq!(source.recency, vec![4, 5, 6, 7]);

        // The last four are hits; the first four were evicted and cost a
        // fetch again.
        for block in 4..8u64 {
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
    #[test]
    fn eviction_drops_the_least_recently_used_block() {
        let unit = 1024;
        let mut source =
            CachingSource::with_bound(Counting::new(64 * u64::from(unit)), unit, 2 * 1024);

        assert_eq!(read(&mut source, 0, unit as usize), 1024);
        assert_eq!(read(&mut source, u64::from(unit), unit as usize), 1024);
        // Returning to block 0 makes block 1 the oldest.
        assert_eq!(read(&mut source, 0, unit as usize), 1024);
        assert_eq!(source.inner.reads(), 2);

        // A third block evicts block 1, so block 0 is still a hit.
        assert_eq!(read(&mut source, 2 * u64::from(unit), unit as usize), 1024);
        assert_eq!(read(&mut source, 0, unit as usize), 1024);
        assert_eq!(source.inner.reads(), 3);
        assert_eq!(read(&mut source, u64::from(unit), unit as usize), 1024);
        assert_eq!(source.inner.reads(), 4);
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
        let mut source = CachingSource::new(Counting::changing_at(capacity, 4096), unit);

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
}
