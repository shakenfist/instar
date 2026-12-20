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
//! the socket is bounded by. Matching it means a read is answered from a
//! single cached block, and a read that would span two is answered short, at
//! the block boundary, for the serving loop to finish with the next call
//! (`read_source` already does). That is not the same as no read spanning two
//! blocks: `FetchClient::fetch` chunks a long read from the read's own offset
//! rather than from a block boundary, so a read that is not block aligned and
//! is longer than the rest of its block does straddle. The over-fetch
//! criterion therefore relies on reads being block aligned, which holds
//! whenever the negotiated block is a power of two: the guest's sector size
//! is validated as a power of two in [512, 65536], so whichever of the two
//! is larger is a multiple of the other and every read lies inside a single
//! block. `negotiate_block_size` only rounds the block down to a multiple of
//! 512, though, so a host whose socket buffer ceiling is 64 KiB or less
//! settles a block that is not a power of two (65536 becomes 65024); there a
//! straddling read is answered short, its remainder reads as a continuation
//! of the block it was served from, and the window fetches one block nobody
//! asked for. #1075 tracks that, and rounding the negotiated block to a
//! power of two is the fix that removes the class rather than narrowing it.
//! There is no partial-block bookkeeping to get wrong either way. Taking the
//! unit from the negotiated value rather than from a constant matters
//! because the negotiation can settle below the default on a small datagram
//! ceiling, and a cache unit larger than a read would fetch bytes nobody
//! asked for.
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
//! The retry carries no allowance of its own. A read is bounded twice, once
//! per request and once over all of a read's requests, pauses and replacement
//! connections, and the second bound belongs to the read rather than to one
//! call into the source: the narrowed retry continues the window's deadline
//! and its attempt count instead of starting fresh ones. So narrowing a
//! window cannot make one read outlast the time a read is given, and cannot
//! make it ask for more replacement connections than the privileged side will
//! grant it.
//!
//! The retry is also declined when the fetch that failed has already spent
//! the time the read had. With the bounds shared, a retry made then could
//! only send a request that times out short of one attempt, so answering with
//! the failure already in hand is better than spending a round trip to
//! rediscover it: a window that failed early leaves room for another attempt
//! and is narrowed, and one that failed with the read's time all but spent is
//! not. The room is what the limits say it is rather than a number written
//! here, so it follows them if either of them changes.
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
use std::os::fd::BorrowedFd;
use std::time::{Duration, Instant};

use fetch_protocol::Status;

use crate::report::Class;
use crate::source::{Drained, Failure, Identity, Source};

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
    /// to have a whole attempt's worth of the read's time left to run in. A
    /// fetch that took this long or longer is not narrowed, whatever it asked
    /// for, because the retry could then only time out short.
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
                // is one that took so long that a second has no whole attempt
                // left of the read's time to run in. The module documentation
                // has all three.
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

    /// Passed through: the cache bounds nothing itself, and the source it
    /// wraps is the one whose budget a short read at a block boundary would
    /// otherwise reopen.
    fn answered(&mut self) {
        self.inner.answered();
    }

    /// Passed through as well, and nothing is cached on the way: a body
    /// written to a file is read back from the file, so holding a copy of it
    /// here would be the same bytes twice in a process that is about to stop
    /// serving them.
    fn drain_to(&mut self, file: BorrowedFd<'_>, block: usize) -> Drained {
        self.inner.drain_to(file, block)
    }
}

#[cfg(test)]
mod tests;
