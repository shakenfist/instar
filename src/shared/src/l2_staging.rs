//! The bounded arena a guest-side repair stages active L2 tables in.
//!
//! A guest operation that rewrites qcow2 L2 entries reads each active
//! L2 table into a fixed region of scratch memory, one cluster per
//! table, and refuses an image whose active set does not fit rather
//! than writing part of it. Two bounds decide that: the number of
//! tables staged, and the bytes they occupy — a single cluster can be
//! 2 MiB, so a large-cluster image fills the arena in far fewer than
//! the maximum number of entries, and one cluster larger than the
//! whole arena overflows on the first stage.
//!
//! Both bounds have to be checked, and that is the point of this
//! module. `snapshot` wrote the pair first; `check --repair=all`
//! ported it and dropped the byte-extent half, leaving only the entry
//! count, so an image with 16 KiB-or-larger clusters and more active
//! L2 tables than fit would have written past the arena into the
//! adjacent staging buffers. A pre-push audit found that by reading
//! the code, because the arithmetic lived in a guest operation binary
//! that no test and no fuzz target links: the bound could not be
//! reached, so nothing would have noticed it going missing again.
//!
//! Keeping the pair here gives both callers one predicate to share
//! and makes it reachable by both. It is also stricter than either
//! copy was: both computed the next slot's end with `+`, where an
//! arena placed high in the address space and a large cluster count
//! could wrap. Here that arithmetic is checked, and a slot whose
//! address or end does not fit in `usize` is refused like any other
//! that does not fit.

/// A fixed region of guest scratch memory that stages one qcow2
/// cluster per active L2 table.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct L2StagingArena {
    base: usize,
    limit: usize,
    max_staged: usize,
}

impl L2StagingArena {
    /// Describe an arena of `limit` bytes at `base`, holding at most
    /// `max_staged` tables.
    pub const fn new(base: usize, limit: usize, max_staged: usize) -> Self {
        Self {
            base,
            limit,
            max_staged,
        }
    }

    /// The arena's base address.
    pub const fn base(&self) -> usize {
        self.base
    }

    /// The arena's size in bytes.
    pub const fn limit(&self) -> usize {
        self.limit
    }

    /// The most tables the arena will stage.
    pub const fn max_staged(&self) -> usize {
        self.max_staged
    }

    /// Where to stage the next cluster, given how many are already
    /// staged, or `None` when one more does not fit.
    ///
    /// `None` is the caller's refusal: the image has more active L2
    /// tables than this arena holds, by count or by bytes, and the
    /// caller must leave the image alone rather than stage part of
    /// it. A `cluster_size` of zero is refused as well, since a
    /// zero-length stage would let the count bound be reached without
    /// any bytes being read.
    pub const fn next_slot(&self, staged_count: usize, cluster_size: usize) -> Option<usize> {
        if cluster_size == 0 || staged_count >= self.max_staged {
            return None;
        }
        let Some(offset) = staged_count.checked_mul(cluster_size) else {
            return None;
        };
        let Some(end) = offset.checked_add(cluster_size) else {
            return None;
        };
        if end > self.limit {
            return None;
        }
        let Some(addr) = self.base.checked_add(offset) else {
            return None;
        };
        // The arena's own end has to be addressable, or a caller that
        // reads `cluster_size` bytes at `addr` runs past `usize`.
        if addr.checked_add(cluster_size).is_none() {
            return None;
        }
        Some(addr)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const BASE: usize = 0x30_0000;
    const LIMIT: usize = 2 * 1024 * 1024;
    const MAX: usize = 256;

    fn arena() -> L2StagingArena {
        L2StagingArena::new(BASE, LIMIT, MAX)
    }

    #[test]
    fn stages_sequential_clusters_from_the_base() {
        let a = arena();
        assert_eq!(a.next_slot(0, 65536), Some(BASE));
        assert_eq!(a.next_slot(1, 65536), Some(BASE + 65536));
        assert_eq!(a.next_slot(31, 65536), Some(BASE + 31 * 65536));
    }

    #[test]
    fn refuses_past_the_entry_count_bound() {
        // 512-byte clusters: 256 of them are 128 KiB, far inside the
        // 2 MiB arena, so the count is the only bound that can stop
        // this image. Each half of the pair has to be able to refuse
        // on its own.
        let a = arena();
        assert_eq!(a.next_slot(MAX - 1, 512), Some(BASE + (MAX - 1) * 512));
        assert_eq!(a.next_slot(MAX, 512), None);
        assert_eq!(a.next_slot(MAX + 1, 512), None);
    }

    #[test]
    fn refuses_past_the_byte_extent_bound() {
        // 16 KiB clusters fill the 2 MiB arena at 128 entries, half
        // the entry bound: this is the shape the ported guard's
        // missing half would have written past the arena for.
        let a = arena();
        assert_eq!(a.next_slot(127, 16 * 1024), Some(BASE + 127 * 16 * 1024));
        assert_eq!(a.next_slot(128, 16 * 1024), None);
        assert!(128 < MAX, "the byte bound must bite before the count bound");
    }

    #[test]
    fn stages_a_cluster_that_exactly_fills_the_arena() {
        let a = arena();
        assert_eq!(a.next_slot(0, LIMIT), Some(BASE));
        assert_eq!(a.next_slot(1, LIMIT), None);
    }

    #[test]
    fn refuses_a_cluster_larger_than_the_whole_arena() {
        let a = arena();
        assert_eq!(a.next_slot(0, LIMIT + 1), None);
        assert_eq!(a.next_slot(0, 4 * 1024 * 1024), None);
    }

    #[test]
    fn refuses_a_zero_length_cluster() {
        // Without this, every count below the bound would return a
        // slot and stage nothing, so the count bound could be reached
        // by an image whose clusters read as zero-sized.
        let a = arena();
        assert_eq!(a.next_slot(0, 0), None);
        assert_eq!(a.next_slot(MAX - 1, 0), None);
    }

    #[test]
    fn refuses_rather_than_wrapping_on_the_offset() {
        // The count and the cluster size are both inside their own
        // bounds; it is their product that does not fit. Wrapping it
        // would alias a later slot onto an earlier one -- here slot 2
        // onto the base -- so the caller would stage one table over
        // another and report success. Both bounds have to be
        // generous for the multiplication to be what fails, which is
        // why the other tests cannot reach this.
        let a = L2StagingArena::new(BASE, usize::MAX, usize::MAX);
        let half = usize::MAX / 2 + 1;
        assert_eq!(
            2usize.wrapping_mul(half),
            0,
            "the product must wrap to zero"
        );
        assert_eq!(a.next_slot(2, half), None);

        // And the ordinary count bound still refuses a count far past
        // it, whatever the arithmetic would have done.
        assert_eq!(arena().next_slot(usize::MAX, 2), None);
    }

    #[test]
    fn refuses_an_arena_whose_end_is_not_addressable() {
        // A caller reading `cluster_size` bytes at the returned
        // address must not run past `usize`, even where the offset
        // itself fits the limit.
        let a = L2StagingArena::new(usize::MAX - 511, 4096, MAX);
        assert_eq!(a.next_slot(0, 512), None);
    }

    #[test]
    fn an_empty_arena_stages_nothing() {
        let a = L2StagingArena::new(BASE, 0, MAX);
        assert_eq!(a.next_slot(0, 512), None);
    }

    #[test]
    fn a_zero_entry_arena_stages_nothing() {
        let a = L2StagingArena::new(BASE, LIMIT, 0);
        assert_eq!(a.next_slot(0, 512), None);
    }

    #[test]
    fn accessors_report_what_it_was_built_with() {
        let a = arena();
        assert_eq!(a.base(), BASE);
        assert_eq!(a.limit(), LIMIT);
        assert_eq!(a.max_staged(), MAX);
    }
}
