//! Lengths rounded up to a whole sector, and the refusal for one that
//! cannot be.
//!
//! A length within a sector of `u64::MAX` has no rounded value: the
//! multiple it would round to does not fit. Both functions here answer
//! `None` for it, and every caller refuses rather than choosing a value.
//! The unchecked expression they replace wrapped such a length to zero
//! in a release build, so an image advertising an impossible size was
//! reported as an empty one and sized as an empty output.
//!
//! None of the callers may assume its length came from a filesystem.
//! Some do, but a remote source's capacity is chosen by a server, and
//! the lengths `info` prints include the guest's own report -- which the
//! host treats as untrusted, since an image that compromises a parser
//! chooses what the guest sends.

/// A length as qemu-img reports it for a node it opens at sector
/// granularity: rounded up to a 512-byte sector. That is the virtual
/// size of an image with no header of its own -- raw, or unidentified
/// -- and the protocol-level length of the container formats whose
/// driver reads in sectors.
///
/// `None` for a length that cannot be rounded; see the module
/// documentation, and [`unroundable`] for the refusal callers give.
pub(crate) fn sector_rounded_length(length: u64) -> Option<u64> {
    length.checked_next_multiple_of(QEMU_SECTOR)
}

/// A virtual size rounded up to a whole output sector.
///
/// The guest addresses the output in whole sectors and writes a
/// zero-padded final sector when `vsize` is not a multiple of
/// `sector_size`, so this is the capacity the virtio device advertises,
/// the length a windowed `dd` truncates its output to, and -- because
/// `docs/convert.md` promises a `--no-create` target gets "the capacity
/// a created target would get" -- the capacity a non-structured `-n`
/// target is opened with. Those must agree, which is why there is one
/// derivation of the rule rather than a copy at each site.
///
/// `None` for a size that cannot be rounded; see the module
/// documentation.
pub(crate) fn sector_rounded(vsize: u64, sector_size: u32) -> Option<u64> {
    vsize.checked_next_multiple_of(u64::from(sector_size))
}

/// The refusal for a length [`sector_rounded_length`] or
/// [`sector_rounded`] could not round.
pub(crate) fn unroundable(what: &str, length: u64, sector_size: u64) -> String {
    format!(
        "{what} of {length} bytes cannot be rounded up to a whole {sector_size}-byte \
         sector: the rounded length is larger than instar can represent"
    )
}

/// [`unroundable`] for an image's own file length, prefixed with the
/// image's name as the chain and standalone refusals are.
pub(crate) fn image_unroundable(image: &str, length: u64) -> String {
    format!(
        "{}: {}",
        crate::escape::terminal_safe(image),
        unroundable("file length", length, 512)
    )
}

const QEMU_SECTOR: u64 = 512;

#[cfg(test)]
mod tests {
    //! The cases here are the properties the callers depend on, so a
    //! reimplementation that happens to compile cannot quietly change
    //! one of them.
    use super::*;

    #[test]
    fn a_size_already_on_a_sector_boundary_is_unchanged() {
        assert_eq!(sector_rounded(65536, 65536), Some(65536));
        assert_eq!(sector_rounded(1024 * 1024, 65536), Some(1024 * 1024));
        assert_eq!(sector_rounded_length(1024), Some(1024));
    }

    #[test]
    fn a_partial_final_sector_rounds_up_to_a_whole_one() {
        assert_eq!(sector_rounded(1, 65536), Some(65536));
        assert_eq!(sector_rounded(65537, 65536), Some(131072));
        // The windowed `dd` case the round-up was added for: qemu-img dd
        // rounds a 1000-byte window up to a 512-byte boundary.
        assert_eq!(sector_rounded(1000, 512), Some(1024));
        // cloop's 1690-byte fixture, which qemu-img reports as 2048.
        assert_eq!(sector_rounded_length(1690), Some(2048));
    }

    #[test]
    fn an_empty_output_rounds_to_nothing() {
        // An empty `dd` window yields a 0-byte file rather than one
        // padded sector.
        assert_eq!(sector_rounded(0, 65536), Some(0));
        assert_eq!(sector_rounded_length(0), Some(0));
    }

    // The boundary the unchecked multiply wrapped at. `u64::MAX - 511`
    // is the largest multiple of 512, so it rounds to itself; one byte
    // more has no rounded value, and the old expression answered zero.
    #[test]
    fn a_length_with_no_rounded_value_is_refused_not_wrapped() {
        let top_512 = u64::MAX - 511;
        assert_eq!(sector_rounded_length(top_512 - 1), Some(top_512));
        assert_eq!(sector_rounded_length(top_512), Some(top_512));
        assert_eq!(sector_rounded_length(top_512 + 1), None);
        assert_eq!(sector_rounded_length(u64::MAX), None);

        let top_64k = u64::MAX - 65535;
        assert_eq!(sector_rounded(top_64k - 1, 65536), Some(top_64k));
        assert_eq!(sector_rounded(top_64k + 1, 65536), None);
        assert_eq!(sector_rounded(u64::MAX, 65536), None);
    }

    #[test]
    fn the_refusal_names_the_length_and_the_sector() {
        let text = unroundable("input", u64::MAX, 512);
        assert!(text.contains(&u64::MAX.to_string()), "{text}");
        assert!(text.contains("512-byte"), "{text}");
    }
}
