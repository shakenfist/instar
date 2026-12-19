//! This process's diagnostics, bounded.
//!
//! Every line the serving loop writes to stderr is caused by something a peer
//! did: a request the privileged side got wrong, a reply a server got wrong, a
//! connection that dropped. A line per occurrence is therefore a volume the
//! peer chooses, and whatever routes this stderr into a log inherits that
//! volume. So each *kind* of failure is reported once, the first time it
//! happens, and never again for the life of the process. The classes are a
//! closed list, which makes the bound a number that can be read off this file:
//! at most one line for each variant of [`Class`].
//!
//! # What a line may contain
//!
//! A sentence from this file, and numbers. Never text a peer supplied: not a
//! reason phrase, not a header value, not a response body, and not the
//! rendering of an error from the HTTP or TLS library either, because those
//! can quote the peer -- a certificate error names the names the certificate
//! presented. [`crate::source::Detail`] is the type that keeps it so.
//!
//! # Why the write cannot panic
//!
//! `eprintln!` panics when stderr has gone away, and a diagnostic about a
//! failed request is not worth turning that request into a dead process. The
//! lines here are written with the error discarded.

use std::cell::Cell;
use std::fmt;
use std::io::{self, Write};

/// One kind of thing that can go wrong while serving.
///
/// The discriminant is the bit that records the class as already reported, so
/// the list is bounded by the width of that word, which the assertion below
/// holds it to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Class {
    /// A request from the privileged side that does not decode.
    MalformedRequest,
    /// A datagram longer than any request.
    OverlongDatagram,
    /// A datagram too short to carry the id a reply would be addressed by.
    UnaddressableDatagram,
    /// A request for bytes outside the advertised capacity.
    OutOfRange,
    /// A source that ended before its own advertised size.
    ShortRead,
    /// A local file that could not be read.
    FileRead,
    /// A source that answered that there is nothing at the target.
    NotFound,
    /// A source that refused access.
    Forbidden,
    /// A source that answered with a redirect, which is never followed.
    Redirected,
    /// A source that answered a ranged request with its whole body.
    RangeIgnored,
    /// A source that offered nothing a conditional read can be pinned to.
    NoValidator,
    /// A source whose identity or size is no longer what was pinned.
    SourceChanged,
    /// A source that answered that it is being asked too often, or is
    /// temporarily unable to answer.
    Overloaded,
    /// A source that answered with a status this process has no use for.
    UnexpectedStatus,
    /// A reply that was well formed but not the range that was asked for.
    UnusableReply,
    /// A source that did not answer inside the time it was given.
    Stalled,
    /// A connection that failed and was replaced.
    ConnectionLost,
    /// The privileged side declining to make another connection.
    ReplacementRefused,
    /// A read that used up its retries or its time.
    RetriesExhausted,
    /// A TLS session that could not be established or did not verify.
    Tls,
    /// The open request this process was sent cannot be turned into a
    /// request line.
    UnusableTarget,
    /// A request to pour out a source that has no whole body to pour.
    NotDrainable,
    /// A second request to pour out a body that has already been written.
    AlreadyDrained,
    /// A source that did not say how long its body is.
    NoLength,
    /// A connection that failed part-way through a body that cannot be
    /// restarted.
    DrainInterrupted,
    /// The file the privileged side passed could not be written.
    DrainWrite,
    /// The HTTP client failing in a way no reply or connection explains.
    Internal,
}

const _: () = assert!((Class::Internal as u32) < u32::BITS);

/// Which bit of [`Reporter`]'s word records the class with discriminant
/// `index`, or `None` if the word has no bit that far up.
///
/// Checked rather than written as `1u32 << index`, because that shift is not
/// something the compiler refuses: past the width of the word it panics in a
/// debug build and wraps the shift amount in a release one, so a class
/// appended to the enum beyond the thirty-second would quietly take the first
/// class's bit and silence whichever of the two spoke second. The assertion
/// above names the class that happens to be last today and would not notice a
/// class added after it; this is what makes the consequence a line said every
/// time rather than a diagnostic that disappears.
fn bit_for(index: u32) -> Option<u32> {
    1u32.checked_shl(index)
}

impl Class {
    /// The sentence for this class. Fixed text from this file.
    pub fn sentence(self) -> &'static str {
        match self {
            Self::MalformedRequest => "refusing a request that does not decode",
            Self::OverlongDatagram => "refusing a datagram that is longer than a request",
            Self::UnaddressableDatagram => {
                "a datagram is too short to carry a request id, so there is nothing to answer"
            }
            Self::OutOfRange => "a request reaches outside the capacity that was advertised",
            Self::ShortRead => "the source ended before the size it advertised",
            Self::FileRead => "reading the file failed",
            Self::NotFound => "the source answered that there is nothing at the target",
            Self::Forbidden => "the source refused access",
            Self::Redirected => "the source answered with a redirect, which is not followed",
            Self::RangeIgnored => {
                "the source ignored the requested range and offered its whole body"
            }
            Self::NoValidator => {
                "the source offered neither an entity tag nor a modification date that a \
                 conditional read can carry, so it cannot be pinned"
            }
            Self::SourceChanged => {
                "the source is no longer the one that was pinned when it was opened"
            }
            Self::Overloaded => {
                "the source asked to be asked again later, by answering that it is \
                 rate-limiting requests or is temporarily unavailable"
            }
            Self::UnexpectedStatus => "the source answered with a status that cannot be used",
            Self::UnusableReply => {
                "the source's reply was not the range that was asked for, or could not be read \
                 as one"
            }
            Self::Stalled => "the source did not answer inside the time it is given",
            Self::ConnectionLost => "the connection to the source failed; asking for a replacement",
            Self::ReplacementRefused => "no replacement connection to the source was provided",
            Self::RetriesExhausted => {
                "the connection to the source kept failing until the read ran out of retries \
                 or of time"
            }
            Self::Tls => "the TLS session with the source could not be established or verified",
            Self::UnusableTarget => {
                "the open request does not describe a request this process can send"
            }
            Self::NotDrainable => {
                "this source has no whole body to pour out: it was not opened to be read in one \
                 pass"
            }
            Self::AlreadyDrained => {
                "the body of this source has already been written out, and a source that cannot \
                 serve ranges cannot be asked for it again"
            }
            Self::NoLength => {
                "the source did not say how many bytes its body has, so a complete copy could \
                 not be told from a truncated one"
            }
            Self::DrainInterrupted => {
                "the connection failed part-way through the body, which cannot be resumed \
                 because the source serves no ranges"
            }
            Self::DrainWrite => "writing the body to the file that was passed failed",
            Self::Internal => "the HTTP client failed in a way no reply explains",
        }
    }
}

/// Reports each [`Class`] at most once.
#[derive(Debug, Default)]
pub struct Reporter {
    /// One bit per class already reported. A `Cell` because the serving loop
    /// and the source it reads through both report, on one thread.
    seen: Cell<u32>,
}

impl Reporter {
    /// A reporter that has said nothing yet.
    pub fn new() -> Self {
        Self::default()
    }

    /// Report `class` if it has not been reported before, with `detail`
    /// appended to its sentence. Returns whether a line was written.
    pub fn once(&self, class: Class, detail: &dyn fmt::Display) -> bool {
        let Some(bit) = bit_for(class as u32) else {
            // No bit to record it with, so it is said every time rather than
            // aliased onto another class's bit. Without the sentence about
            // being reported once, which would not be true of it.
            say(&format_args!("{}{detail}", class.sentence()));
            return true;
        };
        if self.seen.get() & bit != 0 {
            return false;
        }
        self.seen.set(self.seen.get() | bit);
        say(&format_args!(
            "{}{detail}; this is reported once, however often it happens",
            class.sentence()
        ));
        true
    }
}

/// Write one line to stderr, and carry on if stderr is gone.
///
/// The line is composed first and written with one call. Stderr is not
/// buffered, so formatting straight into it is a write per fragment, and the
/// privileged side shares the descriptor: fragments from two processes would
/// interleave into a line neither of them wrote.
pub fn say(line: &dyn fmt::Display) {
    let line = format!("instar-fetch: {line}\n");
    let _ = io::stderr().lock().write_all(line.as_bytes());
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The bound itself: a class is reported the first time and not the
    /// second, and one class being reported does not silence another.
    #[test]
    fn a_class_is_reported_once_and_does_not_silence_the_others() {
        let reporter = Reporter::new();
        assert!(reporter.once(Class::Stalled, &""));
        for _ in 0..1000 {
            assert!(!reporter.once(Class::Stalled, &""));
        }
        assert!(reporter.once(Class::ConnectionLost, &""));
        assert!(!reporter.once(Class::ConnectionLost, &""));
        assert!(!reporter.once(Class::Stalled, &""));
    }

    /// The word that records the classes has a bit for every class that
    /// exists, and a class past its width gets no bit at all rather than
    /// another class's.
    ///
    /// The arithmetic rather than the enum, because a thirty-third class
    /// cannot be written in a test -- and the hazard is not that one exists
    /// today but that `1u32 << 32` wraps to the first class's bit in a
    /// release build, which would silence a diagnostic instead of failing.
    #[test]
    fn a_class_past_the_width_of_the_word_gets_no_bit_rather_than_another_class_bit() {
        assert_eq!(bit_for(0), Some(1));
        assert_eq!(bit_for(31), Some(1 << 31));
        assert_eq!(bit_for(32), None);
        assert_eq!(bit_for(33), None);
        assert_eq!(bit_for(u32::MAX), None);
        // Every class that exists has one, including the two ends of the list.
        assert!(bit_for(Class::MalformedRequest as u32).is_some());
        assert!(bit_for(Class::Internal as u32).is_some());
    }

    /// Every class has a bit of its own, so the most this process can ever
    /// write about failures is one line per class.
    #[test]
    fn the_last_class_fits_the_word_that_records_it() {
        let reporter = Reporter::new();
        assert!(reporter.once(Class::Internal, &""));
        assert!(reporter.once(Class::MalformedRequest, &""));
        assert!(!reporter.once(Class::Internal, &""));
    }
}
