//! The three response headers this process reads, and nothing more of HTTP.
//!
//! A ranged reply is usable only if it says which bytes it carries and of how
//! many, and a source is readable only if it offers something later reads can
//! be made conditional on. Those are `Content-Range` and one of `ETag` and
//! `Last-Modified`. Every value here was chosen by the server, so each is
//! parsed strictly and bounded, and none is ever printed or passed on: a
//! validator's only use is to be sent back to the server that issued it.

use ureq::http::header::{HeaderMap, HeaderName, CONTENT_ENCODING, ETAG, LAST_MODIFIED};

use crate::source::Identity;

/// Longest validator this process will pin a source to.
///
/// An entity tag is opaque and has no length limit of its own, so one is
/// chosen: it is sent back in every later request, and a server must not be
/// able to make each of those requests arbitrarily large.
const MAX_VALIDATOR_LEN: usize = 512;

/// Most digits a byte position may have: `u64::MAX` has twenty.
const MAX_POSITION_DIGITS: usize = 20;

/// What a `206` says it carries.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ContentRange {
    /// Offset of the first byte in the reply.
    pub first: u64,
    /// Offset of the last byte in the reply, inclusive.
    pub last: u64,
    /// Size of the whole source, or `None` when the server wrote `*`.
    pub total: Option<u64>,
}

/// Parse a `Content-Range` value of the one shape a byte-range reply has:
/// `bytes <first>-<last>/<total>`, where the total may be `*`.
///
/// Strict on purpose. The size of a device is derived from this, so a value
/// that needs interpreting -- a sign, a space, a second range -- is refused
/// rather than interpreted.
pub fn parse_content_range(value: &str) -> Option<ContentRange> {
    let rest = value.strip_prefix("bytes ")?;
    let (range, total) = rest.split_once('/')?;
    let (first, last) = range.split_once('-')?;
    let first = position(first)?;
    let last = position(last)?;
    let total = if total == "*" {
        None
    } else {
        Some(position(total)?)
    };
    if first > last {
        return None;
    }
    if let Some(total) = total {
        if last >= total {
            return None;
        }
    }
    Some(ContentRange { first, last, total })
}

/// A byte position: decimal digits and nothing else.
///
/// `str::parse` alone would accept a leading `+`, which no server writes and
/// which there is no reason to tolerate.
fn position(text: &str) -> Option<u64> {
    if text.is_empty()
        || text.len() > MAX_POSITION_DIGITS
        || !text.bytes().all(|byte| byte.is_ascii_digit())
    {
        return None;
    }
    text.parse().ok()
}

/// The single value of a header that must not be repeated, as text.
///
/// `None` when the header is absent, appears more than once, or is not
/// visible ASCII. Two `Content-Range` headers that disagree are two answers
/// to one question, and picking either would be a guess.
pub fn single<'a>(headers: &'a HeaderMap, name: &HeaderName) -> Option<&'a str> {
    let mut values = headers.get_all(name).iter();
    let value = values.next()?;
    if values.next().is_some() {
        return None;
    }
    value.to_str().ok()
}

/// Whether the reply's body is encoded as anything other than itself.
///
/// A content coding applied to a range makes the bytes received something
/// other than the bytes at the offsets asked for. The request says
/// `identity`; a server that encodes anyway has sent something unusable.
pub fn is_content_encoded(headers: &HeaderMap) -> bool {
    headers.get_all(CONTENT_ENCODING).iter().any(|value| {
        value
            .to_str()
            .map_or(true, |text| !text.trim().eq_ignore_ascii_case("identity"))
    })
}

/// What a source is pinned to: the value later reads send back as `If-Range`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Validator {
    /// A strong entity tag, quotes included, exactly as the server wrote it.
    EntityTag(String),
    /// A modification date, exactly as the server wrote it.
    LastModified(String),
}

impl Validator {
    /// Choose what to pin a source to from the headers of its first reply.
    ///
    /// An entity tag is preferred, but only a strong one: `If-Range` compares
    /// strongly, so a weak tag sent back in it never matches, and every later
    /// read would be answered with the whole body and reported as a source
    /// that changed. A source offering only a weak tag is pinned by its
    /// modification date if it has one, and is otherwise a source that cannot
    /// be pinned.
    pub fn choose(headers: &HeaderMap) -> Option<Self> {
        if let Some(tag) = single(headers, &ETAG) {
            if is_strong_entity_tag(tag) {
                return Some(Self::EntityTag(tag.to_string()));
            }
        }
        let date = single(headers, &LAST_MODIFIED)?;
        if date.is_empty() || date.len() > MAX_VALIDATOR_LEN {
            return None;
        }
        Some(Self::LastModified(date.to_string()))
    }

    /// The value to send back, unchanged.
    pub fn value(&self) -> &str {
        match self {
            Self::EntityTag(value) | Self::LastModified(value) => value,
        }
    }

    /// Which kind of pin this is, with the value left behind.
    pub fn identity(&self) -> Identity {
        match self {
            Self::EntityTag(_) => Identity::EntityTag,
            Self::LastModified(_) => Identity::LastModified,
        }
    }

    /// Whether a later reply, which the server sent as the same source,
    /// carries a validator that says otherwise.
    ///
    /// A reply that omits the header is not a contradiction: a server need
    /// not repeat a modification date on a partial reply. One that sends the
    /// header with a different value has changed its mind about what it is
    /// serving, whatever its status line says.
    pub fn contradicted_by(&self, headers: &HeaderMap) -> bool {
        let name = match self {
            Self::EntityTag(_) => &ETAG,
            Self::LastModified(_) => &LAST_MODIFIED,
        };
        let mut values = headers.get_all(name).iter().peekable();
        if values.peek().is_none() {
            return false;
        }
        values.any(|value| value.as_bytes() != self.value().as_bytes())
    }
}

/// Whether `tag` is a strong entity tag: a quoted string with no `W/` prefix.
fn is_strong_entity_tag(tag: &str) -> bool {
    tag.len() >= 2 && tag.len() <= MAX_VALIDATOR_LEN && tag.starts_with('"') && tag.ends_with('"')
}

#[cfg(test)]
mod tests {
    use super::*;
    use ureq::http::header::HeaderValue;

    #[test]
    fn a_byte_range_reply_is_read_as_first_last_and_total() {
        assert_eq!(
            parse_content_range("bytes 0-0/4096"),
            Some(ContentRange {
                first: 0,
                last: 0,
                total: Some(4096)
            })
        );
        assert_eq!(
            parse_content_range("bytes 512-1023/18446744073709551615"),
            Some(ContentRange {
                first: 512,
                last: 1023,
                total: Some(u64::MAX)
            })
        );
        assert_eq!(
            parse_content_range("bytes 0-0/*"),
            Some(ContentRange {
                first: 0,
                last: 0,
                total: None
            })
        );
    }

    /// Each of these needs interpreting to mean anything, so none is given a
    /// meaning.
    #[test]
    fn anything_that_needs_interpreting_is_refused() {
        for value in [
            "",
            "bytes",
            "bytes 0-0",
            "bytes 0-0/",
            "bytes */4096",
            "bytes 1-0/4096",
            "bytes 0-4096/4096",
            "bytes 0-0/0",
            "bytes +0-0/4096",
            "bytes 0-+0/4096",
            "bytes 0-0/+4096",
            "bytes -1-0/4096",
            "bytes 0 - 0/4096",
            "bytes  0-0/4096",
            "bytes 0-0/4096 ",
            "bytes 0-0/4096, 1-1/4096",
            "Bytes 0-0/4096",
            "items 0-0/4096",
            "bytes 0-0/18446744073709551616",
            "bytes 0-0/000000000000000004096",
            "bytes 0x0-0x0/4096",
        ] {
            assert_eq!(parse_content_range(value), None, "{value:?}");
        }
    }

    fn headers(pairs: &[(&HeaderName, &str)]) -> HeaderMap {
        let mut map = HeaderMap::new();
        for (name, value) in pairs {
            map.append(*name, HeaderValue::from_str(value).expect("a header value"));
        }
        map
    }

    #[test]
    fn a_strong_entity_tag_is_preferred_to_a_date() {
        let both = headers(&[
            (&ETAG, "\"abc\""),
            (&LAST_MODIFIED, "Sat, 05 Dec 2026 00:00:00 GMT"),
        ]);
        assert_eq!(
            Validator::choose(&both),
            Some(Validator::EntityTag("\"abc\"".to_string()))
        );
    }

    /// A weak tag cannot be sent back in `If-Range`, so it does not pin.
    #[test]
    fn a_weak_entity_tag_falls_back_to_the_date_or_to_nothing() {
        let date = "Sat, 05 Dec 2026 00:00:00 GMT";
        let weak_and_date = headers(&[(&ETAG, "W/\"abc\""), (&LAST_MODIFIED, date)]);
        assert_eq!(
            Validator::choose(&weak_and_date),
            Some(Validator::LastModified(date.to_string()))
        );
        assert_eq!(Validator::choose(&headers(&[(&ETAG, "W/\"abc\"")])), None);
        assert_eq!(Validator::choose(&headers(&[(&ETAG, "abc")])), None);
        assert_eq!(Validator::choose(&headers(&[])), None);
    }

    /// A validator is sent back in every request, so its size is not the
    /// server's to choose.
    #[test]
    fn an_oversized_validator_does_not_pin() {
        let long = format!("\"{}\"", "a".repeat(MAX_VALIDATOR_LEN));
        assert_eq!(Validator::choose(&headers(&[(&ETAG, &long)])), None);
        let long_date = "x".repeat(MAX_VALIDATOR_LEN + 1);
        assert_eq!(
            Validator::choose(&headers(&[(&LAST_MODIFIED, &long_date)])),
            None
        );
    }

    #[test]
    fn two_entity_tags_do_not_pin() {
        let twice = headers(&[(&ETAG, "\"a\""), (&ETAG, "\"b\"")]);
        assert_eq!(Validator::choose(&twice), None);
    }

    #[test]
    fn a_later_reply_contradicts_only_by_saying_something_different() {
        let pinned = Validator::EntityTag("\"abc\"".to_string());
        assert!(!pinned.contradicted_by(&headers(&[])));
        assert!(!pinned.contradicted_by(&headers(&[(&ETAG, "\"abc\"")])));
        assert!(pinned.contradicted_by(&headers(&[(&ETAG, "\"abd\"")])));
        assert!(pinned.contradicted_by(&headers(&[(&ETAG, "\"abc\""), (&ETAG, "\"abd\"")])));
        // A date beside an unchanged tag is not this pin's business.
        assert!(!pinned.contradicted_by(&headers(&[(&LAST_MODIFIED, "anything")])));
    }

    #[test]
    fn only_the_identity_coding_leaves_a_range_addressable() {
        assert!(!is_content_encoded(&headers(&[])));
        assert!(!is_content_encoded(&headers(&[(
            &CONTENT_ENCODING,
            "identity"
        )])));
        assert!(is_content_encoded(&headers(&[(&CONTENT_ENCODING, "gzip")])));
    }
}
