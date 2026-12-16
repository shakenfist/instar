#![no_main]
//! Arbitrary URL text through the URL parser the privileged process runs.
//!
//! The parse happens in the process that holds `/dev/kvm` and the user's
//! credentials, and the fetcher composes no part of the request: the `Host`
//! header value and the origin-form request target are built here and sent
//! over as finished strings. So what this target asks is not only whether the
//! parser survives arbitrary text, but whether everything it hands on is
//! bounded, printable and canonical -- a target string that did not begin with
//! a slash, or a host carrying a bracket or an `@`, would be a request line
//! nothing downstream re-checks.

use fetch_protocol::{Scheme, MAX_HOST_LEN, MAX_REQUEST_TARGET_LEN};
use libfuzzer_sys::fuzz_target;

// The parser is reached by including its source because the privileged side is
// a binary crate with no library target, so there is nothing to depend on.
// Including it rather than copying it is what makes this a test of the parser
// that ships.
#[path = "../../vmm/src/fetch/url.rs"]
#[allow(dead_code)]
mod url;

use url::{parse_http_url, scheme_name, RemoteTarget};

/// The port a scheme means when the URL names none.
///
/// Stated here rather than read from the parser, whose own constants are
/// private: the point of the header check below is that two statements of the
/// rule agree.
fn default_port(scheme: Scheme) -> u16 {
    match scheme {
        Scheme::Http => 80,
        Scheme::Https => 443,
    }
}

/// Everything a parsed target is supposed to carry.
fn check(scheme: Scheme, target: &RemoteTarget) {
    assert_eq!(target.scheme(), scheme, "the parse changed the scheme");
    assert!(!target.host().is_empty(), "an accepted URL has no host");
    assert!(
        target.host().len() <= MAX_HOST_LEN,
        "the host is longer than the protocol will carry: {} bytes",
        target.host().len()
    );
    assert!(
        target.target().starts_with('/'),
        "the request target is not in origin form: {:?}",
        target.target()
    );
    assert!(
        target.target().len() <= MAX_REQUEST_TARGET_LEN,
        "the request target is longer than the protocol will carry: {} bytes",
        target.target().len()
    );
    assert_ne!(target.port(), 0, "an accepted URL has port zero");

    // Nothing that could end a request line, start a header or truncate a
    // string somewhere later reaches any of the three strings the fetcher is
    // handed.
    for (what, text) in [
        ("host", target.host()),
        ("host header", target.host_header()),
        ("request target", target.target()),
    ] {
        assert!(
            text.bytes().all(|b| (0x21..=0x7e).contains(&b)),
            "the {what} holds a byte that is not printable ASCII: {text:?}"
        );
    }

    // The host is what goes to a resolver, so it carries none of the URL
    // syntax that was around it and none of the credentials that were refused.
    assert!(
        !target.host().contains(['[', ']', '@', '#', '/', '?']),
        "the host kept URL syntax around it: {:?}",
        target.host()
    );
    assert_eq!(
        target.host(),
        target.host().to_ascii_lowercase(),
        "the host was not lowercased for the resolver"
    );
    // An IPv6 literal is the only host with a colon in it, and it is the only
    // one bracketed in a header. Anything else is a name a resolver takes.
    let literal = target.host().parse::<std::net::Ipv6Addr>().is_ok();
    if !literal {
        assert!(
            target
                .host()
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-')),
            "the host is neither an IPv6 literal nor a name: {:?}",
            target.host()
        );
    }
    let written = if literal {
        format!("[{}]", target.host())
    } else {
        target.host().to_string()
    };
    let expected = if target.port() == default_port(scheme) {
        written
    } else {
        format!("{written}:{}", target.port())
    };
    assert_eq!(
        target.host_header(),
        expected,
        "the Host header does not spell the host and port the parse produced"
    );

    // The URL this parse would print has to parse back to the same target, or
    // the canonical form instar shows a user names something other than what
    // it fetched.
    let printed = target.url();
    let prefix = format!("{}://", scheme_name(scheme));
    let rest = printed
        .strip_prefix(&prefix)
        .unwrap_or_else(|| panic!("the printed URL does not begin with its own scheme: {printed}"));
    let reparsed = parse_http_url(scheme, rest)
        .unwrap_or_else(|why| panic!("the printed URL {printed} was refused on reparse: {why}"));
    assert!(
        reparsed == *target,
        "the printed URL {printed} parsed to a different target"
    );

    // A query is where every signed-URL scheme in common use carries its
    // credential, and the redacted form is what messages use.
    if target.target().contains('?') {
        let redacted = target.redacted_url();
        assert!(
            redacted.ends_with("?<redacted>"),
            "a URL with a query was not redacted: {redacted}"
        );
        assert_eq!(
            redacted.matches('?').count(),
            1,
            "the redacted URL kept a second question mark: {redacted}"
        );
        let shown = format!("{target:?}");
        assert!(
            shown.contains("<redacted>"),
            "the debug form does not redact the query: {shown}"
        );
    } else {
        assert_eq!(
            target.redacted_url(),
            printed,
            "a URL with no query was changed by redaction"
        );
    }
}

fuzz_target!(|data: &[u8]| {
    // The parser takes text, and its text comes from a command line, so the
    // bytes become a string rather than being discarded: an input that is not
    // UTF-8 still exercises the byte filter, through the replacement character
    // it turns into.
    let rest = String::from_utf8_lossy(data);
    for scheme in [Scheme::Http, Scheme::Https] {
        if let Ok(target) = parse_http_url(scheme, &rest) {
            check(scheme, &target);
        }
    }
});
