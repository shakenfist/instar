//! Turning an `http` or `https` input into the three things a request needs.
//!
//! The parent module's `file://` parser says that a real parser belongs with
//! the first protocol that needs one, and this is it. It is still written by
//! hand, for the reason that has not changed: every crate instar links is code
//! running in the process that holds `/dev/kvm` and the user's credentials, and
//! a URL crate would be a large parser in that position for a grammar this
//! program uses a corner of.
//!
//! What a corner it is, is worth saying plainly. instar needs a host to
//! resolve, a port to connect to, a `Host` header value and an origin-form
//! request target. It does not need percent-decoding -- the target is sent
//! byte for byte as it was typed, so a server that disagrees with instar about
//! an escape cannot be made to -- it does not need relative-reference
//! resolution, it does not need userinfo, and it does not need a fragment,
//! which never leaves a client anyway.
//!
//! # Why the normalising happens here
//!
//! The fetcher composes no part of its request line. The `Host` value and the
//! request target are built here, in the privileged process, and sent over the
//! protocol as finished strings, so a fetcher that has been compromised by the
//! server it is talking to cannot choose what the next request asks for. That
//! is also why this parser is strict about characters rather than forgiving:
//! anything that could end a header or a request line is refused here, where
//! it is a sentence the user can act on, rather than escaped somewhere later.
//!
//! Compiled standalone by `src/fuzz/fuzz_targets/fuzz_fetch_url.rs` via
//! `#[path]`, so this module must stay free of `crate::` paths.

use std::net::Ipv6Addr;

use fetch_protocol::{Scheme, MAX_HOST_LEN, MAX_REQUEST_TARGET_LEN};

/// What stands in for a URL's query wherever the URL is written into a
/// message rather than into a result.
///
/// One fixed literal, chosen once and used everywhere, because the two
/// obvious alternatives are worse than saying nothing: a length tells a
/// reader how long the signature was, and a hash of the query is a verifier
/// for the value it was meant to hide.
const REDACTED_QUERY: &str = "<redacted>";

/// The port an `http` URL means when it names none.
const HTTP_PORT: u16 = 80;

/// The port an `https` URL means when it names none.
const HTTPS_PORT: u16 = 443;

/// The scheme's name, lowercase, as a URL spells it.
///
/// The protocol carries the scheme as a number, so this is the only place
/// that turns it back into the word a user typed, and it is used for the
/// sentences rather than for anything on the wire.
pub fn scheme_name(scheme: Scheme) -> &'static str {
    match scheme {
        Scheme::Http => "http",
        Scheme::Https => "https",
    }
}

/// The port to use when the URL names none.
fn default_port(scheme: Scheme) -> u16 {
    match scheme {
        Scheme::Http => HTTP_PORT,
        Scheme::Https => HTTPS_PORT,
    }
}

/// A remote input, parsed into the parts that are needed and no others.
///
/// There is no URL string kept here, which is deliberate: every consumer wants
/// one of these fields, and keeping the original beside them would invite a
/// second parse of it somewhere that disagreed with this one.
#[derive(Clone, PartialEq, Eq)]
pub struct RemoteTarget {
    /// Which protocol to speak, which also chooses the default port.
    scheme: Scheme,
    /// The host to resolve: a DNS name lowercased, or an IP literal with no
    /// brackets, because a resolver wants the address and not the URL syntax
    /// around it.
    host: String,
    /// The `Host` header's value: the host as a header spells it, in brackets
    /// if it is an IPv6 literal, and with the port appended when the port is
    /// not the scheme's default.
    host_header: String,
    /// The port to connect to, defaulted from the scheme.
    port: u16,
    /// The request target in origin form, beginning with a slash.
    target: String,
}

impl RemoteTarget {
    /// Which protocol to speak to this input.
    pub fn scheme(&self) -> Scheme {
        self.scheme
    }

    /// The host to resolve, with no brackets and no port.
    pub fn host(&self) -> &str {
        &self.host
    }

    /// The `Host` header's value.
    pub fn host_header(&self) -> &str {
        &self.host_header
    }

    /// The port to connect to.
    pub fn port(&self) -> u16 {
        self.port
    }

    /// The request target, in origin form.
    pub fn target(&self) -> &str {
        &self.target
    }

    /// How this input is named in a sentence: scheme and authority, without
    /// the request target.
    ///
    /// The target is left out because it can be eight kilobytes long and
    /// because no message about an address has anything to say about a path.
    /// What is here is text the user typed, so repeating it identifies their
    /// input rather than telling them something a resolver said.
    pub fn origin(&self) -> String {
        format!("{}://{}", scheme_name(self.scheme), self.host_header)
    }

    /// The whole URL, as this parse understood it.
    ///
    /// Built from the parsed parts rather than kept from the argument, which
    /// is the same reason there is no original string in this struct: a
    /// second copy of the text is a second answer to "what is being read",
    /// and the one that matters is the one the request was built from. A user
    /// who typed a default port, or no path at all, sees the canonical form
    /// of what they asked for, which is also what `qemu-img` prints for a
    /// remote input.
    pub fn url(&self) -> String {
        format!(
            "{}://{}{}",
            scheme_name(self.scheme),
            self.host_header,
            self.target
        )
    }

    /// The whole URL with its query replaced by the fixed marker.
    ///
    /// The form a message uses, because a query is where every signed-URL
    /// scheme in common use carries its credential -- S3 presigned, Azure
    /// SAS, GCS signed -- while userinfo, the other place one could be, is
    /// refused outright by the parser. The scheme, host and path survive: a
    /// message that identifies nothing is a worse failure than one that
    /// identifies too much, and they are what make a message about an input
    /// recognisable as being about *this* input.
    pub fn redacted_url(&self) -> String {
        format!(
            "{}://{}{}",
            scheme_name(self.scheme),
            self.host_header,
            self.redacted_target()
        )
    }

    /// The request target with any query replaced by the fixed marker.
    ///
    /// The boundary comes from the target the parse produced rather than
    /// from a search of a reassembled URL, where a `?` could as easily have
    /// come from the authority. Within the target the first `?` is the
    /// boundary and nothing else can be: a query runs to the end of the URL,
    /// so a later `?` is a character in a value, and a `#` cannot appear at
    /// all because the parser refuses a fragment rather than dropping it.
    ///
    /// A query that is present and empty is replaced too. Rendering `?` as
    /// `?` would say that the query held nothing, and one rule that cannot
    /// be read for a hint is worth more than a byte of accuracy about a
    /// query nobody wrote.
    fn redacted_target(&self) -> String {
        match self.target.find('?') {
            Some(query) => format!("{}?{REDACTED_QUERY}", &self.target[..query]),
            None => self.target.clone(),
        }
    }

    /// The refusal for a place that needs a local path for an input that has
    /// none.
    ///
    /// Which operations may be given a URL at all is decided before any of
    /// them runs, by the scope policy in `fetch::scope`, and that refusal
    /// names the operation and its reason. This one is what is left: a
    /// host-side read that only a path can answer, reached with an input that
    /// is a URL. It says "here" rather than "yet" because there is nothing
    /// left for it to be waiting on -- the operations that may serve a remote
    /// input read it through the protocol instead of through a path.
    pub fn unsupported_here(&self) -> String {
        format!(
            "instar does not accept {}:// inputs here; pass a local path",
            scheme_name(self.scheme)
        )
    }
}

/// Written by hand rather than derived, and redacting the query exactly as
/// [`RemoteTarget::redacted_url`] does.
///
/// A derived `Debug` is a second route to the credential, independent of
/// every message this module words: it reaches a terminal through any
/// `{:?}` of this struct or of anything holding one, including the
/// `InputSource` enum it is a variant of, and through an `assert_eq!` or an
/// `expect` that renders one on failure. Nothing on an error path formats
/// one today, which is why this costs nothing now and is worth having
/// before something does. Every other field is printed as it is: the point
/// is the query and not the struct.
impl std::fmt::Debug for RemoteTarget {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RemoteTarget")
            .field("scheme", &self.scheme)
            .field("host", &self.host)
            .field("host_header", &self.host_header)
            .field("port", &self.port)
            .field("target", &self.redacted_target())
            .finish()
    }
}

/// Parse the part of an `http` or `https` URL after `scheme://`.
///
/// Accepted: a host, optionally a port, optionally a path, optionally a query.
/// A query is kept, because it is how a signed URL carries its signature and
/// because the server owns what it means. Everything else is refused with a
/// sentence of its own.
///
/// The refusals do not quote the input back. A URL that is being refused for a
/// character it holds is a URL whose text is not worth putting on a terminal,
/// and there is only ever one input argument, so naming it adds nothing.
pub fn parse_http_url(scheme: Scheme, rest: &str) -> Result<RemoteTarget, String> {
    if let Some(why) = unacceptable_byte(rest) {
        return Err(refused(scheme, why));
    }
    if rest.contains('#') {
        return Err(refused(
            scheme,
            "a fragment is never sent to a server, so instar refuses one rather than dropping it \
             silently",
        ));
    }

    // The authority runs to the first `/` or `?`; everything from there is the
    // request target. A URL with neither has an empty target, which is a
    // request for the root.
    let (authority, rest_of_url) = rest.split_at(rest.find(['/', '?']).unwrap_or(rest.len()));

    if authority.contains('@') {
        return Err(refused(
            scheme,
            "a user name or password in the URL is not supported, and instar sends no credentials \
             with a request",
        ));
    }
    if authority.is_empty() {
        return Err(refused(scheme, "no host was given"));
    }

    let (host, bracketed, port_text) =
        split_authority(authority).map_err(|why| refused(scheme, why))?;

    let port = match port_text {
        None => default_port(scheme),
        Some("") => return Err(refused(scheme, "the port is empty")),
        Some(text) => match text.parse::<u16>() {
            Ok(0) | Err(_) => {
                return Err(refused(scheme, "the port must be a number from 1 to 65535"))
            }
            Ok(port) => port,
        },
    };

    if host.len() > MAX_HOST_LEN {
        return Err(refused(
            scheme,
            "the host is longer than the 255 bytes a DNS name can be",
        ));
    }
    if host.is_empty() {
        return Err(refused(scheme, "no host was given"));
    }
    if bracketed && host.parse::<Ipv6Addr>().is_err() {
        return Err(refused(
            scheme,
            "the host in brackets is not an IPv6 address",
        ));
    }
    if !bracketed
        && !host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'))
    {
        return Err(refused(
            scheme,
            "a host may hold only letters, digits, dots and hyphens; an internationalised name \
             has to be given in its punycode form, and an IPv6 address in brackets",
        ));
    }
    let host = host.to_ascii_lowercase();

    let target = if rest_of_url.is_empty() {
        "/".to_string()
    } else if let Some(query) = rest_of_url.strip_prefix('?') {
        // `http://host?q` is a query on the root, which the request line has
        // to spell with the slash the URL left out.
        format!("/?{query}")
    } else {
        rest_of_url.to_string()
    };
    if target.len() > MAX_REQUEST_TARGET_LEN {
        return Err(refused(
            scheme,
            &format!(
                "the request target is longer than the {MAX_REQUEST_TARGET_LEN} bytes instar will \
                 send in a request line"
            ),
        ));
    }

    // An IPv6 literal is bracketed in a header, and the port appears only when
    // it is not the scheme's default: that is what a server expects, and it
    // makes `http://host/` and `http://host:80/` send the same header, as they
    // name the same thing.
    let written = if bracketed {
        format!("[{host}]")
    } else {
        host.clone()
    };
    let host_header = if port == default_port(scheme) {
        written
    } else {
        format!("{written}:{port}")
    };

    Ok(RemoteTarget {
        scheme,
        host,
        host_header,
        port,
        target,
    })
}

/// A refusal naming the scheme and the clause that refused it.
fn refused(scheme: Scheme, why: &str) -> String {
    format!(
        "instar cannot use this {}:// input: {why}",
        scheme_name(scheme)
    )
}

/// The first byte of `rest` that may not appear in a URL instar will use, as
/// the clause describing it.
///
/// Printable ASCII and nothing else. A space or a line break would end the
/// request line or inject a header; a NUL would truncate anything that passed
/// the URL to C; a byte above 127 is either a mis-encoded name or an
/// internationalised one, and instar has no punycode encoder to make the
/// second into a name a resolver would take.
fn unacceptable_byte(rest: &str) -> Option<&'static str> {
    for byte in rest.bytes() {
        match byte {
            0 => return Some("a NUL byte is not allowed"),
            b' ' | b'\t' | b'\r' | b'\n' => {
                return Some(
                    "whitespace is not allowed in a URL, because it would end the request line",
                )
            }
            0x21..=0x7e => {}
            _ => {
                return Some(
                    "a byte that is not printable ASCII is not allowed, and instar has no way to \
                     turn an internationalised name into one a resolver would take",
                )
            }
        }
    }
    None
}

/// Split an authority into its host, whether the host was bracketed, and its
/// port text.
///
/// The bracketed form is the only way to write an IPv6 literal, because the
/// colons of the address are otherwise indistinguishable from the colon before
/// a port. An unbracketed host holding more than one colon is therefore an
/// IPv6 address written wrongly rather than a host with a strange port, and
/// saying so is more use than refusing the port.
fn split_authority(authority: &str) -> Result<(&str, bool, Option<&str>), &'static str> {
    if let Some(after_bracket) = authority.strip_prefix('[') {
        let Some(close) = after_bracket.find(']') else {
            return Err("the bracket around the IPv6 address is not closed");
        };
        let host = &after_bracket[..close];
        let tail = &after_bracket[close + 1..];
        if tail.is_empty() {
            return Ok((host, true, None));
        }
        return match tail.strip_prefix(':') {
            Some(port) => Ok((host, true, Some(port))),
            None => Err("only a port may follow a bracketed IPv6 address"),
        };
    }
    match authority.split_once(':') {
        None => Ok((authority, false, None)),
        Some((host, port)) if !port.contains(':') => Ok((host, false, Some(port))),
        Some(_) => Err("an IPv6 address has to be written in brackets, as http://[::1]/"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Parse an `http` URL's remainder, or fail the test with the refusal.
    fn parsed(rest: &str) -> RemoteTarget {
        parse_http_url(Scheme::Http, rest)
            .unwrap_or_else(|err| panic!("http://{rest} was refused: {err}"))
    }

    /// The refusal for an `http` URL's remainder, or fail the test.
    fn refusal(rest: &str) -> String {
        match parse_http_url(Scheme::Http, rest) {
            Err(why) => why,
            Ok(target) => panic!("http://{rest} was accepted as {target:?}"),
        }
    }

    #[test]
    fn a_host_and_a_path() {
        let target = parsed("example.com/images/disk.qcow2");
        assert_eq!(target.host(), "example.com");
        assert_eq!(target.host_header(), "example.com");
        assert_eq!(target.port(), HTTP_PORT);
        assert_eq!(target.target(), "/images/disk.qcow2");
        assert_eq!(target.origin(), "http://example.com");
    }

    #[test]
    fn https_defaults_to_its_own_port() {
        let target = parse_http_url(Scheme::Https, "example.com/x").expect("a well-formed URL");
        assert_eq!(target.port(), HTTPS_PORT);
        assert_eq!(target.host_header(), "example.com");
        assert_eq!(target.origin(), "https://example.com");
    }

    #[test]
    fn no_path_is_the_root() {
        assert_eq!(parsed("example.com").target(), "/");
    }

    #[test]
    fn a_query_with_no_path_gets_the_slash_the_url_left_out() {
        let target = parsed("example.com?sig=abc");
        assert_eq!(target.target(), "/?sig=abc");
        assert_eq!(target.host(), "example.com");
    }

    #[test]
    fn a_query_is_kept_exactly() {
        // A signed URL carries its signature here, and a server that
        // disagrees with instar about an escape cannot be made to, so the
        // query is passed through byte for byte rather than normalised.
        let target = parsed("example.com/d.qcow2?X-Sig=a%2Fb&exp=1");
        assert_eq!(target.target(), "/d.qcow2?X-Sig=a%2Fb&exp=1");
    }

    #[test]
    fn the_redacted_url_keeps_everything_but_the_query() {
        // The scheme, the authority and the path survive, so the message
        // this goes into still names the user's input.
        assert_eq!(
            parsed("example.com/images/disk.qcow2?X-Sig=a%2Fb&exp=1").redacted_url(),
            "http://example.com/images/disk.qcow2?<redacted>"
        );
        assert_eq!(
            parse_http_url(Scheme::Https, "example.com:8443/d.img?sig=secret")
                .expect("a well-formed URL")
                .redacted_url(),
            "https://example.com:8443/d.img?<redacted>"
        );
    }

    #[test]
    fn a_url_with_no_query_is_the_same_redacted_or_not() {
        // Nothing to hide and so nothing added: a redacted name that said
        // `?<redacted>` for every input would teach a reader to ignore it.
        for rest in [
            "example.com/images/disk.qcow2",
            "example.com",
            "[::1]:8080/d",
        ] {
            let target = parsed(rest);
            assert_eq!(target.redacted_url(), target.url(), "{rest}");
        }
    }

    #[test]
    fn an_empty_query_is_redacted_like_any_other() {
        // `?` with nothing after it is a query that is present and empty.
        // It is replaced too, so that the marker's presence says a query was
        // there and never how much was in it.
        assert_eq!(
            parsed("example.com/d.img?").redacted_url(),
            "http://example.com/d.img?<redacted>"
        );
        assert_eq!(
            parsed("example.com?").redacted_url(),
            "http://example.com/?<redacted>"
        );
    }

    #[test]
    fn a_question_mark_inside_the_query_does_not_end_it() {
        // A query runs to the end of the URL, so only the first `?` is a
        // boundary and everything after it goes, however it is spelled. A
        // `#` cannot reach here at all -- the parser refuses a fragment --
        // so an escaped one is the only way to write it and it is inside the
        // query like any other character.
        assert_eq!(
            parsed("example.com/d.img?a=1?2&b=%23c").redacted_url(),
            "http://example.com/d.img?<redacted>"
        );
        assert!(refusal("example.com/d.img?a=1#frag").contains("fragment"));
    }

    #[test]
    fn the_debug_form_redacts_the_query_too() {
        // The second route to the same string: a `{:?}` of this struct, or
        // of anything holding one.
        let shown = format!("{:?}", parsed("example.com/d.img?sig=secret"));
        assert!(shown.contains("<redacted>"), "{shown}");
        assert!(!shown.contains("secret"), "{shown}");
        // Everything else a reader of a debug line wants is still there.
        assert!(
            shown.contains("example.com") && shown.contains("/d.img"),
            "{shown}"
        );
    }

    #[test]
    fn a_percent_escape_in_the_path_is_kept() {
        assert_eq!(parsed("example.com/a%20b.img").target(), "/a%20b.img");
    }

    #[test]
    fn the_host_is_lowercased() {
        let target = parsed("Example.COM/x");
        assert_eq!(target.host(), "example.com");
        assert_eq!(target.host_header(), "example.com");
    }

    #[test]
    fn a_default_port_is_not_in_the_host_header() {
        let target = parsed("example.com:80/x");
        assert_eq!(target.port(), HTTP_PORT);
        assert_eq!(target.host_header(), "example.com");
    }

    #[test]
    fn a_non_default_port_is_accepted_and_appears_in_the_host_header() {
        let target = parsed("example.com:8080/x");
        assert_eq!(target.port(), 8080);
        assert_eq!(target.host(), "example.com");
        assert_eq!(target.host_header(), "example.com:8080");
        assert_eq!(target.origin(), "http://example.com:8080");
    }

    #[test]
    fn an_ipv6_literal_is_bracketed_in_the_header_and_bare_for_the_resolver() {
        let target = parsed("[2001:DB8::1]/x");
        assert_eq!(target.host(), "2001:db8::1");
        assert_eq!(target.host_header(), "[2001:db8::1]");
        assert_eq!(target.port(), HTTP_PORT);

        let ported = parsed("[2001:db8::1]:8080/x");
        assert_eq!(ported.host(), "2001:db8::1");
        assert_eq!(ported.host_header(), "[2001:db8::1]:8080");
        assert_eq!(ported.port(), 8080);
    }

    #[test]
    fn an_ipv4_literal_is_a_host_like_any_other() {
        let target = parsed("93.184.216.34/x");
        assert_eq!(target.host(), "93.184.216.34");
        assert_eq!(target.host_header(), "93.184.216.34");
    }

    #[test]
    fn userinfo_is_refused_by_name() {
        let why = refusal("user:secret@example.com/x");
        assert!(
            why.contains("user name or password") && why.contains("no credentials"),
            "userinfo was refused for the wrong reason: {why}"
        );
        // And the refusal does not repeat the credential back onto the
        // terminal or into whatever is logging stderr.
        assert!(
            !why.contains("secret"),
            "the refusal quotes the password: {why}"
        );
        assert!(refusal("user@example.com/x").contains("user name or password"));
    }

    #[test]
    fn a_fragment_is_refused() {
        assert!(refusal("example.com/x#part").contains("fragment"));
    }

    #[test]
    fn whitespace_is_refused() {
        for rest in ["exa mple.com/x", "example.com/a b", "example.com/x\r\nX: y"] {
            assert!(
                refusal(rest).contains("whitespace"),
                "{rest:?} was not refused for its whitespace"
            );
        }
    }

    #[test]
    fn a_nul_is_refused() {
        assert!(refusal("example.com/x\0y").contains("NUL"));
    }

    #[test]
    fn a_non_ascii_host_is_refused_naming_punycode() {
        let why = refusal("exämple.com/x");
        assert!(
            why.contains("printable ASCII") && why.contains("internationalised"),
            "a non-ASCII host was refused for the wrong reason: {why}"
        );
    }

    #[test]
    fn no_host_is_refused() {
        assert!(refusal("").contains("no host"));
        assert!(refusal("/x").contains("no host"));
        assert!(refusal(":8080/x").contains("no host"));
    }

    #[test]
    fn a_bad_port_is_refused() {
        assert!(refusal("example.com:/x").contains("port is empty"));
        assert!(refusal("example.com:http/x").contains("1 to 65535"));
        assert!(refusal("example.com:0/x").contains("1 to 65535"));
        assert!(refusal("example.com:65536/x").contains("1 to 65535"));
    }

    #[test]
    fn an_unbracketed_ipv6_address_is_refused_saying_how_to_write_it() {
        let why = refusal("2001:db8::1/x");
        assert!(
            why.contains("brackets") && why.contains("http://[::1]/"),
            "an unbracketed IPv6 host was refused without saying how to write it: {why}"
        );
    }

    #[test]
    fn a_malformed_bracketed_host_is_refused() {
        assert!(refusal("[2001:db8::1/x").contains("not closed"));
        assert!(refusal("[example.com]/x").contains("not an IPv6 address"));
        assert!(refusal("[::1]x/y").contains("only a port"));
    }

    #[test]
    fn an_underscore_in_a_host_is_refused() {
        // Not a host an HTTP server can be reached at, and the refusal is
        // better than a resolver failure the user has to interpret.
        assert!(refusal("my_host.example.com/x").contains("letters, digits"));
    }

    #[test]
    fn an_overlong_host_is_refused() {
        let host = "a".repeat(MAX_HOST_LEN + 1);
        assert!(refusal(&format!("{host}/x")).contains("255 bytes"));
    }

    #[test]
    fn an_overlong_target_is_refused() {
        let path = "a".repeat(MAX_REQUEST_TARGET_LEN);
        let why = refusal(&format!("example.com/{path}"));
        assert!(
            why.contains(&MAX_REQUEST_TARGET_LEN.to_string()),
            "an overlong target was refused without naming the bound: {why}"
        );
    }

    #[test]
    fn a_target_at_the_bound_is_accepted() {
        // The protocol refuses a target longer than this, so a target of
        // exactly this length has to be accepted here or the two ends
        // disagree about where the edge is.
        let path = "a".repeat(MAX_REQUEST_TARGET_LEN - 1);
        let target = parsed(&format!("example.com/{path}"));
        assert_eq!(target.target().len(), MAX_REQUEST_TARGET_LEN);
    }

    #[test]
    fn the_refusal_for_an_input_that_cannot_be_served_names_the_scheme() {
        assert_eq!(
            parsed("example.com/x").unsupported_here(),
            "instar does not accept http:// inputs here; pass a local path"
        );
        assert_eq!(
            parse_http_url(Scheme::Https, "example.com/x")
                .expect("a well-formed URL")
                .unsupported_here(),
            "instar does not accept https:// inputs here; pass a local path"
        );
    }
}
