//! Which addresses instar will not dial for a remote input.
//!
//! A deny list, applied after resolution and before any connection, in the
//! privileged process. It exists because a URL is a name somebody else
//! controls the answer to: a host that resolves to `169.254.169.254` turns
//! `instar info <url>` into a request for a cloud instance's credentials, and
//! one that resolves to `127.0.0.1` turns it into a probe of whatever is
//! listening on the machine instar is running on. Neither is something a disk
//! image reader has any reason to reach.
//!
//! # Why it is a deny list and not an allow list
//!
//! An allow list of the public internet is the complement of this list, and
//! writing it that way would mean every new special-purpose range the IANA
//! registry grows becomes something instar permits until somebody notices.
//! Written as a deny list, a range nobody has thought about is permitted,
//! which is the honest default for a program whose job is to read a file from
//! a web server: the ranges here are the ones that mean "somewhere inside the
//! trust boundary this process is on the wrong side of".
//!
//! # What this module does not decide
//!
//! It judges one address. The rule that a name resolving to several addresses
//! is refused whole when any one of them is denied belongs with the
//! resolution, because this function never sees more than one address and
//! could not apply it.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Which protocol family an address belongs to, for the sentence.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Family {
    /// IPv4.
    V4,
    /// IPv6.
    V6,
}

impl Family {
    /// The family's name as a sentence spells it.
    fn name(self) -> &'static str {
        match self {
            Self::V4 => "IPv4",
            Self::V6 => "IPv6",
        }
    }
}

/// What kind of address was denied.
///
/// A class rather than a boolean because the sentence a user reads names it:
/// "a private address" and "a link-local address" send somebody looking in
/// quite different places, and the one thing the sentence must not do is quote
/// the address itself.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeniedClass {
    /// `127.0.0.0/8`, `::1`.
    Loopback,
    /// `169.254.0.0/16`, `fe80::/10` -- the second of which is where a cloud
    /// metadata service lives.
    LinkLocal,
    /// `10/8`, `172.16/12`, `192.168/16`.
    Private,
    /// `100.64/10`, the carrier-grade NAT range.
    CarrierGradeNat,
    /// `fc00::/7`, IPv6's answer to the private ranges.
    UniqueLocal,
    /// `fec0::/10`, the deprecated site-local range.
    SiteLocal,
    /// `224.0.0.0/4`, `ff00::/8`.
    Multicast,
    /// `255.255.255.255`, the limited broadcast address.
    Broadcast,
    /// `0.0.0.0`, `::`.
    Unspecified,
    /// `::ffff:0:0/96`, an IPv4 address wearing an IPv6 one.
    Ipv4Mapped,
    /// `::/96`, the deprecated embedding of an IPv4 address in an IPv6 one.
    ///
    /// Its own class rather than a corner of [`DeniedClass::Ipv4Mapped`]
    /// because it is a different embedding with a different prefix, and
    /// because it is the one a deny list written against the mapped form
    /// alone lets through: nothing else in the IPv6 half has an opinion about
    /// `::10.0.0.1`, which is a private address written so as not to look
    /// like one.
    Ipv4Compatible,
}

/// One address that will not be dialled, and enough to say so without
/// repeating it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AddressDenial {
    /// The family the denied address was in.
    family: Family,
    /// Why it was denied.
    class: DeniedClass,
}

impl AddressDenial {
    /// Which family the refused address was in.
    ///
    /// Only the deny list's own table-driven test asks: every sentence a user
    /// reads is built by [`AddressDenial::describe`], which is what keeps the
    /// family and the class from being spelled two ways.
    #[cfg(test)]
    pub fn family(&self) -> Family {
        self.family
    }

    /// Why the address was refused.
    pub fn class(&self) -> DeniedClass {
        self.class
    }

    /// The noun phrase a refusal uses for this denial.
    ///
    /// It names the family and the class and never the address. The address
    /// came from a resolver, which is the thing being defended against: an
    /// address echoed into a terminal is an address in a scrollback, and an
    /// address echoed into a diagnostic is an address in whatever is
    /// collecting diagnostics. The family and the class are everything a user
    /// needs to work out what happened and nothing an attacker chose the text
    /// of.
    pub fn describe(&self) -> String {
        let class = match self.class {
            DeniedClass::Loopback => "loopback address",
            DeniedClass::LinkLocal => "link-local address",
            DeniedClass::Private => "private address",
            DeniedClass::CarrierGradeNat => "carrier-grade NAT address",
            DeniedClass::UniqueLocal => "unique-local address",
            DeniedClass::SiteLocal => "site-local address",
            DeniedClass::Multicast => "multicast address",
            DeniedClass::Broadcast => "broadcast address",
            DeniedClass::Unspecified => "unspecified address",
            // The two classes whose phrases name both families, because that
            // is what each of them is: a family prefix in front of either
            // would read as a contradiction.
            DeniedClass::Ipv4Mapped => return "an IPv4-mapped IPv6 address".to_string(),
            DeniedClass::Ipv4Compatible => {
                return "an IPv4-compatible IPv6 address".to_string();
            }
        };
        format!("an {} {class}", self.family.name())
    }
}

/// Whether one address is one instar will connect to for a remote input.
///
/// The checks are ordered so that the class named is the most specific one
/// that applies. An IPv4-mapped IPv6 address is reported as that rather than
/// as whatever the address it wraps would have been, because what a user has
/// to fix is the mapping. `::1` and `::` are both shaped like an
/// IPv4-compatible address and are reported as loopback and unspecified,
/// which is what they are and what somebody who typed one needs to be told;
/// that is why those two checks come first.
pub fn screen(addr: IpAddr) -> Result<(), AddressDenial> {
    match addr {
        IpAddr::V4(v4) => screen_v4(v4).map_err(|class| AddressDenial {
            family: Family::V4,
            class,
        }),
        IpAddr::V6(v6) => screen_v6(v6).map_err(|class| AddressDenial {
            family: Family::V6,
            class,
        }),
    }
}

/// The IPv4 half of the deny list.
fn screen_v4(addr: Ipv4Addr) -> Result<(), DeniedClass> {
    if addr.is_unspecified() {
        return Err(DeniedClass::Unspecified);
    }
    if addr.is_loopback() {
        return Err(DeniedClass::Loopback);
    }
    if addr.is_link_local() {
        return Err(DeniedClass::LinkLocal);
    }
    if addr.is_private() {
        return Err(DeniedClass::Private);
    }
    if is_carrier_grade_nat(addr) {
        return Err(DeniedClass::CarrierGradeNat);
    }
    if addr.is_multicast() {
        return Err(DeniedClass::Multicast);
    }
    if addr.is_broadcast() {
        return Err(DeniedClass::Broadcast);
    }
    Ok(())
}

/// The IPv6 half of the deny list.
///
/// The unspecified and loopback checks come first for the reason given on
/// [`screen`]: `::` and `::1` both have ninety-six leading zero bits, so they
/// would otherwise be reported as the deprecated IPv4 embedding rather than as
/// what a user would recognise.
fn screen_v6(addr: Ipv6Addr) -> Result<(), DeniedClass> {
    if addr.is_unspecified() {
        return Err(DeniedClass::Unspecified);
    }
    if addr.is_loopback() {
        return Err(DeniedClass::Loopback);
    }
    // Before the ranges below, because an address in either embedding is
    // refused whatever it wraps -- including a public IPv4 address, which has
    // no business arriving in either form.
    if addr.to_ipv4_mapped().is_some() {
        return Err(DeniedClass::Ipv4Mapped);
    }
    if is_ipv4_compatible(addr) {
        return Err(DeniedClass::Ipv4Compatible);
    }
    if is_unicast_link_local(addr) {
        return Err(DeniedClass::LinkLocal);
    }
    if is_unique_local(addr) {
        return Err(DeniedClass::UniqueLocal);
    }
    if is_site_local(addr) {
        return Err(DeniedClass::SiteLocal);
    }
    if addr.is_multicast() {
        return Err(DeniedClass::Multicast);
    }
    Ok(())
}

/// `100.64.0.0/10`.
///
/// Written out rather than taken from the standard library, whose
/// `Ipv4Addr::is_shared` is still unstable. The same goes for the two IPv6
/// predicates below: a deny list that depended on a nightly feature would be
/// a deny list that could not be built.
fn is_carrier_grade_nat(addr: Ipv4Addr) -> bool {
    let [first, second, ..] = addr.octets();
    first == 100 && (64..=127).contains(&second)
}

/// `fe80::/10`.
fn is_unicast_link_local(addr: Ipv6Addr) -> bool {
    addr.segments()[0] & 0xffc0 == 0xfe80
}

/// `fc00::/7`.
fn is_unique_local(addr: Ipv6Addr) -> bool {
    addr.segments()[0] & 0xfe00 == 0xfc00
}

/// `fec0::/10`, which RFC 3879 deprecated and which therefore means an
/// address somebody's old configuration still hands out for something inside
/// their own site.
fn is_site_local(addr: Ipv6Addr) -> bool {
    addr.segments()[0] & 0xffc0 == 0xfec0
}

/// `::/96`, the deprecated IPv4-compatible embedding.
///
/// Ninety-six leading zero bits, which is the whole of the definition. `::`
/// and `::1` are in the range and are refused by their own classes before this
/// is reached; everything else here is an IPv4 address written as an IPv6 one.
fn is_ipv4_compatible(addr: Ipv6Addr) -> bool {
    addr.segments()[..6] == [0; 6]
}

/// The environment variable that forgives a loopback denial.
///
/// Spelled as a question about the sandbox rather than as a convenience,
/// because that is what it is.
const ALLOW_LOOPBACK_VAR: &str = "INSTAR_FETCH_ALLOW_LOOPBACK";

/// Which denials are forgiven for one remote input.
///
/// This exists because of a fact about the deny list that is easy to miss
/// until something has to be tested: every address a machine can offer a
/// server on is on it. Loopback is denied, the RFC1918 ranges a LAN and a
/// container bridge use are denied, and an IPv6 link-local address is denied,
/// so there is no address instar will dial that a test, or an operator trying
/// the feature out, can actually bind a server to. Without a way to forgive
/// one class of denial, the only way to exercise a remote read at all is to
/// reach the public internet, which no test may do.
///
/// Only loopback can be forgiven, and nothing else can, which is the whole of
/// why this is safe enough to exist. The denials that carry the risk the list
/// was written for -- a link-local metadata service holding a cloud instance's
/// credentials, a private address naming a service inside somebody's network
/// -- have no opt-in here at all and cannot be reached whatever the
/// environment says. What is forgiven is a connection to the machine instar
/// is already running on, by somebody who set a variable saying so.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Allowance {
    /// Whether a loopback address may be dialled.
    loopback: bool,
}

impl Allowance {
    /// The allowance a run gets from its environment, and the warning to
    /// print if it forgives anything.
    ///
    /// The warning is returned rather than printed so that the caller decides
    /// where it goes and so that nothing in this module writes to a terminal.
    /// It is not conditional on verbosity: a run that reaches a loopback
    /// address because of an environment variable is a run whose output
    /// should say so, whoever is reading it.
    pub fn from_environment() -> (Self, Option<String>) {
        match std::env::var_os(ALLOW_LOOPBACK_VAR) {
            Some(value) if !value.is_empty() && value != "0" => (
                Self { loopback: true },
                Some(format!(
                    "instar: {ALLOW_LOOPBACK_VAR} is set, so a remote input may name a loopback \
                     address on this machine. Nothing else the address policy refuses is allowed \
                     by it"
                )),
            ),
            _ => (Self::default(), None),
        }
    }

    /// An allowance that forgives a loopback denial, for a test that has
    /// nowhere else to put a server.
    #[cfg(test)]
    pub fn loopback() -> Self {
        Self { loopback: true }
    }

    /// Whether `denial` is forgiven.
    pub fn forgives(self, denial: AddressDenial) -> bool {
        self.loopback && denial.class() == DeniedClass::Loopback
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every address the deny list has an opinion about, with the class it is
    /// expected to be refused under.
    ///
    /// A table rather than a test each, because the question asked of every
    /// row is identical and because the list of ranges is the specification:
    /// a range that is quietly dropped from the implementation should be a
    /// missing row rather than a missing function.
    const DENIED: &[(&str, Family, DeniedClass)] = &[
        // IPv4.
        ("127.0.0.1", Family::V4, DeniedClass::Loopback),
        ("127.255.255.254", Family::V4, DeniedClass::Loopback),
        ("169.254.169.254", Family::V4, DeniedClass::LinkLocal),
        ("169.254.0.1", Family::V4, DeniedClass::LinkLocal),
        ("10.0.0.1", Family::V4, DeniedClass::Private),
        ("10.255.255.254", Family::V4, DeniedClass::Private),
        ("172.16.0.1", Family::V4, DeniedClass::Private),
        ("172.31.255.254", Family::V4, DeniedClass::Private),
        ("192.168.1.1", Family::V4, DeniedClass::Private),
        ("100.64.0.1", Family::V4, DeniedClass::CarrierGradeNat),
        ("100.127.255.254", Family::V4, DeniedClass::CarrierGradeNat),
        ("224.0.0.1", Family::V4, DeniedClass::Multicast),
        ("239.255.255.255", Family::V4, DeniedClass::Multicast),
        ("255.255.255.255", Family::V4, DeniedClass::Broadcast),
        ("0.0.0.0", Family::V4, DeniedClass::Unspecified),
        // IPv6.
        ("::1", Family::V6, DeniedClass::Loopback),
        ("fe80::1", Family::V6, DeniedClass::LinkLocal),
        ("febf::1", Family::V6, DeniedClass::LinkLocal),
        ("fc00::1", Family::V6, DeniedClass::UniqueLocal),
        ("fd00::1", Family::V6, DeniedClass::UniqueLocal),
        ("fdff::1", Family::V6, DeniedClass::UniqueLocal),
        ("fec0::1", Family::V6, DeniedClass::SiteLocal),
        ("feff::1", Family::V6, DeniedClass::SiteLocal),
        ("ff02::1", Family::V6, DeniedClass::Multicast),
        ("::", Family::V6, DeniedClass::Unspecified),
        ("::ffff:10.0.0.1", Family::V6, DeniedClass::Ipv4Mapped),
        // A mapped address is refused for the mapping, not for what it wraps,
        // so a public address in this form is refused as well.
        ("::ffff:93.184.216.34", Family::V6, DeniedClass::Ipv4Mapped),
        // The other embedding, which nothing else in the IPv6 half has an
        // opinion about: each of these is a private or loopback address
        // written so as not to look like one.
        ("::10.0.0.1", Family::V6, DeniedClass::Ipv4Compatible),
        ("::127.0.0.1", Family::V6, DeniedClass::Ipv4Compatible),
        ("::169.254.169.254", Family::V6, DeniedClass::Ipv4Compatible),
        ("::93.184.216.34", Family::V6, DeniedClass::Ipv4Compatible),
        ("::2", Family::V6, DeniedClass::Ipv4Compatible),
    ];

    /// Addresses the deny list must let through.
    ///
    /// Without these rows the table above would be satisfied by a function
    /// that refused everything, which is the mistake a deny list's tests are
    /// most likely to miss.
    const PERMITTED: &[&str] = &[
        "93.184.216.34",
        "8.8.8.8",
        "1.1.1.1",
        // Just outside each refused range, so an off-by-one in a mask is a
        // failure here rather than a silent widening.
        "9.255.255.255",
        "11.0.0.0",
        "172.15.255.255",
        "172.32.0.0",
        "192.167.255.255",
        "192.169.0.0",
        "100.63.255.255",
        "100.128.0.0",
        "169.253.255.255",
        "169.255.0.0",
        "223.255.255.255",
        // One below the limited broadcast address, which is denied.
        "255.255.255.254",
        "2606:2800:220:1:248:1893:25c8:1946",
        "2001:db8::1",
        // Below `fc00::/7` and below `fe80::/10`, which bound the two masks
        // from underneath. The ranges they are in are reserved by the IANA
        // registry and are not ones the deny list names, so these rows record
        // where the list stops rather than claiming the addresses are worth
        // reaching.
        "fbff:ffff::1",
        "fe00::1",
        // One bit past `::/96`, so an off-by-one in that mask shows up here
        // rather than as a quietly wider deny list.
        "::1:0:0",
    ];

    #[test]
    fn every_denied_range_is_refused_under_its_own_class() {
        for (text, family, class) in DENIED {
            let addr: IpAddr = text.parse().expect("a test address parses");
            let denial = screen(addr).expect_err(&format!("{text} was not refused"));
            assert_eq!(
                (denial.family(), denial.class()),
                (*family, *class),
                "{text} was refused as {denial:?} rather than as {family:?}/{class:?}"
            );
        }
    }

    #[test]
    fn a_public_address_is_permitted_in_both_families() {
        for text in PERMITTED {
            let addr: IpAddr = text.parse().expect("a test address parses");
            assert_eq!(
                screen(addr),
                Ok(()),
                "{text} is a public address and was refused as {:?}",
                screen(addr)
            );
        }
    }

    #[test]
    fn a_refusal_names_the_family_and_the_class_and_never_the_address() {
        for (text, _, _) in DENIED {
            let addr: IpAddr = text.parse().expect("a test address parses");
            let denial = screen(addr).expect_err("a denied address");
            let sentence = denial.describe();
            assert!(
                !sentence.contains(*text),
                "the refusal for {text} repeats the address a resolver chose: {sentence}"
            );
            // Every sentence names something: either a family, or the one
            // class whose own phrase names both.
            assert!(
                sentence.contains("IPv4") || sentence.contains("IPv6"),
                "the refusal for {text} names no address family: {sentence}"
            );
            assert!(
                sentence.ends_with("address"),
                "the refusal for {text} is not a noun phrase a sentence can hold: {sentence}"
            );
        }
    }

    #[test]
    fn the_two_addresses_shaped_like_the_deprecated_embedding_keep_their_own_class() {
        // `::` and `::1` have ninety-six leading zero bits, so a check for
        // the IPv4-compatible range placed before them would relabel both.
        // Somebody who typed `::1` has to be told it is loopback.
        for (text, class) in [
            ("::1", DeniedClass::Loopback),
            ("::", DeniedClass::Unspecified),
        ] {
            let addr: IpAddr = text.parse().expect("a test address parses");
            let denial = screen(addr).expect_err("a denied address");
            assert_eq!(
                denial.class(),
                class,
                "{text} is reported as {:?} rather than as {class:?}, which means the \
                 IPv4-compatible check has moved in front of the one that should name it",
                denial.class()
            );
        }
        // And the range itself is still refused, so the ordering above has not
        // been bought by letting the embedding through.
        assert_eq!(
            screen("::10.0.0.1".parse().expect("a test address parses"))
                .expect_err("a denied address")
                .class(),
            DeniedClass::Ipv4Compatible
        );
    }

    #[test]
    fn the_sentences_read_as_they_are_meant_to() {
        // Spelled out for the handful that matter most, because the table
        // above checks the shape of every sentence and the wording of none.
        let cases = [
            ("127.0.0.1", "an IPv4 loopback address"),
            ("169.254.169.254", "an IPv4 link-local address"),
            ("10.0.0.1", "an IPv4 private address"),
            ("100.64.0.1", "an IPv4 carrier-grade NAT address"),
            ("::1", "an IPv6 loopback address"),
            ("fe80::1", "an IPv6 link-local address"),
            ("fc00::1", "an IPv6 unique-local address"),
            ("::ffff:10.0.0.1", "an IPv4-mapped IPv6 address"),
            ("::10.0.0.1", "an IPv4-compatible IPv6 address"),
            ("::", "an IPv6 unspecified address"),
            ("224.0.0.1", "an IPv4 multicast address"),
            ("255.255.255.255", "an IPv4 broadcast address"),
            ("fec0::1", "an IPv6 site-local address"),
        ];
        for (text, expected) in cases {
            let addr: IpAddr = text.parse().expect("a test address parses");
            let denial = screen(addr).expect_err("a denied address");
            assert_eq!(denial.describe(), expected);
        }
    }

    /// The default allowance forgives nothing at all, which is what makes
    /// every row of the table above a refusal on an ordinary run.
    #[test]
    fn nothing_is_forgiven_by_default() {
        let allowance = Allowance::default();
        for (text, _, _) in DENIED {
            let addr: IpAddr = text.parse().expect("a test address parses");
            let denial = screen(addr).expect_err("a denied address");
            assert!(
                !allowance.forgives(denial),
                "{text} was forgiven by the default allowance"
            );
        }
    }

    /// The loopback allowance forgives loopback and nothing else. The two
    /// addresses this test cares about most are the metadata service and a
    /// private one: an allowance that leaked to either would turn a test
    /// convenience into the hole the deny list exists to close.
    #[test]
    fn the_loopback_allowance_forgives_only_loopback() {
        let allowance = Allowance::loopback();
        for (text, _, class) in DENIED {
            let addr: IpAddr = text.parse().expect("a test address parses");
            let denial = screen(addr).expect_err("a denied address");
            assert_eq!(
                allowance.forgives(denial),
                *class == DeniedClass::Loopback,
                "{text} was judged wrongly by the loopback allowance"
            );
        }
    }
}
