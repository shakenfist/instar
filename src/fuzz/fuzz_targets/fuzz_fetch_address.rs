#![no_main]
//! Arbitrary resolved addresses through the deny list instar applies before it
//! dials anything.
//!
//! This classifier reads what a resolver answered, which is a value whoever
//! controls the name controls. It is the whole of what keeps a remote input
//! off the loopback interface, off a cloud metadata service and off the
//! RFC1918 ranges of whatever network instar is running on, because the
//! privileged side resolves, screens, pins and connects: nothing after it gets
//! a second opinion. So the property asserted here is not that the classifier
//! survives arbitrary bytes but that it never accepts an address in a class it
//! is supposed to refuse.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use libfuzzer_sys::fuzz_target;

// Included rather than depended on: the privileged side is a binary crate with
// no library target. Including the shipped source is what makes this a test of
// the deny list that runs.
#[path = "../../vmm/src/fetch/address.rs"]
#[allow(dead_code)]
mod address;

use address::{screen, Allowance, DeniedClass};

/// The IPv4 ranges instar must not dial, as network and prefix length.
///
/// `0.0.0.0/8` covers the unspecified address and `240.0.0.0/4` covers the
/// limited broadcast address, so neither needs a row of its own.
const DENIED_V4: &[([u8; 4], u32)] = &[
    ([0, 0, 0, 0], 8),
    ([10, 0, 0, 0], 8),
    ([100, 64, 0, 0], 10),
    ([127, 0, 0, 0], 8),
    ([169, 254, 0, 0], 16),
    ([172, 16, 0, 0], 12),
    ([192, 0, 0, 0], 24),
    ([192, 88, 99, 0], 24),
    ([192, 168, 0, 0], 16),
    ([198, 18, 0, 0], 15),
    ([224, 0, 0, 0], 4),
    ([240, 0, 0, 0], 4),
];

/// The IPv6 ranges instar must not dial.
///
/// `::/96` covers the unspecified address, loopback and the deprecated
/// IPv4-compatible embedding, all three of which have ninety-six leading zero
/// bits.
const DENIED_V6: &[(Ipv6Addr, u32)] = &[
    (Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 0), 96),
    (Ipv6Addr::new(0, 0, 0, 0, 0, 0xffff, 0, 0), 96),
    (Ipv6Addr::new(0x0064, 0xff9b, 0, 0, 0, 0, 0, 0), 96),
    (Ipv6Addr::new(0x0064, 0xff9b, 0x0001, 0, 0, 0, 0, 0), 48),
    (Ipv6Addr::new(0x2001, 0, 0, 0, 0, 0, 0, 0), 32),
    (Ipv6Addr::new(0x2002, 0, 0, 0, 0, 0, 0, 0), 16),
    (Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 0), 7),
    (Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0), 10),
    (Ipv6Addr::new(0xfec0, 0, 0, 0, 0, 0, 0, 0), 10),
    (Ipv6Addr::new(0xff00, 0, 0, 0, 0, 0, 0, 0), 8),
];

/// The mask of a prefix length, for an address this wide.
fn mask(bits: u32, width: u32) -> u128 {
    if bits == 0 {
        0
    } else {
        (u128::MAX << (width - bits)) & (u128::MAX >> (128 - width))
    }
}

/// Whether an address is in one of the classes instar must not dial.
///
/// A second statement of the same registry, written as prefix arithmetic over
/// the address as one integer where the module it checks works from octets and
/// segments and from the standard library's predicates. Two spellings is the
/// whole point: a mistake in one of them is a disagreement here rather than a
/// blind spot both share. A range added to the deny list has to be added to
/// the tables above as well, and a disagreement either way is a crash.
fn is_denied(addr: IpAddr) -> bool {
    match addr {
        IpAddr::V4(v4) => {
            let value = u128::from(u32::from(v4));
            DENIED_V4.iter().any(|(network, bits)| {
                let m = mask(*bits, 32);
                value & m == u128::from(u32::from(Ipv4Addr::from(*network))) & m
            })
        }
        IpAddr::V6(v6) => {
            let value = u128::from(v6);
            DENIED_V6.iter().any(|(network, bits)| {
                let m = mask(*bits, 128);
                value & m == u128::from(*network) & m
            })
        }
    }
}

/// What the deny list must say about one address.
fn check(addr: IpAddr) {
    let verdict = screen(addr);
    let denied = is_denied(addr);

    // The assertion this target exists for: an address the classifier accepts
    // is never in a denied class. Everything after the screen -- the pin, the
    // connection, the request -- trusts this answer.
    assert!(
        !(verdict.is_ok() && denied),
        "the address policy accepted an address in a denied class: {addr}"
    );
    // And the other way round, so a mask that widened rather than narrowed is
    // a failure here instead of a refusal somebody has to debug against a
    // public address.
    assert!(
        !(verdict.is_err() && !denied),
        "the address policy refused an address in no denied class: {addr} ({:?})",
        verdict.err().map(|denial| denial.class())
    );

    let Err(denial) = verdict else {
        return;
    };

    // Only loopback is ever forgiven. The allowance is read from the
    // environment rather than constructed, because that is how the shipped
    // path gets one -- and the assertion is written so that it holds whichever
    // way the variable was set, since it is process-global and this process
    // inherited whatever started it.
    let (allowance, _) = Allowance::from_environment();
    assert!(
        !allowance.forgives(denial) || denial.class() == DeniedClass::Loopback,
        "the loopback allowance forgave {addr}, which is {:?}",
        denial.class()
    );
    assert!(
        !Allowance::default().forgives(denial),
        "the default allowance forgave {addr}, which is {:?}",
        denial.class()
    );

    // The sentence a user reads names the family and the class and never the
    // address, which came from the thing being defended against.
    let sentence = denial.describe();
    assert!(
        !sentence.contains(&addr.to_string()),
        "the refusal repeats the address a resolver chose: {sentence}"
    );
}

/// An address inside `network/bits` whose host bits come from `host`.
fn within(network: Ipv6Addr, bits: u32, host: u128) -> Ipv6Addr {
    let m = mask(bits, 128);
    Ipv6Addr::from((u128::from(network) & m) | (host & !m))
}

fuzz_target!(|data: &[u8]| {
    if data.len() < 16 {
        return;
    }
    let mut octets = [0u8; 4];
    octets.copy_from_slice(&data[..4]);
    check(IpAddr::V4(Ipv4Addr::from(octets)));

    let mut bytes = [0u8; 16];
    bytes.copy_from_slice(&data[..16]);
    let v6 = Ipv6Addr::from(bytes);
    check(IpAddr::V6(v6));

    // The embeddings and tunnel ranges carry an IPv4 address inside an IPv6
    // one, and sixteen bytes drawn at random land in none of them. They are
    // the half of the list that an attacker's answer reaches when nothing in
    // the IPv4 half ever sees the address, so each one is filled with the
    // fuzzer's own host bits rather than left to chance.
    let host = u128::from(v6);
    for (network, bits) in DENIED_V6 {
        check(IpAddr::V6(within(*network, *bits, host)));
    }
});
