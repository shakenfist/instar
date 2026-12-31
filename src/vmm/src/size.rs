//! Sizes as text: reading the size grammar qemu-img accepts into a byte
//! count, and rendering a byte count the way a person reads one.
//!
//! What one subcommand does with a size does not belong here: a sign that
//! makes it relative, rounding it to what a format can record, or the words
//! printed when there is no size to show.

/// Multiplier for one qemu size suffix, or `None` when the byte is not
/// a suffix at all. Transcribed from qemu's `suffix_mul`
/// (`util/cutils.c`), where `B` is a single byte and is also the
/// multiplier a bare number gets.
fn qemu_size_suffix_mul(suffix: u8) -> Option<u64> {
    match suffix.to_ascii_uppercase() {
        b'B' => Some(1),
        b'K' => Some(1u64 << 10),
        b'M' => Some(1u64 << 20),
        b'G' => Some(1u64 << 30),
        b'T' => Some(1u64 << 40),
        b'P' => Some(1u64 << 50),
        b'E' => Some(1u64 << 60),
        _ => None,
    }
}

/// Parse a hexadecimal size -- `0x` or `0X` and one or more hex
/// digits, and nothing else -- into bytes, as qemu's `do_strtosz`
/// does once its decimal parse has told it the number is hex.
///
/// `digits` starts at the first digit of the integral part, with any
/// leading `+` already consumed, so it is exactly what C's
/// `strtoull(.., 16)` sees. Two consequences of that are worth
/// stating, because both look like oversights and neither is:
///
/// * **`b` and `e` after `0x` are digits, not suffixes.** `strtoull`
///   consumes hex digits greedily, so `0x200b` is 8203 bytes rather
///   than 0x200 bytes, and `0x1000e` is 65550 rather than 0x1000
///   exbibytes. Measured on every static build from 6.0.0 to 10.2.0.
/// * **`00x10` is refused.** The `0x` prefix is only skipped when the
///   number starts with it, so the second `0` is the whole number and
///   the `x` is trailing input. qemu-img refuses it too (measured at
///   10.2.0).
///
/// A multiplier suffix that is not a hex digit (`0x200k`, `0x10g`) is
/// refused, which is qemu-img's behaviour from 8.0.0 onwards: before
/// that it warned and accepted, making `0x10g` 16 GiB. The boundary
/// was measured across all 80 builds -- warn-and-accept through
/// 7.2.22, refused at 8.0.0 -- and instar takes the 8.0.0 rule on
/// every profile, which the size-grammar section of `docs/quirks/output.md`
/// records as the one remaining divergence for an emulated qemu
/// older than that. A fraction (`0x10.0`) is refused on every
/// version.
fn parse_qemu_hex_size(digits: &str) -> Result<u64, QemuImgSizeError> {
    let b = digits.as_bytes();
    let mut i = 0usize;
    // The `0x` / `0X` prefix `strtoull` skips. `| 0x20` lower-cases an
    // ASCII letter, so it matches both spellings.
    if b.len() >= 2 && b[0] == b'0' && (b[1] | 0x20) == b'x' {
        i = 2;
    }
    let start = i;
    while i < b.len() && b[i].is_ascii_hexdigit() {
        i += 1;
    }
    if i == start || i != b.len() {
        // No digits at all (`0x`), or something left over: a fraction,
        // a multiplier suffix, or the `x` of `00x10`.
        return Err(QemuImgSizeError::Invalid);
    }
    // A number too long for u64 is a value out of range rather than a
    // syntax error, which is the distinction `bench` renders.
    //
    // This classifies the *same* condition as the decimal integral
    // parse in `parse_qemu_size_classified`, which answers `Invalid`
    // instead, and the asymmetry is deliberate: both routes have to
    // reach qemu's range form, and they get there differently.
    // `Invalid` sends `parse_bench_size` on to `parse_bench_plain_int`,
    // which recognises a too-wide *decimal* integer as a number out of
    // range -- but not `0xffffffffffffffffff`, which it would call
    // unparseable and render with the value-echoing message qemu does
    // not use here. Answering `Overflow` directly is what keeps the hex
    // case on the range form. qemu prints one message for both
    // (`Invalid step size specified. Must be between 0 and 2147483647.`
    // for either, measured against qemu-img 10.0.13), so the only
    // visible difference is instar's own `resize` wording. Pinned by
    // `bench_too_wide_sizes_take_the_range_form_in_both_bases`.
    u64::from_str_radix(&digits[start..i], 16).map_err(|_| QemuImgSizeError::Overflow)
}

/// Parse a size string -- an integer, an optional decimal fraction and
/// an optional one-character multiplier suffix -- into bytes, as
/// qemu's `qemu_strtosz` does.
///
/// The fraction is the part worth care. qemu turns it into a 64.64
/// fixed-point value, multiplies that by the suffix in 128-bit
/// arithmetic, and rounds a remainder of half a byte or more upwards,
/// so `1.9999K` is 2048 bytes and `0.0001K` is 0. A fraction needs a
/// suffix that scales: `1.5`, `1.5b` and `1.5B` are refused, because a
/// fraction of a byte is not a size. An exponent makes the whole string
/// invalid (`1.5e3`), because qemu's `strtod` consumes it and qemu then
/// refuses what it consumed. Here the suffix rules refuse it without a
/// test of their own: `e` is the EiB suffix, so the exponent's digits
/// are left over as trailing input. A bare `E` is that same suffix, so
/// `1.5E` is 1.5 EiB.
///
/// A hexadecimal size goes to [`parse_qemu_hex_size`], which qemu
/// reaches the same way: the decimal parse of the integral part stops
/// at the `x` of `0x...` with a zero value, and that is the condition
/// `do_strtosz` reparses on.
///
/// Measured against qemu-img 10.0.13 rather than transcribed from one
/// version, because the two disagree: 10.0.13 takes an absent integral
/// part (`.5M` is 524288) where qemu 7.0.0's `qemu_strtou64` refused
/// it, and refuses a multiplier suffix on a hex number (`0x10M`) where
/// 7.0.0 warned and accepted. The boundary for that one is 8.0.0; see
/// the size-grammar section of `docs/quirks/output.md`.
///
/// Returns the structured failure reason rather than a display string;
/// `bench`'s message contract distinguishes the two (see
/// [`QemuImgSizeError`]).
pub(crate) fn parse_qemu_size_classified(s: &str) -> Result<u64, QemuImgSizeError> {
    let s = s.trim();
    let b = s.as_bytes();
    let mut i = 0usize;

    // Integral part. qemu reads it with `qemu_strtou64`, which skips
    // leading whitespace (trimmed above) and accepts a leading `+`.
    if b.first() == Some(&b'+') {
        i += 1;
    }
    let int_start = i;
    while i < b.len() && b[i].is_ascii_digit() {
        i += 1;
    }
    let int_digits = i - int_start;
    // A number too long for u64 is unparseable rather than a value out
    // of range, which is the distinction `bench` renders.
    let int_val: u64 = if int_digits == 0 {
        0
    } else {
        s[int_start..i]
            .parse()
            .map_err(|_| QemuImgSizeError::Invalid)?
    };

    // Hexadecimal. qemu parses the integral part in base 10 first and
    // reparses the number in base 16 when that parse stopped at an `x`
    // with a zero value, which is the condition tested here. The
    // reparse starts where the digits do, so a leading `+` is already
    // behind us, as it is for qemu's `strtoull`.
    if int_val == 0 && matches!(b.get(i), Some(b'x') | Some(b'X')) {
        return parse_qemu_hex_size(&s[int_start..]);
    }

    // Fractional part, as a 64.64 fixed-point value.
    let mut frac_fixed: u64 = 0;
    let mut frac_digits = 0usize;
    if b.get(i) == Some(&b'.') {
        i += 1;
        let frac_start = i;
        while i < b.len() && b[i].is_ascii_digit() {
            i += 1;
        }
        frac_digits = i - frac_start;
        if frac_digits > 0 {
            let frac: f64 = format!("0.{}", &s[frac_start..i])
                .parse()
                .map_err(|_| QemuImgSizeError::Invalid)?;
            // `frac` is below 1, so this is below 2^64. A fraction
            // within half a rounding step of 1 saturates to u64::MAX,
            // where C's conversion would be undefined.
            frac_fixed = (frac * 2f64.powi(64)) as u64;
        }
        // `1.M` has no fractional digits and is simply 1 MiB.
    }
    if int_digits == 0 && frac_digits == 0 {
        // No number at all: "", "+", ".", "M", ".M".
        return Err(QemuImgSizeError::Invalid);
    }

    // The suffix, and then nothing else: a byte that is not a suffix
    // leaves the default multiplier and unconsumed input, which qemu
    // refuses.
    let mul = match b.get(i) {
        None => 1u64,
        Some(&c) => {
            let m = qemu_size_suffix_mul(c).ok_or(QemuImgSizeError::Invalid)?;
            i += 1;
            m
        }
    };
    if i != b.len() {
        return Err(QemuImgSizeError::Invalid);
    }
    if mul == 1 && frac_fixed != 0 {
        // A fraction of a byte, with no scale to make it whole.
        return Err(QemuImgSizeError::Invalid);
    }

    let scaled = u128::from(int_val) * u128::from(mul);
    let frac_scaled = u128::from(frac_fixed) * u128::from(mul);
    // Half a byte or more of remainder rounds upwards, as qemu's
    // "Round 0.5 upward" step does.
    let rounding = (frac_scaled >> 63) & 1;
    let total = scaled + (frac_scaled >> 64) + rounding;
    u64::try_from(total).map_err(|_| QemuImgSizeError::Overflow)
}

/// Parse a memory size string like "256M", "1G", "1.5M", "4096" into
/// bytes, with qemu's size grammar (see
/// [`parse_qemu_size_classified`]).
pub(crate) fn parse_memory_size(s: &str) -> Result<u64, Box<dyn std::error::Error>> {
    let s = s.trim();
    if s.is_empty() {
        return Err("empty memory size string".into());
    }
    parse_qemu_size_classified(s).map_err(|e| match e {
        QemuImgSizeError::Invalid => format!("invalid memory size: '{s}'").into(),
        QemuImgSizeError::Overflow => format!("memory size overflow: '{s}'").into(),
    })
}

/// Why a qemu-img size string failed to parse. `bench`'s message
/// contract needs the distinction: a syntax error (`Invalid`) gets
/// qemu's value-echoing `Invalid <name> specified: '<v>'.` form,
/// while a multiply-overflow (`Overflow`) is a *number* out of
/// range and gets the `Must be between` form — matching qemu's
/// cvtnum, whose EINVAL and ERANGE outcomes produce those two
/// different messages (verified live against qemu-img 10.0.8:
/// `-s abc` echoes the value, `-s 200000000000000G` gets the range
/// form).
pub(crate) enum QemuImgSizeError {
    /// The value is not a number (empty, non-numeric, bad suffix).
    Invalid,
    /// The numeric part parsed but the suffix multiply overflowed
    /// `u64` — a number, just unrepresentably large.
    Overflow,
}

/// Parse a qemu-img size string with the full suffix set:
/// `B`/`b`=1 byte, `k`/`K`=KiB, `M`/`m`=MiB, `G`/`g`=GiB,
/// `T`/`t`=TiB, `P`/`p`=PiB, `E`/`e`=EiB, and a decimal fraction
/// before any of them but `B`/`b`.  Used by `instar resize` for the
/// `[+-]SIZE` argument and by `bitmap` and `dd`; `parse_memory_size` renders the same grammar
/// with its own messages.
pub(crate) fn parse_qemu_img_size(s: &str) -> Result<u64, Box<dyn std::error::Error>> {
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return Err("empty size string".into());
    }
    parse_qemu_size_classified(trimmed).map_err(|e| match e {
        QemuImgSizeError::Invalid => format!("invalid size: '{trimmed}'").into(),
        QemuImgSizeError::Overflow => format!("size overflow: '{trimmed}'").into(),
    })
}

/// Format a byte size as human-readable string
///
/// When `qemu_compat` is true, uses qemu-img's 3-significant-figure formatting.
/// When false, uses more accurate formatting with 1 decimal place when needed.
pub(crate) fn format_size_human(bytes: u64, qemu_compat: bool) -> String {
    const KIB: f64 = 1024.0;
    const MIB: f64 = 1024.0 * 1024.0;
    const GIB: f64 = 1024.0 * 1024.0 * 1024.0;
    const TIB: f64 = 1024.0 * 1024.0 * 1024.0 * 1024.0;

    if bytes == 0 {
        // qemu's `size_to_str` has no zero case: for `val == 0` it
        // computes `i = 0` and `div = 1` and prints `"%0.3g %sB"` with
        // an empty prefix, which is `0 B`. Measured on qemu-img
        // 10.0.13, which renders a fully sparse image's allocation as
        // `disk size: 0 B`. Spelled out here rather than left to the
        // arithmetic below, which would have to cast a negative
        // exponent to an index.
        return "0 B".to_string();
    }

    if qemu_compat {
        // Replicate qemu-img's size_to_str() (util/cutils.c) exactly:
        //
        //   frexp(val / (1000.0 / 1024.0), &i);
        //   i = (i - 1) / 10 * 10;
        //   div = 1ULL << i;
        //   printf("%0.3g %sB", (double)val / div, iec_binary_prefix(i));
        //
        // The `1000/1024` correction promotes a value to the next unit once
        // its integer part reaches 1000, so e.g. 1032192 bytes renders
        // "0.984 MiB" rather than the naive threshold result "1008 KiB".
        // Threshold-based unit selection only diverges from this inside the
        // [1000, 1024) window below each power of 1024, so every existing
        // baseline value (none of which fall in that window) is unaffected.
        const UNITS: [&str; 7] = ["B", "KiB", "MiB", "GiB", "TiB", "PiB", "EiB"];
        let val = bytes as f64;
        let exp = frexp_exponent(val / (1000.0 / 1024.0));
        // For bytes >= 1, val / (1000/1024) >= 1.024, so exp >= 1 and
        // (exp - 1) is non-negative; the division truncates like C's.
        let mut idx = ((exp - 1) / 10) as usize;
        if idx >= UNITS.len() {
            idx = UNITS.len() - 1;
        }
        let div = 1u64 << (idx * 10);
        return format_size_value(val / div as f64, UNITS[idx], true);
    }

    // Non-qemu-compat (instar's own --ignore-quirks "accurate" mode): keep
    // the simple threshold-based unit selection.
    let bytes_f = bytes as f64;
    if bytes_f >= TIB {
        format_size_value(bytes_f / TIB, "TiB", qemu_compat)
    } else if bytes_f >= GIB {
        format_size_value(bytes_f / GIB, "GiB", qemu_compat)
    } else if bytes_f >= MIB {
        format_size_value(bytes_f / MIB, "MiB", qemu_compat)
    } else if bytes_f >= KIB {
        format_size_value(bytes_f / KIB, "KiB", qemu_compat)
    } else {
        // qemu-img uses "B" for byte unit, not "bytes"
        format!("{bytes} B")
    }
}

/// C `frexp` exponent: for a finite, non-zero `x`, returns the `e` such that
/// `x == m * 2^e` with `0.5 <= |m| < 1` — exactly the exponent glibc's
/// `frexp` writes out, which qemu's `size_to_str` relies on for unit
/// selection. Zero and non-finite inputs return 0 (as `frexp` does for zero).
fn frexp_exponent(x: f64) -> i32 {
    if x == 0.0 || !x.is_finite() {
        return 0;
    }
    let raw_exp = ((x.to_bits() >> 52) & 0x7ff) as i32;
    if raw_exp == 0 {
        // Subnormal: normalise by scaling up by 2^64, then correct. (Not
        // reachable from format_size_human, which only passes x >= 1.024.)
        return frexp_exponent(x * (2.0_f64).powi(64)) - 64;
    }
    // Normalised: value = 1.f * 2^(raw_exp - 1023) with 1 <= 1.f < 2, so
    // value = (1.f / 2) * 2^(raw_exp - 1023 + 1); frexp's exponent is
    // therefore raw_exp - 1022.
    raw_exp - 1022
}

/// Round half to even (banker's rounding) - matches C printf behavior
fn round_half_to_even(value: f64) -> f64 {
    let floor = value.floor();
    let fract = value - floor;

    if (fract - 0.5).abs() < f64::EPSILON {
        // Exactly at midpoint - round to even
        if floor as i64 % 2 == 0 {
            floor // Already even, round down
        } else {
            floor + 1.0 // Odd, round up to even
        }
    } else {
        value.round() // Not at midpoint, use standard rounding
    }
}

/// Format a size value
///
/// When `qemu_compat` is true, uses 3 significant figures (like qemu-img's %0.3g).
/// When false, shows 1 decimal place when not a whole number.
fn format_size_value(value: f64, unit: &str, qemu_compat: bool) -> String {
    if qemu_compat {
        // qemu-img uses %0.3g format (3 significant figures)
        // C's printf uses "round half to even" (banker's rounding), which rounds
        // midpoints (like 192.5) to the nearest even number (192).
        let rounded = if value >= 100.0 {
            round_half_to_even(value)
        } else if value >= 10.0 {
            round_half_to_even(value * 10.0) / 10.0
        } else if value >= 1.0 {
            round_half_to_even(value * 100.0) / 100.0
        } else {
            round_half_to_even(value * 1000.0) / 1000.0
        };

        if rounded.fract() == 0.0 {
            format!("{} {}", rounded as u64, unit)
        } else {
            // Format and trim trailing zeros
            let s = format!("{rounded}");
            let trimmed = s.trim_end_matches('0').trim_end_matches('.');
            format!("{trimmed} {unit}")
        }
    } else {
        // Accurate formatting: round to one decimal place
        let rounded = (value * 10.0).round() / 10.0;
        if rounded.fract() == 0.0 {
            format!("{} {}", rounded as u64, unit)
        } else {
            format!("{rounded:.1} {unit}")
        }
    }
}

#[cfg(test)]
mod size_parser_tests {
    //! Unit tests for the size grammar, through `parse_qemu_img_size` and
    //! `parse_memory_size`.
    use super::*;

    #[test]
    fn qemu_img_size_bare_number_is_bytes() {
        assert_eq!(parse_qemu_img_size("1024").unwrap(), 1024);
    }

    #[test]
    fn qemu_img_size_suffixes() {
        // `b` is one byte, not qemu-io's 512-byte block (#900).
        assert_eq!(parse_qemu_img_size("1b").unwrap(), 1);
        assert_eq!(parse_qemu_img_size("1B").unwrap(), 1);
        assert_eq!(parse_qemu_img_size("1024b").unwrap(), 1024);
        assert_eq!(parse_qemu_img_size("1k").unwrap(), 1024);
        assert_eq!(parse_qemu_img_size("1K").unwrap(), 1024);
        assert_eq!(parse_qemu_img_size("1M").unwrap(), 1 << 20);
        assert_eq!(parse_qemu_img_size("1G").unwrap(), 1 << 30);
        assert_eq!(parse_qemu_img_size("1T").unwrap(), 1u64 << 40);
        assert_eq!(parse_qemu_img_size("1P").unwrap(), 1u64 << 50);
        assert_eq!(parse_qemu_img_size("1E").unwrap(), 1u64 << 60);
    }

    #[test]
    fn qemu_img_size_fractions() {
        // Every value measured against qemu-img 10.0.13, reading the
        // result back as the exact length of a resized raw file.
        assert_eq!(parse_qemu_img_size("1.5M").unwrap(), 1_572_864);
        assert_eq!(parse_qemu_img_size("1.5k").unwrap(), 1536);
        assert_eq!(parse_qemu_img_size("4608.5M").unwrap(), 4_832_362_496);
        assert_eq!(parse_qemu_img_size("20.5M").unwrap(), 21_495_808);
        // An absent integral part, and an absent fraction after the
        // point: `.5M` and `1.M`.
        assert_eq!(parse_qemu_img_size(".5M").unwrap(), 524_288);
        assert_eq!(parse_qemu_img_size("+.5M").unwrap(), 524_288);
        assert_eq!(parse_qemu_img_size("1.M").unwrap(), 1 << 20);
        assert_eq!(parse_qemu_img_size("1.0M").unwrap(), 1 << 20);
        // The fraction is a whole number of bytes, rounded to nearest
        // with a half rounding upwards: 0.4 of a byte is nothing, 0.5
        // is one byte, and 2047.8976 bytes is 2048.
        assert_eq!(parse_qemu_img_size("0.00039062500000000002K").unwrap(), 0);
        assert_eq!(parse_qemu_img_size("0.00048828125K").unwrap(), 1);
        assert_eq!(parse_qemu_img_size("1.9999K").unwrap(), 2048);
        assert_eq!(
            parse_qemu_img_size("1.99999999999999999999K").unwrap(),
            2048
        );
        assert_eq!(
            parse_qemu_img_size("16384.000244140625K").unwrap(),
            16_777_216
        );
    }

    #[test]
    fn qemu_img_size_fractions_carry_the_same_double_qemu_carries() {
        // qemu's `do_strtosz` reads the fraction into a double before
        // scaling it to 64.64 fixed point, so a fraction qemu cannot
        // represent exactly is wrong in qemu too, by the same amount.
        // That makes the double here a parity requirement rather than
        // a shortcut: computing the fraction exactly with integer
        // long division would make instar disagree with the oracle at
        // the top of the range, where a double's 53-bit mantissa runs
        // out before a 64-bit fixed-point fraction does.
        //
        // Measured against qemu-img 10.0.13, which echoes the size it
        // parsed before it tries to allocate it: `qemu-img create -f
        // raw f 1.1E` prints `size=1268213655067531680`, so an EiB
        // value is readable without an EiB of filesystem. The exact
        // answer for 1.1 EiB is ...673.6; both tools say ...680.
        assert_eq!(
            parse_qemu_img_size("1.1E").unwrap(),
            1_268_213_655_067_531_680
        );
        assert_eq!(
            parse_qemu_img_size("0.1E").unwrap(),
            115_292_150_460_684_704
        );
        assert_eq!(
            parse_qemu_img_size("3.3E").unwrap(),
            3_804_640_965_202_595_008
        );
        assert_eq!(
            parse_qemu_img_size("1.333333333333333333E").unwrap(),
            1_537_228_672_809_129_280
        );
        assert_eq!(
            parse_qemu_img_size("3.14159265358979E").unwrap(),
            3_622_009_729_038_557_696
        );
        assert_eq!(
            parse_qemu_img_size("0.123456789012345678901E").unwrap(),
            142_335_986_942_043_632
        );
        assert_eq!(parse_qemu_img_size("7.7P").unwrap(), 8_669_429_282_688_205);
        assert_eq!(parse_qemu_img_size("1.1P").unwrap(), 1_238_489_897_526_886);
        assert_eq!(parse_qemu_img_size("1.1T").unwrap(), 1_209_462_790_554);
        assert_eq!(parse_qemu_img_size("1.1G").unwrap(), 1_181_116_006);
        assert_eq!(parse_qemu_img_size("1.1M").unwrap(), 1_153_434);
        // A fraction within half a rounding step of the next whole
        // byte saturates to it rather than wrapping, at both ends of
        // the double's resolution. qemu-img says 1 EiB for both.
        assert_eq!(
            parse_qemu_img_size("0.99999999999999999999E").unwrap(),
            1 << 60
        );
        assert_eq!(
            parse_qemu_img_size("1.0000000000000000001E").unwrap(),
            1 << 60
        );
    }

    #[test]
    fn qemu_img_size_fraction_needs_a_scale() {
        // qemu refuses a fraction the suffix cannot make whole: a
        // bare number and `b`/`B` are both one byte.
        assert!(parse_qemu_img_size("1.5").is_err());
        assert!(parse_qemu_img_size("1.5b").is_err());
        assert!(parse_qemu_img_size("1.5B").is_err());
        assert!(parse_qemu_img_size(".5").is_err());
    }

    #[test]
    fn qemu_img_size_rejects_malformed_fractions() {
        // An exponent qemu's strtod would consume invalidates the
        // whole string, while a bare `E` is the EiB suffix.
        assert!(parse_qemu_img_size("1.5e3").is_err());
        assert!(parse_qemu_img_size("1.5E+1").is_err());
        assert!(parse_qemu_img_size("1e3").is_err());
        assert_eq!(
            parse_qemu_img_size("1.5E").unwrap(),
            1_729_382_256_910_270_464
        );
        assert!(parse_qemu_img_size("1..5M").is_err());
        assert!(parse_qemu_img_size("0.5.5M").is_err());
        assert!(parse_qemu_img_size(".").is_err());
        assert!(parse_qemu_img_size(".M").is_err());
        assert!(parse_qemu_img_size("M").is_err());
        // instar's parsers trim, so a trailing space is tolerated
        // where qemu-img refuses it. Pre-existing, and pinned here so
        // a later change to the grammar is a deliberate one.
        assert!(parse_qemu_img_size("1.5M ").is_ok());
        assert!(parse_qemu_img_size("1.5 M").is_err());
    }

    #[test]
    fn qemu_img_size_takes_hexadecimal() {
        // Every value here was measured against the static qemu-img
        // builds in instar-testdata, by creating a raw file of that
        // size and reading its length back.
        assert_eq!(parse_qemu_img_size("0x10").unwrap(), 16);
        assert_eq!(parse_qemu_img_size("0X10").unwrap(), 16);
        assert_eq!(parse_qemu_img_size("0x1f").unwrap(), 31);
        assert_eq!(parse_qemu_img_size("0X1F").unwrap(), 31);
        assert_eq!(parse_qemu_img_size("0x0").unwrap(), 0);
        assert_eq!(parse_memory_size("0x10").unwrap(), 16);
        // A leading `+` is consumed before the base-16 reparse, as
        // qemu's `strtoull` consumes it.
        assert_eq!(parse_qemu_img_size("+0x10").unwrap(), 16);
        // `b` and `e` are hex digits, so they are part of the number
        // rather than the byte and EiB suffixes: 0x200b is 8203 and
        // 0x1000e is 65550, on 6.0.0 through 10.2.0.
        assert_eq!(parse_qemu_img_size("0x200b").unwrap(), 8203);
        assert_eq!(parse_qemu_img_size("0x1000e").unwrap(), 65550);
        // A multiplier suffix that is not a hex digit is refused, as
        // qemu-img has refused it since 8.0.0 (through 7.2.22 it
        // warned and accepted, making `0x10g` 16 GiB).
        assert!(parse_qemu_img_size("0x200k").is_err());
        assert!(parse_qemu_img_size("0x10M").is_err());
        assert!(parse_qemu_img_size("0x10g").is_err());
        assert!(parse_qemu_img_size("0x1p").is_err());
        // A fraction after a hex number is refused on every version,
        // and so is a hex prefix with no digits behind it.
        assert!(parse_qemu_img_size("0x10.0").is_err());
        assert!(parse_qemu_img_size("0x1.8").is_err());
        assert!(parse_qemu_img_size("0x").is_err());
        assert!(parse_qemu_img_size("0xg").is_err());
        // The `0x` prefix is only skipped at the start of the number,
        // so these keep the `x` as trailing input, as qemu-img does.
        assert!(parse_qemu_img_size("00x10").is_err());
        assert!(parse_qemu_img_size("10x5").is_err());
        assert!(parse_qemu_img_size("0x10x").is_err());
        assert!(parse_qemu_img_size("0.0x10").is_err());
        // Wider than u64: a number out of range, not a syntax error.
        assert!(matches!(
            parse_qemu_size_classified("0xffffffffffffffffff"),
            Err(QemuImgSizeError::Overflow)
        ));
    }

    #[test]
    fn memory_size_takes_the_same_grammar() {
        // create, measure and the rest parse through
        // parse_memory_size, which shares the grammar.
        assert_eq!(parse_memory_size("1.5M").unwrap(), 1_572_864);
        assert_eq!(parse_memory_size("4608.5M").unwrap(), 4_832_362_496);
        assert_eq!(parse_memory_size("256M").unwrap(), 256 << 20);
        assert_eq!(parse_memory_size("1P").unwrap(), 1u64 << 50);
        assert_eq!(parse_memory_size("1024b").unwrap(), 1024);
        assert!(parse_memory_size("1.5").is_err());
    }

    #[test]
    fn qemu_img_size_rejects_empty() {
        assert!(parse_qemu_img_size("").is_err());
        assert!(parse_qemu_img_size("   ").is_err());
    }

    #[test]
    fn qemu_img_size_rejects_garbage() {
        assert!(parse_qemu_img_size("abc").is_err());
        assert!(parse_qemu_img_size("1xq").is_err());
    }

    #[test]
    fn qemu_img_size_overflow() {
        // 16 EiB * 2 overflows u64.
        assert!(parse_qemu_img_size("32E").is_err());
    }
}

#[cfg(test)]
mod size_formatter_tests {
    //! Unit tests for `format_size_human`.
    use super::*;

    #[test]
    fn snapshot_human_vm_size_spot_checks() {
        // Spot-check the qemu-compat VM_SIZE rendering for a few
        // representative values. The snapshot column had its own
        // wrapper for the zero case until `format_size_human` stopped
        // dropping the unit; both renderings are `size_to_str`, so
        // there is one function again.
        assert_eq!(format_size_human(0, true), "0 B");
        assert_eq!(format_size_human(1024, true), "1 KiB");
        assert_eq!(format_size_human(64 * 1024, true), "64 KiB");
    }

    #[test]
    fn human_sizes_render_zero_with_its_unit() {
        // qemu-img renders a zero byte count as `0 B` in every place
        // it renders a size: measured on 10.0.13 against a fully
        // sparse 1 MiB raw file, whose `disk size:` and child node's
        // `disk size:` are both `0 B`. instar printed a bare `0` for
        // both until #941, and the comparison could not see it
        // because the test oracle rewrote qemu's rendering into
        // instar's (`tests/helpers/comparators.py`).
        assert_eq!(format_size_human(0, true), "0 B");
        assert_eq!(format_size_human(0, false), "0 B");
    }
}
