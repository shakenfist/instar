//! Shared types between core and operations.
//!
//! This crate defines the ABI between the core guest and operation binaries.
//! Both the core and operations link against this crate to share type definitions.

#![no_std]

pub mod bitmap;
pub mod format_detection;
pub mod l2_staging;
#[cfg(feature = "test-support")]
pub mod test_support;
pub mod virtio;

/// Define a bump allocator backed by a fixed address in guest memory.
///
/// This macro generates a `BumpAllocator` struct and registers it as
/// `#[global_allocator]`. Used by operations that need `alloc` support
/// (e.g., for ruzstd ZSTD decoding or miniz_oxide compression).
///
/// The heap lives at a fixed address in scratch memory (not a static
/// array) to avoid .bss bloat that can overlap with the config area
/// at 0xF0000. Guest memory is zeroed on creation, so no explicit
/// initialization is needed.
///
/// The allocator never frees; callers must reset `HEAP_POS` to 0
/// between logical operations that don't need persistent heap state.
///
/// # Example
///
/// ```ignore
/// shared::bump_allocator!();
///
/// // Reset before each decompression call:
/// HEAP_POS.store(0, core::sync::atomic::Ordering::Relaxed);
/// ```
#[macro_export]
macro_rules! bump_allocator {
    () => {
        struct BumpAllocator;

        const HEAP_BASE: usize = shared::ALLOC_HEAP_BASE;
        const HEAP_SIZE: usize = shared::ALLOC_HEAP_SIZE;
        static HEAP_POS: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);

        unsafe impl core::alloc::GlobalAlloc for BumpAllocator {
            unsafe fn alloc(&self, layout: core::alloc::Layout) -> *mut u8 {
                let size = layout.size();
                let align = layout.align();

                let pos = HEAP_POS.load(core::sync::atomic::Ordering::Relaxed);
                let aligned = (pos + align - 1) & !(align - 1);
                let new_pos = aligned + size;

                if new_pos > HEAP_SIZE {
                    return core::ptr::null_mut();
                }

                HEAP_POS.store(new_pos, core::sync::atomic::Ordering::Relaxed);
                (HEAP_BASE + aligned) as *mut u8
            }

            unsafe fn dealloc(&self, _ptr: *mut u8, _layout: core::alloc::Layout) {
                // Bump allocator doesn't free individual allocations.
            }
        }

        #[global_allocator]
        static ALLOC: BumpAllocator = BumpAllocator;
    };
}

// ============================================================================
// Byte-order helpers
// ============================================================================

/// Read a big-endian u16 from a byte slice at the given offset.
#[inline]
pub fn be_u16(buf: &[u8], off: usize) -> u16 {
    u16::from_be_bytes([buf[off], buf[off + 1]])
}

/// Read a big-endian u32 from a byte slice at the given offset.
#[inline]
pub fn be_u32(buf: &[u8], off: usize) -> u32 {
    u32::from_be_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
}

/// Read a big-endian u64 from a byte slice at the given offset.
#[inline]
pub fn be_u64(buf: &[u8], off: usize) -> u64 {
    u64::from_be_bytes([
        buf[off],
        buf[off + 1],
        buf[off + 2],
        buf[off + 3],
        buf[off + 4],
        buf[off + 5],
        buf[off + 6],
        buf[off + 7],
    ])
}

/// Read a little-endian u16 from a byte slice at the given offset.
#[inline]
pub fn le_u16(buf: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([buf[off], buf[off + 1]])
}

/// Read a little-endian u32 from a byte slice at the given offset.
#[inline]
pub fn le_u32(buf: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
}

/// Read a little-endian u64 from a byte slice at the given offset.
#[inline]
pub fn le_u64(buf: &[u8], off: usize) -> u64 {
    u64::from_le_bytes([
        buf[off],
        buf[off + 1],
        buf[off + 2],
        buf[off + 3],
        buf[off + 4],
        buf[off + 5],
        buf[off + 6],
        buf[off + 7],
    ])
}

/// Write a big-endian u16 to a byte slice at the given offset.
#[inline]
pub fn write_be_u16(buf: &mut [u8], off: usize, val: u16) {
    buf[off..off + 2].copy_from_slice(&val.to_be_bytes());
}

/// Write a big-endian u32 to a byte slice at the given offset.
#[inline]
pub fn write_be_u32(buf: &mut [u8], off: usize, val: u32) {
    buf[off..off + 4].copy_from_slice(&val.to_be_bytes());
}

/// Write a big-endian u64 to a byte slice at the given offset.
#[inline]
pub fn write_be_u64(buf: &mut [u8], off: usize, val: u64) {
    buf[off..off + 8].copy_from_slice(&val.to_be_bytes());
}

/// Write a little-endian u16 to a byte slice at the given offset.
#[inline]
pub fn write_le_u16(buf: &mut [u8], off: usize, val: u16) {
    buf[off..off + 2].copy_from_slice(&val.to_le_bytes());
}

/// Write a little-endian u32 to a byte slice at the given offset.
#[inline]
pub fn write_le_u32(buf: &mut [u8], off: usize, val: u32) {
    buf[off..off + 4].copy_from_slice(&val.to_le_bytes());
}

/// Write a little-endian u64 to a byte slice at the given offset.
#[inline]
pub fn write_le_u64(buf: &mut [u8], off: usize, val: u64) {
    buf[off..off + 8].copy_from_slice(&val.to_le_bytes());
}

/// Decode UTF-16 into UTF-8, writing into a caller-supplied buffer.
///
/// `src` holds UTF-16 code units, big endian when `big_endian` is true
/// and little endian otherwise. Decoding stops at the first `0x0000`
/// code unit, which is neither written nor counted, and no byte after
/// it is examined. Returns the number of UTF-8 bytes written to `dst`.
///
/// Returns `None` — refusing rather than substituting `U+FFFD` or any
/// other replacement character — when:
///
/// * `src` has an odd length,
/// * a high surrogate (`0xD800..=0xDBFF`) is not followed by a low
///   surrogate (`0xDC00..=0xDFFF`), or a low surrogate appears where a
///   high surrogate or an ordinary code unit was expected,
/// * the UTF-8 output does not fit in `dst`.
///
/// The strictness is deliberate. The first caller is the VHD/VHDX
/// parent locator parser, and a parent locator string is a security
/// boundary: it is resolved against an allowlist and opened by the
/// host. A lossy decoder would manufacture a path that was not in the
/// image and hand the allowlist something to match on that the image
/// never contained.
pub fn utf16_to_utf8(src: &[u8], big_endian: bool, dst: &mut [u8]) -> Option<usize> {
    if !src.len().is_multiple_of(2) {
        return None;
    }

    let unit_at = |off: usize| -> u16 {
        if big_endian {
            be_u16(src, off)
        } else {
            le_u16(src, off)
        }
    };

    let mut i = 0usize;
    let mut out = 0usize;

    while i < src.len() {
        let unit = unit_at(i);
        i += 2;

        // A NUL code unit terminates the string. It is not encoded,
        // not counted, and nothing beyond it is read.
        if unit == 0 {
            break;
        }

        let scalar: u32 = match unit {
            // High surrogate: must be followed by a low surrogate.
            0xD800..=0xDBFF => {
                // `src.len()` is even and `i` is even, so `i < src.len()`
                // already means a whole code unit remains. No arithmetic on
                // the cursor, so nothing here can overflow or over-read.
                if i >= src.len() {
                    return None;
                }
                let low = unit_at(i);
                if !matches!(low, 0xDC00..=0xDFFF) {
                    return None;
                }
                i += 2;
                0x10000 + (((unit as u32 - 0xD800) << 10) | (low as u32 - 0xDC00))
            }
            // Low surrogate without a preceding high surrogate.
            0xDC00..=0xDFFF => return None,
            _ => unit as u32,
        };

        // Encode by hand rather than via char, so the no-allocation,
        // no-panic properties are visible at the point of use.
        if scalar < 0x80 {
            let end = out.checked_add(1)?;
            if end > dst.len() {
                return None;
            }
            dst[out] = scalar as u8;
            out = end;
        } else if scalar < 0x800 {
            let end = out.checked_add(2)?;
            if end > dst.len() {
                return None;
            }
            dst[out] = 0xC0 | (scalar >> 6) as u8;
            dst[out + 1] = 0x80 | (scalar & 0x3F) as u8;
            out = end;
        } else if scalar < 0x10000 {
            let end = out.checked_add(3)?;
            if end > dst.len() {
                return None;
            }
            dst[out] = 0xE0 | (scalar >> 12) as u8;
            dst[out + 1] = 0x80 | ((scalar >> 6) & 0x3F) as u8;
            dst[out + 2] = 0x80 | (scalar & 0x3F) as u8;
            out = end;
        } else {
            let end = out.checked_add(4)?;
            if end > dst.len() {
                return None;
            }
            dst[out] = 0xF0 | (scalar >> 18) as u8;
            dst[out + 1] = 0x80 | ((scalar >> 12) & 0x3F) as u8;
            dst[out + 2] = 0x80 | ((scalar >> 6) & 0x3F) as u8;
            dst[out + 3] = 0x80 | (scalar & 0x3F) as u8;
            out = end;
        }
    }

    Some(out)
}

/// Encode UTF-8 into UTF-16, writing into a caller-supplied buffer.
///
/// `src` is encoded as UTF-16 code units, big endian when `big_endian`
/// is true and little endian otherwise, written two bytes at a time to
/// `dst`. Each `char` of `src` is split into its code unit(s) with
/// [`char::encode_utf16`] and written by hand rather than through any
/// allocating path, matching this crate's `no_std` contract. Returns
/// the number of bytes written to `dst` (always even).
///
/// This is the mirror image of [`utf16_to_utf8`], with the same
/// explicit, mandatory `big_endian` flag and no default, because the
/// VHD/VHDX formats this exists for need both endiannesses at once:
/// the differencing parent's unicode name field is UTF-16 *big*
/// endian, while the `W2ru`/`W2ku` parent locator platform data is
/// UTF-16 *little* endian. A future "simplification" that dropped the
/// flag in favour of one fixed endianness would silently write a
/// parent name or locator that no Windows reader can resolve.
///
/// `src` is a `&str`, so it is already known to be valid UTF-8 by
/// construction -- there is no analogue of `utf16_to_utf8`'s malformed-
/// input refusals here. A `src` containing an embedded NUL is encoded
/// like any other character: `'\u{0}'` becomes the ordinary two-byte
/// code unit `0x0000`, not a terminator and not a reason to refuse.
/// Unlike `utf16_to_utf8`, which stops at a NUL because it is
/// unpacking a NUL-terminated field out of a fixed-size buffer, this
/// function has no such field to honour -- it encodes exactly the
/// `str` it is given, in full, and the VHD locator platform data it
/// exists to produce has no terminator at all. A caller that wants a
/// NUL to end the string early must truncate `src` itself first.
///
/// Returns `None` when `dst` cannot hold the full encoding, **having
/// first zeroed everything it had written**. That guarantee matters
/// more here than symmetry with `utf16_to_utf8` would suggest: a
/// partial encoding is a truncated path, a truncated path names a
/// different file, and for a character outside the BMP the leftover
/// can even be a lone high surrogate whose low half did not fit.
/// Keeping "nothing usable was written" true of this function rather
/// than of each caller means the next caller cannot get it wrong by
/// not reading this paragraph.
///
/// Whether the result overflows some length limit is not this
/// function's business -- that policy belongs to the caller, which
/// knows which field it is filling. VHD's parent unicode name field
/// physically holds 256 UTF-16 code units and instar's emitter caps
/// itself at 255 so a terminating NUL stays inside it; both numbers
/// are enforced by `crates/vhd`, not here.
pub fn utf8_to_utf16(src: &str, big_endian: bool, dst: &mut [u8]) -> Option<usize> {
    let mut out = 0usize;

    for ch in src.chars() {
        let mut units = [0u16; 2];
        for &unit in ch.encode_utf16(&mut units).iter() {
            let end = match out.checked_add(2) {
                Some(end) => end,
                None => return utf16_encode_refuse(dst, out),
            };
            if end > dst.len() {
                return utf16_encode_refuse(dst, out);
            }
            if big_endian {
                write_be_u16(dst, out, unit);
            } else {
                write_le_u16(dst, out, unit);
            }
            out = end;
        }
    }

    Some(out)
}

/// Zero the bytes already written, then report failure.
///
/// Split out so the refusal reads as one decision rather than as
/// bookkeeping repeated wherever the encoder can run out of room.
fn utf16_encode_refuse(dst: &mut [u8], written: usize) -> Option<usize> {
    dst[..written].fill(0);
    None
}

/// Decode a UTF-16 field with [`utf16_to_utf8`] and NUL-terminate the
/// result in place, as a caller building a fixed-size, NUL-terminated
/// C-string buffer (the shape every `send_info_result*` backing-file
/// parameter takes) needs to do after every such decode.
///
/// `dst`'s last byte is reserved for the terminator: the decode is
/// bounded to `&mut dst[..dst.len() - 1]`, so a `dst` sized for "longest
/// possible value plus one" (as every caller's buffer already is) can
/// never truncate a value that would otherwise fit.
///
/// Returns `true`, with `dst[..n]` holding the value and `dst[n] = 0`,
/// only when the decode produces at least one byte. Returns `false`,
/// leaving `dst` untouched, both when `utf16_to_utf8` refuses the input
/// outright (see its docs for why) and when it decodes to a valid but
/// empty string -- an all-zero field, for instance, which is exactly
/// what a plain (non-differencing) image's would-be parent-name field
/// looks like. Callers that must tell those two cases apart should call
/// `utf16_to_utf8` directly instead; every caller so far treats "nothing
/// to report" and "malformed" the same way, which is why this wrapper
/// collapses them.
///
/// `dst.is_empty()` also returns `false`: there is no room for even the
/// terminator.
pub fn decode_utf16_field_nul_terminated(src: &[u8], big_endian: bool, dst: &mut [u8]) -> bool {
    if dst.is_empty() {
        return false;
    }
    let bound = dst.len() - 1;
    match utf16_to_utf8(src, big_endian, &mut dst[..bound]) {
        Some(len) if len > 0 => {
            dst[len] = 0;
            true
        }
        _ => false,
    }
}

/// Copy `bytes` into `dst` and NUL-terminate the result, the byte-slice
/// counterpart to [`decode_utf16_field_nul_terminated`] for a value a
/// caller already holds as UTF-8 (a VHDX parent locator's decoded value,
/// for instance, rather than a raw UTF-16 field).
///
/// Returns `false`, leaving `dst` untouched, for an empty `bytes` (there
/// is nothing to report) or one that would not leave room for the
/// terminator (`bytes.len() >= dst.len()`).
pub fn write_nul_terminated(bytes: &[u8], dst: &mut [u8]) -> bool {
    if bytes.is_empty() || bytes.len() >= dst.len() {
        return false;
    }
    dst[..bytes.len()].copy_from_slice(bytes);
    dst[bytes.len()] = 0;
    true
}

/// Generate a sector-cached read function for a given type and endianness.
///
/// All format crates (qcow2, vmdk, vhd) need to read typed values from
/// specific byte offsets within virtio-block devices. This macro generates
/// functions that cache the most recently read sector to minimize I/O when
/// reading consecutive values from the same sector.
///
/// # Parameters
///
/// - `$name`: function name to generate (e.g., `read_u32_le_cached`)
/// - `$ty`: return type (u8, u16, u32, u64)
/// - `$endian`: `be` for big-endian or `le` for little-endian
/// - `$width`: byte width (1, 2, 4, 8)
///
/// # Example
///
/// ```ignore
/// shared::cached_read!(read_u32_le_cached, u32, le, 4);
/// shared::cached_read!(read_u64_be_cached, u64, be, 8);
/// ```
///
/// The generated function has the signature:
/// ```ignore
/// pub unsafe fn $name(
///     call_table: &shared::CallTable,
///     device_idx: u32,
///     byte_offset: u64,
///     sector_size: usize,
///     input_capacity: u64,
///     cached_sector: &mut u64,
///     cache_buf: *mut u8,
///     bytes_read: &mut u64,
/// ) -> Option<$ty>
/// ```
#[macro_export]
macro_rules! cached_read {
    ($name:ident, u8, $endian:ident, 1) => {
        /// Read a single byte from a specific byte offset within a device,
        /// using a one-sector cache to minimize I/O.
        ///
        /// # Safety
        ///
        /// `cache_buf` must point to at least `sector_size` writable bytes.
        /// `call_table` must point to a valid initialized call table.
        pub unsafe fn $name(
            call_table: &shared::CallTable,
            device_idx: u32,
            byte_offset: u64,
            sector_size: usize,
            input_capacity: u64,
            cached_sector: &mut u64,
            cache_buf: *mut u8,
            bytes_read: &mut u64,
        ) -> Option<u8> {
            let sector = byte_offset / sector_size as u64;
            let off = (byte_offset % sector_size as u64) as usize;
            if off >= sector_size {
                return None;
            }
            if sector >= input_capacity {
                return None;
            }
            if *cached_sector != sector {
                if !(call_table.read_input_sector)(device_idx, sector, cache_buf, sector_size) {
                    return None;
                }
                *bytes_read += sector_size as u64;
                *cached_sector = sector;
            }
            Some(*cache_buf.add(off))
        }
    };
    ($name:ident, $ty:ty, be, $width:expr) => {
        /// Read a big-endian value from a specific byte offset within a device,
        /// using a one-sector cache to minimize I/O.
        ///
        /// # Safety
        ///
        /// `cache_buf` must point to at least `sector_size` writable bytes.
        /// `call_table` must point to a valid initialized call table.
        pub unsafe fn $name(
            call_table: &shared::CallTable,
            device_idx: u32,
            byte_offset: u64,
            sector_size: usize,
            input_capacity: u64,
            cached_sector: &mut u64,
            cache_buf: *mut u8,
            bytes_read: &mut u64,
        ) -> Option<$ty> {
            let sector = byte_offset / sector_size as u64;
            let off = (byte_offset % sector_size as u64) as usize;
            if off + $width > sector_size {
                return None;
            }
            if sector >= input_capacity {
                return None;
            }
            if *cached_sector != sector {
                if !(call_table.read_input_sector)(device_idx, sector, cache_buf, sector_size) {
                    return None;
                }
                *bytes_read += sector_size as u64;
                *cached_sector = sector;
            }
            let p = cache_buf.add(off);
            let mut bytes = [0u8; $width];
            let mut i = 0;
            while i < $width {
                bytes[i] = *p.add(i);
                i += 1;
            }
            Some(<$ty>::from_be_bytes(bytes))
        }
    };
    ($name:ident, $ty:ty, le, $width:expr) => {
        /// Read a little-endian value from a specific byte offset within a
        /// device, using a one-sector cache to minimize I/O.
        ///
        /// # Safety
        ///
        /// `cache_buf` must point to at least `sector_size` writable bytes.
        /// `call_table` must point to a valid initialized call table.
        pub unsafe fn $name(
            call_table: &shared::CallTable,
            device_idx: u32,
            byte_offset: u64,
            sector_size: usize,
            input_capacity: u64,
            cached_sector: &mut u64,
            cache_buf: *mut u8,
            bytes_read: &mut u64,
        ) -> Option<$ty> {
            let sector = byte_offset / sector_size as u64;
            let off = (byte_offset % sector_size as u64) as usize;
            if off + $width > sector_size {
                return None;
            }
            if sector >= input_capacity {
                return None;
            }
            if *cached_sector != sector {
                if !(call_table.read_input_sector)(device_idx, sector, cache_buf, sector_size) {
                    return None;
                }
                *bytes_read += sector_size as u64;
                *cached_sector = sector;
            }
            let p = cache_buf.add(off);
            let mut bytes = [0u8; $width];
            let mut i = 0;
            while i < $width {
                bytes[i] = *p.add(i);
                i += 1;
            }
            Some(<$ty>::from_le_bytes(bytes))
        }
    };
}

/// Generate the sector-straddling read-modify-write helpers an
/// operation uses to move a byte range through the sector-granular
/// call table.
///
/// This is unsafe pointer code on the guest side of the sandbox
/// boundary, computing offsets from byte offsets an image controls, so
/// there is one copy of the arithmetic for a fix to reach.
///
/// It is a macro rather than a generic function, so each expansion is
/// the code the operation would have written by hand, nothing new
/// crosses a crate boundary to be inlined, and the guest's own
/// `#[inline(never)]` discipline is undisturbed (#375).
///
/// Four arms, named for the device and the direction. `input_*`
/// addresses an input device by index and takes `dev` as its second
/// parameter; `output_*` works on the single output device and takes
/// none. `bounce` is an expression for a scratch sector the generated
/// code may overwrite, evaluated inside the function after its
/// empty-range early return. It may use `call_table` and `dev` or be a
/// constant address, but macro hygiene hides the function's other
/// locals (`dst_ptr`, `len`, `sector_size`), so a bounce placed
/// relative to the destination must be written as an absolute address.
/// Each invocation site should say why its scratch is free there.
///
/// A failed sector access returns false at once, leaving the range
/// partly transferred: a sector-granular device offers no way to undo
/// the sectors already written.
#[macro_export]
macro_rules! sector_byte_range {
    (input_read = $name:ident, bounce = $bounce:expr $(,)?) => {
        /// Read `len` bytes at `byte_offset` from input device `dev`
        /// into `dst_ptr`, through whole-sector reads. A read that
        /// starts or ends inside a sector goes through the bounce
        /// sector.
        ///
        /// # Safety
        ///
        /// `dst_ptr` must be valid for `len` bytes and the bounce
        /// sector for `sector_size` bytes, and they must not overlap.
        /// `sector_size` must be nonzero.
        #[allow(dead_code)]
        unsafe fn $name(
            call_table: &$crate::CallTable,
            dev: u32,
            sector_size: usize,
            byte_offset: u64,
            dst_ptr: *mut u8,
            len: usize,
        ) -> bool {
            if len == 0 {
                return true;
            }
            let bounce_ptr = $bounce;
            let mut done: usize = 0;
            let mut cur = byte_offset;
            while done < len {
                let sector = cur / sector_size as u64;
                let in_off = (cur % sector_size as u64) as usize;
                let take = (sector_size - in_off).min(len - done);
                if in_off == 0 && take == sector_size {
                    if !(call_table.read_input_sector)(dev, sector, dst_ptr.add(done), sector_size)
                    {
                        return false;
                    }
                } else {
                    if !(call_table.read_input_sector)(dev, sector, bounce_ptr, sector_size) {
                        return false;
                    }
                    ::core::ptr::copy_nonoverlapping(
                        bounce_ptr.add(in_off),
                        dst_ptr.add(done),
                        take,
                    );
                }
                done += take;
                cur += take as u64;
            }
            true
        }
    };

    (input_write = $name:ident, bounce = $bounce:expr $(,)?) => {
        /// Write `bytes` at `byte_offset` to input device `dev`,
        /// through whole-sector writes. A sector the range covers only
        /// partly is read, patched in the bounce sector and written
        /// back, so the bytes outside the range keep their values.
        ///
        /// # Safety
        ///
        /// The bounce sector must be valid for `sector_size` bytes and
        /// must not overlap `bytes`. `sector_size` must be nonzero.
        #[allow(dead_code)]
        unsafe fn $name(
            call_table: &$crate::CallTable,
            dev: u32,
            sector_size: usize,
            byte_offset: u64,
            bytes: &[u8],
        ) -> bool {
            if bytes.is_empty() {
                return true;
            }
            let bounce_ptr = $bounce;
            let mut done: usize = 0;
            let mut cur = byte_offset;
            while done < bytes.len() {
                let sector = cur / sector_size as u64;
                let in_off = (cur % sector_size as u64) as usize;
                let take = (sector_size - in_off).min(bytes.len() - done);
                if in_off == 0 && take == sector_size {
                    let src = bytes.as_ptr().add(done);
                    if !(call_table.write_input_sector)(dev, sector, src, sector_size) {
                        return false;
                    }
                } else {
                    if !(call_table.read_input_sector)(dev, sector, bounce_ptr, sector_size) {
                        return false;
                    }
                    ::core::ptr::copy_nonoverlapping(
                        bytes.as_ptr().add(done),
                        bounce_ptr.add(in_off),
                        take,
                    );
                    if !(call_table.write_input_sector)(dev, sector, bounce_ptr, sector_size) {
                        return false;
                    }
                }
                done += take;
                cur += take as u64;
            }
            true
        }
    };

    (output_read = $name:ident, bounce = $bounce:expr $(,)?) => {
        /// Read `len` bytes at `byte_offset` from the output device
        /// into `dst_ptr`, through whole-sector reads.
        ///
        /// # Safety
        ///
        /// As the `input_read` arm's: `dst_ptr` must be valid for `len`
        /// bytes and the bounce sector for `sector_size` bytes, and they
        /// must not overlap. `sector_size` must be nonzero.
        #[allow(dead_code)]
        unsafe fn $name(
            call_table: &$crate::CallTable,
            sector_size: usize,
            byte_offset: u64,
            dst_ptr: *mut u8,
            len: usize,
        ) -> bool {
            if len == 0 {
                return true;
            }
            let bounce_ptr = $bounce;
            let mut done: usize = 0;
            let mut cur = byte_offset;
            while done < len {
                let sector = cur / sector_size as u64;
                let in_off = (cur % sector_size as u64) as usize;
                let take = (sector_size - in_off).min(len - done);
                if in_off == 0 && take == sector_size {
                    if !(call_table.read_output_sector)(sector, dst_ptr.add(done), sector_size) {
                        return false;
                    }
                } else {
                    if !(call_table.read_output_sector)(sector, bounce_ptr, sector_size) {
                        return false;
                    }
                    ::core::ptr::copy_nonoverlapping(
                        bounce_ptr.add(in_off),
                        dst_ptr.add(done),
                        take,
                    );
                }
                done += take;
                cur += take as u64;
            }
            true
        }
    };

    (output_write = $name:ident, bounce = $bounce:expr $(,)?) => {
        /// Write `bytes` at `byte_offset` to the output device,
        /// through whole-sector writes.
        ///
        /// # Safety
        ///
        /// As the `input_write` arm's: the bounce sector must be valid
        /// for `sector_size` bytes and must not overlap `bytes`.
        /// `sector_size` must be nonzero.
        #[allow(dead_code)]
        unsafe fn $name(
            call_table: &$crate::CallTable,
            sector_size: usize,
            byte_offset: u64,
            bytes: &[u8],
        ) -> bool {
            if bytes.is_empty() {
                return true;
            }
            let bounce_ptr = $bounce;
            let mut done: usize = 0;
            let mut cur = byte_offset;
            while done < bytes.len() {
                let sector = cur / sector_size as u64;
                let in_off = (cur % sector_size as u64) as usize;
                let take = (sector_size - in_off).min(bytes.len() - done);
                if in_off == 0 && take == sector_size {
                    let src = bytes.as_ptr().add(done);
                    if !(call_table.write_output_sector)(sector, src, sector_size) {
                        return false;
                    }
                } else {
                    if !(call_table.read_output_sector)(sector, bounce_ptr, sector_size) {
                        return false;
                    }
                    ::core::ptr::copy_nonoverlapping(
                        bytes.as_ptr().add(done),
                        bounce_ptr.add(in_off),
                        take,
                    );
                    if !(call_table.write_output_sector)(sector, bounce_ptr, sector_size) {
                        return false;
                    }
                }
                done += take;
                cur += take as u64;
            }
            true
        }
    };
}

/// Address where the call table is located (set by core)
/// Placed just below the virtqueue region (VQ_BASE_START = 0x100000) so the
/// guest data pages sit above the operation region without touching it.
/// The core binary is loaded at 0x10000 and may extend to OPERATION_LOAD_ADDR
/// (0x30000, 128 KiB max). The operation binary is loaded at 0x30000 and may
/// extend to 0xF0000 (768 KiB max), so we place the data pages at 0xF0000:
/// call table (0xF0000), operation config (0xF1000), chain config (0xF2000),
/// VMM params (0xF3000), output config (0xF4000). [0xF5000, 0x100000) is a
/// 44 KiB guard gap below the virtqueue region.
pub const CALL_TABLE_ADDR: usize = 0x000F0000;

/// Address where operation config is stored (set by VMM/core)
pub const OPERATION_CONFIG_ADDR: usize = 0x000F1000;

/// Maximum size of operation config in bytes
pub const OPERATION_CONFIG_MAX_SIZE: usize = 4096;

/// Address where chain config is stored (set by VMM)
/// This contains metadata about the backing chain for operations that need it.
pub const CHAIN_CONFIG_ADDR: usize = 0x000F2000;

/// Address where LUKS encrypt random data is stored (set by VMM).
/// Layout: master_key (64B) + mk_digest_salt (32B) + slot_salt (32B)
/// + uuid (36B) + AF random stripes (key_bytes * (stripes-1)).
///   Maximum size: 64 + 32 + 32 + 36 + 64*3999 = 256,100 bytes.
pub const LUKS_ENCRYPT_DATA_ADDR: usize = 0x01800000;

/// Address where the guest builds the LUKS v1 header output.
/// Placed at 24.25MB in guest address space, after the stack
/// (STACK_BASE = 0x01000000). The built header (592B header +
/// key material, ~260KB for AES-256-XTS) is written here, then
/// copied cluster-by-cluster to the output. Ends at ~0x01880000,
/// safely below guest memory end (GUEST_MEM_SIZE = 0x02000000).
pub const LUKS_HEADER_BUILD_ADDR: usize = 0x01840000;

/// Maximum size of chain config in bytes: the whole page reserved for
/// it, from [`CHAIN_CONFIG_ADDR`] up to the VMM parameter page above.
///
/// It was 1024 while the config held a header, a device array and a
/// segment array. A VMDK descriptor's extents are located through a
/// table in the same structure, which needs more than the slack that
/// left, so the bound became the page it sits in: a byte past this is
/// the region at [`VMM_PARAMS_ADDR`]. The compile-time assert beside
/// [`ChainConfig`] is what holds the structure to it.
pub const CHAIN_CONFIG_MAX_SIZE: usize = VMM_PARAMS_ADDR - CHAIN_CONFIG_ADDR;

/// Address where VMM parameters are stored (set by VMM before guest starts).
/// Layout: mmio_base (u64 at offset 0).
/// If mmio_base is 0, the guest uses the default (0x10000000).
pub const VMM_PARAMS_ADDR: usize = 0x000F3000;

/// Address where the output extent table is stored (set by VMM).
/// This describes an output made of several extent files behind one
/// device, for the operations that write one.
pub const OUTPUT_CONFIG_ADDR: usize = 0x000F4000;

/// Maximum size of output config in bytes.
///
/// A literal page rather than the distance to the region above, as
/// [`CHAIN_CONFIG_MAX_SIZE`] is: nothing but guard gap follows this
/// page, so the page size is the bound. The compile-time assert beside
/// [`OutputConfig`] is what holds the structure to it.
pub const OUTPUT_CONFIG_MAX_SIZE: usize = 4096;

/// Address where operation binaries are loaded.
///
/// This sits above core's region [GUEST_CODE_BASE, OPERATION_LOAD_ADDR).
/// It was raised from 0x20000 to 0x22000 because core's runtime memory
/// footprint (notably its `.bss`, which holds the `INPUT_DEVICES` /
/// `OUTPUT_DEVICE` virtio statics) overflowed the old 64 KiB core budget:
/// `OUTPUT_DEVICE` landed at 0x20380 and core's device init wrote the
/// VirtioBlock struct there, clobbering the loaded op's code at
/// 0x20380-0x203c7. The flat-binary size check missed it because the
/// flat image excludes `.bss`. Giving core 72 KiB keeps its `.bss` clear
/// of the op region; `scripts/check-binary-sizes.sh` now also validates
/// the `.bss`-inclusive ELF extent.
///
/// It was raised again from 0x22000 to 0x30000 (core budget 72 -> 128 KiB)
/// on 2026-07-06: after the bench ABI change core sat at 94% of its 72 KiB
/// budget, uncomfortably close to the op region. Rather than wait for the
/// next overflow, the core budget was lifted pre-emptively together with the
/// op region (CALL_TABLE_ADDR 0x80000 -> 0xF0000, op budget 376 -> 768 KiB).
/// Keep this in sync with the per-op `src/operations/*/linker.ld`
/// `OPERATION_BASE`.
pub const OPERATION_LOAD_ADDR: usize = 0x00030000;

/// Base address of the virtqueue memory region (consumed by vmm/main.rs and
/// core/main.rs, which previously duplicated this constant). Virtqueue memory
/// for up to [`MAX_CHAIN_DEVICES`] devices at 64 KiB each occupies
/// [VQ_BASE_START, DMA_POOL_BASE).
pub const VQ_BASE_START: usize = 0x00100000;

/// DMA pool base address (must match core/virtio.rs and vmm/main.rs).
/// Used for virtio request headers, data buffers, and status bytes.
pub const DMA_POOL_BASE: usize = 0x00200000;

// Compile-time check: operation load address must sit above core's load base.
const _: () = assert!(
    OPERATION_LOAD_ADDR > 0x10000,
    "OPERATION_LOAD_ADDR must be above the core load base (0x10000)"
);

// Compile-time check: the data pages must sit above the operation region.
const _: () = assert!(
    CALL_TABLE_ADDR > OPERATION_LOAD_ADDR,
    "CALL_TABLE_ADDR must be above OPERATION_LOAD_ADDR"
);

// Compile-time check: the data pages must end below the virtqueue region.
// The highest of them is the output config page, and what is left between
// its end and VQ_BASE_START is a 44 KiB guard gap, which exists so that an
// overrun of the data pages cannot reach the virtqueues.
//
// Note what this does and does not hold. It proves that the highest page
// named here clears the region, so moving that page up fails the build; it
// does not reserve the gap, and 0xFF000 would still satisfy it with no gap
// left at all. A new page carved out of the gap is covered only once it is
// named here, which is a convention rather than something the compiler can
// enforce on its own.
const _: () = assert!(
    OUTPUT_CONFIG_ADDR + OUTPUT_CONFIG_MAX_SIZE <= VQ_BASE_START,
    "guest data pages overlap the virtqueue region (VQ_BASE_START)"
);

// Compile-time check: virtqueue memory -- 64 KiB for each of the
// MAX_CHAIN_DEVICES devices the guest can be handed -- must fit below the
// DMA pool. The count comes from that constant rather than from a literal
// of its own, so raising the device budget without moving the pool fails
// the build instead of silently overlapping it.
const _: () = assert!(
    VQ_BASE_START + MAX_CHAIN_DEVICES * 0x10000 <= DMA_POOL_BASE,
    "virtqueue region overlaps the DMA pool"
);

/// DMA pool upper bound: header (16) + max sector (65536) + status (1), rounded up to 64KB.
pub const DMA_POOL_END: usize = DMA_POOL_BASE + 0x10000;

/// Stack base address (must match STACK_BASE in vmm/src/main.rs).
/// Duplicated here so compile-time asserts can validate the memory map.
pub const STACK_BASE: usize = 0x01000000; // 16 MiB

/// Scratch memory base address for operation use (after DMA pool).
/// Operations can use this region for temporary bitmaps and buffers.
pub const SCRATCH_MEM_BASE: usize = 0x00300000;

// Compile-time check: scratch memory must not overlap with the DMA pool.
const _: () = assert!(
    SCRATCH_MEM_BASE >= DMA_POOL_END,
    "SCRATCH_MEM_BASE overlaps with DMA pool"
);

/// Scratch memory end address.
/// Must stay below STACK_BASE with a guard gap so that an off-by-one or
/// small overrun cannot corrupt active stack frames.
pub const SCRATCH_MEM_END: usize = 0x00FF0000;

// Compile-time check: scratch region must end at least 64 KiB below the stack.
const _: () = assert!(
    SCRATCH_MEM_END + 0x10000 <= STACK_BASE,
    "SCRATCH_MEM_END is too close to STACK_BASE (need >= 64 KiB guard gap)"
);

/// Scratch memory size in bytes (~12.9 MiB)
pub const SCRATCH_MEM_SIZE: usize = SCRATCH_MEM_END - SCRATCH_MEM_BASE;

/// Size of the bump allocator heap (512 KiB).
/// Must be large enough for miniz_oxide CompressorOxide Box allocations
/// (~253 KiB) plus ruzstd ZSTD decoder allocations.
pub const ALLOC_HEAP_SIZE: usize = 512 * 1024;

/// Base address for the bump allocator heap in scratch memory.
/// Placed at the end of scratch memory to avoid conflicts with
/// operation-specific buffers that grow forward from SCRATCH_MEM_BASE.
pub const ALLOC_HEAP_BASE: usize = SCRATCH_MEM_END - ALLOC_HEAP_SIZE;

// Compile-time check: allocator heap must be within scratch memory.
const _: () = assert!(
    ALLOC_HEAP_BASE >= SCRATCH_MEM_BASE,
    "ALLOC_HEAP_BASE is below SCRATCH_MEM_BASE"
);

/// Base address for Argon2 working memory (above the standard 32MB layout).
/// When --max-guest-memory allocates more than 32MB, the extra memory
/// starting at this address is available for Argon2id key derivation.
pub const ARGON2_MEM_BASE: usize = 0x02000000; // 32 MiB

/// Maximum sector size supported
pub const MAX_SECTOR_SIZE: usize = 65536;

/// Guest-side scratch limit for the create operation.
///
/// The create guest binary statically reserves this many bytes inside
/// the guest scratch region for the [`MetadataPlan`] returned by
/// [`crates/create`]'s `plan_*` functions. Most option combinations
/// fit comfortably; combinations that need more (notably qcow2 at
/// `cluster_size=512` with very large virtual sizes) are rejected
/// by the guest with `CreateResult::ERROR_SCRATCH_TOO_SMALL`.
///
/// Smaller than `crates/create::QCOW2_MAX_METADATA_SCRATCH` because
/// the guest cannot afford the theoretical worst case inside its
/// ~12 MiB scratch budget — `crates/create`'s const is the library's
/// upper bound for host-side allocations and tests, not the
/// constraint the guest enforces at runtime.
pub const GUEST_CREATE_SCRATCH_LIMIT: usize = 8 * 1024 * 1024;

/// Maximum QCOW2 cluster size supported.
/// QCOW2 allows cluster_bits 9-21 (512B to 2MB). Large clusters
/// are processed in MAX_SECTOR_SIZE-sized chunks rather than
/// buffered fully.
pub const MAX_CLUSTER_SIZE: usize = 2 * 1024 * 1024;

/// Compressed cluster read buffer size. Must hold the worst-case sector
/// reads for a compressed cluster: up to MAX_CLUSTER_SIZE of compressed
/// data, plus one extra sector because compressed data can straddle a
/// sector boundary.
pub const COMPRESSED_BUF_SIZE: usize = MAX_CLUSTER_SIZE + MAX_SECTOR_SIZE;

/// Summary of source-side allocation as seen by a parser.
///
/// Each parser's `scan_allocation` produces this from a parsed source
/// image; the `measure` crate consumes it as input to the per-format
/// size calculators.
///
/// # Invariants
///
/// * `allocated_bytes <= virtual_size`. Callers that compute
///   `allocated_bytes` as `count * block_size` (or similar) must
///   cap the product — otherwise the per-format calculators
///   surface `MeasureError::InvalidSize` and the user sees
///   "measure: source image is unsupported format". Fuzzing found
///   exactly this overshoot in the qcow2, vhd, vhdx and vmdk scanners
///   (malformed metadata whose cluster or block counts run past the
///   virtual size).
/// * `target_units_with_data <=
///   virtual_size.div_ceil(target_unit_size)` when
///   `target_unit_size != 0`. The scanner is responsible for
///   honouring this bound; the struct does not know the target
///   unit size at construction time.
///
/// Prefer [`AllocationSummary::clamp`] over the struct literal
/// when computing from a count × size product; it enforces the
/// first invariant for you.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AllocationSummary {
    /// Total addressable size of the source image in bytes.
    pub virtual_size: u64,
    /// Bytes that the source has marked as allocated (whether or not they
    /// contain non-zero data). For raw input this equals `virtual_size`.
    /// For sparse inputs it may be less. Must not exceed `virtual_size`
    /// — use [`AllocationSummary::clamp`] when computing from a count ×
    /// block-size product to enforce that invariant.
    pub allocated_bytes: u64,
    /// Count of target-aligned regions that contain at least one byte of
    /// allocated source data, computed against a `target_unit_size`
    /// supplied at scan time.
    ///
    /// Required to correctly size the data area of formats whose target
    /// unit (qcow2 cluster, vhd/vhdx block, vmdk grain) is larger than
    /// the source unit: a fragmented source with N allocated source
    /// clusters spread across the address space needs the count of
    /// *target* units that touch those clusters, not
    /// `ceil(allocated_bytes / target_unit_size)`. See bug #286.
    ///
    /// `0` is a sentinel meaning "scanner did not compute this"; the
    /// measure calculators fall back to `ceil(allocated_bytes /
    /// target_unit)`. New scanners should always populate it.
    pub target_units_with_data: u64,
}

impl AllocationSummary {
    /// Build an `AllocationSummary` whose `allocated_bytes` is
    /// clamped to `virtual_size`.
    ///
    /// Scanners that compute `allocated_bytes` as `count *
    /// block_size` (or similar) routinely overshoot `virtual_size`
    /// when the block/grain size exceeds the image's virtual size —
    /// a single allocated 2 MiB VHD block in a 1 MiB image already
    /// blows the invariant. Use this constructor at the scanner's
    /// return site so the invariant is enforced once, rather than
    /// relying on each call site to remember `.min(virtual_size)`.
    ///
    /// `target_units_with_data` is not clamped here: the struct
    /// cannot know the relevant `target_unit_size`. Scanners that
    /// populate it must respect the second invariant themselves
    /// (see the struct-level docs).
    pub fn clamp(virtual_size: u64, allocated_bytes: u64, target_units_with_data: u64) -> Self {
        Self {
            virtual_size,
            allocated_bytes: allocated_bytes.min(virtual_size),
            target_units_with_data,
        }
    }
}

/// Allocation state of a virtual-address range in a source image,
/// emitted by the per-format `map_extents` walkers.
///
/// Mirrors the qemu-img map output classification minus the
/// backing-chain `depth` / `filename` fields, which the host
/// emits and the parser does not know. Single-image v1 only;
/// chain composition is deferred (see docs/map.md).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MapExtentState {
    /// Region holds data and is backed by the source file at
    /// `file_offset`. Compressed qcow2 clusters count as Data;
    /// `file_offset` is the start of the (possibly compressed)
    /// on-disk bytes.
    Data { file_offset: u64 },
    /// Region reads as zero and is explicitly recorded as zero
    /// in the metadata (qcow2 ZERO_PLAIN, vmdk grain marker
    /// `0xFFFFFFFE`, vhdx PAYLOAD_BLOCK_ZERO).
    ZeroAllocated,
    /// Region is unallocated — reads as zero but is not present
    /// in the source file (the qemu-img `present=false` case).
    Hole,
    /// As `ZeroAllocated`, but the metadata also names a host
    /// cluster at `file_offset`, which qemu-img map reports as the
    /// extent's `offset` (qcow2 ZERO_ALLOC).
    ZeroAllocatedAt { file_offset: u64 },
    /// As `Hole`, but the metadata names a host cluster at
    /// `file_offset` that this region does not use, which qemu-img
    /// map still reports as the extent's `offset` (qcow2
    /// UNALLOCATED_ALLOC: a subcluster with neither bitmap bit set
    /// in a cluster that has a host offset).
    HoleAt { file_offset: u64 },
}

impl MapExtentState {
    /// The host file offset this state reports, if it has one.
    pub fn file_offset(&self) -> Option<u64> {
        match *self {
            MapExtentState::Data { file_offset }
            | MapExtentState::ZeroAllocatedAt { file_offset }
            | MapExtentState::HoleAt { file_offset } => Some(file_offset),
            MapExtentState::ZeroAllocated | MapExtentState::Hole => None,
        }
    }

    /// This state with its host file offset, if it has one (see
    /// [`Self::file_offset`]), moved on by `delta` bytes, as when the
    /// front of an extent is trimmed off. The states without one are
    /// returned unchanged.
    ///
    /// Kept beside `file_offset` and naming every state, so that a new
    /// offset-bearing state is a compile error here rather than an
    /// extent whose offset a caller forgets to move.
    pub fn advanced_by(self, delta: u64) -> Self {
        match self {
            MapExtentState::Data { file_offset } => MapExtentState::Data {
                file_offset: file_offset.saturating_add(delta),
            },
            MapExtentState::ZeroAllocatedAt { file_offset } => MapExtentState::ZeroAllocatedAt {
                file_offset: file_offset.saturating_add(delta),
            },
            MapExtentState::HoleAt { file_offset } => MapExtentState::HoleAt {
                file_offset: file_offset.saturating_add(delta),
            },
            MapExtentState::ZeroAllocated | MapExtentState::Hole => self,
        }
    }
}

/// One contiguous extent of the source's virtual address space
/// with a single allocation state.
///
/// `length` is never zero — zero-length extents are dropped at
/// the coalescer. `start + length` must not overflow.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MapExtent {
    /// Virtual offset of the extent's first byte, in bytes from
    /// the start of the source image.
    pub start: u64,
    /// Extent length in bytes.
    pub length: u64,
    /// Allocation state.
    pub state: MapExtentState,
}

/// Sink that swallows per-cluster `MapExtent`s and forwards
/// coalesced runs to an underlying emitter.
///
/// Usage: parser builds one wrapping the user's
/// `&mut FnMut(MapExtent) -> bool`, calls `push(extent)` for
/// each cluster/grain/block, and calls `finish()` at the end
/// to flush any trailing pending extent.
///
/// Both `push` and `finish` return `false` if the underlying
/// emitter returned `false` — the caller must stop walking
/// when it sees that.
///
/// Two adjacent extents merge when:
/// - Their virtual ranges are contiguous (`a.start + a.length
///   == b.start`).
/// - Their states match. For the states that carry a file offset
///   (`Data`, `ZeroAllocatedAt`, `HoleAt`) that requires the file
///   offsets to be contiguous too:
///   `a.state.file_offset + a.length == b.state.file_offset`.
///   For `ZeroAllocated` and `Hole`, state equality is enough.
///
/// Zero-length pushes are silently dropped (no merge, no
/// emit). Pushes whose virtual range would overflow are
/// silently dropped — the walker is responsible for clamping
/// inputs to valid ranges.
pub struct MapExtentCoalescer<'a, F: FnMut(MapExtent) -> bool> {
    pending: Option<MapExtent>,
    emit: &'a mut F,
    aborted: bool,
}

impl<'a, F: FnMut(MapExtent) -> bool> MapExtentCoalescer<'a, F> {
    pub fn new(emit: &'a mut F) -> Self {
        Self {
            pending: None,
            emit,
            aborted: false,
        }
    }

    /// Push one extent. Returns `false` if the underlying
    /// emitter has signalled abort (either on this push or any
    /// previous push). The caller must stop walking.
    pub fn push(&mut self, ext: MapExtent) -> bool {
        if self.aborted {
            return false;
        }
        if ext.length == 0 {
            return true;
        }
        if ext.start.checked_add(ext.length).is_none() {
            return true;
        }

        match self.pending {
            None => {
                self.pending = Some(ext);
                true
            }
            Some(prev) => {
                if extents_mergeable(&prev, &ext) {
                    self.pending = Some(MapExtent {
                        start: prev.start,
                        length: prev.length + ext.length,
                        state: prev.state,
                    });
                    true
                } else {
                    let cont = (self.emit)(prev);
                    if !cont {
                        self.aborted = true;
                        self.pending = None;
                        return false;
                    }
                    self.pending = Some(ext);
                    true
                }
            }
        }
    }

    /// Flush any pending extent. Returns `false` if the
    /// emitter signalled abort during the flush (or earlier).
    pub fn finish(self) -> bool {
        if self.aborted {
            return false;
        }
        if let Some(prev) = self.pending {
            return (self.emit)(prev);
        }
        true
    }
}

fn extents_mergeable(a: &MapExtent, b: &MapExtent) -> bool {
    let Some(a_end) = a.start.checked_add(a.length) else {
        return false;
    };
    if a_end != b.start {
        return false;
    }
    match (a.state, b.state) {
        (MapExtentState::Hole, MapExtentState::Hole) => true,
        (MapExtentState::ZeroAllocated, MapExtentState::ZeroAllocated) => true,
        (
            MapExtentState::Data { file_offset: a_off },
            MapExtentState::Data { file_offset: b_off },
        )
        | (
            MapExtentState::ZeroAllocatedAt { file_offset: a_off },
            MapExtentState::ZeroAllocatedAt { file_offset: b_off },
        )
        | (
            MapExtentState::HoleAt { file_offset: a_off },
            MapExtentState::HoleAt { file_offset: b_off },
        ) => a_off.checked_add(a.length) == Some(b_off),
        _ => false,
    }
}

/// Result from get_operation_config (FFI-safe alternative to tuple)
#[repr(C)]
#[derive(Clone, Copy)]
pub struct ConfigResult {
    /// Pointer to the configuration data
    pub ptr: *const u8,
    /// Length of the configuration data in bytes
    pub len: usize,
}

/// Call table provided by core for operations to use.
///
/// The core writes this structure to CALL_TABLE_ADDR before jumping
/// to the operation. Operations read function pointers from here
/// to call back into the core for I/O and messaging.
#[repr(C)]
pub struct CallTable {
    /// Magic number to verify call table is initialized (0x494D4147 = "IMAG")
    pub magic: u32,

    /// Version of the call table ABI
    pub version: u32,

    // =========================================================================
    // Input device functions (device-indexed for backing chain support)
    // Device 0 is always the primary/top image.
    // For chain operations, devices 1..N-1 are backing files in order.
    // =========================================================================
    /// Get the number of input devices available.
    /// For single-image operations this returns 1.
    /// For chain operations this returns the number of images in the chain.
    pub get_input_device_count: unsafe extern "C" fn() -> u32,

    /// Read a sector from a specific input device.
    /// Args: device index (0 = top/primary), sector number, buffer pointer, buffer length
    /// Returns: true on success, false if device index invalid or I/O error
    pub read_input_sector: unsafe extern "C" fn(u32, u64, *mut u8, usize) -> bool,

    /// Get capacity in sectors for a specific input device.
    /// Args: device index (0 = top/primary)
    /// Returns: capacity in sectors, or 0 if device index invalid
    pub get_input_capacity: unsafe extern "C" fn(u32) -> u64,

    /// Get sector size in bytes for a specific input device.
    /// Args: device index (0 = top/primary)
    /// Returns: sector size in bytes, or 0 if device index invalid
    pub get_input_sector_size: unsafe extern "C" fn(u32) -> usize,

    // =========================================================================
    // Output device functions (single device)
    // =========================================================================
    /// Write a sector to the output device.
    /// Args: sector number, buffer pointer, buffer length
    /// Returns: true on success
    pub write_output_sector: unsafe extern "C" fn(u64, *const u8, usize) -> bool,

    /// Get output device capacity in sectors.
    pub get_output_capacity: unsafe extern "C" fn() -> u64,

    /// Get output sector size in bytes.
    pub get_output_sector_size: unsafe extern "C" fn() -> usize,

    /// Get progress reporting interval (0=every 10, 1-99=percent, 100=none).
    pub get_progress_interval: unsafe extern "C" fn() -> u32,

    /// Send progress update.
    /// Args: operation name (null-terminated), current, total, percent
    pub send_progress: unsafe extern "C" fn(*const u8, u64, u64, u32),

    /// Send error message.
    /// Args: operation (null-terminated), device (null-terminated), sector, status
    pub send_error: unsafe extern "C" fn(*const u8, *const u8, u64, u32),

    /// Send completion message.
    /// Args: operation name (null-terminated), bytes processed, success
    pub send_complete: unsafe extern "C" fn(*const u8, u64, bool),

    /// Debug print (null-terminated string). Always prints.
    pub debug_print: unsafe extern "C" fn(*const u8),

    /// Verbose print (null-terminated string). Only prints if verbose mode is enabled.
    /// Use this for diagnostic messages that should only appear with --verbose.
    pub verbose_print: unsafe extern "C" fn(*const u8),

    /// Get operation-specific configuration.
    /// Returns: ConfigResult with pointer and length.
    /// The config format is operation-specific.
    pub get_operation_config: unsafe extern "C" fn() -> ConfigResult,

    /// Get chain configuration (metadata about backing chain devices).
    /// Returns: ConfigResult with pointer and length.
    /// The config is a ChainConfig structure at CHAIN_CONFIG_ADDR.
    /// Returns len=0 if no chain config is available.
    pub get_chain_config: unsafe extern "C" fn() -> ConfigResult,

    /// Send info result message.
    /// Args: format (null-terminated), version, virtual_size, actual_size,
    ///       cluster_size, flags, backing_file (null-terminated),
    ///       external_data_file (null-terminated)
    pub send_info_result: unsafe extern "C" fn(
        *const u8, // format
        u32,       // version
        u64,       // virtual_size
        u64,       // actual_size
        u32,       // cluster_size
        u32,       // flags
        *const u8, // backing_file
        *const u8, // external_data_file
    ),

    /// Send info result message with QCOW2-specific information.
    /// Args: format (null-terminated), version, virtual_size, actual_size,
    ///       cluster_size, flags, backing_file (null-terminated),
    ///       external_data_file (null-terminated), qcow2_info pointer
    pub send_info_result_qcow2: unsafe extern "C" fn(
        *const u8,        // format
        u32,              // version
        u64,              // virtual_size
        u64,              // actual_size
        u32,              // cluster_size
        u32,              // flags
        *const u8,        // backing_file
        *const u8,        // external_data_file
        *const Qcow2Info, // qcow2_info
    ),

    /// Send info result message with VMDK-specific information.
    /// Args: format (null-terminated), version, virtual_size, actual_size,
    ///       cluster_size, flags, backing_file (null-terminated),
    ///       external_data_file (null-terminated), vmdk_info pointer
    pub send_info_result_vmdk: unsafe extern "C" fn(
        *const u8,       // format
        u32,             // version
        u64,             // virtual_size
        u64,             // actual_size
        u32,             // cluster_size
        u32,             // flags
        *const u8,       // backing_file
        *const u8,       // external_data_file
        *const VmdkInfo, // vmdk_info
    ),

    /// Send info result message with VDI-specific information.
    /// Args: format (null-terminated), version, virtual_size, actual_size,
    ///       cluster_size, flags, backing_file (null-terminated),
    ///       external_data_file (null-terminated), vdi_info pointer
    pub send_info_result_vdi: unsafe extern "C" fn(
        *const u8,      // format
        u32,            // version
        u64,            // virtual_size
        u64,            // actual_size
        u32,            // cluster_size
        u32,            // flags
        *const u8,      // backing_file
        *const u8,      // external_data_file
        *const VdiInfo, // vdi_info
    ),

    /// Send info result message with LUKS-specific information.
    /// Args: format (null-terminated), version, virtual_size, actual_size,
    ///       cluster_size, flags, backing_file (null-terminated),
    ///       external_data_file (null-terminated), luks_info pointer
    pub send_info_result_luks: unsafe extern "C" fn(
        *const u8,       // format
        u32,             // version
        u64,             // virtual_size
        u64,             // actual_size
        u32,             // cluster_size
        u32,             // flags
        *const u8,       // backing_file
        *const u8,       // external_data_file
        *const LuksInfo, // luks_info
    ),

    /// Send check result message.
    /// Args: check_result pointer containing all check results
    pub send_check_result: unsafe extern "C" fn(*const CheckResult),

    /// Send compare result message.
    /// Args: compare_result pointer containing comparison results
    pub send_compare_result: unsafe extern "C" fn(*const CompareResult),

    /// Send measure result message.
    /// Args: measure_result pointer containing required +
    /// fully_allocated bytes for the target format.
    pub send_measure_result: unsafe extern "C" fn(*const MeasureResult),

    /// Send create result message.
    /// Args: create_result pointer containing the resolved virtual
    /// size, bytes written, file size after, and resolved unit size
    /// for the target format. Appended at the end of CallTable so
    /// existing operation binaries do not need to recompile against
    /// shifted offsets to keep working.
    pub send_create_result: unsafe extern "C" fn(*const CreateResult),

    /// Read a sector from the *output* device. Resize is the
    /// first operation that reads from the file it writes to;
    /// rebase and commit will reuse this. Args:
    /// `(sector_number, buf_ptr, buf_len)`; returns `true` on
    /// success. Appended at the end of `CallTable` so existing
    /// operation binaries do not need to recompile against
    /// shifted offsets to keep working.
    pub read_output_sector: unsafe extern "C" fn(u64, *mut u8, usize) -> bool,

    /// Send the resize result message. Args: `resize_result`
    /// pointer containing the resolved new virtual size, the
    /// pre/post file sizes, the action (noop/grow/shrink), and
    /// the error code. Appended at the end of `CallTable` for
    /// the same back-compat reason as `send_create_result`.
    pub send_resize_result: unsafe extern "C" fn(*const ResizeResult),

    /// Send the rebase result message. Args: `rebase_result`
    /// pointer containing the mode (safe/unsafe), bytes/clusters
    /// copied (safe mode only), and the error code. Appended at
    /// the end of `CallTable` for the same back-compat reason as
    /// `send_resize_result`.
    pub send_rebase_result: unsafe extern "C" fn(*const RebaseResult),

    /// Send the commit result message. Args: `commit_result`
    /// pointer containing the clusters/bytes committed into the
    /// backing, the number of overlay L2 entries cleared, and
    /// the error code. Appended at the end of `CallTable` for
    /// the same back-compat reason as `send_rebase_result`.
    pub send_commit_result: unsafe extern "C" fn(*const CommitResult),

    /// Write a sector to an *input* device. Commit is the first
    /// operation to need writes against a device it also reads
    /// as an input: the overlay being committed is attached as
    /// input slot 0 (opened RW host-side) and the guest uses
    /// this primitive to clear the overlay's L2 / refcount
    /// tables after merging cluster data into the backing.
    /// Args: `(device_index, sector_number, buf_ptr, buf_len)`;
    /// returns `true` on success. The host-side stub returns
    /// `false` if `device_index` was not opened RW (see
    /// `open_chain_devices_rw` in the VMM). Appended at the end
    /// of `CallTable` for the same back-compat reason as
    /// `read_output_sector`.
    pub write_input_sector: unsafe extern "C" fn(u32, u64, *const u8, usize) -> bool,

    /// Send one coalesced map extent. Called once per extent
    /// emitted by the guest's per-format `map_extents` walker
    /// during the map operation. Args: `*const MapExtentRecord`
    /// carrying the extent's virtual start, length, state code,
    /// and (for `STATE_DATA` extents) the source file offset.
    /// Appended at the end of `CallTable` for the same
    /// back-compat reason as `write_input_sector`.
    pub send_map_extent: unsafe extern "C" fn(*const MapExtentRecord),

    /// Send the map operation's terminator summary. Called once
    /// per invocation, after the last `send_map_extent`. Args:
    /// `*const MapResult` carrying the extent count, virtual
    /// size, source format echo, and error code. Appended at the
    /// end of `CallTable` for the same back-compat reason as
    /// `send_map_extent`.
    pub send_map_result: unsafe extern "C" fn(*const MapResult),

    /// Send one snapshot record during `MODE_LIST`. Called once
    /// per snapshot, before the terminating
    /// `send_snapshot_result`. Args: `*const SnapshotEntryRecord`
    /// carrying the full v3 snapshot metadata (id, name,
    /// vm_state_size_large, disk_size, icount, date, vm_clock,
    /// l1 location). Appended at the end of `CallTable` for the
    /// same back-compat reason as `send_map_result`.
    pub send_snapshot_entry: unsafe extern "C" fn(*const SnapshotEntryRecord),

    /// Send the snapshot operation's terminator summary. Called
    /// once per invocation, after the last `send_snapshot_entry`
    /// (or as the only call for `MODE_APPLY` / `_CREATE` /
    /// `_DELETE`). Args: `*const SnapshotResult` carrying the
    /// mode echo, error code, emitted count (for list), and
    /// assigned id (for create). Appended at the end of
    /// `CallTable` for the same back-compat reason as
    /// `send_snapshot_entry`.
    pub send_snapshot_result: unsafe extern "C" fn(*const SnapshotResult),

    /// Request that the host fdatasync the named input device's
    /// backing file. Args: `device_index` (must refer to a slot
    /// opened RW via `open_chain_devices_rw`; the host stub
    /// returns `false` for read-only or invalid slots). Returns
    /// `true` on success.
    ///
    /// Mutating snapshot modes use this between the data-write
    /// pass and the header-pointer flip to enforce qemu's
    /// "old table still valid until header updated" durability
    /// contract. Appended at the end of `CallTable` for the
    /// same back-compat reason as `send_snapshot_result`.
    pub fsync_input: unsafe extern "C" fn(u32) -> bool,

    /// Send the amend result message. Args: `amend_result`
    /// pointer carrying the action (noop/amended), the resulting
    /// qcow2 version and lazy-refcounts state, and the error
    /// code. Appended at the end of `CallTable` for the same
    /// back-compat reason as `send_rebase_result`.
    pub send_amend_result: unsafe extern "C" fn(*const AmendResult),

    /// Send the bitmap result message. Args: `bitmap_result`
    /// pointer carrying the last applied action opcode, the number
    /// of actions applied, the resulting bitmap count, and the
    /// error code. Appended at the end of `CallTable` for the same
    /// back-compat reason as `send_amend_result`.
    pub send_bitmap_result: unsafe extern "C" fn(*const BitmapResult),

    /// Send the bench timing-bracket start marker. No arguments —
    /// the marker's *arrival time* is its entire payload. Appended
    /// at the end of `CallTable` for the same back-compat reason as
    /// `send_bitmap_result`.
    ///
    /// # Timing contract (the ABI-level meaning of this message)
    ///
    /// The guest emits this exactly once, after config validation,
    /// the format probe/open, cached-state setup, and buffer /
    /// transfer-plan setup — **immediately before submitting the
    /// first request**, mirroring qemu's `gettimeofday` bracket
    /// placement. Everything set up before the marker (parsing,
    /// allocation) is deliberately outside the measured window.
    ///
    /// The host records `Instant::now()` on receipt of this marker;
    /// elapsed is measured from here to receipt of the terminal
    /// [`send_bench_result`](Self::send_bench_result). The trailing
    /// flush (when `flush_interval` divides such that the final
    /// completion flushes) is **inside** the bracket, as it is in
    /// `qemu-img bench`, whose flush cadence the bench crate
    /// reproduces exactly.
    ///
    /// [`BenchResult`] **may arrive without a preceding
    /// `BenchStart`**: a validation/probe/parse failure before the
    /// timed loop emits only the result. The host must render that
    /// error without a timing line and must never assume the bracket
    /// opened.
    ///
    /// The marker's own cost (a few serial-port `IoOut` vmexits,
    /// ~µs) is noise at bench's ms-to-s scale — recorded here so
    /// nobody "optimizes" it away.
    pub send_bench_start: unsafe extern "C" fn(),

    /// Send the bench result message. Args: `bench_result` pointer
    /// carrying the number of requests completed, the number of
    /// flushes issued, an error-detail offset, and the error code.
    /// The terminal message of the bench operation; closes the
    /// timing bracket opened by
    /// [`send_bench_start`](Self::send_bench_start). Appended at the
    /// end of `CallTable` for the same back-compat reason as
    /// `send_bench_start`.
    pub send_bench_result: unsafe extern "C" fn(*const BenchResult),

    /// Get the output configuration (the extent list describing how
    /// the output device is split across files).
    /// Returns: ConfigResult with pointer and length.
    /// The config is an OutputConfig structure at OUTPUT_CONFIG_ADDR;
    /// the pointer refers to that page directly, never to a copy.
    /// Returns a null pointer and len=0 if no output config is
    /// available (magic invalid).
    ///
    /// Appended at the end of `CallTable` so existing operation
    /// binaries do not need to recompile against shifted offsets.
    /// That is true of field offsets but misleading about binaries:
    /// `validate_call_table!` compares `version` against
    /// `CallTable::VERSION` for exact equality, not as a floor, so an
    /// operation binary built against an older version refuses to run
    /// after a bump. `make instar` builds core and every operation
    /// together, which is what makes that cost nothing in practice.
    pub get_output_config: unsafe extern "C" fn() -> ConfigResult,
}

/// Backing format type for QCOW2 header extension
#[repr(u8)]
#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
pub enum BackingFormat {
    /// No backing format specified
    #[default]
    None = 0,
    /// QCOW2 format
    Qcow2 = 1,
    /// Raw format
    Raw = 2,
    /// VMDK format
    Vmdk = 3,
    /// QCOW format (version 1)
    Qcow = 4,
    /// VHD/VPC format
    Vpc = 5,
    /// VHDX format
    Vhdx = 6,
    /// Unknown format (not in our list)
    Unknown = 255,
}

impl BackingFormat {
    /// Get backing format as a string
    pub fn as_str(&self) -> &'static str {
        match self {
            BackingFormat::None => "",
            BackingFormat::Qcow2 => "qcow2",
            BackingFormat::Raw => "raw",
            BackingFormat::Vmdk => "vmdk",
            BackingFormat::Qcow => "qcow",
            BackingFormat::Vpc => "vpc",
            BackingFormat::Vhdx => "vhdx",
            BackingFormat::Unknown => "unknown",
        }
    }

    /// Parse a format string (case-insensitive first 5 chars)
    pub fn from_bytes(bytes: &[u8]) -> Self {
        // Quick check for common formats
        if bytes.is_empty() {
            return BackingFormat::None;
        }

        // Compare lowercase
        let len = bytes.len().min(5);
        let mut lower = [0u8; 5];
        for (i, &b) in bytes[..len].iter().enumerate() {
            lower[i] = if b.is_ascii_uppercase() { b + 32 } else { b };
        }

        if bytes.len() >= 5 && &lower[..5] == b"qcow2" {
            BackingFormat::Qcow2
        } else if bytes.len() >= 4 && &lower[..4] == b"qcow" {
            BackingFormat::Qcow
        } else if bytes.len() >= 3 && &lower[..3] == b"raw" {
            BackingFormat::Raw
        } else if bytes.len() >= 4 && &lower[..4] == b"vmdk" {
            BackingFormat::Vmdk
        } else if bytes.len() >= 3 && &lower[..3] == b"vpc" {
            BackingFormat::Vpc
        } else if bytes.len() >= 4 && &lower[..4] == b"vhdx" {
            BackingFormat::Vhdx
        } else {
            BackingFormat::Unknown
        }
    }
}

/// QCOW2 format-specific information (FFI-safe).
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct Qcow2Info {
    /// Compatibility version: 0 = "0.10", 1 = "1.1"
    pub compat: u8,
    /// Compression type: 0 = zlib, 1 = zstd
    pub compression_type: u8,
    /// Whether lazy refcounts are enabled
    pub lazy_refcounts: bool,
    /// Whether the image is marked dirty (not cleanly closed)
    pub dirty: bool,
    /// Whether the image is marked corrupt
    pub corrupt: bool,
    /// Whether extended L2 entries are used
    pub extended_l2: bool,
    /// Backing file format (from header extension)
    pub backing_format: BackingFormat,
    /// Padding for alignment
    pub _pad: [u8; 1],
    /// Number of refcount bits (typically 16)
    pub refcount_bits: u32,
    /// Number of snapshots in the snapshot table
    pub nb_snapshots: u32,
}

impl Qcow2Info {
    /// Create new QCOW2 info with defaults
    pub const fn new() -> Self {
        Self {
            compat: 0,
            compression_type: 0,
            lazy_refcounts: false,
            dirty: false,
            corrupt: false,
            extended_l2: false,
            backing_format: BackingFormat::None,
            _pad: [0; 1],
            refcount_bits: 16,
            nb_snapshots: 0,
        }
    }

    /// Get compat string for this info
    pub fn compat_str(&self) -> &'static str {
        match self.compat {
            0 => "0.10",
            1 => "1.1",
            _ => "unknown",
        }
    }

    /// Get compression type string for this info
    pub fn compression_type_str(&self) -> &'static str {
        match self.compression_type {
            0 => "zlib",
            1 => "zstd",
            _ => "unknown",
        }
    }

    /// Get backing format as a string
    pub fn backing_format_str(&self) -> &'static str {
        self.backing_format.as_str()
    }
}

/// VMDK format-specific information (FFI-safe).
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct VmdkInfo {
    /// Content ID (CID) - unique identifier for this disk
    pub cid: u32,
    /// Parent Content ID (parentCID) - 0xFFFFFFFF if no parent
    pub parent_cid: u32,
    /// Create type length (bytes used in create_type array)
    pub create_type_len: u8,
    /// Padding for alignment
    pub _pad: [u8; 3],
    /// Create type string (null-terminated, max 31 chars + null)
    pub create_type: [u8; 32],
}

impl VmdkInfo {
    /// Create new VMDK info with defaults
    pub const fn new() -> Self {
        Self {
            cid: 0,
            parent_cid: 0xFFFFFFFF,
            create_type_len: 0,
            _pad: [0; 3],
            create_type: [0; 32],
        }
    }

    /// Set the create type string
    pub fn set_create_type(&mut self, s: &[u8]) {
        let len = s.len().min(31);
        self.create_type[..len].copy_from_slice(&s[..len]);
        self.create_type[len] = 0;
        self.create_type_len = len as u8;
    }

    /// Get create type as a str slice (for display)
    pub fn create_type_str(&self) -> &str {
        let len = self.create_type_len as usize;
        // Safety: we control the contents and ensure it's valid UTF-8 ASCII
        core::str::from_utf8(&self.create_type[..len]).unwrap_or("")
    }
}

/// VDI format-specific information (FFI-safe).
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct VdiInfo {
    /// Image type: 1 = dynamic, 2 = fixed (normal)
    pub image_type: u32,
    /// Block size in bytes (typically 1 MiB)
    pub block_size: u32,
    /// Total number of blocks in the image
    pub blocks_in_image: u32,
    /// Number of blocks currently allocated
    pub blocks_allocated: u32,
    /// UUID of the image (16 bytes)
    pub uuid: [u8; 16],
}

impl VdiInfo {
    /// Create new VDI info with defaults
    pub const fn new() -> Self {
        Self {
            image_type: 0,
            block_size: 0,
            blocks_in_image: 0,
            blocks_allocated: 0,
            uuid: [0; 16],
        }
    }

    /// Get image type as a string
    pub fn image_type_str(&self) -> &'static str {
        match self.image_type {
            1 => "dynamic",
            2 => "fixed",
            _ => "unknown",
        }
    }
}

/// LUKS format-specific information (FFI-safe).
///
/// Contains parsed LUKS header fields for both v1 and v2.
/// String fields are null-terminated with fixed-size buffers
/// matching the LUKS on-disk format (32 bytes for cipher/mode/hash,
/// 37 bytes for UUID).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct LuksInfo {
    /// Cipher name (null-terminated, e.g., "aes")
    pub cipher: [u8; 32],
    /// Cipher mode (null-terminated, e.g., "xts-plain64")
    pub cipher_mode: [u8; 32],
    /// Hash spec (null-terminated, e.g., "sha256")
    pub hash: [u8; 32],
    /// UUID (null-terminated, 36 chars + null)
    pub uuid: [u8; 37],
    /// Padding for alignment
    pub _pad: [u8; 3],
    /// Payload offset in 512-byte sectors (LUKS v1)
    pub payload_offset: u32,
    /// Master key length in bytes
    pub master_key_length: u32,
    /// Number of active key slots
    pub active_key_slots: u32,
    /// Detected inner format name after decryption (null-terminated)
    pub inner_format: [u8; 16],
    /// Virtual size of the inner format in bytes (0 if not detected)
    pub inner_virtual_size: u64,
}

impl Default for LuksInfo {
    fn default() -> Self {
        Self::new()
    }
}

impl LuksInfo {
    /// Create new LUKS info with defaults
    pub const fn new() -> Self {
        Self {
            cipher: [0; 32],
            cipher_mode: [0; 32],
            hash: [0; 32],
            uuid: [0; 37],
            _pad: [0; 3],
            payload_offset: 0,
            master_key_length: 0,
            active_key_slots: 0,
            inner_format: [0; 16],
            inner_virtual_size: 0,
        }
    }

    /// Get cipher name as a str slice
    pub fn cipher_str(&self) -> &str {
        cstr_to_str(&self.cipher)
    }

    /// Get cipher mode as a str slice
    pub fn cipher_mode_str(&self) -> &str {
        cstr_to_str(&self.cipher_mode)
    }

    /// Get hash spec as a str slice
    pub fn hash_str(&self) -> &str {
        cstr_to_str(&self.hash)
    }

    /// Get UUID as a str slice
    pub fn uuid_str(&self) -> &str {
        cstr_to_str(&self.uuid)
    }

    /// Get inner format name as a str slice
    pub fn inner_format_str(&self) -> &str {
        cstr_to_str(&self.inner_format)
    }

    /// Set the inner format name from a string slice
    pub fn set_inner_format(&mut self, name: &str) {
        let bytes = name.as_bytes();
        let len = bytes.len().min(self.inner_format.len() - 1);
        self.inner_format[..len].copy_from_slice(&bytes[..len]);
        self.inner_format[len] = 0;
    }
}

/// Extract a null-terminated string from a byte buffer.
fn cstr_to_str(buf: &[u8]) -> &str {
    let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
    core::str::from_utf8(&buf[..end]).unwrap_or("")
}

impl CallTable {
    /// Magic value indicating a valid call table
    pub const MAGIC: u32 = 0x494D4147; // "IMAG"

    /// Current ABI version. Bumped whenever entries are appended;
    /// the most recent appends, oldest first, were
    /// `send_map_extent` and `send_map_result` (the streaming-emit
    /// shape map needs); `send_snapshot_entry`,
    /// `send_snapshot_result`, and `fsync_input` (the snapshot
    /// subcommand and its durability checkpoints);
    /// `send_amend_result` (amend); `send_bitmap_result` (bitmap);
    /// and `send_bench_start` and `send_bench_result` (the bench
    /// subcommand's timing bracket); and `get_output_config` (the
    /// output extent list).
    pub const VERSION: u32 = 21;
}

// ============================================================================
// Shared utility functions for guest operations
// ============================================================================

/// Check if a byte slice contains only zeros.
pub fn is_all_zeros(buffer: &[u8], len: usize) -> bool {
    for &byte in &buffer[..len] {
        if byte != 0 {
            return false;
        }
    }
    true
}

/// Check if a raw pointer buffer contains only zeros.
///
/// # Safety
///
/// `buf` must point to at least `len` readable bytes.
pub unsafe fn is_all_zeros_ptr(buf: *const u8, len: usize) -> bool {
    for i in 0..len {
        if *buf.add(i) != 0 {
            return false;
        }
    }
    true
}

/// Determine if progress should be reported based on interval
/// settings and current progress.
///
/// - `interval = 0`: report every 10 counts (legacy mode)
/// - `interval = 100`: never report
/// - `interval = N`: report every N percent
pub fn should_report_progress(interval: u32, percent: u32, last_percent: u32, count: u64) -> bool {
    match interval {
        0 => count % 10 == 9,
        100 => false,
        n => percent >= last_percent + n && percent > last_percent,
    }
}

/// Get the L1 cache buffer address for a given device index.
///
/// Each device gets 2 × MAX_SECTOR_SIZE of cache space (L1 + L2),
/// starting at `dynamic_bufs_start`.
pub fn l1_cache_addr(dynamic_bufs_start: usize, dev_idx: usize) -> *mut u8 {
    (dynamic_bufs_start + dev_idx * 2 * MAX_SECTOR_SIZE) as *mut u8
}

/// Get the L2 cache buffer address for a given device index.
pub fn l2_cache_addr(dynamic_bufs_start: usize, dev_idx: usize) -> *mut u8 {
    (dynamic_bufs_start + (dev_idx * 2 + 1) * MAX_SECTOR_SIZE) as *mut u8
}

// ============================================================================
// Operation-specific configuration structures
// ============================================================================

/// Configuration for the copy operation.
///
/// This structure is written to OPERATION_CONFIG_ADDR by the VMM.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct CopyConfig {
    /// Magic number to verify config is valid (0x434F5059 = "COPY")
    pub magic: u32,

    /// Configuration flags
    pub flags: u32,

    /// Starting sector (0 = from beginning)
    pub start_sector: u64,

    /// Number of sectors to copy (0 = all remaining)
    pub sector_count: u64,
}

impl CopyConfig {
    /// Magic value for copy config
    pub const MAGIC: u32 = 0x434F5059; // "COPY"

    /// Flag: Verify data after copy (read back and compare)
    pub const FLAG_VERIFY: u32 = 1 << 0;

    /// Flag: Skip zero sectors (don't write all-zero sectors to output)
    pub const FLAG_SKIP_ZEROS: u32 = 1 << 1;

    /// Create a default config (copy everything, no special flags)
    pub const fn default_config() -> Self {
        Self {
            magic: Self::MAGIC,
            flags: 0,
            start_sector: 0,
            sector_count: 0, // 0 means all
        }
    }

    /// Check if config is valid
    pub fn is_valid(&self) -> bool {
        self.magic == Self::MAGIC
    }

    /// Check if verify flag is set
    pub fn should_verify(&self) -> bool {
        (self.flags & Self::FLAG_VERIFY) != 0
    }

    /// Check if skip zeros flag is set
    pub fn should_skip_zeros(&self) -> bool {
        (self.flags & Self::FLAG_SKIP_ZEROS) != 0
    }
}

// ============================================================================
// Info operation configuration and results
// ============================================================================

/// Detected image format types.
#[repr(u32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ImageFormat {
    /// Format could not be determined
    Unknown = 0,
    /// Raw disk image (no header, identified as fallback)
    Raw = 1,
    /// QCOW2 format (magic: 0x514649fb)
    Qcow2 = 2,
    /// VMDK version 4 (magic: 0x564d444b "VMDK")
    Vmdk4 = 3,
    /// VMDK version 3 (magic: 0x434f5744 "COWD")
    Vmdk3 = 4,
    /// VHD/VPC format (magic at end of file)
    Vhd = 5,
    /// VHDX format (magic: 0x76686478 "vhdx")
    Vhdx = 6,
    /// QCOW version 1 (magic: 0x514649)
    Qcow1 = 7,
    /// VDI format (VirtualBox, magic: 0xbeda107f at offset 64)
    Vdi = 8,
    /// QED format (magic: 0x00444551 "QED\0"). Read-refused by
    /// policy — qemu does not deprecate QED, see docs/quirks/detection.md
    /// ("QED Read-Refusal Is Policy").
    Qed = 9,
    /// ISO 9660 format (CD/DVD image, magic: "CD001" at offset 0x8001)
    Iso = 10,
    /// LUKS format (Linux encrypted container, magic: "LUKS\xba\xbe" at offset 0)
    Luks = 11,
    /// VMDK monolithicFlat descriptor file (text, starts with
    /// "# Disk DescriptorFile"). The descriptor itself holds no
    /// content; content lives in a separate flat extent file
    /// pointed to from the descriptor's extent line.
    VmdkDescriptor = 12,
    /// Parallels disk image (magic: "WithoutFreeSpace" or
    /// "WithouFreSpacExt" at offset 0, version 2 at offset 16).
    /// Full read support (convert/compare/dd/bench).
    Parallels = 13,
    /// Bochs growing disk image (magic: "Bochs Virtual HD Image" /
    /// "Redolog" / "Growing" NUL-terminated fields, version at
    /// offset 64). Detection and info only; no read path.
    Bochs = 14,
    /// cloop compressed loopback image (83-byte V2.0 shell-script
    /// magic at offset 0). Detection and info only; no read path.
    Cloop = 15,
    /// Apple disk image (UDIF), identified by a "koly" trailer near
    /// the end of the file. Full read support (convert/compare/dd/
    /// bench).
    Dmg = 16,
}

impl ImageFormat {
    /// Convert from u32 (for FFI)
    pub fn from_u32(v: u32) -> Self {
        match v {
            1 => ImageFormat::Raw,
            2 => ImageFormat::Qcow2,
            3 => ImageFormat::Vmdk4,
            4 => ImageFormat::Vmdk3,
            5 => ImageFormat::Vhd,
            6 => ImageFormat::Vhdx,
            7 => ImageFormat::Qcow1,
            8 => ImageFormat::Vdi,
            9 => ImageFormat::Qed,
            10 => ImageFormat::Iso,
            11 => ImageFormat::Luks,
            12 => ImageFormat::VmdkDescriptor,
            13 => ImageFormat::Parallels,
            14 => ImageFormat::Bochs,
            15 => ImageFormat::Cloop,
            16 => ImageFormat::Dmg,
            _ => ImageFormat::Unknown,
        }
    }

    /// Get human-readable format name
    pub fn name(&self) -> &'static str {
        match self {
            ImageFormat::Unknown => "unknown",
            ImageFormat::Raw => "raw",
            ImageFormat::Qcow2 => "qcow2",
            ImageFormat::Vmdk4 => "vmdk",
            ImageFormat::Vmdk3 => "vmdk3",
            ImageFormat::Vhd => "vhd",
            ImageFormat::Vhdx => "vhdx",
            // qemu-img / oslo spell the v1 format "qcow" (not "qcow1");
            // this feeds the check "(qcow)" refusal message and other
            // guest result strings.
            ImageFormat::Qcow1 => "qcow",
            ImageFormat::Vdi => "vdi",
            ImageFormat::Qed => "qed",
            ImageFormat::Iso => "iso",
            ImageFormat::Luks => "luks",
            // Reports as "vmdk" to match qemu-img info output for
            // monolithicFlat — the user sees the container format,
            // not the descriptor/flat split.
            ImageFormat::VmdkDescriptor => "vmdk",
            ImageFormat::Parallels => "parallels",
            ImageFormat::Bochs => "bochs",
            ImageFormat::Cloop => "cloop",
            ImageFormat::Dmg => "dmg",
        }
    }

    /// The qemu block-driver name for this format: what a qcow2
    /// overlay records in its `EXT_BACKING_FORMAT` header extension,
    /// and what `qemu-img -F <driver>` writes there.
    ///
    /// This is not [`Self::name`]. qemu spells VHD `vpc`; it reads
    /// VMDK3 and a VMDK descriptor through its one `vmdk` driver; and
    /// it has no ISO driver, so an ISO is `raw` to it. A reader opens
    /// the backing with whatever driver the record names, so a name
    /// qemu does not have is refused as an unknown driver, and the
    /// name of the wrong one is refused as the wrong format.
    ///
    /// `create` and `rebase` both write the record from this one
    /// table, so they cannot come to spell a format differently. The
    /// match is exhaustive so that a new format is given its driver
    /// name here rather than falling into a default.
    ///
    /// `Unknown` has no driver and returns the empty string, which
    /// both callers take as "record no format".
    pub fn qemu_driver_name(&self) -> &'static str {
        match self {
            ImageFormat::Unknown => "",
            ImageFormat::Raw | ImageFormat::Iso => "raw",
            ImageFormat::Qcow2 => "qcow2",
            ImageFormat::Qcow1 => "qcow",
            ImageFormat::Vmdk4 | ImageFormat::Vmdk3 | ImageFormat::VmdkDescriptor => "vmdk",
            ImageFormat::Vhd => "vpc",
            ImageFormat::Vhdx => "vhdx",
            ImageFormat::Vdi => "vdi",
            ImageFormat::Qed => "qed",
            ImageFormat::Luks => "luks",
            ImageFormat::Parallels => "parallels",
            ImageFormat::Bochs => "bochs",
            ImageFormat::Cloop => "cloop",
            ImageFormat::Dmg => "dmg",
        }
    }
}

/// Configuration for the info operation.
///
/// This structure is written to OPERATION_CONFIG_ADDR by the VMM.
/// Maximum passphrase length for LUKS decryption.
pub const INFO_CONFIG_MAX_PASSPHRASE: usize = 256;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct InfoConfig {
    /// Magic number to verify config is valid (0x494E464F = "INFO")
    pub magic: u32,

    /// Configuration flags
    pub flags: u32,

    /// LUKS passphrase length (0 = no passphrase provided)
    pub passphrase_len: u32,

    /// Padding for alignment
    pub _pad: u32,

    /// LUKS passphrase (null-padded, max 256 bytes)
    pub passphrase: [u8; INFO_CONFIG_MAX_PASSPHRASE],

    /// Size of Argon2 working memory in bytes (0 = not available).
    /// When non-zero, memory at ARGON2_MEM_BASE is available for
    /// Argon2id key derivation (LUKS v2 decryption).
    pub argon2_mem_size: u64,

    /// Length in bytes of the file on device 0, or zero when the host
    /// did not say. The device's capacity is that length rounded up to a
    /// whole input sector (64 KiB by default), so anything counted from
    /// the end of the file -- a fixed VHD's footer, a LUKS payload's
    /// extent -- has to be counted back from this, not from the capacity.
    pub input_byte_length: u64,
}

impl InfoConfig {
    /// Magic value for info config
    pub const MAGIC: u32 = 0x494E464F; // "INFO"

    /// Flag: Report detailed metadata (backing files, encryption, etc.)
    pub const FLAG_DETAILED: u32 = 1 << 0;

    /// Flag: Check for potentially dangerous metadata (backing files, etc.)
    pub const FLAG_SECURITY_CHECK: u32 = 1 << 1;

    /// Flag: Enable unsafe quirks mode (accept any file as RAW without
    /// partition table validation). This matches qemu-img behavior but
    /// introduces security vulnerabilities. Use only for compatibility testing.
    pub const FLAG_UNSAFE_QUIRKS: u32 = 1 << 2;

    /// Flag: Enable extra detail mode for detecting formats that qemu-img
    /// doesn't recognize (e.g., LUKS). When not set, such formats are reported
    /// as their qemu-img equivalent (usually "raw") for compatibility.
    pub const FLAG_EXTRA_DETAIL: u32 = 1 << 3;

    /// Create a default config
    pub const fn default_config() -> Self {
        Self {
            magic: Self::MAGIC,
            flags: Self::FLAG_DETAILED | Self::FLAG_SECURITY_CHECK,
            passphrase_len: 0,
            _pad: 0,
            passphrase: [0; INFO_CONFIG_MAX_PASSPHRASE],
            argon2_mem_size: 0,
            input_byte_length: 0,
        }
    }

    /// Check if config is valid
    pub fn is_valid(&self) -> bool {
        self.magic == Self::MAGIC
    }

    /// The length of the file on device 0, given its padded `capacity_bytes`.
    ///
    /// The host's figure when it gave one that fits the device, otherwise
    /// the capacity. A figure past the capacity would point reads at
    /// sectors the device does not have.
    pub fn file_length(&self, capacity_bytes: u64) -> u64 {
        if self.is_valid() && self.input_byte_length > 0 && self.input_byte_length <= capacity_bytes
        {
            self.input_byte_length
        } else {
            capacity_bytes
        }
    }

    /// Check if detailed flag is set
    pub fn should_report_detailed(&self) -> bool {
        (self.flags & Self::FLAG_DETAILED) != 0
    }

    /// Check if security check flag is set
    pub fn should_check_security(&self) -> bool {
        (self.flags & Self::FLAG_SECURITY_CHECK) != 0
    }

    /// Check if unsafe quirks mode is enabled
    ///
    /// When enabled, any file will be accepted as a valid RAW image,
    /// matching qemu-img's insecure behavior. When disabled (default),
    /// files must have a valid partition table to be accepted as RAW.
    pub fn unsafe_quirks_enabled(&self) -> bool {
        (self.flags & Self::FLAG_UNSAFE_QUIRKS) != 0
    }

    /// Check if extra detail mode is enabled
    ///
    /// When enabled, formats that qemu-img doesn't recognize (like LUKS)
    /// are detected and reported. When disabled (default), such formats
    /// are reported as their qemu-img equivalent for compatibility.
    pub fn extra_detail_enabled(&self) -> bool {
        (self.flags & Self::FLAG_EXTRA_DETAIL) != 0
    }

    /// Check if a LUKS passphrase was provided
    pub fn has_passphrase(&self) -> bool {
        self.passphrase_len > 0
    }

    /// Get the passphrase bytes (empty slice if none)
    pub fn passphrase_bytes(&self) -> &[u8] {
        let len = (self.passphrase_len as usize).min(INFO_CONFIG_MAX_PASSPHRASE);
        &self.passphrase[..len]
    }
}

/// Result structure for the info operation.
///
/// This structure is written to OPERATION_CONFIG_ADDR after detection,
/// overwriting the config. The VMM reads it back to get results.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct InfoResult {
    /// Magic number to verify result is valid (0x52455355 = "RESU")
    pub magic: u32,

    /// Detected format (ImageFormat as u32)
    pub format: u32,

    /// Virtual size in bytes (from image header, if available)
    pub virtual_size: u64,

    /// Actual file size in bytes
    pub actual_size: u64,

    /// Format version (e.g., QCOW2 version 2 or 3)
    pub version: u32,

    /// Flags indicating features/warnings
    pub flags: u32,

    /// QCOW2-specific: cluster size in bytes
    pub cluster_size: u32,

    /// Reserved for future use
    pub _reserved: u32,

    /// Offset of backing file path in result buffer (0 if none)
    pub backing_file_offset: u16,

    /// Length of backing file path (0 if none)
    pub backing_file_len: u16,

    /// Offset of external data file path (0 if none)
    pub external_data_offset: u16,

    /// Length of external data file path (0 if none)
    pub external_data_len: u16,
}

impl Default for InfoResult {
    fn default() -> Self {
        Self::new()
    }
}

impl InfoResult {
    /// Magic value for info result
    pub const MAGIC: u32 = 0x52455355; // "RESU"

    /// Flag: Image has backing file reference
    pub const FLAG_HAS_BACKING_FILE: u32 = 1 << 0;

    /// Flag: Image has external data file reference
    pub const FLAG_HAS_EXTERNAL_DATA: u32 = 1 << 1;

    /// Flag: Image is encrypted
    pub const FLAG_ENCRYPTED: u32 = 1 << 2;

    /// Flag: Image is compressed
    pub const FLAG_COMPRESSED: u32 = 1 << 3;

    /// Flag: Image has snapshots
    pub const FLAG_HAS_SNAPSHOTS: u32 = 1 << 4;

    /// Flag: Dirty bit is set (unclean shutdown)
    pub const FLAG_DIRTY: u32 = 1 << 5;

    /// Flag: Corrupt bit is set
    pub const FLAG_CORRUPT: u32 = 1 << 6;

    /// Flag: RAW image has MBR partition table
    pub const FLAG_HAS_MBR: u32 = 1 << 7;

    /// Flag: RAW image has GPT partition table
    pub const FLAG_HAS_GPT: u32 = 1 << 8;

    /// Create a new empty result
    pub const fn new() -> Self {
        Self {
            magic: Self::MAGIC,
            format: ImageFormat::Unknown as u32,
            virtual_size: 0,
            actual_size: 0,
            version: 0,
            flags: 0,
            cluster_size: 0,
            _reserved: 0,
            backing_file_offset: 0,
            backing_file_len: 0,
            external_data_offset: 0,
            external_data_len: 0,
        }
    }

    /// Check if result is valid
    pub fn is_valid(&self) -> bool {
        self.magic == Self::MAGIC
    }

    /// Get the detected format
    pub fn detected_format(&self) -> ImageFormat {
        ImageFormat::from_u32(self.format)
    }
}

// ============================================================================
// Check operation configuration and results
// ============================================================================

/// Configuration for the check operation.
///
/// This structure is written to OPERATION_CONFIG_ADDR by the VMM.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct CheckConfig {
    /// Magic number to verify config is valid (0x43484543 = "CHEC")
    pub magic: u32,

    /// Configuration flags
    pub flags: u32,

    /// Length in bytes of the file on device 0, or zero when the host
    /// did not say. The device's capacity is that length rounded up to a
    /// whole input sector (64 KiB by default), so a structure found from
    /// the end of the file -- a streamOptimized VMDK's footer -- has to be
    /// counted back from this, not from the capacity.
    pub input_byte_length: u64,
}

impl CheckConfig {
    /// Magic value for check config
    pub const MAGIC: u32 = 0x43484543; // "CHEC"

    /// Flag: Attempt to repair errors (future feature)
    pub const FLAG_REPAIR: u32 = 1 << 0;

    /// Flag: Suppress output (quiet mode)
    pub const FLAG_QUIET: u32 = 1 << 1;

    /// Flag: Enable unsafe quirks mode (qemu-img compatible behavior).
    /// When enabled, non-QCOW2 formats are treated as "raw" and validation
    /// is skipped for non-QCOW2 formats (matching qemu-img check behavior).
    /// When disabled (default), instar detects the real format and performs
    /// format-appropriate validation.
    pub const FLAG_UNSAFE_QUIRKS: u32 = 1 << 2;

    /// Flag: Validate backing chain (chain mode)
    pub const FLAG_CHAIN: u32 = 1 << 3;

    /// Flag: Select the lossy `all` repair tier.
    ///
    /// Repair intent is encoded by two bits, mirroring
    /// `qemu-img check -r leaks|all`:
    /// - [`FLAG_REPAIR`] alone selects the **leaks** tier — the
    ///   safe, lossless reclamation of allocated-but-unreferenced
    ///   clusters.
    /// - [`FLAG_REPAIR`] together with [`FLAG_REPAIR_ALL`] selects
    ///   the **all** tier — the leaks tier plus the lossy
    ///   refcount-structure rebuild and `corrupt`-bit clearing.
    /// - [`FLAG_REPAIR_ALL`] set *without* [`FLAG_REPAIR`] is
    ///   meaningless and is treated as **no repair**: the tier bit
    ///   only escalates an already-requested repair, it never
    ///   requests one on its own. [`should_repair_all`] enforces
    ///   this by requiring both bits.
    ///
    /// Bit 4 is free: bits 0-3 are
    /// REPAIR/QUIET/UNSAFE_QUIRKS/CHAIN here, and the VMM-side
    /// mirror's only other flag is VERBOSE at `1 << 31`.
    pub const FLAG_REPAIR_ALL: u32 = 1 << 4;

    /// Create a default config
    pub const fn default_config() -> Self {
        Self {
            magic: Self::MAGIC,
            flags: 0,
            input_byte_length: 0,
        }
    }

    /// Check if config is valid
    pub fn is_valid(&self) -> bool {
        self.magic == Self::MAGIC
    }

    /// The length of the file on device 0, given its padded `capacity_bytes`.
    ///
    /// The host's figure when it gave one that fits the device, otherwise
    /// the capacity. A figure past the capacity would point reads at
    /// sectors the device does not have.
    pub fn file_length(&self, capacity_bytes: u64) -> u64 {
        if self.is_valid() && self.input_byte_length > 0 && self.input_byte_length <= capacity_bytes
        {
            self.input_byte_length
        } else {
            capacity_bytes
        }
    }

    /// Check if repair flag is set
    pub fn should_repair(&self) -> bool {
        (self.flags & Self::FLAG_REPAIR) != 0
    }

    /// Check if the lossy `all` repair tier is requested.
    ///
    /// Returns true only when *both* [`FLAG_REPAIR`] and
    /// [`FLAG_REPAIR_ALL`] are set. [`FLAG_REPAIR_ALL`] on its own
    /// is meaningless (see its doc comment) and yields false here,
    /// so callers can branch on `should_repair()` for "any repair"
    /// and `should_repair_all()` for "escalate to the lossy tier".
    pub fn should_repair_all(&self) -> bool {
        (self.flags & Self::FLAG_REPAIR_ALL) != 0 && self.should_repair()
    }

    /// Check if quiet flag is set
    pub fn is_quiet(&self) -> bool {
        (self.flags & Self::FLAG_QUIET) != 0
    }

    /// Check if unsafe quirks flag is set
    pub fn unsafe_quirks_enabled(&self) -> bool {
        (self.flags & Self::FLAG_UNSAFE_QUIRKS) != 0
    }

    /// Check if chain validation flag is set
    pub fn chain_enabled(&self) -> bool {
        (self.flags & Self::FLAG_CHAIN) != 0
    }
}

/// Result structure for the check operation.
///
/// Returned via send_check_result call table function.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct CheckResult {
    /// Magic number to verify result is valid (0x43485253 = "CHRS")
    pub magic: u32,

    /// Detected format (ImageFormat as u32)
    pub format: u32,

    /// Total number of errors found
    pub total_errors: u32,

    /// Number of corruptions (data integrity issues)
    pub corruptions: u32,

    /// Number of leaks (unreferenced allocated clusters)
    pub leaks: u32,

    /// Number of refcount inconsistencies
    pub refcount_errors: u32,

    /// Number of backing chain validation errors
    pub chain_errors: u32,

    /// Number of subcluster bitmap validation errors (extended L2)
    pub subcluster_errors: u32,

    /// Image end offset (highest byte offset in use)
    pub image_end_offset: u64,

    /// Total clusters checked
    pub clusters_checked: u64,

    /// Total allocated clusters
    pub clusters_allocated: u64,

    /// qemu's `fragmented_clusters`: see "The report" in docs/check.md
    pub clusters_fragmented: u64,

    /// Allocated clusters that are compressed
    pub clusters_compressed: u64,

    /// Status flags
    pub flags: u32,

    /// Number of leaked clusters reclaimed during repair (0 when
    /// no repair ran). Folded in by the guest from the leak
    /// planner's [`RepairCounters`](../check/struct.RepairCounters.html).
    pub repaired_leaks: u32,

    /// Number of refcount inconsistencies corrected during repair
    /// (0 when no repair ran).
    pub repaired_refcounts: u32,

    /// Number of corruptions resolved during repair (0 when no
    /// repair ran).
    pub repaired_corruptions: u32,
}

impl Default for CheckResult {
    fn default() -> Self {
        Self::new()
    }
}

impl CheckResult {
    /// Magic value for check result
    pub const MAGIC: u32 = 0x43485253; // "CHRS"

    /// Flag: Image is valid (no errors)
    pub const FLAG_VALID: u32 = 1 << 0;

    /// Flag: Image has leaks that could be fixed
    pub const FLAG_HAS_LEAKS: u32 = 1 << 1;

    /// Flag: Image has corruptions (data may be lost)
    pub const FLAG_HAS_CORRUPTIONS: u32 = 1 << 2;

    /// Flag: Image marked dirty (not cleanly closed)
    pub const FLAG_DIRTY: u32 = 1 << 3;

    /// Flag: Image marked corrupt in header
    pub const FLAG_CORRUPT_BIT: u32 = 1 << 4;

    /// Flag: Check was incomplete (e.g., format not supported)
    pub const FLAG_INCOMPLETE: u32 = 1 << 5;

    /// Flag: Format does not support check (e.g., raw)
    pub const FLAG_NOT_SUPPORTED: u32 = 1 << 6;

    /// Flag: Chain validation errors found
    pub const FLAG_CHAIN_ERRORS: u32 = 1 << 7;

    /// Flag: Repair ran but could not fully clean the image.
    ///
    /// Set when a `--repair` pass made progress but left findings
    /// behind — either a refuse-don't-guess boundary was hit, or
    /// the snapshot allocator returned `RefcountExhausted`. Bit 8
    /// is the first free bit: bits 0-7 are
    /// VALID/HAS_LEAKS/HAS_CORRUPTIONS/DIRTY/CORRUPT_BIT/INCOMPLETE/
    /// NOT_SUPPORTED/CHAIN_ERRORS.
    pub const FLAG_REPAIR_INCOMPLETE: u32 = 1 << 8;

    /// Flag: The image names a backing file.
    ///
    /// check validates the image it was given and never opens a
    /// backing file without `--chain`. qemu-img check does open it, and
    /// fails when it cannot, so the host confirms the backing file
    /// resolves when it sees this flag.
    pub const FLAG_HAS_BACKING: u32 = 1 << 9;

    /// Create a new empty result
    pub const fn new() -> Self {
        Self {
            magic: Self::MAGIC,
            format: ImageFormat::Unknown as u32,
            total_errors: 0,
            corruptions: 0,
            leaks: 0,
            refcount_errors: 0,
            chain_errors: 0,
            subcluster_errors: 0,
            image_end_offset: 0,
            clusters_checked: 0,
            clusters_allocated: 0,
            clusters_fragmented: 0,
            clusters_compressed: 0,
            flags: 0,
            repaired_leaks: 0,
            repaired_refcounts: 0,
            repaired_corruptions: 0,
        }
    }

    /// Check if result is valid
    pub fn is_valid(&self) -> bool {
        self.magic == Self::MAGIC
    }

    /// Check if a repair pass ran but could not fully clean the
    /// image (see [`FLAG_REPAIR_INCOMPLETE`]).
    pub fn repair_incomplete(&self) -> bool {
        (self.flags & Self::FLAG_REPAIR_INCOMPLETE) != 0
    }

    /// Get the detected format
    pub fn detected_format(&self) -> ImageFormat {
        ImageFormat::from_u32(self.format)
    }

    /// Check if the image passed validation (no errors)
    pub fn is_clean(&self) -> bool {
        (self.flags & Self::FLAG_VALID) != 0 && self.total_errors == 0
    }

    /// Check if the image has any corruption
    pub fn has_corruptions(&self) -> bool {
        (self.flags & Self::FLAG_HAS_CORRUPTIONS) != 0 || self.corruptions > 0
    }

    /// Check if the image has any leaks
    pub fn has_leaks(&self) -> bool {
        (self.flags & Self::FLAG_HAS_LEAKS) != 0 || self.leaks > 0
    }
}

// ============================================================================
// Compare operation configuration and results
// ============================================================================

/// Maximum passphrase length for compare config QCOW2 AES decryption.
pub const COMPARE_CONFIG_MAX_PASSPHRASE: usize = 256;

/// Configuration for the compare operation.
///
/// This structure is written to OPERATION_CONFIG_ADDR by the VMM.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct CompareConfig {
    /// Magic number to verify config is valid (0x434D5052 = "CMPR")
    pub magic: u32,

    /// Configuration flags
    pub flags: u32,

    /// Number of devices in image1's backing chain (0 = legacy/unset)
    /// Devices [0, image1_device_count) belong to image1's chain.
    pub image1_device_count: u32,

    /// Number of devices in image2's backing chain (0 = legacy/unset)
    /// Devices [image1_device_count, image1_device_count + image2_device_count)
    /// belong to image2's chain.
    pub image2_device_count: u32,

    /// QCOW2 AES passphrase length (0 = no passphrase provided)
    pub passphrase_len: u32,

    /// Padding for alignment
    pub _pad: u32,

    /// QCOW2 AES passphrase (null-padded, max 256 bytes)
    pub passphrase: [u8; COMPARE_CONFIG_MAX_PASSPHRASE],
}

impl CompareConfig {
    /// Magic value for compare config
    pub const MAGIC: u32 = 0x434D5052; // "CMPR"

    /// Flag: Strict mode (fail on size differences)
    pub const FLAG_STRICT: u32 = 1 << 0;

    /// Flag: Suppress output (quiet mode)
    pub const FLAG_QUIET: u32 = 1 << 1;

    /// Flag: Verbose logging
    pub const FLAG_VERBOSE: u32 = 1 << 31;

    /// Flag: Decrypt AES-encrypted QCOW2 input
    pub const FLAG_DECRYPT_AES: u32 = 1 << 2;

    /// Create a default config
    pub const fn default_config() -> Self {
        Self {
            magic: Self::MAGIC,
            flags: 0,
            image1_device_count: 1,
            image2_device_count: 1,
            passphrase_len: 0,
            _pad: 0,
            passphrase: [0; COMPARE_CONFIG_MAX_PASSPHRASE],
        }
    }

    /// Check if config is valid
    pub fn is_valid(&self) -> bool {
        self.magic == Self::MAGIC
    }

    /// Check if strict mode is enabled
    pub fn is_strict(&self) -> bool {
        (self.flags & Self::FLAG_STRICT) != 0
    }

    /// Check if quiet flag is set
    pub fn is_quiet(&self) -> bool {
        (self.flags & Self::FLAG_QUIET) != 0
    }

    /// Check if a passphrase was provided for AES decryption.
    pub fn has_passphrase(&self) -> bool {
        self.passphrase_len > 0
    }

    /// Get the passphrase bytes (up to passphrase_len).
    pub fn passphrase_bytes(&self) -> &[u8] {
        let len = (self.passphrase_len as usize).min(COMPARE_CONFIG_MAX_PASSPHRASE);
        &self.passphrase[..len]
    }

    /// Number of devices in image1's backing chain.
    /// Returns 1 if unset (legacy config without chain fields).
    /// Legacy configs have these fields at zero because guest memory is
    /// zero-initialized. The zero-to-one fallback handles this case.
    pub fn image1_device_count(&self) -> u32 {
        if self.image1_device_count == 0 {
            1
        } else {
            self.image1_device_count
        }
    }

    /// Number of devices in image2's backing chain.
    /// Returns 1 if unset (legacy config without chain fields).
    /// Legacy configs have these fields at zero because guest memory is
    /// zero-initialized. The zero-to-one fallback handles this case.
    pub fn image2_device_count(&self) -> u32 {
        if self.image2_device_count == 0 {
            1
        } else {
            self.image2_device_count
        }
    }

    /// Starting device index for image2's chain.
    pub fn image2_start_device(&self) -> u32 {
        self.image1_device_count()
    }
}

/// Result structure for the compare operation.
///
/// Returned via send_compare_result call table function.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct CompareResult {
    /// Magic number to verify result is valid (0x434D5253 = "CMRS")
    pub magic: u32,

    /// Whether images are logically identical
    pub identical: u32, // u32 for FFI alignment (0=different, 1=identical)

    /// Byte offset of first content mismatch (only valid if not identical)
    pub first_mismatch_offset: u64,

    /// Total bytes compared
    pub total_bytes_compared: u64,

    /// Status flags
    pub flags: u32,

    /// Reserved for future use
    pub _reserved: u32,
}

impl Default for CompareResult {
    fn default() -> Self {
        Self::new()
    }
}

impl CompareResult {
    /// Magic value for compare result
    pub const MAGIC: u32 = 0x434D5253; // "CMRS"

    /// Flag: Images have different sizes
    pub const FLAG_SIZE_MISMATCH: u32 = 1 << 0;

    /// Flag: the guest could not set up a comparison (a chain failed
    /// to initialise, an unsupported feature, a LUKS key that could
    /// not be derived, an inconsistent config), so nothing was
    /// compared. `identical` and `first_mismatch_offset` carry no
    /// verdict. Without this flag a failed setup read as "the images
    /// differ at offset 0" (issue #807); the host renders it as an
    /// error instead, with qemu-img's exit code for an image it could
    /// not open.
    pub const FLAG_SETUP_FAILED: u32 = 1 << 1;

    /// Flag: a read failed part-way through the comparison.
    /// `first_mismatch_offset` holds the virtual byte offset of the
    /// read that failed, not of a difference, and
    /// [`Self::FLAG_FAILED_IMAGE2`] says which image it was. The host
    /// renders it as an error with qemu-img's exit code for a read
    /// error (issue #807).
    pub const FLAG_READ_FAILED: u32 = 1 << 2;

    /// Flag: qualifies [`Self::FLAG_READ_FAILED`]; set when the read
    /// that failed was of the second image, clear for the first.
    pub const FLAG_FAILED_IMAGE2: u32 = 1 << 3;

    /// Create a new empty result (defaults to not identical)
    pub const fn new() -> Self {
        Self {
            magic: Self::MAGIC,
            identical: 0,
            first_mismatch_offset: 0,
            total_bytes_compared: 0,
            flags: 0,
            _reserved: 0,
        }
    }

    /// Check if result is valid
    pub fn is_valid(&self) -> bool {
        self.magic == Self::MAGIC
    }

    /// Check if images are identical
    pub fn is_identical(&self) -> bool {
        self.identical != 0
    }

    /// Check if images have different sizes
    pub fn has_size_mismatch(&self) -> bool {
        (self.flags & Self::FLAG_SIZE_MISMATCH) != 0
    }

    /// The flag bits that make a result a failure rather than a
    /// verdict. A result with any of them set says nothing about
    /// whether the images differ.
    pub const FAILURE_FLAGS: u32 = Self::FLAG_SETUP_FAILED | Self::FLAG_READ_FAILED;

    /// Whether `flags` (a result's flags, as they arrive over the wire)
    /// report a failure rather than a verdict.
    pub const fn flags_report_failure(flags: u32) -> bool {
        flags & Self::FAILURE_FLAGS != 0
    }

    /// Whether this result reports a failure rather than a verdict.
    pub const fn has_failure(&self) -> bool {
        Self::flags_report_failure(self.flags)
    }

    /// A result saying the comparison could not be set up, so nothing
    /// was compared.
    ///
    /// The failure results are built only here and by
    /// [`Self::read_failed`], so no caller can pair a failure with a
    /// flag that the host would read as a verdict instead.
    pub const fn setup_failed() -> Self {
        let mut result = Self::new();
        result.flags = Self::FLAG_SETUP_FAILED;
        result
    }

    /// The offset a difference is reported at, given the first byte at
    /// which the images differ: the start of the 512-byte sector that
    /// byte falls in.
    ///
    /// `qemu-img compare` compares sector by sector and names the first
    /// sector that does not match, so a difference at byte 513 is
    /// reported at 512 and one at byte 1500 at 1024. instar named the
    /// byte, which agreed only when the first differing byte was itself
    /// sector-aligned -- which every stored fixture's is, so the suite
    /// could not see it (issue #1042).
    ///
    /// 512 is the block layer's sector, not the input sector size: it is
    /// the granularity qemu compares at whatever the device was given.
    /// This is for a difference alone. A failed read's offset, which
    /// shares the field, names a read rather than a difference and is
    /// reported as it happened.
    pub const fn mismatch_offset(first_differing_byte: u64) -> u64 {
        const COMPARE_SECTOR: u64 = 512;
        first_differing_byte / COMPARE_SECTOR * COMPARE_SECTOR
    }

    /// A result saying a read of the first image (`image2` false) or the
    /// second (`image2` true) failed at virtual byte `offset`. Nothing
    /// was compared past `offset`, which `total_bytes_compared` records.
    pub const fn read_failed(image2: bool, offset: u64) -> Self {
        let mut result = Self::new();
        result.flags = if image2 {
            Self::FLAG_READ_FAILED | Self::FLAG_FAILED_IMAGE2
        } else {
            Self::FLAG_READ_FAILED
        };
        result.first_mismatch_offset = offset;
        result.total_bytes_compared = offset;
        result
    }
}

/// Maximum passphrase length for QCOW2 AES decryption.
pub const CONVERT_CONFIG_MAX_PASSPHRASE: usize = 256;
pub const CONVERT_CONFIG_MAX_SNAPSHOT_ID: usize = 64;

/// Configuration for the convert operation.
///
/// This structure is written to OPERATION_CONFIG_ADDR by the VMM.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct ConvertConfig {
    /// Magic number to verify config is valid (0x434F4E56 = "CONV")
    pub magic: u32,

    /// Configuration flags
    pub flags: u32,

    /// Number of input devices in the backing chain
    pub input_device_count: u32,

    /// Target output format (ImageFormat as u32)
    pub target_format: u32,

    /// Output cluster bits for QCOW2 output (0 = default 16 = 64KB).
    /// Valid range: 9..=16. Ignored for non-QCOW2 output formats.
    pub output_cluster_bits: u32,

    /// QCOW2 AES passphrase length (0 = no passphrase provided)
    pub passphrase_len: u32,

    /// Padding for alignment
    pub _pad: u32,

    /// QCOW2 AES passphrase (null-padded, max 256 bytes)
    pub passphrase: [u8; CONVERT_CONFIG_MAX_PASSPHRASE],

    /// Snapshot ID or name length (0 = no snapshot, use active image)
    pub snapshot_id_len: u32,

    /// Padding for alignment
    pub _pad2: u32,

    /// Snapshot ID or name (null-padded, max 64 bytes)
    pub snapshot_id: [u8; CONVERT_CONFIG_MAX_SNAPSHOT_ID],

    /// Padding for u64 alignment (offset 356 → 360)
    pub _pad3: u32,

    /// Extra guest memory available for Argon2id (bytes).
    /// When non-zero, memory at ARGON2_MEM_BASE is available for
    /// Argon2id key derivation (LUKS v2). Set via --max-guest-memory.
    /// Offset: 360
    pub argon2_mem_size: u64,

    /// PBKDF2 iteration count for LUKS output encryption.
    /// Only used when FLAG_ENCRYPT_LUKS is set.
    /// Offset: 368
    pub luks_encrypt_iterations: u32,

    /// Length of master key for LUKS output (32 or 64).
    /// Offset: 372
    pub luks_encrypt_key_bytes: u32,

    /// Address in guest memory where LUKS random data is stored.
    /// The VMM writes: master key (64 bytes) + MK digest salt (32 bytes)
    /// + slot salt (32 bytes) + UUID (36 bytes) + AF random stripes.
    ///   Offset: 376
    pub luks_random_data_addr: u64,

    /// Total size of the LUKS random data region.
    /// Offset: 384
    pub luks_random_data_size: u64,

    /// Output grain size in bytes for VMDK output (0 = default 64KB).
    /// Must be a power of 2, 4096..=65536.
    /// Offset: 392
    pub output_grain_size: u32,

    /// Output block size in bytes for VHD/VHDX output (0 = default per format:
    /// 2MB for VHD, 32MB for VHDX). Must be a power of 2.
    /// VHD: 512KB..=256MB. VHDX: 1MB..=256MB.
    /// Offset: 396
    pub output_block_size: u32,

    /// Inclusive VIRTUAL byte offset where the guest begins reading the input
    /// for a `dd` windowed copy. `0` when `FLAG_DD_WINDOW` is clear; only
    /// meaningful with that flag set.
    /// Offset: 400
    pub window_start: u64,

    /// Exclusive VIRTUAL byte offset where the guest stops reading. `0` when
    /// `FLAG_DD_WINDOW` is clear; with the flag set, `window_end == 0` means
    /// copy nothing (empty output).
    /// Offset: 408
    pub window_end: u64,
}

impl ConvertConfig {
    /// Magic value for convert config
    pub const MAGIC: u32 = 0x434F4E56; // "CONV"

    /// Flag: Skip writing zero-filled clusters to output
    pub const FLAG_SKIP_ZEROS: u32 = 1 << 0;

    /// Flag: Compress data clusters in QCOW2 output
    pub const FLAG_COMPRESS: u32 = 1 << 1;

    /// Flag: Decrypt AES-encrypted QCOW2 input
    pub const FLAG_DECRYPT_AES: u32 = 1 << 2;

    /// Flag: Write extended L2 entries (16-byte) in QCOW2 output
    pub const FLAG_EXTENDED_L2: u32 = 1 << 3;

    /// Flag: Write LUKS-encrypted QCOW2 output (crypt_method=2)
    pub const FLAG_ENCRYPT_LUKS: u32 = 1 << 4;

    /// Flag: Gates `window_start`/`window_end`; set only by the `dd` subcommand
    /// to mark a windowed (and dense) convert. When clear, the guest ignores the
    /// window fields and behaves identically to a plain `convert`.
    pub const FLAG_DD_WINDOW: u32 = 1 << 5;

    /// Flag: Write a fixed-subformat VHDX (`-O vhdx --subformat fixed`).
    ///
    /// Set only for VHDX output. When set, the guest streams a BAT whose
    /// every payload entry is `PAYLOAD_BLOCK_FULLY_PRESENT` at the block's
    /// fixed file offset and writes each non-zero payload block in place
    /// (zero blocks stay holes), matching qemu-img's
    /// `-o subformat=fixed,block_state_zero=off` layout. When clear, the
    /// guest writes the dynamic layout it always has. Convert's fixed
    /// layout is always `block_state_zero=off`, so no second flag carries
    /// the block state.
    pub const FLAG_VHDX_FIXED: u32 = 1 << 6;

    /// Flag: Write a split sparse VMDK (`-O vmdk --subformat
    /// twoGbMaxExtentSparse`).
    ///
    /// Set only for VMDK output. The output device is then several
    /// extent files laid end to end, described by the [`OutputConfig`]
    /// page, and the guest writes each one as a sparse VMDK of its own:
    /// header, both grain directories and both copies of the grain
    /// tables at the offsets qemu-img reserves for them, with the
    /// grains packed after them in input order.
    ///
    /// The target format alone cannot say this. A split sparse image
    /// and a `monolithicSparse` one are both `ImageFormat::Vmdk4`, and
    /// a guest that wrote the single-file layout into such a device
    /// would put a whole monolithic image in the first extent's file
    /// and report success, so the guest routes on this bit and refuses
    /// any combination it has no writer for.
    pub const FLAG_VMDK_SPLIT_SPARSE: u32 = 1 << 7;

    /// Flag: Verbose logging
    pub const FLAG_VERBOSE: u32 = 1 << 31;

    /// Create a default config
    pub const fn default_config() -> Self {
        Self {
            magic: Self::MAGIC,
            flags: 0,
            input_device_count: 1,
            target_format: 0,       // Raw
            output_cluster_bits: 0, // Default (16 = 64KB)
            passphrase_len: 0,
            _pad: 0,
            passphrase: [0; CONVERT_CONFIG_MAX_PASSPHRASE],
            snapshot_id_len: 0,
            _pad2: 0,
            snapshot_id: [0; CONVERT_CONFIG_MAX_SNAPSHOT_ID],
            _pad3: 0,
            argon2_mem_size: 0,
            luks_encrypt_iterations: 0,
            luks_encrypt_key_bytes: 0,
            luks_random_data_addr: 0,
            luks_random_data_size: 0,
            output_grain_size: 0,
            output_block_size: 0,
            window_start: 0,
            window_end: 0,
        }
    }

    /// Check if config is valid
    pub fn is_valid(&self) -> bool {
        self.magic == Self::MAGIC
    }

    /// Check if skip-zeros is enabled
    pub fn should_skip_zeros(&self) -> bool {
        (self.flags & Self::FLAG_SKIP_ZEROS) != 0
    }

    /// Check if a `dd` input window (`window_start`/`window_end`) is active.
    pub fn has_dd_window(&self) -> bool {
        (self.flags & Self::FLAG_DD_WINDOW) != 0
    }

    /// Check if the fixed VHDX subformat was requested.
    pub fn vhdx_fixed(&self) -> bool {
        (self.flags & Self::FLAG_VHDX_FIXED) != 0
    }

    /// Check if the output is a split sparse VMDK, written one extent
    /// at a time through the output extent table.
    pub fn vmdk_split_sparse(&self) -> bool {
        (self.flags & Self::FLAG_VMDK_SPLIT_SPARSE) != 0
    }

    /// Check if compression is enabled
    pub fn should_compress(&self) -> bool {
        (self.flags & Self::FLAG_COMPRESS) != 0
    }

    /// Check if extended L2 output is enabled
    pub fn extended_l2_output(&self) -> bool {
        (self.flags & Self::FLAG_EXTENDED_L2) != 0
    }

    /// Check if LUKS-encrypted output is enabled
    pub fn encrypt_luks_output(&self) -> bool {
        (self.flags & Self::FLAG_ENCRYPT_LUKS) != 0
    }

    /// Number of input devices in the backing chain.
    /// Returns 1 if unset (zero-initialized guest memory fallback).
    pub fn input_device_count(&self) -> u32 {
        if self.input_device_count == 0 {
            1
        } else {
            self.input_device_count
        }
    }

    /// Target output format.
    pub fn target_format(&self) -> ImageFormat {
        ImageFormat::from_u32(self.target_format)
    }

    /// Output cluster bits for QCOW2 output.
    /// Returns 16 (64KB) if unset or out of range.
    pub fn output_cluster_bits(&self) -> u32 {
        if self.output_cluster_bits >= 9 && self.output_cluster_bits <= 21 {
            self.output_cluster_bits
        } else {
            16
        }
    }

    /// Output grain size in bytes for VMDK output.
    /// Returns 65536 (64KB) if unset or out of range.
    pub fn output_grain_size(&self) -> u64 {
        let v = self.output_grain_size;
        if v != 0 && v.is_power_of_two() && (4096..=65536).contains(&v) {
            v as u64
        } else {
            65536
        }
    }

    /// Output block size in bytes for VHD output.
    /// Returns 2MB if unset or out of range.
    pub fn output_block_size_vhd(&self) -> u64 {
        let v = self.output_block_size;
        if v != 0 && v.is_power_of_two() && (512 * 1024..=256 * 1024 * 1024).contains(&v) {
            v as u64
        } else {
            2 * 1024 * 1024
        }
    }

    /// Output block size in bytes for VHDX output, as the host sent it.
    ///
    /// 0 when unset, which `vhdx::layout` resolves to qemu's default
    /// for the output's virtual size (8, 16, 32 or 64 MiB). A value
    /// out of range is passed through rather than replaced: the host
    /// refuses one before the guest starts, and the layout refuses it
    /// again, so the guest never silently writes a block size nobody
    /// asked for.
    pub fn output_block_size_vhdx(&self) -> u32 {
        self.output_block_size
    }

    /// Check if a passphrase was provided for AES decryption.
    pub fn has_passphrase(&self) -> bool {
        self.passphrase_len > 0
    }

    /// Get the passphrase bytes (up to passphrase_len).
    pub fn passphrase_bytes(&self) -> &[u8] {
        let len = (self.passphrase_len as usize).min(CONVERT_CONFIG_MAX_PASSPHRASE);
        &self.passphrase[..len]
    }

    /// Check if a snapshot ID was provided.
    pub fn has_snapshot_id(&self) -> bool {
        self.snapshot_id_len > 0
    }

    /// Get the snapshot ID bytes (up to snapshot_id_len).
    pub fn snapshot_id_bytes(&self) -> &[u8] {
        let len = (self.snapshot_id_len as usize).min(CONVERT_CONFIG_MAX_SNAPSHOT_ID);
        &self.snapshot_id[..len]
    }
}

// ============================================================================
// Measure configuration and result structures
// ============================================================================

/// Configuration for the measure operation.
///
/// Written to `OPERATION_CONFIG_ADDR` by the VMM before launching the
/// measure guest binary. The guest reads this directly via
/// `&*(OPERATION_CONFIG_ADDR as *const MeasureConfig)`.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct MeasureConfig {
    /// Magic number (`0x4D454153` = "MEAS").
    pub magic: u32,
    /// Target output format (`ImageFormat as u32`). Only RAW, QCOW2,
    /// VMDK, VHD, and VHDX are valid for measure.
    pub target_format: u32,
    /// Configuration flags (see `FLAG_*` / `PREALLOC_*` constants).
    pub flags: u32,
    /// Sector size for input I/O (typically 65536).
    pub sector_size: u32,

    /// Non-zero virtual size in `--size` mode (skip source scan).
    /// Zero means "scan source device".
    pub virtual_size_override: u64,

    /// qcow2 output cluster size in bytes. 0 = default (65536).
    pub qcow2_cluster_size: u32,
    /// qcow2 refcount entry width in bits. 0 = default (16).
    pub qcow2_refcount_bits: u8,
    /// vmdk subformat: 0=MonolithicSparse, 1=StreamOptimized, 2=MonolithicFlat.
    pub vmdk_subformat: u8,
    /// Reserved padding.
    pub _pad2: u16,
    /// vmdk grain size in bytes. 0 = default (65536).
    pub vmdk_grain_size: u32,
    /// vhd subformat: 0=Dynamic, 1=Fixed. The VHDX subformat has no byte
    /// field of its own: it travels in `flags` as `FLAG_VHDX_FIXED`,
    /// because the struct layout is fixed by the call-table contract and
    /// a spare flag bit was free (see `vhdx_fixed`).
    pub vhd_subformat: u8,
    /// Reserved padding.
    pub _pad3: [u8; 3],
    /// vhd / vhdx block size in bytes. 0 = format default.
    pub block_size: u32,
    /// Reserved padding for 8-byte alignment of luks_header_overhead.
    pub _pad4: u32,
    /// LUKS-in-qcow2 header overhead in bytes. 0 = no LUKS.
    pub luks_header_overhead: u64,
    /// The input file's own length in bytes, as the host stat'd it,
    /// for the same reason `MapConfig` carries it: a raw source's
    /// virtual size is its file length rounded up to a 512-byte
    /// sector, not the virtio capacity counted in 64 KiB input
    /// sectors. Zero means the host did not say -- which is every
    /// `--size` run, where there is no input file.
    pub input_byte_length: u64,
}

impl MeasureConfig {
    /// Magic value for measure config.
    pub const MAGIC: u32 = 0x4D454153; // "MEAS"

    /// Flag: write extended-L2 entries in qcow2 output.
    pub const FLAG_EXTENDED_L2: u32 = 1 << 0;
    /// Flag: qcow2 lazy refcounts (accepted, no size effect).
    pub const FLAG_LAZY_REFCOUNTS: u32 = 1 << 1;
    /// Flag: produce qcow2 v3 (compat 1.1). Default true; clear for v2.
    pub const FLAG_COMPAT_V3: u32 = 1 << 2;
    /// Flag: qcow2 compressed output (no size effect, matches qemu-img).
    pub const FLAG_COMPRESS: u32 = 1 << 3;

    /// Preallocation mode is encoded in flags bits 4-5.
    pub const PREALLOC_MASK: u32 = 0b11 << 4;
    pub const PREALLOC_OFF: u32 = 0 << 4;
    pub const PREALLOC_METADATA: u32 = 1 << 4;
    pub const PREALLOC_FALLOC: u32 = 2 << 4;
    pub const PREALLOC_FULL: u32 = 3 << 4;

    /// Flag: measure a fixed-subformat VHDX (`-O vhdx -o subformat=fixed`).
    ///
    /// Set only for VHDX output. When set, the guest predicts the size of
    /// a fixed (dense) VHDX, whose `required` and `fully allocated` sizes
    /// are both the fixed file length, rather than the dynamic layout it
    /// always has. A fixed image's file length does not depend on
    /// `block_state_zero`, so no second flag carries the block state.
    pub const FLAG_VHDX_FIXED: u32 = 1 << 6;

    /// True if magic matches.
    pub fn is_valid(&self) -> bool {
        self.magic == Self::MAGIC
    }

    /// Extract the preallocation bits from `flags`.
    pub fn preallocation(&self) -> u32 {
        self.flags & Self::PREALLOC_MASK
    }

    /// Check if the fixed VHDX subformat was requested.
    pub fn vhdx_fixed(&self) -> bool {
        (self.flags & Self::FLAG_VHDX_FIXED) != 0
    }
}

/// Result structure for the measure operation.
///
/// Returned via the `send_measure_result` call table function.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct MeasureResult {
    /// Magic value (`0x4D524553` = "MRES").
    pub magic: u32,
    /// Target format echoed back so the host can render the right output.
    pub target_format: u32,
    /// Bytes required when only allocated extents are written.
    pub required: u64,
    /// Bytes required when every cluster/grain/block is allocated.
    pub fully_allocated: u64,
    /// Cluster / grain / block size actually used after resolving defaults
    /// (host renders this in JSON output where qemu-img varies).
    /// Zero for raw output (no unit).
    pub resolved_unit_size: u32,
    /// Error code: 0 = ok, non-zero mirrors `MeasureError`.
    pub error: u32,
}

impl MeasureResult {
    /// Magic value for measure result.
    pub const MAGIC: u32 = 0x4D524553; // "MRES"

    pub const ERROR_OK: u32 = 0;
    pub const ERROR_OVERFLOW: u32 = 1;
    pub const ERROR_INVALID_OPTION: u32 = 2;
    pub const ERROR_INVALID_SIZE: u32 = 3;
    /// The source's format was recognised and its headers parsed, but
    /// its block table describes a block the reader will not read --
    /// a VHDX BAT entry whose present payload block sits at file
    /// offset zero, where the headers live, or whose byte range
    /// overlaps a region the image itself declares.
    ///
    /// One code for both grounds: the two are separate checks, but
    /// the user's situation and remedy are identical, and the host's
    /// message names both rather than asserting whichever one it
    /// cannot tell apart from here.
    ///
    /// Distinct from [`Self::ERROR_INVALID_SIZE`], which the host
    /// renders as "unsupported format": the format here is supported
    /// and understood, which is how the walk got far enough to find
    /// the contradiction. Reusing that code would send the user
    /// looking for a format problem that does not exist.
    pub const ERROR_MALFORMED_BLOCK_TABLE: u32 = 4;
    /// The source was read, and its virtual size is above the largest
    /// image the target format may be created at (VHDX: 64 TiB). Distinct
    /// from [`Self::ERROR_INVALID_SIZE`] for the same reason as
    /// [`Self::ERROR_MALFORMED_BLOCK_TABLE`]: the source's format is not
    /// the problem, the target's limit is.
    pub const ERROR_TOO_LARGE: u32 = 5;

    /// True if magic matches.
    pub fn is_valid(&self) -> bool {
        self.magic == Self::MAGIC
    }
}

// ============================================================================
// Map configuration and result structures
// ============================================================================

/// Configuration for the map operation.
///
/// Written to `OPERATION_CONFIG_ADDR` by the VMM before launching
/// the map guest binary. The guest reads this directly via
/// `&*(OPERATION_CONFIG_ADDR as *const MapConfig)`.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct MapConfig {
    /// Magic (`0x4D41505F` = "MAP_").
    pub magic: u32,
    /// Configuration flags. Bit 31 is FLAG_VERBOSE; all other
    /// bits are reserved for future use (chain mode, SEEK_HOLE
    /// host pre-pass, etc.).
    pub flags: u32,
    /// Sector size for input I/O (typically 65536).
    pub sector_size: u32,
    /// Number of input devices in the backing chain. Reserved
    /// for chain mode, which is not implemented yet; the map
    /// guest refuses any `input_device_count` other than 1.
    pub input_device_count: u32,
    /// Start the emission window at this virtual byte offset.
    /// Zero means "start at the beginning of the image".
    pub start_offset: u64,
    /// Stop the emission window after this many virtual bytes
    /// from `start_offset`. Zero means "emit to virtual_size".
    /// A non-zero value smaller than one source cluster /
    /// grain / block still emits the extent that overlaps the
    /// window; trimming happens at extent boundaries, matching
    /// qemu-img map.
    pub max_length: u64,
    /// The input file's own length in bytes, as the host stat'd it.
    ///
    /// A raw or unknown source has no header stating a virtual size,
    /// and the virtio device's capacity is counted in input sectors
    /// (64 KiB by default), so deriving one from the capacity pads a
    /// short file up to a sector of its own geometry. This carries
    /// the real length instead, which the raw arm rounds up to a
    /// 512-byte sector for the virtual size and uses unrounded as the
    /// end of the data extent. Zero means the host did not say, and
    /// the capacity is used as before.
    pub input_byte_length: u64,
    /// Reserved padding for forward compat. Future fields:
    /// snapshot ID length + bytes, image-opts descriptor.
    pub _reserved: [u8; 24],
}

impl MapConfig {
    /// Magic value for map config.
    pub const MAGIC: u32 = 0x4D41505F; // "MAP_"

    /// Flag: verbose guest logging.
    pub const FLAG_VERBOSE: u32 = 1 << 31;

    /// True if magic matches.
    pub fn is_valid(&self) -> bool {
        self.magic == Self::MAGIC
    }
}

/// One coalesced map extent in the on-wire FFI representation.
///
/// The parser-facing [`MapExtent`] type (Rust enum) is converted
/// at the guest's emit boundary into this `#[repr(C)]` form so
/// the call-table function pointer can take a plain pointer.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct MapExtentRecord {
    /// Magic (`0x4D584554` = "MXET").
    pub magic: u32,
    /// State code: 0 = Hole, 1 = ZeroAllocated, 2 = Data.
    pub state: u32,
    /// Virtual offset of the extent's first byte.
    pub start: u64,
    /// Extent length in bytes. Never zero.
    pub length: u64,
    /// Source file offset for `STATE_DATA`, `STATE_ZERO_ALLOCATED_AT`
    /// and `STATE_HOLE_AT`; zero otherwise. (Host renderer omits the
    /// JSON field for the other states.)
    pub file_offset: u64,
    /// Reserved padding for forward compat (compressed length,
    /// subcluster flags, chain depth).
    pub _reserved: [u8; 16],
}

impl MapExtentRecord {
    /// Magic value for map extent record.
    pub const MAGIC: u32 = 0x4D584554; // "MXET"

    /// Extent state: unallocated, reads as zero, not present in
    /// the source file.
    pub const STATE_HOLE: u32 = 0;
    /// Extent state: explicitly recorded as zero in the metadata
    /// (qcow2 ZERO_PLAIN, vmdk grain marker, vhdx
    /// PAYLOAD_BLOCK_ZERO).
    pub const STATE_ZERO_ALLOCATED: u32 = 1;
    /// Extent state: contains data backed by the source file at
    /// `file_offset`.
    pub const STATE_DATA: u32 = 2;
    /// Extent state: recorded as zero, with a host cluster at
    /// `file_offset` (qcow2 ZERO_ALLOC).
    pub const STATE_ZERO_ALLOCATED_AT: u32 = 3;
    /// Extent state: unallocated, but inside a host cluster at
    /// `file_offset` (qcow2 UNALLOCATED_ALLOC).
    pub const STATE_HOLE_AT: u32 = 4;

    /// True if magic matches.
    pub fn is_valid(&self) -> bool {
        self.magic == Self::MAGIC
    }
}

/// Result structure for the map operation.
///
/// One per invocation, sent via the `send_map_result` call-table
/// function after every `send_map_extent`.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct MapResult {
    /// Magic (`0x4D505253` = "MPRS").
    pub magic: u32,
    /// Source format echoed back. ImageFormat-as-u32; the host
    /// translates to a name for the protobuf envelope.
    pub source_format: u32,
    /// Number of `send_map_extent` calls the guest made during
    /// this invocation. The host can sanity-check that it
    /// received exactly that many extent messages before the
    /// result.
    pub extents_emitted: u64,
    /// Virtual size of the source image, in bytes. The host uses
    /// this to verify the partition invariant (sum of received
    /// extent lengths == virtual_size minus any window trim).
    pub virtual_size: u64,
    /// Error code: 0 = ok, non-zero mirrors `MapResult::ERROR_*`.
    pub error: u32,
    /// Reserved padding for forward compat.
    pub _reserved: u32,
}

impl MapResult {
    /// Magic value for map result.
    pub const MAGIC: u32 = 0x4D505253; // "MPRS"

    pub const ERROR_OK: u32 = 0;
    /// Source format unrecognised or scan rejected the image.
    pub const ERROR_INVALID_SOURCE: u32 = 1;
    /// Invalid config (missing magic, bad sector_size,
    /// input_device_count != 1, oversized start_offset).
    pub const ERROR_INVALID_OPTION: u32 = 2;
    /// Source has a backing file / parent / multi-extent
    /// descriptor and chain composition is deferred.
    pub const ERROR_HAS_BACKING: u32 = 3;
    /// I/O failure during walk.
    pub const ERROR_IO: u32 = 4;
    /// The source's format was recognised and its headers parsed, but
    /// its block table describes a block the reader will not read --
    /// a VHDX BAT entry whose present payload block sits at file
    /// offset zero, where the headers live, or whose byte range
    /// overlaps a region the image itself declares.
    ///
    /// One code for both grounds: the two are separate checks, but
    /// the user's situation and remedy are identical, and the host's
    /// message names both rather than asserting whichever one it
    /// cannot tell apart from here.
    ///
    /// Distinct from [`Self::ERROR_INVALID_SOURCE`], which the host
    /// renders as "source format unrecognised": the format here is
    /// recognised, which is how the walk got far enough to find the
    /// contradiction. It is equally not [`Self::ERROR_IO`] -- nothing
    /// failed to read; what was read disagrees with itself -- and the
    /// difference matters because one of those is a bad device and
    /// the other is a bad image.
    pub const ERROR_MALFORMED_BLOCK_TABLE: u32 = 5;

    /// True if magic matches.
    pub fn is_valid(&self) -> bool {
        self.magic == Self::MAGIC
    }
}

// ============================================================================
// Differencing-image read refusal signal
// ============================================================================

/// The `send_error` channel used to report that a read entry point
/// refused a differencing (parent-referencing) VHD or VHDX source.
///
/// `convert`, `compare` and `check` have no result struct (and
/// `CompareResult`/`CheckResult` carry no error codes), so a per-op
/// error code cannot carry this fact. This mirrors the mechanism
/// issue #375 built for guest CPU exceptions: the guest calls the
/// call table's `send_error(operation, device, sector, status)`
/// (`src/core/src/main.rs:430`) with [`DifferencingRefusal::OPERATION`]
/// as the operation string and one of the `STATUS_*` constants as
/// the status; the host's `SerialDecoder` captures it the same way
/// it captures `op=cpu-exception`, and a sibling formatter renders
/// it in place of the generic "guest did not return a result" text.
///
/// `map` is not migrated to this channel: it already refuses via
/// `MapResult::ERROR_HAS_BACKING` and that path is unchanged.
pub struct DifferencingRefusal;

impl DifferencingRefusal {
    /// Reserved `send_error` operation marker for this signal.
    /// Distinct from every real operation name and from
    /// `"cpu-exception"`, so the host's decoder can tell the two
    /// `send_error` uses apart.
    pub const OPERATION: &'static str = "differencing";

    /// The same marker as [`Self::OPERATION`], NUL-terminated, for
    /// the call table's `send_error`, whose first argument is a
    /// `*const u8` C string. The guest raises the refusal with this
    /// constant rather than a bare literal so the two spellings
    /// cannot drift apart; `differencing_marker_c_string_matches_operation`
    /// asserts they agree.
    pub const OPERATION_C: &'static [u8] = b"differencing\0";

    // Status codes are stable: only appended, never reordered.
    /// The source is a differencing VHD (`disk_type ==
    /// DISK_TYPE_DIFFERENCING`).
    pub const STATUS_VHD: u32 = 1;
    /// The source is a differencing VHDX (`HasParent` set on the
    /// metadata region).
    pub const STATUS_VHDX: u32 = 2;
}

// ============================================================================
// Invalid qcow2 L2 entry read refusal signal
// ============================================================================

/// The `send_error` channel used to report that the qcow2 chain reader
/// refused an L2 entry qemu classifies as `QCOW2_SUBCLUSTER_INVALID`:
/// an extended-L2 entry with an allocation bit set and no host cluster
/// behind it, or with a subcluster marked both allocated and zero
/// (`block/qcow2.h:739-796` at qemu v10.0.0). qemu fails such a read
/// with `EIO` and "Invalid cluster entry found"
/// (`block/qcow2-cluster.c:712-718`); so does instar, since #653 showed
/// the alternative was serving the image's own header as guest data.
///
/// The reader returns a bare `bool` to convert, dd, compare, bench and
/// rebase, none of which has a result code that can say *why* a read
/// failed, so the reason travels the way [`DifferencingRefusal`] does:
/// the guest calls `send_error(operation, device, sector, status)` with
/// [`InvalidL2EntryRefusal::OPERATION`] as the operation string, the
/// host's `SerialDecoder` captures it, and a formatter renders it in
/// place of the generic failure text.
///
/// The `sector` argument carries the **virtual byte offset of the
/// cluster** whose entry was refused, not a sector number, so the host
/// can name where in the guest-visible disk the corrupt entry lies
/// without knowing the sector size the guest read with. It is the
/// cluster's offset rather than the read's, so a read that starts
/// mid-cluster names the same offset as `map` and `measure` do for the
/// same entry. `status` carries the index of the chain device whose L2
/// table holds the entry.
pub struct InvalidL2EntryRefusal;

impl InvalidL2EntryRefusal {
    /// Reserved `send_error` operation marker for this signal.
    /// Distinct from every real operation name, from `"cpu-exception"`
    /// and from [`DifferencingRefusal::OPERATION`], so the host's
    /// decoder can tell the `send_error` uses apart.
    pub const OPERATION: &'static str = "qcow2-invalid-l2-entry";

    /// The same marker as [`Self::OPERATION`], NUL-terminated, for the
    /// call table's `send_error`. `invalid_l2_entry_marker_c_string_matches_operation`
    /// asserts the two spellings agree.
    pub const OPERATION_C: &'static [u8] = b"qcow2-invalid-l2-entry\0";
}

// ============================================================================
// qcow2 data-file L2 entry refusal signal
// ============================================================================

/// The `send_error` channel used to report that a qcow2 read or metadata
/// walk refused an L2 entry of an image with an external data file
/// because it breaks one of the two rules qemu's read path applies to
/// such images (#803). Both are in `qcow2_get_host_offset`
/// (`block/qcow2-cluster.c:666-705` at qemu v10.0.0), after the entry
/// has classified as valid:
///
/// * a compressed entry: a data-file image has no compressed clusters,
///   and qemu fails with "Compressed cluster entry found in image with
///   external data file" (`:668-675`);
/// * a host cluster offset that differs from the guest cluster offset:
///   qemu maps a data file one to one, and fails with "External data
///   file host cluster offset ... does not match guest cluster offset"
///   (`:696-704`). Without the rule, instar read the data file at the
///   entry's offset and returned the wrong bytes under success.
///
/// It travels as [`InvalidL2EntryRefusal`] does: the guest calls
/// `send_error(operation, device, sector, status)` with
/// [`DataFileEntryRefusal::OPERATION`] as the operation string, and the
/// host's `SerialDecoder` captures it and renders it in place of the
/// generic failure text.
///
/// The `sector` argument carries the **virtual byte offset of the
/// cluster** whose entry was refused (qemu's "guest cluster offset"),
/// not a sector number. `status` carries which rule the entry breaks,
/// one of the `STATUS_*` constants.
pub struct DataFileEntryRefusal;

impl DataFileEntryRefusal {
    /// Reserved `send_error` operation marker for this signal. Distinct
    /// from every real operation name, from `"cpu-exception"`, from
    /// [`DifferencingRefusal::OPERATION`] and from
    /// [`InvalidL2EntryRefusal::OPERATION`], so the host's decoder can
    /// tell the `send_error` uses apart.
    pub const OPERATION: &'static str = "qcow2-data-file-entry";

    /// The same marker as [`Self::OPERATION`], NUL-terminated, for the
    /// call table's `send_error`. `data_file_entry_marker_c_string_matches_operation`
    /// asserts the two spellings agree.
    pub const OPERATION_C: &'static [u8] = b"qcow2-data-file-entry\0";

    // Status codes are stable: only appended, never reordered.
    /// A compressed entry in an image with an external data file.
    pub const STATUS_COMPRESSED: u32 = 1;
    /// A host cluster offset that is not the guest cluster offset.
    pub const STATUS_HOST_OFFSET_MISMATCH: u32 = 2;
}

// ============================================================================
// qcow2 malformed L2 entry refusal signal
// ============================================================================

/// The `send_error` channel used to report that a qcow2 read or
/// metadata walk refused an L2 entry for one of the two corruption
/// checks qemu applies when it turns an entry into a host offset
/// (`qcow2_get_host_offset`, `block/qcow2-cluster.c:657-694` at qemu
/// v10.0.0), rather than in the subcluster classifier instar
/// transcribes:
///
/// * a host cluster offset that is not cluster-aligned, which qemu
///   reports as "Cluster allocation offset %#llx unaligned" and fails
///   with `EIO` (`:686-694`). It applies to every image, not only one
///   with a data file;
/// * the all-zeroes flag set in a pre-v3 image, where the flag does not
///   exist: "Zero cluster entry found in pre-v3 image" (`:657-664`).
///   Without the rule instar read the cluster as zeros, where the
///   cluster's own host offset holds data.
///
/// Both were quiet wrong answers rather than failures: `map` handed out
/// a host offset qemu calls invalid, `measure` counted the cluster, and
/// `convert` zero-filled a cluster holding data (#812).
///
/// It travels as [`DataFileEntryRefusal`] does: the guest calls
/// `send_error(operation, device, sector, status)` with
/// [`MalformedL2EntryRefusal::OPERATION`] as the operation string, and
/// the host's `SerialDecoder` captures it and renders it in place of
/// the generic failure text.
///
/// The `sector` argument carries the **virtual byte offset of the
/// cluster** whose entry was refused, not a sector number. `status`
/// carries which rule the entry breaks, one of the `STATUS_*`
/// constants.
pub struct MalformedL2EntryRefusal;

impl MalformedL2EntryRefusal {
    /// Reserved `send_error` operation marker for this signal. Distinct
    /// from every real operation name, from `"cpu-exception"`, from
    /// [`DifferencingRefusal::OPERATION`], from
    /// [`InvalidL2EntryRefusal::OPERATION`] and from
    /// [`DataFileEntryRefusal::OPERATION`], so the host's decoder can
    /// tell the `send_error` uses apart.
    pub const OPERATION: &'static str = "qcow2-malformed-l2-entry";

    /// The same marker as [`Self::OPERATION`], NUL-terminated, for the
    /// call table's `send_error`.
    /// `malformed_l2_entry_marker_c_string_matches_operation` asserts
    /// the two spellings agree.
    pub const OPERATION_C: &'static [u8] = b"qcow2-malformed-l2-entry\0";

    // Status codes are stable: only appended, never reordered.
    /// A host cluster offset that is not a multiple of the cluster size.
    pub const STATUS_UNALIGNED_HOST_OFFSET: u32 = 1;
    /// The all-zeroes flag in an image whose version predates it.
    pub const STATUS_ZERO_FLAG_PRE_V3: u32 = 2;
}

/// `info`'s refusal of a VHD whose footer copy at offset 0 fails its
/// checksum (issue #583), raised on `send_error`.
///
/// Header detection calls a `conectix` cookie at offset 0 a VHD, as
/// qemu's probe does, so verifying the copy is the reader's job. `info`
/// has no result to send for an image it will not read, so the reason
/// travels on `send_error`, and the host renders it in qemu's wording
/// ("Incorrect header checksum") rather than reporting nothing.
pub struct VhdFooterChecksumRefusal;

impl VhdFooterChecksumRefusal {
    /// Reserved `send_error` operation marker for this signal, distinct
    /// from every real operation name and every other refusal marker.
    pub const OPERATION: &'static str = "vhd-footer-checksum";

    /// The same marker as [`Self::OPERATION`], NUL-terminated, for the
    /// call table's `send_error`.
    pub const OPERATION_C: &'static [u8] = b"vhd-footer-checksum\0";
}

/// `convert`'s refusal to write a structured target from a native LUKS
/// container whose payload is not itself a qcow2 image (issue #1102),
/// raised on `send_error`.
///
/// Only the guest can tell: it decrypts the first payload sector to see
/// what is inside. A payload it will write as raw sectors cannot become a
/// qcow2, VMDK, VHD or VHDX, and writing raw output under the name the
/// caller asked for is a success-shaped wrong answer. `convert` has no
/// result struct to carry the reason, so it travels on `send_error`, with
/// `status` holding the requested target's `ImageFormat` code and
/// `device` and `sector` unused.
pub struct LuksStructuredTargetRefusal;

impl LuksStructuredTargetRefusal {
    /// Reserved `send_error` operation marker for this refusal.
    pub const OPERATION: &'static str = "luks-structured-target";

    /// The same marker as [`Self::OPERATION`], NUL-terminated, for the
    /// call table's `send_error`.
    pub const OPERATION_C: &'static [u8] = b"luks-structured-target\0";
}

// ============================================================================
// Host I/O failure signal
// ============================================================================

/// Marker for a VHD block whose BAT entry places it on the image's own
/// structure (issue #662), raised on `send_error`.
///
/// A dynamic VHD's BAT entry is the absolute 512-byte sector number of
/// a block's sector bitmap, with the payload just after it, and nothing
/// in the format stops that landing on the footer copy at offset 0 or
/// the dynamic header. instar's readers refuse such a block rather than
/// serve the image's own metadata as data.
///
/// The refusal is correct and used to arrive with no reason in it. The
/// chain readers signal it by returning `None`, which their callers
/// cannot tell from a failed read, so `convert` reported a read failure
/// at an offset with nothing said about the rule (issue #909). The
/// whole-BAT walks tell their callers through
/// `VhdState::block_table_malformed`, which is enough for `map` and
/// `measure` because each has a result code to carry; a chain read has
/// no result struct to put it in, which is why this travels on
/// `send_error` the way [`MalformedL2EntryRefusal`] does.
///
/// `device` is the device the refused read was against, `sector`
/// carries the block's host *byte* offset -- the thing the user needs
/// to find it in their image -- and `status` is unused and sent as 0,
/// because the one rule is the whole reason.
pub struct VhdBlockPlacementRefusal;

impl VhdBlockPlacementRefusal {
    /// Reserved `send_error` operation marker for this refusal.
    /// Distinct from every real operation name and from every other
    /// marker, so the host's decoder can tell the `send_error` uses
    /// apart.
    pub const OPERATION: &'static str = "vhd-block-placement";

    /// The same marker as [`Self::OPERATION`], NUL-terminated, for the
    /// call table's `send_error`.
    /// `vhd_block_placement_marker_is_distinct_and_matches_its_c_string`
    /// asserts the two spellings agree.
    pub const OPERATION_C: &'static [u8] = b"vhd-block-placement\0";
}

/// The `send_error` channel used to report that a request the guest
/// made of the host's virtio device completed with an error. The
/// guest's read and write helpers return a bare `bool`, so a failure
/// otherwise reaches the user as the operation's generic "operation
/// failed" text with no hint that the cause was I/O, or which image
/// and offset it was on.
///
/// It travels the way [`InvalidL2EntryRefusal`] does: the guest calls
/// `send_error(operation, device, sector, status)` with
/// [`IoFailure::OPERATION`] as the operation string, the host's
/// `SerialDecoder` captures it, and a formatter renders it by name in
/// place of the generic failure text.
///
/// Unlike the refusal markers this one is raised by several
/// operations, so the arguments are defined by what failed rather
/// than by one operation's logic:
///
/// * `device` is the name of the device the failed request was made
///   against, as the operations already pass it to the I/O helpers:
///   `input`, `output` or `chain`.
/// * `sector` is the sector the operation was reading or writing when
///   the request failed.
/// * `status` is unused and is sent as 0. The refusal markers carry a
///   reason code there because the guest knows why it refused; here
///   it does not. The device publishes a status byte for the failed
///   request, but `read_sector` and `write_sector` reduce it to a
///   `bool` before any caller sees it, so the operation raising this
///   signal has nothing to put in the field. Carrying the byte would
///   mean widening those return types and every call site with them.
///   Until that happens the decoder must not read meaning into the
///   field, and must not treat 0 as "success".
pub struct IoFailure;

impl IoFailure {
    /// Reserved `send_error` operation marker for this signal.
    /// Distinct from every real operation name, from `"cpu-exception"`
    /// and from every refusal marker above, so the host's decoder can
    /// tell the `send_error` uses apart.
    pub const OPERATION: &'static str = "io-failure";

    /// The same marker as [`Self::OPERATION`], NUL-terminated, for the
    /// call table's `send_error`. `io_failure_marker_is_distinct_and_c_string_matches_operation`
    /// asserts the two spellings agree.
    pub const OPERATION_C: &'static [u8] = b"io-failure\0";
}

// ============================================================================
// Snapshot configuration and result structures
// ============================================================================

/// Configuration for the snapshot operation.
///
/// Written to `OPERATION_CONFIG_ADDR` by the VMM before launching
/// the snapshot guest binary. The guest reads this directly via
/// `&*(OPERATION_CONFIG_ADDR as *const SnapshotConfig)`.
///
/// `mode` is the discriminator between list / apply / create /
/// delete. `arg` carries the snapshot ID or name as UTF-8 bytes
/// (no nul terminator); `arg_len` is the byte count actually used.
/// For `MODE_LIST` the argument is unused and `arg_len` should be 0.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct SnapshotConfig {
    /// Magic (`0x534E4150` = "SNAP").
    pub magic: u32,
    /// Mode discriminator: one of `MODE_LIST`, `MODE_APPLY`,
    /// `MODE_CREATE`, `MODE_DELETE`.
    pub mode: u32,
    /// Configuration flags: `FLAG_QUIET`, `FLAG_FORCE_SHARE`,
    /// or `FLAG_VERBOSE` (bit 31). Other bits are reserved.
    pub flags: u32,
    /// Sector size for input I/O (typically 512 or 65536).
    pub sector_size: u32,

    /// Bytes used in `arg` (0..=255). `MODE_LIST` accepts 0.
    pub arg_len: u32,
    /// Padding so `arg` is 8-byte aligned within the struct.
    pub _pad: u32,

    /// Snapshot ID or name (UTF-8, no nul). For `-a` / `-d` this
    /// is the ID or name to match. For `-c` this is the requested
    /// snapshot name.
    pub arg: [u8; 256],

    /// Host wall-clock seconds since the UNIX epoch at the moment
    /// of invocation. Written by the host for `MODE_CREATE`; stored
    /// verbatim in the new snapshot's on-disk `date_sec` field. Zero
    /// for every other mode (the guest has no clock). Truncated to a
    /// `u32` to match the qcow2 on-disk field width (qemu wraps in
    /// 2106 too).
    pub date_sec: u32,
    /// Host wall-clock sub-second component (nanoseconds) at the
    /// moment of invocation. Stored verbatim in the new snapshot's
    /// on-disk `date_nsec` field for `MODE_CREATE`; zero otherwise.
    /// The host truncates this to microsecond precision
    /// (`usec * 1000`) so it matches `qemu-img`'s
    /// `tv_usec * 1000` byte-for-byte.
    pub date_nsec: u32,

    /// Reserved padding for forward compat (image-opts descriptor,
    /// chain-depth tag, etc.).
    pub _reserved: [u8; 24],
}

impl SnapshotConfig {
    /// Magic value for snapshot config.
    pub const MAGIC: u32 = 0x534E4150; // "SNAP"

    /// Mode: list snapshots (read-only).
    pub const MODE_LIST: u32 = 0;
    /// Mode: apply / "goto" the named snapshot.
    pub const MODE_APPLY: u32 = 1;
    /// Mode: create a snapshot with the given name.
    pub const MODE_CREATE: u32 = 2;
    /// Mode: delete the named snapshot.
    pub const MODE_DELETE: u32 = 3;

    /// Flag: suppress the success line on stdout (host-side `-q`).
    pub const FLAG_QUIET: u32 = 1 << 0;
    /// Flag: skip image-lock check (host-side `-U`; the guest
    /// ignores this).
    pub const FLAG_FORCE_SHARE: u32 = 1 << 1;
    /// Flag: verbose guest logging. Matches the bit-31 convention
    /// used by `MapConfig::FLAG_VERBOSE` and friends.
    pub const FLAG_VERBOSE: u32 = 1 << 31;

    /// True if magic matches.
    pub fn is_valid(&self) -> bool {
        self.magic == Self::MAGIC
    }
}

/// One snapshot record in the on-wire FFI representation.
///
/// Emitted once per snapshot during `MODE_LIST` via the
/// `send_snapshot_entry` call-table function pointer, before the
/// terminating `send_snapshot_result`. The host serialises the
/// record into a protobuf `SnapshotEntryMessage` so the guest does
/// not need to depend on the protobuf encoder.
///
/// `date_sec` is split into `date_sec_hi` and `date_sec_lo` to
/// match the on-disk qcow2 snapshot-header layout (two big-endian
/// u32s) and to avoid requiring a 64-bit aligned write on the FFI
/// boundary.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct SnapshotEntryRecord {
    /// Magic (`0x534E4552` = "SNER").
    pub magic: u32,
    /// High 32 bits of the snapshot's `date_sec` (matches the
    /// qcow2 on-disk split).
    pub date_sec_hi: u32,
    /// Low 32 bits of the snapshot's `date_sec`.
    pub date_sec_lo: u32,
    /// Subsecond component of the snapshot date (nanoseconds).
    pub date_nsec: u32,

    /// VM clock at snapshot creation (nanoseconds).
    pub vm_clock_nsec: u64,
    /// 64-bit VM state size (qcow2 v3 extra-data offset 0).
    pub vm_state_size_large: u64,
    /// Virtual disk size at snapshot creation (qcow2 v3
    /// extra-data offset 8).
    pub disk_size: u64,
    /// qemu record/replay icount (qcow2 v3 extra-data offset 16).
    /// `u64::MAX` sentinel for "absent" (matches qemu's
    /// `qcow2_snapshot.icount = -1`).
    pub icount: u64,

    /// Host offset of the snapshot's L1 table.
    pub l1_table_offset: u64,
    /// Snapshot L1 size, in entries.
    pub l1_size: u32,
    /// Length of the source extra-data section, reported for
    /// forward-compat diagnostics.
    pub extra_data_size: u32,

    /// Bytes used in `id`.
    pub id_len: u32,
    /// Bytes used in `name`.
    pub name_len: u32,

    /// Snapshot ID (qemu uses small decimal strings; 32 is
    /// generous).
    pub id: [u8; 32],
    /// Snapshot tag/name (UTF-8, no nul).
    pub name: [u8; 256],

    /// Reserved padding for forward compat.
    pub _reserved: [u8; 32],
}

impl SnapshotEntryRecord {
    /// Magic value for snapshot entry record.
    pub const MAGIC: u32 = 0x534E4552; // "SNER"

    /// Sentinel indicating no icount is present on the source
    /// snapshot (matches qemu's `qcow2_snapshot.icount = -1`).
    pub const ICOUNT_ABSENT: u64 = u64::MAX;

    /// True if magic matches.
    pub fn is_valid(&self) -> bool {
        self.magic == Self::MAGIC
    }
}

/// Result structure for the snapshot operation.
///
/// One per invocation, sent via the `send_snapshot_result` call-
/// table function after every `send_snapshot_entry` (or as the
/// only call for `MODE_APPLY` / `_CREATE` / `_DELETE`).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct SnapshotResult {
    /// Magic (`0x534E5253` = "SNRS").
    pub magic: u32,
    /// Echo of the requested `SnapshotConfig.mode`.
    pub mode: u32,
    /// Error code: 0 = ok, non-zero mirrors `SnapshotResult::ERROR_*`.
    pub error: u32,
    /// Padding so `snapshots_emitted` lands at a 4-byte boundary
    /// inside the struct.
    pub _pad: u32,

    /// Number of `send_snapshot_entry` calls the guest made
    /// during this invocation (populated for `MODE_LIST`; zero
    /// otherwise).
    pub snapshots_emitted: u32,
    /// Bytes used in `assigned_id` (populated for `MODE_CREATE`).
    pub assigned_id_len: u32,
    /// Auto-assigned snapshot ID returned by `MODE_CREATE`
    /// (qemu uses decimal strings: "0", "1", ...). Empty
    /// (`assigned_id_len == 0`) for the other modes.
    pub assigned_id: [u8; 64],

    /// Reserved padding for forward compat.
    pub _reserved: [u8; 96],
}

impl SnapshotResult {
    /// Magic value for snapshot result.
    pub const MAGIC: u32 = 0x534E5253; // "SNRS"

    /// Success.
    pub const ERROR_OK: u32 = 0;
    /// Source is not qcow2; `qemu-img snapshot` refuses all
    /// non-qcow2 formats.
    pub const ERROR_UNSUPPORTED_FORMAT: u32 = 1;
    /// qcow2 image has compressed clusters, encryption, an
    /// external data file, or bitmaps. Only the mutating modes
    /// refuse; `MODE_LIST` still works.
    pub const ERROR_UNSUPPORTED_FEATURE: u32 = 2;
    /// `-a` or `-d` argument matches neither an ID nor a name.
    pub const ERROR_NOT_FOUND: u32 = 3;
    /// `-c` with a name that already exists in the snapshot
    /// table.
    pub const ERROR_DUPLICATE_NAME: u32 = 4;
    /// A cluster's refcount would exceed `1 << refcount_bits`.
    /// Caught by the refcount update's dry-run pass, before any
    /// refblock is mutated.
    pub const ERROR_REFCOUNT_OVERFLOW: u32 = 5;
    /// Refcount table is full and cannot grow within v1's
    /// bounds.
    pub const ERROR_ALLOCATION_FAILED: u32 = 6;
    /// Would exceed the in-memory snapshot-table cap (16
    /// snapshots in v1; the qcow2 spec allows up to 65536).
    pub const ERROR_SNAPSHOT_TABLE_FULL: u32 = 7;
    /// Sector read or write failed at the call-table boundary.
    pub const ERROR_IO: u32 = 8;
    /// `-a` target's L1 is larger than the active L1 allocation
    /// and growing would exceed the qcow2 spec cap.
    pub const ERROR_L1_SIZE_MISMATCH: u32 = 9;
    /// Name field in `SnapshotConfig.arg` is not valid UTF-8.
    pub const ERROR_INVALID_UTF8: u32 = 10;
    /// Magic / version mismatch in `SnapshotConfig`.
    pub const ERROR_INVALID_CONFIG: u32 = 11;
    /// qcow2 header / snapshot-table byte-level parse failed.
    pub const ERROR_PARSE_FAILED: u32 = 12;

    /// True if magic matches.
    pub fn is_valid(&self) -> bool {
        self.magic == Self::MAGIC
    }
}

// ============================================================================
// Create configuration and result structures
// ============================================================================

/// Maximum permitted length of the backing-file path embedded in a
/// [`CreateConfig`]. Must match `create::MAX_BACKING_FILE_LEN` so the
/// host CLI, the call-table struct, and the create library all agree
/// on the cap.
pub const CREATE_CONFIG_MAX_BACKING_FILE: usize = 1024;

/// Configuration for the create operation.
///
/// Written to `OPERATION_CONFIG_ADDR` by the VMM before launching the
/// create guest binary. The guest reads this directly via
/// `&*(OPERATION_CONFIG_ADDR as *const CreateConfig)`.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct CreateConfig {
    /// Magic (`0x43524541` = "CREA").
    pub magic: u32,
    /// Target output format (`ImageFormat as u32`).
    pub target_format: u32,
    /// Flags. See `FLAG_*` constants.
    pub flags: u32,
    /// Sector size for I/O (matches host sector_size).
    pub sector_size: u32,

    /// Virtual disk size in bytes. Zero means "infer from backing
    /// file" — the guest reads input device 0's header to recover the
    /// backing virtual size. Explicit non-zero values always win over
    /// backing inference, matching qemu-img's `-b BACKING SIZE`
    /// precedence.
    pub virtual_size: u64,

    /// qcow2 cluster size in bytes. 0 = default (65536).
    pub qcow2_cluster_size: u32,
    /// qcow2 refcount entry width in bits. 0 = default (16).
    pub qcow2_refcount_bits: u8,
    /// vmdk subformat: 0=MonolithicSparse, 1=StreamOptimized.
    pub vmdk_subformat: u8,
    /// vhd and vhdx subformat: 0=Dynamic, 1=Fixed.
    pub vhd_subformat: u8,
    /// Reserved padding.
    pub _pad: u8,
    /// vmdk grain size in bytes. 0 = default (65536).
    pub vmdk_grain_size: u32,
    /// vhd/vhdx block size in bytes. 0 = format default.
    pub block_size: u32,

    /// Length of the backing-file path in bytes. 0 = no backing.
    pub backing_file_len: u32,
    /// Backing-file path (locale-bytes, no NUL terminator). Only the
    /// first `backing_file_len` bytes are valid.
    pub backing_file: [u8; CREATE_CONFIG_MAX_BACKING_FILE],
    /// Backing-file format (`ImageFormat as u32`). 0 = unset.
    pub backing_format: u32,

    /// Reserved padding for forward compatibility (zero-init).
    pub _reserved: [u8; 64],
}

impl CreateConfig {
    /// Magic value for create config.
    pub const MAGIC: u32 = 0x43524541; // "CREA"

    /// Flag: write extended-L2 entries in qcow2 output.
    pub const FLAG_EXTENDED_L2: u32 = 1 << 0;
    /// Flag: enable the qcow2 lazy-refcounts compat bit.
    pub const FLAG_LAZY_REFCOUNTS: u32 = 1 << 1;
    /// Flag: produce qcow2 v3 (compat 1.1). Default-on: when the
    /// entire flags word is zero the guest treats compat_v3 as set.
    /// Clear this bit explicitly to request qcow2 v2 (compat 0.10).
    pub const FLAG_COMPAT_V3: u32 = 1 << 2;
    /// Flag: backing-file existence/format check should be skipped
    /// (qemu-img's `-u` / `--backing-unsafe`).
    pub const FLAG_BACKING_UNSAFE: u32 = 1 << 3;

    /// Preallocation mode encoded in flags bits 4-5.
    /// Mirrors `MeasureConfig::PREALLOC_*`'s layout exactly.
    pub const PREALLOC_MASK: u32 = 0b11 << 4;
    pub const PREALLOC_OFF: u32 = 0 << 4;
    pub const PREALLOC_METADATA: u32 = 1 << 4;
    pub const PREALLOC_FALLOC: u32 = 2 << 4;
    pub const PREALLOC_FULL: u32 = 3 << 4;

    /// Flag: a fixed VHDX's payload BAT entries are written
    /// `PAYLOAD_BLOCK_FULLY_PRESENT` rather than `PAYLOAD_BLOCK_ZERO`,
    /// which is qemu-img's `-o block_state_zero=off`. Named for the
    /// state it asks for rather than as a negative, so that a zeroed
    /// `flags` word means qemu-img's default, `block_state_zero=on`
    /// (`vhdx_co_create`, `block/vhdx.c`, qemu 7.0.0). Read only when
    /// `vhd_subformat` asks for a fixed VHDX; a dynamic VHDX's BAT is
    /// `PAYLOAD_BLOCK_NOT_PRESENT` whatever this says.
    pub const FLAG_VHDX_FULLY_PRESENT: u32 = 1 << 6;

    /// True if magic matches.
    pub fn is_valid(&self) -> bool {
        self.magic == Self::MAGIC
    }

    /// Extract the preallocation mode from `flags`.
    pub fn preallocation(&self) -> u32 {
        self.flags & Self::PREALLOC_MASK
    }

    /// Slice view over the populated portion of `backing_file`.
    pub fn backing_file_bytes(&self) -> &[u8] {
        let len = (self.backing_file_len as usize).min(CREATE_CONFIG_MAX_BACKING_FILE);
        &self.backing_file[..len]
    }

    /// True if a backing-file reference was supplied.
    pub fn has_backing(&self) -> bool {
        self.backing_file_len > 0
    }
}

/// Result structure for the create operation.
///
/// Passed by the guest into `call_table.send_create_result`.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct CreateResult {
    /// Magic value (`0x43524553` = "CRES").
    pub magic: u32,
    /// Target format echoed back so the host can render the right output.
    pub target_format: u32,
    /// Resolved virtual size in bytes (echoes the config, or the
    /// backing-file-derived size when the config had `virtual_size == 0`).
    pub resolved_virtual_size: u64,
    /// Bytes the guest wrote to the output device (sum of MetadataWrite
    /// lengths in the plan).
    pub metadata_bytes_written: u64,
    /// File size after the guest finishes (max byte_offset + len across
    /// the plan; the host may grow the file beyond this when it
    /// applies `falloc` / `full` preallocation afterwards).
    pub file_size_after: u64,
    /// Resolved cluster/grain/block size. 0 for raw output.
    pub resolved_unit_size: u32,
    /// Error code: 0 = ok, non-zero mirrors `ERROR_*`.
    pub error: u32,
}

impl CreateResult {
    /// Magic value for create result.
    pub const MAGIC: u32 = 0x43524553; // "CRES"

    // Error codes are stable: only appended, never reordered.
    // Existing operation binaries depend on the numeric values
    // matching what the host renders.
    pub const ERROR_OK: u32 = 0;
    pub const ERROR_INVALID_OPTION: u32 = 1;
    pub const ERROR_INVALID_SIZE: u32 = 2;
    pub const ERROR_SCRATCH_TOO_SMALL: u32 = 3;
    pub const ERROR_BACKING_READ_FAILED: u32 = 4;
    pub const ERROR_BACKING_PARSE_FAILED: u32 = 5;
    pub const ERROR_BACKING_TOO_LONG: u32 = 6;
    pub const ERROR_WRITE_FAILED: u32 = 7;
    pub const ERROR_UNSUPPORTED_FORMAT: u32 = 8;
    /// Backing format was recognised but the guest can't extract
    /// `virtual_size` from it (e.g. a future regression breaks the
    /// vhdx walk). Distinguished from BACKING_PARSE_FAILED so the
    /// host can render "format X as backing is not supported"
    /// rather than "couldn't parse the backing header".
    pub const ERROR_BACKING_FORMAT_UNSUPPORTED: u32 = 9;
    /// Backing image's `virtual_size` exceeds the target format's
    /// addressable range with the chosen options. Surfaced by the
    /// guest's pre-flight ceiling check before plan_* runs, so the
    /// host can suggest "try a larger cluster size or a different
    /// target format" rather than the generic INVALID_SIZE.
    pub const ERROR_BACKING_SIZE_TOO_LARGE: u32 = 10;
    /// Backing image is a differencing VHD or VHDX. `create` refuses
    /// to stack an overlay on one. That is no longer because the
    /// result would be unreadable -- `convert`, `dd`, `compare`,
    /// `bench` and `rebase` all compose a differencing VHD or VHDX
    /// against its parent now -- so the refusal and the reason it
    /// gives have come apart, which is issue #628 rather than
    /// something this code settles. Distinguished
    /// from BACKING_PARSE_FAILED because the backing header parsed
    /// perfectly well -- saying "truncated, corrupted, or an
    /// unrecognised format" about a valid image is the same undiagnosed
    /// failure issue #548 was filed over.
    pub const ERROR_BACKING_DIFFERENCING: u32 = 11;
    /// The backing path does not fit the target format's parent-name
    /// field. VHD's parent unicode name holds 512 bytes of UTF-16 and
    /// instar caps it at 255 code units so a terminating NUL stays
    /// inside the field. Distinguished from ERROR_BACKING_TOO_LONG,
    /// whose limit is the generic 1024 *bytes* of the call-table
    /// `backing_file` field: a 300-byte ASCII path clears that and
    /// still overflows this one, so reusing the code would report a
    /// limit the path never came near.
    pub const ERROR_PARENT_NAME_TOO_LONG: u32 = 12;
    /// A differencing child's parent is not the format the child
    /// requires: Hyper-V requires a VHD parent for a VHD child and a
    /// VHDX parent for a VHDX child, and instar detects the parent's
    /// real format from its header rather than trusting a `-F` hint.
    /// Distinguished from `ERROR_BACKING_DIFFERENCING`, whose parent
    /// parsed as the right format but was itself a differencing
    /// image: here the parent parsed fine and is not differencing, it
    /// is simply the wrong format, and emitting a chain no
    /// implementation can resolve would be worse than a typed
    /// refusal.
    pub const ERROR_PARENT_FORMAT_MISMATCH: u32 = 13;
    /// A relative backing path cannot be rendered into a parent
    /// locator without changing which file it names. The locator keys
    /// VHD and VHDX define (`W2ru`, `relative_path`) are Windows
    /// paths, so instar rewrites `/` to `\` when it fills them -- and
    /// a literal `\` already in a POSIX filename is indistinguishable
    /// from one that rewrite produced. `a\b.vhd` (one file) and
    /// `a/b.vhd` (a file in a subdirectory) would emit the same
    /// locator. Refused rather than written, because a VHDX child has
    /// no other record of its parent's path.
    pub const ERROR_PARENT_PATH_NOT_REPRESENTABLE: u32 = 14;
    /// A differencing child was given an explicit size that is not its
    /// parent's. The two describe the same disk -- every block the
    /// child marks absent is read from the parent at the same offset
    /// -- so a child of a different size is a chain no implementation
    /// can compose. Distinguished from ERROR_BACKING_SIZE_TOO_LARGE,
    /// which is about a size the *target format* cannot address.
    pub const ERROR_PARENT_SIZE_MISMATCH: u32 = 15;
    /// The output extent table the host published is not one the guest
    /// will write through: [`verify_output_config`] refused it, or an
    /// extent's reserved run has no room for the metadata the target
    /// format needs inside it -- a rule only the operation that
    /// computes that format's geometry can check. Every cause is
    /// instar disagreeing with itself about a layout instar computed,
    /// so unlike every code above it, it reports nothing about the
    /// image or the options the user asked for. One code for all of
    /// them because the codes carry no payload (#580) and the guest
    /// has already printed which rule failed through `debug_print`:
    /// splitting it per rule would multiply the host's rendering
    /// without telling the user anything the one message does not.
    pub const ERROR_OUTPUT_CONFIG_UNSOUND: u32 = 16;

    /// True if magic matches.
    pub fn is_valid(&self) -> bool {
        self.magic == Self::MAGIC
    }
}

// ============================================================================
// Resize operation
// ============================================================================

/// Configuration for the resize operation.
///
/// Written to `OPERATION_CONFIG_ADDR` by the VMM before launching
/// the resize guest binary. The guest reads this directly via
/// `&*(OPERATION_CONFIG_ADDR as *const ResizeConfig)`.
///
/// Mirrors [`CreateConfig`]'s shape (flags layout, preallocation
/// bits at 4-5, sector_size, padding for forward compat) so the
/// host CLI and the guest planner share idioms across operations.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct ResizeConfig {
    /// Magic (`0x52455349` = "RESI").
    pub magic: u32,
    /// Source/target format (`ImageFormat as u32`). Resize is an
    /// in-place mutation: source and target format are identical.
    pub target_format: u32,
    /// Flags. See `FLAG_*` constants and `PREALLOC_*`.
    pub flags: u32,
    /// Sector size for I/O (matches host sector_size).
    pub sector_size: u32,

    /// Current virtual size in bytes. The host populates this
    /// from the existing image's header before launching the
    /// guest; if the guest's own parse disagrees, that mismatch
    /// is one of the conditions surfaced via
    /// [`ResizeResult::ERROR_HEADER_MISMATCH`].
    pub current_virtual_size: u64,
    /// Requested new virtual size in bytes. The host resolves
    /// `[+-]SIZE` syntax to an absolute byte count before
    /// populating this field.
    pub new_virtual_size: u64,

    /// qcow2 cluster size in bytes (from the existing header).
    /// 0 if the image isn't qcow2.
    pub qcow2_cluster_size: u32,
    /// qcow2 refcount entry width in bits (from the existing
    /// header). 0 if the image isn't qcow2.
    pub qcow2_refcount_bits: u8,
    /// vmdk subformat of the existing image: 0=MonolithicSparse,
    /// 1=StreamOptimized, 2=MonolithicFlat,
    /// 3=TwoGbMaxExtentSparse, 4=TwoGbMaxExtentFlat. 0 if not
    /// vmdk.
    pub vmdk_subformat: u8,
    /// vhd subformat of the existing image: 0=Dynamic, 1=Fixed.
    /// 0 if not vhd.
    pub vhd_subformat: u8,
    /// Reserved padding.
    pub _pad: u8,
    /// vmdk grain size in bytes (from the existing header). 0
    /// if not vmdk.
    pub vmdk_grain_size: u32,
    /// vhd/vhdx block size in bytes (from the existing header).
    /// 0 if not applicable.
    pub block_size: u32,

    /// Actual on-disk file size in bytes before resize. The host
    /// populates this from `stat()` after probing the target.
    /// The guest uses it for planning instead of deriving from
    /// the virtio device capacity (which is the host's capacity
    /// *hint*, not the actual file size).
    pub current_file_size: u64,

    /// Reserved padding for forward compatibility (zero-init).
    pub _reserved: [u8; 56],
}

impl ResizeConfig {
    /// Magic value for resize config.
    pub const MAGIC: u32 = 0x52455349; // "RESI"

    /// Flag: `--shrink` was passed by the user. Required for any
    /// resize where `new_virtual_size < current_virtual_size`,
    /// matching `qemu-img resize --shrink`.
    pub const FLAG_SHRINK: u32 = 1 << 0;
    /// Flag: the existing qcow2 image uses 16-byte extended L2
    /// entries.
    pub const FLAG_EXTENDED_L2: u32 = 1 << 1;
    /// Flag: quiet mode. Host-side only; the guest ignores this
    /// bit.
    pub const FLAG_QUIET: u32 = 1 << 2;

    /// Preallocation mode encoded in flags bits 4-5, exactly
    /// mirroring [`CreateConfig`] and [`MeasureConfig`].
    pub const PREALLOC_MASK: u32 = 0b11 << 4;
    pub const PREALLOC_OFF: u32 = 0 << 4;
    pub const PREALLOC_METADATA: u32 = 1 << 4;
    pub const PREALLOC_FALLOC: u32 = 2 << 4;
    pub const PREALLOC_FULL: u32 = 3 << 4;

    /// True if magic matches.
    pub fn is_valid(&self) -> bool {
        self.magic == Self::MAGIC
    }

    /// Extract the preallocation mode from `flags`.
    pub fn preallocation(&self) -> u32 {
        self.flags & Self::PREALLOC_MASK
    }

    /// True if the user passed `--shrink`.
    pub fn allow_shrink(&self) -> bool {
        self.flags & Self::FLAG_SHRINK != 0
    }
}

/// Result structure for the resize operation.
///
/// Passed by the guest into `call_table.send_resize_result`.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct ResizeResult {
    /// Magic value (`0x52524553` = "RRES").
    pub magic: u32,
    /// Target format echoed back so the host can render the
    /// right output.
    pub target_format: u32,
    /// Resolved new virtual size in bytes (after the host
    /// translated any `+/-` relative input into an absolute
    /// value, and after the guest cross-checked).
    pub resolved_new_virtual_size: u64,
    /// File size before the host's post-pass `set_len` (the
    /// pre-resize EOF).
    pub file_size_before: u64,
    /// File size after the guest's last patch (but before the
    /// host post-pass).
    pub file_size_after: u64,
    /// Action taken. See `ACTION_*`.
    pub action: u32,
    /// Error code. See `ERROR_*`.
    pub error: u32,
}

impl ResizeResult {
    /// Magic value for resize result.
    pub const MAGIC: u32 = 0x52524553; // "RRES"

    /// Action: nothing changed (new == current).
    pub const ACTION_NOOP: u32 = 0;
    /// Action: file/virtual size grew.
    pub const ACTION_GROW: u32 = 1;
    /// Action: file/virtual size shrank.
    pub const ACTION_SHRINK: u32 = 2;

    // Error codes are stable: only appended, never reordered.
    // Existing operation binaries depend on the numeric values
    // matching what the host renders.
    pub const ERROR_OK: u32 = 0;
    pub const ERROR_INVALID_OPTION: u32 = 1;
    pub const ERROR_INVALID_NEW_SIZE: u32 = 2;
    pub const ERROR_SHRINK_WITHOUT_FLAG: u32 = 3;
    pub const ERROR_SHRINK_BELOW_ALLOCATED: u32 = 4;
    pub const ERROR_UNSUPPORTED_FORMAT: u32 = 5;
    pub const ERROR_UNSUPPORTED_SUBFORMAT: u32 = 6;
    pub const ERROR_UNSUPPORTED_SHRINK: u32 = 7;
    pub const ERROR_PREALLOCATION_UNSUPPORTED: u32 = 8;
    pub const ERROR_SCRATCH_TOO_SMALL: u32 = 9;
    pub const ERROR_READ_FAILED: u32 = 10;
    pub const ERROR_WRITE_FAILED: u32 = 11;
    pub const ERROR_PARSE_FAILED: u32 = 12;
    /// The image's staged metadata is internally inconsistent or
    /// disagrees with the host's pre-probe. Returned for: a
    /// host/guest `current_virtual_size` mismatch (race or host
    /// bug); a qcow2 refcount-table entry the planner needs to
    /// update being zero; or vhd / vhdx / vmdk header fields
    /// that disagree with what the host pre-probed. See the
    /// `HeaderMismatch` variant in `crates/resize` for the
    /// authoritative breakdown.
    pub const ERROR_HEADER_MISMATCH: u32 = 13;
    /// The image carries persistent dirty bitmaps (qcow2 bitmaps
    /// autoclear bit set). resize refuses rather than silently
    /// discarding them (build_header would drop the extension).
    pub const ERROR_BITMAPS_UNSUPPORTED: u32 = 14;
    /// The image is a fixed VHDX (File Parameters
    /// `LeaveBlocksAllocated` set). resize refuses rather than
    /// grow it into an image that is flagged fixed but has
    /// unallocated blocks.
    pub const ERROR_FIXED_VHDX: u32 = 15;
    /// A qcow2 `--shrink` would free a cluster an internal snapshot
    /// shares with the active image. resize refuses rather than
    /// destroy the snapshot's copy (#1044).
    pub const ERROR_SHRINK_DISCARDS_SNAPSHOT_DATA: u32 = 16;
    /// A qcow2 `--shrink` would discard a compressed cluster, which
    /// resize cannot free. resize refuses rather than leak it.
    pub const ERROR_SHRINK_DISCARDS_COMPRESSED: u32 = 17;
    /// The qcow2 uses encryption the header rebuild cannot carry: legacy
    /// AES (`crypt_method` 1) or an undefined value. LUKS (2) is carried.
    pub const ERROR_ENCRYPTED_UNSUPPORTED: u32 = 18;
    /// The image's backing reference does not fit the header
    /// cluster the resize rebuilds: its path, plus the header
    /// extensions and their terminator, is longer than one
    /// cluster. Reachable only on a small-cluster image with a
    /// long backing path. Refused by the planner, which is what
    /// lays the extensions and the path out, so the reason names
    /// the reference rather than the guest's staging budget.
    pub const ERROR_BACKING_METADATA_TOO_LARGE: u32 = 19;

    /// True if magic matches.
    pub fn is_valid(&self) -> bool {
        self.magic == Self::MAGIC
    }
}

/// Configuration structure for the rebase operation.
///
/// Written by the host at [`OPERATION_CONFIG_ADDR`] before the
/// guest is launched. The guest reads it via
/// `call_table.get_operation_config`.
///
/// The host attaches the old backing chain and the new backing
/// chain as input devices in a single contiguous range; the
/// `old_chain_*` / `new_chain_*` fields delimit which slot range
/// belongs to which chain. The overlay being rebased is the
/// output device, opened RW. In `-u` (unsafe) mode the guest
/// skips the chain comparison and only rewrites the overlay's
/// backing-file pointer; safe mode reads from both chains and
/// copies divergent clusters into the overlay before swapping
/// the pointer.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct RebaseConfig {
    /// Magic (`0x52454241` = "REBA").
    pub magic: u32,
    /// Overlay format (`ImageFormat as u32`).
    pub overlay_format: u32,
    /// The new backing's format (`ImageFormat as u32`), which
    /// selects the driver name a qcow2 overlay's backing-format
    /// header extension records (see
    /// [`ImageFormat::qemu_driver_name`]). `0` means no format is
    /// stated: an existing record is left as it is. The host sends
    /// `0` only for a detach; the guest never probes a format of
    /// its own from this field.
    pub new_backing_format: u32,
    /// Flags. See `FLAG_*` constants.
    pub flags: u32,

    /// Sector size for I/O (matches host sector_size).
    pub sector_size: u32,
    /// qcow2 cluster size in bytes (from the overlay's existing
    /// header). 0 if the overlay isn't qcow2.
    pub overlay_cluster_size: u32,
    /// Overlay virtual size in bytes (from the existing header).
    pub overlay_virtual_size: u64,

    /// First input device slot belonging to the old chain.
    pub old_chain_first: u32,
    /// Number of input devices in the old chain
    /// (`old_chain_first .. old_chain_first + old_chain_count`).
    pub old_chain_count: u32,
    /// First input device slot belonging to the new chain.
    pub new_chain_first: u32,
    /// Number of input devices in the new chain
    /// (`new_chain_first .. new_chain_first + new_chain_count`).
    pub new_chain_count: u32,

    /// New backing-file path string the guest writes into the
    /// overlay's header. The first `new_backing_path_len` bytes
    /// are the path; the rest are zero-padding. A length of zero
    /// combined with [`FLAG_DETACH`] means the overlay becomes
    /// standalone.
    pub new_backing_path: [u8; 1024],
    /// Number of valid bytes in `new_backing_path`.
    pub new_backing_path_len: u32,

    /// Reserved padding for forward compatibility (zero-init).
    pub _reserved: [u8; 60],
}

impl RebaseConfig {
    /// Magic value for rebase config.
    pub const MAGIC: u32 = 0x52454241; // "REBA"

    /// Flag: `-u` unsafe / metadata-only mode. Guest rewrites
    /// only the backing-file pointer; no chain comparison or
    /// data copy.
    pub const FLAG_UNSAFE: u32 = 1 << 0;
    /// Flag: quiet mode. Host-side only; the guest ignores this
    /// bit.
    pub const FLAG_QUIET: u32 = 1 << 1;
    /// Flag: detach the overlay from its backing chain. Paired
    /// with `new_backing_path_len == 0`.
    pub const FLAG_DETACH: u32 = 1 << 2;

    /// True if magic matches.
    pub fn is_valid(&self) -> bool {
        self.magic == Self::MAGIC
    }

    /// True if the user passed `-u`.
    pub fn is_unsafe(&self) -> bool {
        self.flags & Self::FLAG_UNSAFE != 0
    }

    /// True if the rebase detaches the overlay.
    pub fn is_detach(&self) -> bool {
        self.flags & Self::FLAG_DETACH != 0
    }
}

/// Result structure for the rebase operation.
///
/// Passed by the guest into `call_table.send_rebase_result`.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct RebaseResult {
    /// Magic value (`0x52425253` = "RBRS").
    pub magic: u32,
    /// Overlay format echoed back so the host can render the
    /// right output.
    pub overlay_format: u32,
    /// Mode taken. See `MODE_*`.
    pub mode: u32,
    /// Error code. See `ERROR_*`.
    pub error: u32,

    /// Number of clusters (overlay-cluster-size units) copied
    /// from the old chain into the overlay. Always zero in
    /// `-u` (unsafe) mode.
    pub clusters_copied: u64,
    /// Total bytes copied from the old chain into the overlay.
    /// Always zero in `-u` mode.
    pub bytes_copied: u64,

    /// Reserved padding for forward compatibility (zero-init).
    pub _reserved: [u8; 56],
}

impl RebaseResult {
    /// Magic value for rebase result.
    pub const MAGIC: u32 = 0x52425253; // "RBRS"

    /// Mode: `-u` unsafe / metadata-only mode.
    pub const MODE_UNSAFE: u32 = 0;
    /// Mode: safe / data-aware mode (default).
    pub const MODE_SAFE: u32 = 1;

    // Error codes are stable: only appended, never reordered.
    pub const ERROR_OK: u32 = 0;
    /// Overlay or new backing is not a format we accept for
    /// rebase (qcow2 v2/v3 and vmdk monolithicSparse only in
    /// v1).
    pub const ERROR_UNSUPPORTED_FORMAT: u32 = 1;
    /// New backing's virtual size is smaller than the overlay's,
    /// or its format is otherwise incompatible.
    pub const ERROR_NEW_BACKING_INCOMPATIBLE: u32 = 2;
    /// qcow2 with the external-data-file incompatible feature.
    /// Refused to match qemu-img.
    pub const ERROR_EXTERNAL_DATA_FILE: u32 = 3;
    /// Overlay or new backing is LUKS-wrapped. v1 of rebase
    /// refuses; a future plan can lift this.
    pub const ERROR_LUKS_UNSUPPORTED: u32 = 4;
    /// Old or new chain exceeds [`MAX_CHAIN_DEVICES`].
    pub const ERROR_CHAIN_DEPTH: u32 = 5;
    /// Overlay's header changed during the operation (defensive
    /// read-back check).
    pub const ERROR_HEADER_MISMATCH: u32 = 6;
    /// Overlay's metadata is internally inconsistent (e.g.
    /// `INCOMPAT_DIRTY` or `INCOMPAT_CORRUPT` set; cluster size
    /// of zero).
    pub const ERROR_OVERLAY_CORRUPT: u32 = 7;
    /// New backing path exceeds the format's cap (1024 bytes
    /// for qcow2; matches `CreateConfig`).
    pub const ERROR_BACKING_PATH_TOO_LONG: u32 = 8;
    /// Guest scratch buffer was too small for the requested
    /// layout. Indicates either an image larger than v1
    /// supports or a planner-side accounting bug.
    pub const ERROR_SCRATCH_TOO_SMALL: u32 = 9;
    /// Safe-mode allocator exhausted every existing refcount
    /// block (qcow2) or grain table (vmdk). v1 doesn't yet
    /// append new ones; the user can fall back to `-u` mode
    /// or `qemu-img rebase`.
    pub const ERROR_REFCOUNT_EXHAUSTED: u32 = 10;
    /// vmdk descriptor slot is too small to hold the rewrite.
    pub const ERROR_DESCRIPTOR_TOO_LARGE: u32 = 11;
    /// Format-specific parser (`QcowHeader::parse`,
    /// `Vmdk4HeaderFull::parse`) failed to interpret the
    /// staged header bytes.
    pub const ERROR_PARSE_FAILED: u32 = 12;
    /// Internal size or offset computation overflowed.
    /// Surfaces planner-side `Overflow` and guest-side
    /// arithmetic checks. Distinct from `ERROR_PARSE_FAILED`
    /// because the cause is a host or guest bug, not a
    /// malformed image.
    pub const ERROR_INTERNAL_OVERFLOW: u32 = 13;
    /// The overlay has internal snapshots (`nb_snapshots > 0`)
    /// and the rebase is safe-mode (no `-u`), including safe
    /// detach. A safe-mode rebase that mutated snapshot-shared
    /// L2 tables in place and set refcount=1 on clusters two L1
    /// trees reference would let a later `qemu-img snapshot -d`
    /// free live active-view data (GitHub issue #421), so this
    /// was once refused. The rebase op now copies-on-write every
    /// snapshot-shared cluster it touches, so this code no
    /// longer fires; it remains only as the defensive mapping for
    /// `qcow2_write::Gate::HasSnapshots` (codes are append-only,
    /// never reused). `-u`
    /// metadata-only rebase never touches snapshot-shared
    /// clusters.
    pub const ERROR_OVERLAY_HAS_SNAPSHOTS: u32 = 14;
    /// The overlay uses qcow2 features the safe-mode rebase
    /// write envelope does not support: the extended-L2
    /// incompatible bit (16-byte L2 entries the walk would
    /// misread as 8-byte — previously silent corruption), the
    /// zstd compression-type bit, or any unknown incompatible
    /// bit (the spec requires refusal). Raised by the
    /// qcow2-write envelope check on the overlay header
    /// (`qcow2_write::check_envelope_with`, pre-mutation). `-u`
    /// metadata-only rebase only rewrites
    /// header/path bytes and stays allowed.
    pub const ERROR_OVERLAY_UNSUPPORTED: u32 = 15;
    /// The overlay's metadata is inconsistent in a way the
    /// safe-mode write path cannot anchor a safe write on: a
    /// holed (non-contiguous) or malformed refcount table
    /// (previously a silent misallocation — the rebase sibling
    /// of GitHub issue #428), or a qcow2-write classification
    /// refusal (unknown L1/L2 entry bits, refcount
    /// inconsistencies, snapshot-shared clusters on an image
    /// claiming none). Refused before any image mutation where
    /// staging detects it.
    pub const ERROR_OVERLAY_INCONSISTENT: u32 = 16;
    /// The overlay records a backing format in a header extension
    /// whose padded width differs from the new backing's driver
    /// name's, in either direction. Recording the truth would move
    /// every extension behind it, and recording nothing would
    /// leave the overlay claiming its old backing's format, so
    /// the rebase is refused instead. Every name rebase can record
    /// pads to one 8-byte slot except `parallels`, which pads to
    /// 16, so a user meets this only rebasing to or from a
    /// Parallels backing; otherwise it guards a hand-made header.
    pub const ERROR_BACKING_FORMAT_SLOT: u32 = 17;
    /// A member of the old or new chain is a format this build's
    /// chain reader cannot serve, so the rebase is refused before
    /// it reads anything. Distinct from
    /// [`Self::ERROR_UNSUPPORTED_FORMAT`], which is about the
    /// overlay being acted on, and from
    /// [`Self::ERROR_PARSE_FAILED`], which this used to be reported
    /// as -- "the overlay's header could not be parsed", about an
    /// overlay that parsed fine.
    pub const ERROR_CHAIN_UNREADABLE: u32 = 18;

    /// True if magic matches.
    pub fn is_valid(&self) -> bool {
        self.magic == Self::MAGIC
    }
}

/// Configuration structure for the amend operation.
///
/// Written by the host at [`OPERATION_CONFIG_ADDR`] before the
/// guest is launched (the same slot every other per-op config
/// uses); the guest reads it via `call_table.get_operation_config`.
/// amend reuses the existing `read_output_sector` /
/// `write_output_sector` primitives for its single-cluster header
/// rewrite, so no new address constant or device-I/O pointer is
/// introduced.
///
/// The host pre-probes the image's current header and passes a
/// summary (`current_version`, `current_refcount_bits`, the two
/// feature words, `virtual_size`) as a cross-check; the guest
/// re-parses the header and validates against these fields,
/// exactly as resize passes `current_virtual_size`.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct AmendConfig {
    /// Magic (`0x414D4E44` = "AMND").
    pub magic: u32,
    /// Target format (`ImageFormat as u32`); `Qcow2` in v1.
    pub target_format: u32,
    /// Flags. See `FLAG_*` constants.
    pub flags: u32,
    /// Sector size for I/O (matches host sector_size).
    pub sector_size: u32,

    /// qcow2 cluster size in bytes (the header-cluster span).
    pub cluster_size: u32,
    /// Current qcow2 version (2 or 3); host-probed cross-check.
    pub current_version: u32,
    /// Current refcount width in bits; host-probed cross-check.
    pub current_refcount_bits: u32,
    /// Padding to align the following `u64` fields.
    pub _pad: u32,

    /// Current incompatible feature word; host-probed cross-check.
    pub current_incompatible_features: u64,
    /// Current compatible feature word; host-probed cross-check.
    pub current_compatible_features: u64,
    /// Virtual size in bytes; host-probed cross-check.
    pub virtual_size: u64,

    /// Reserved padding for forward compatibility (zero-init).
    pub _reserved: [u8; 72],
}

impl AmendConfig {
    /// Magic value for amend config.
    pub const MAGIC: u32 = 0x414D4E44; // "AMND"

    /// Flag: quiet mode. Host-side only; the guest ignores this
    /// bit.
    pub const FLAG_QUIET: u32 = 1 << 0;
    /// Flag: the `compat=` option was given. When clear, the
    /// target version is left unchanged.
    pub const FLAG_SET_COMPAT: u32 = 1 << 1;
    /// Flag: target version is v3 (`1.1`) when set, v2 (`0.10`)
    /// when clear. Only meaningful when [`FLAG_SET_COMPAT`] is
    /// set.
    pub const FLAG_COMPAT_V3: u32 = 1 << 2;
    /// Flag: the `lazy_refcounts=` option was given. When clear,
    /// the lazy-refcounts state is left unchanged.
    pub const FLAG_SET_LAZY: u32 = 1 << 3;
    /// Flag: target lazy-refcounts state is on when set, off when
    /// clear. Only meaningful when [`FLAG_SET_LAZY`] is set.
    pub const FLAG_LAZY_ON: u32 = 1 << 4;

    /// True if magic matches.
    pub fn is_valid(&self) -> bool {
        self.magic == Self::MAGIC
    }
}

/// Result structure for the amend operation.
///
/// Passed by the guest into `call_table.send_amend_result`.
/// Carries the action taken, the resulting version /
/// lazy-refcounts state (so the host can render the success line
/// and the integration baselines can assert the post-amend state
/// without a second probe), and the error code.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct AmendResult {
    /// Magic value (`0x414D5253` = "AMRS").
    pub magic: u32,
    /// Target format echoed back so the host can render the right
    /// output.
    pub target_format: u32,
    /// Action taken. See `ACTION_*`.
    pub action: u32,
    /// Error code. See `ERROR_*`.
    pub error: u32,

    /// qcow2 version (2 or 3) after the amend completes.
    pub resulting_version: u32,
    /// Lazy-refcounts state (0 / 1) after the amend completes.
    pub resulting_lazy_refcounts: u32,

    /// Reserved padding for forward compatibility (zero-init).
    pub _reserved: [u8; 40],
}

impl AmendResult {
    /// Magic value for amend result.
    pub const MAGIC: u32 = 0x414D5253; // "AMRS"

    /// Action: requested options already matched the header;
    /// nothing was rewritten.
    pub const ACTION_NOOP: u32 = 0;
    /// Action: the header was rewritten.
    pub const ACTION_AMENDED: u32 = 1;

    // Error codes are stable: only appended, never reordered.
    pub const ERROR_OK: u32 = 0;
    /// Input is not qcow2 (v1 is qcow2-only).
    pub const ERROR_UNSUPPORTED_FORMAT: u32 = 1;
    /// An unrecognised / unsupported `-o` key reached the guest
    /// (defence in depth; the host CLI rejects most of these
    /// before launching the guest).
    pub const ERROR_INVALID_OPTION: u32 = 2;
    /// `compat=0.10` refused because a v3 incompatible feature is
    /// set (`DIRTY`, `CORRUPT`, `EXTERNAL_DATA`, `COMPRESSION`,
    /// `EXTENDED_L2`).
    pub const ERROR_DOWNGRADE_BLOCKED_FEATURE: u32 = 3;
    /// `compat=0.10` refused because `refcount_bits != 16` (v2
    /// supports 16-bit only; rewriting the refcount tree is out of
    /// v1 scope).
    pub const ERROR_DOWNGRADE_REFCOUNT_WIDTH: u32 = 4;
    /// `lazy_refcounts=on` requested against a v2 image, or while
    /// simultaneously downgrading to v2.
    pub const ERROR_LAZY_REQUIRES_V3: u32 = 5;
    /// The host-probed cross-check (version / features /
    /// refcount_bits / cluster_size) disagreed with the guest's
    /// re-read of the header (defensive, mirrors rebase).
    pub const ERROR_HEADER_MISMATCH: u32 = 6;
    /// `QcowHeader::parse` failed on the staged header.
    pub const ERROR_PARSE_FAILED: u32 = 7;
    /// `INCOMPAT_DIRTY` is set; refuse to amend an image another
    /// writer may hold open.
    pub const ERROR_DIRTY: u32 = 8;
    /// A v2⇔v3 transition would have to relocate the header
    /// extensions / backing string past the end of the header
    /// cluster (or the extension chain is malformed, so the
    /// relocation cannot be bounded). Relocation within the
    /// header cluster is supported; v1 refuses anything beyond.
    pub const ERROR_EXTENSION_RELOCATION_UNSUPPORTED: u32 = 9;
    /// A device write back to the header cluster failed.
    pub const ERROR_WRITE_FAILED: u32 = 10;
    /// Guest scratch buffer was too small for the requested
    /// layout.
    pub const ERROR_SCRATCH_TOO_SMALL: u32 = 11;
    /// Internal size or offset computation overflowed.
    pub const ERROR_INTERNAL_OVERFLOW: u32 = 12;

    /// True if magic matches.
    pub fn is_valid(&self) -> bool {
        self.magic == Self::MAGIC
    }
}

/// Maximum number of ordered actions carried in a single
/// `BitmapConfig` (e.g. `--add --disable`). Generous; real
/// `qemu-img bitmap` invocations use 1–3 actions. The host rejects
/// requests with more than this.
pub const MAX_BITMAP_ACTIONS: usize = 8;
/// Size of the target bitmap-name buffer. Holds a name of up to
/// 1023 bytes (the qemu limit); no trailing NUL is required
/// (`name_len` delimits the used prefix).
pub const BITMAP_NAME_BUF: usize = 1024;
/// Maximum number of `--merge` source bitmaps in a single
/// invocation. Real incremental-backup merges use 1–2 sources.
pub const MAX_MERGE_SOURCES: usize = 8;
/// Size of the concatenated merge-source name pool. Holds e.g. 8
/// short names or ~2 max-length names; the host rejects a total
/// source-name byte-count over this bound.
pub const MERGE_SOURCE_POOL: usize = 2048;

/// Configuration structure for the bitmap operation.
///
/// Written by the host at [`OPERATION_CONFIG_ADDR`] before the
/// guest is launched. The guest reads it via
/// `call_table.get_operation_config`.
///
/// Unlike single-mode operations, `qemu-img bitmap` applies an
/// **ordered, repeatable list of actions** in one invocation (e.g.
/// `--add --disable`), so the config carries an action *list*
/// (`num_actions` + [`actions`](BitmapConfig::actions)) rather than
/// a single mode. There is one positional target **name** (shared
/// by every action); each `ACTION_MERGE` consumes the next entry,
/// in order, from a length-delimited **merge-source pool**.
///
/// The host pre-probes the image header and bitmaps extension and
/// passes a cross-check (the feature words, `virtual_size`,
/// version / refcount width, cluster size, the bitmap-directory
/// location and count); the guest re-parses these itself and
/// validates against them, exactly as resize/amend do, emitting
/// [`ERROR_HEADER_MISMATCH`](BitmapResult::ERROR_HEADER_MISMATCH)
/// on disagreement. `bitmap` reuses the existing
/// `read_output_sector` / `write_output_sector` primitives, so no
/// new address constant or device-I/O pointer is introduced.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct BitmapConfig {
    /// Magic (`0x424D5043` = "BMPC").
    pub magic: u32,
    /// Target format (`ImageFormat as u32`); `Qcow2` in v1.
    pub target_format: u32,
    /// Flags. See `FLAG_*` constants.
    pub flags: u32,
    /// Sector size for I/O (matches host sector_size).
    pub sector_size: u32,

    /// Number of populated entries in `actions` (1..=MAX_BITMAP_ACTIONS).
    pub num_actions: u32,
    /// Target bitmap name length in bytes (1..=1023).
    pub name_len: u32,
    /// Number of populated merge sources (0..=MAX_MERGE_SOURCES).
    pub num_merge_sources: u32,
    /// Padding to align the following `u64` fields.
    pub _pad0: u32,

    /// `--add` granularity in bytes; `0` = format default.
    pub granularity: u64,
    /// Current autoclear feature word; host-probed cross-check.
    pub current_autoclear_features: u64,
    /// Current incompatible feature word; host-probed cross-check.
    pub current_incompatible_features: u64,
    /// Virtual size in bytes; host-probed cross-check.
    pub virtual_size: u64,
    /// Byte offset of the bitmap directory; `0` if there is no
    /// bitmaps extension yet. Host-probed cross-check.
    pub bitmap_directory_offset: u64,
    /// Byte size of the bitmap directory. Host-probed cross-check.
    pub bitmap_directory_size: u64,

    /// Current qcow2 version (2 or 3); host-probed cross-check.
    pub current_version: u32,
    /// Current refcount width in bits; host-probed cross-check.
    pub current_refcount_bits: u32,
    /// qcow2 cluster size in bytes; host-probed cross-check.
    pub cluster_size: u32,
    /// Existing bitmap count (`0` if none); host-probed cross-check.
    pub nb_bitmaps: u32,

    /// Action opcodes, in CLI order. See `ACTION_*`. Entries at and
    /// beyond `num_actions` are `0`.
    pub actions: [u8; MAX_BITMAP_ACTIONS],
    /// Padding to align the name / pool region.
    pub _pad1: [u8; 8],

    /// Target bitmap name (UTF-8, no NUL); `name_len` bytes used.
    pub name: [u8; BITMAP_NAME_BUF],
    /// Byte lengths of each merge source, in order.
    pub merge_source_lens: [u16; MAX_MERGE_SOURCES],
    /// Concatenated merge-source names, delimited by
    /// `merge_source_lens`.
    pub merge_source_pool: [u8; MERGE_SOURCE_POOL],

    /// Reserved padding for forward compatibility (zero-init);
    /// pads the total to a round 3584 bytes.
    pub _reserved: [u8; 384],
}

impl BitmapConfig {
    /// Magic value for bitmap config.
    pub const MAGIC: u32 = 0x424D_5043; // "BMPC"

    /// Action: create a new bitmap (`--add`).
    pub const ACTION_ADD: u8 = 1;
    /// Action: delete a bitmap (`--remove`).
    pub const ACTION_REMOVE: u8 = 2;
    /// Action: clear a bitmap's contents (`--clear`).
    pub const ACTION_CLEAR: u8 = 3;
    /// Action: enable recording into a bitmap (`--enable`).
    pub const ACTION_ENABLE: u8 = 4;
    /// Action: disable recording into a bitmap (`--disable`).
    pub const ACTION_DISABLE: u8 = 5;
    /// Action: merge source bitmap(s) into the target (`--merge`).
    pub const ACTION_MERGE: u8 = 6;

    /// Flag: quiet mode. Host-side only; the guest ignores this bit
    /// (success is silent regardless, matching qemu).
    pub const FLAG_QUIET: u32 = 1 << 0;
    /// Flag: verbose mode. Mirrors the other configs' verbose bit.
    pub const FLAG_VERBOSE: u32 = 1 << 31;

    /// True if magic matches.
    pub fn is_valid(&self) -> bool {
        self.magic == Self::MAGIC
    }
}

/// Compile-time guard: `BitmapConfig` must fit the operation-config
/// region (see [`OPERATION_CONFIG_MAX_SIZE`]).
const _: () = assert!(core::mem::size_of::<BitmapConfig>() <= OPERATION_CONFIG_MAX_SIZE);

/// Result structure for the bitmap operation.
///
/// Passed by the guest into `call_table.send_bitmap_result`. Carries
/// the last applied opcode, how many actions succeeded, and the
/// resulting bitmap count (so the host can render a summary and
/// baselines can assert post-op state without a second probe), plus
/// the error code. `qemu-img bitmap` produces no list output and is
/// silent on success, so there is no per-entry streaming message.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct BitmapResult {
    /// Magic value (`0x424D5253` = "BMRS").
    pub magic: u32,
    /// Target format echoed back so the host can render the right
    /// output.
    pub target_format: u32,
    /// Error code. See `ERROR_*`.
    pub error: u32,
    /// Last applied action opcode (`0` if none). See
    /// [`BitmapConfig`]'s `ACTION_*`.
    pub action: u32,

    /// How many actions succeeded before an error or the end.
    pub actions_applied: u32,
    /// Bitmap count after the operation completed.
    pub resulting_nb_bitmaps: u32,

    /// Reserved padding for forward compatibility (zero-init);
    /// pads the total to 64 bytes.
    pub _reserved: [u8; 40],
}

impl BitmapResult {
    /// Magic value for bitmap result.
    pub const MAGIC: u32 = 0x424D_5253; // "BMRS"

    // Error codes are stable: only appended, never reordered.
    /// Success.
    pub const ERROR_OK: u32 = 0;
    /// Input is not qcow2 (v1 is qcow2-only).
    pub const ERROR_UNSUPPORTED_FORMAT: u32 = 1;
    /// qcow2 v2 cannot store dirty bitmaps.
    pub const ERROR_UNSUPPORTED_VERSION: u32 = 2;
    /// `QcowHeader::parse` failed.
    pub const ERROR_PARSE_FAILED: u32 = 3;
    /// The host-probed cross-check disagreed with the guest's
    /// re-read of the header (defensive, mirrors rebase/amend).
    pub const ERROR_HEADER_MISMATCH: u32 = 4;
    /// A remove/clear/enable/disable/merge named a bitmap that does
    /// not exist.
    pub const ERROR_BITMAP_NOT_FOUND: u32 = 5;
    /// `--add` with an already-existing name.
    pub const ERROR_BITMAP_EXISTS: u32 = 6;
    /// An `in_use`/inconsistent bitmap was targeted by an action
    /// other than `--remove` (only remove is allowed; no `--force`).
    pub const ERROR_BITMAP_IN_USE: u32 = 7;
    /// Name longer than 1023 bytes.
    pub const ERROR_NAME_TOO_LONG: u32 = 8;
    /// Granularity bits outside `9..=31`.
    pub const ERROR_GRANULARITY_RANGE: u32 = 9;
    /// Would exceed 65535 bitmaps.
    pub const ERROR_TOO_MANY_BITMAPS: u32 = 10;
    /// Cluster allocation failed / bitmap too large for the
    /// granularity.
    pub const ERROR_NO_SPACE: u32 = 11;
    /// A device write back to the image failed.
    pub const ERROR_WRITE_FAILED: u32 = 12;
    /// A device read from the image failed.
    pub const ERROR_READ_FAILED: u32 = 13;
    /// Guest scratch buffer was too small for the requested layout.
    pub const ERROR_SCRATCH_TOO_SMALL: u32 = 14;
    /// Internal size or offset computation overflowed.
    pub const ERROR_INTERNAL_OVERFLOW: u32 = 15;
    /// A `--merge` source bitmap does not exist.
    pub const ERROR_MERGE_SOURCE_NOT_FOUND: u32 = 16;
    /// Reserved for a deferred action path (e.g. cross-file
    /// `--merge -b`, or an action the planner does not yet
    /// implement). Kept reserved even if unused at freeze time.
    pub const ERROR_UNSUPPORTED_ACTION: u32 = 17;
    /// qcow2 refcount width != 16; v1 reuses the 16-bit-only
    /// allocator and refuses other widths.
    pub const ERROR_UNSUPPORTED_REFCOUNT_WIDTH: u32 = 18;
    /// A `--merge` was requested between two bitmaps whose geometry
    /// is incompatible (unequal granularity, hence unequal bit-count
    /// / bitmap-table size). qemu requires equal granularity to
    /// merge; v1 refuses rather than resampling.
    pub const ERROR_INCOMPATIBLE_MERGE: u32 = 19;

    /// True if magic matches.
    pub fn is_valid(&self) -> bool {
        self.magic == Self::MAGIC
    }
}

/// Configuration structure for the bench operation.
///
/// Passed by the host into the guest's operation-config region and
/// cast by the bench guest op. Unlike [`BitmapConfig`],
/// bench carries **pure CLI parameters — deliberately no host-probed
/// image cross-checks**: bench runs on all five input formats and the
/// guest derives `image_size` from its own format parse, so there is
/// nothing the host can probe without host-side parsing that the
/// security model exists to avoid.
///
/// Field additions must go into `_reserved`, never reorder
/// existing fields (the host writes the struct field-by-field at
/// explicit byte offsets).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct BenchConfig {
    /// Magic (`0x424E4348` = "BNCH").
    pub magic: u32,
    /// Flags. See `FLAG_*`.
    pub flags: u32,
    /// Number of requests (1..=0x7fffffff, validated host-side).
    pub count: u32,
    /// Requested queue depth. Echoed in the header line and JSON
    /// only; the guest ignores it — execution is serial, because
    /// the guest virtio driver has one request slot and the host
    /// services descriptors in order (see `docs/bench.md`).
    pub depth: u32,

    /// Bytes per request (1..=BENCH_MAX_BUFSIZE).
    pub bufsize: u64,
    /// Raw step; `0` means "= bufsize" (`crates/bench`
    /// `effective_step()` — the guest resolves it, keeping the
    /// wrap arithmetic in one place).
    pub step: u64,
    /// Initial offset, raw and unwrapped (first request uses it
    /// as-is, matching qemu).
    pub offset: u64,

    /// Flush every N completions; `0` = never. Nonzero only with
    /// FLAG_WRITE (validated host-side).
    pub flush_interval: u32,
    /// Write-pattern byte in the low 8 bits.
    pub pattern: u32,
    /// Input format hint (`ImageFormat as u32`); the guest
    /// verifies against its own parse.
    pub target_format: u32,
    /// Sector size for I/O (matches host sector_size).
    pub sector_size: u32,

    /// Reserved padding for forward compatibility (zero-init);
    /// pads the total to a round 128 bytes.
    pub _reserved: [u8; 72],
}

impl BenchConfig {
    /// Magic value for bench config.
    pub const MAGIC: u32 = 0x424E_4348; // "BNCH"

    /// Flag: write test (`-w`). When clear, bench reads.
    pub const FLAG_WRITE: u32 = 1 << 0;
    /// Flag: skip the terminal drain/flush (`--no-drain`).
    pub const FLAG_NO_DRAIN: u32 = 1 << 1;
    /// Flag: verbose mode. Mirrors the other configs' verbose bit.
    pub const FLAG_VERBOSE: u32 = 1 << 31;

    /// True if magic matches.
    pub fn is_valid(&self) -> bool {
        self.magic == Self::MAGIC
    }
}

/// Compile-time guard: `BenchConfig` must fit the operation-config
/// region (see [`OPERATION_CONFIG_MAX_SIZE`]).
const _: () = assert!(core::mem::size_of::<BenchConfig>() <= OPERATION_CONFIG_MAX_SIZE);

/// Result structure for the bench operation.
///
/// Passed by the guest into `call_table.send_bench_result`. Mirrors
/// [`BitmapResult`]: numeric-only, the host renders any human-readable
/// summary from these codes.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct BenchResult {
    /// Magic (`0x424E5253` = "BNRS").
    pub magic: u32,
    /// Error code. See `ERROR_*`.
    pub error: u32,

    /// Requests fully completed (== count on success; the count
    /// reached when a mid-run request failed otherwise).
    pub requests_completed: u64,
    /// Flushes issued (`crates/bench` `total_flushes()` on
    /// success).
    pub flushes_issued: u64,
    /// Error detail: the byte offset of the failing request for
    /// the I/O errors, else 0.
    pub error_detail: u64,

    /// Reserved padding for forward compatibility (zero-init);
    /// pads the total to 64 bytes.
    pub _reserved: [u8; 32],
}

impl BenchResult {
    /// Magic value for bench result.
    pub const MAGIC: u32 = 0x424E_5253; // "BNRS"

    // Error codes are stable: only appended, never reordered.
    /// Success.
    pub const ERROR_OK: u32 = 0;
    /// Magic/flag validation failed in the guest.
    pub const ERROR_BAD_CONFIG: u32 = 1;
    /// Input format is not supported by bench.
    pub const ERROR_UNSUPPORTED_FORMAT: u32 = 2;
    /// The guest's format parse failed.
    pub const ERROR_PARSE_FAILED: u32 = 3;
    /// A device read from the image failed.
    pub const ERROR_IO_READ: u32 = 4;
    /// A device write back to the image failed.
    pub const ERROR_IO_WRITE: u32 = 5;
    /// A flush (`fsync_input`) of the image failed.
    pub const ERROR_IO_FLUSH: u32 = 6;
    /// A write test was requested against an image the guest cannot
    /// write. `error_detail` carries a small, stable gate-id enum
    /// identifying which envelope check refused the image. The host
    /// (`map_bench_error`) renders each id as a short reason:
    ///
    /// - `0` — the format itself has no write support (a
    ///   non-{raw,qcow2} family reaching the guest under `-w`).
    /// - `1` — qcow2 `refcount_bits != 16` (only 16-bit is supported).
    /// - `2` — qcow2 compression feature set, or an unknown
    ///   incompatible-features bit beyond the ones bench recognises
    ///   (also raised mid-run if a compressed L2 entry is hit).
    /// - `3` — qcow2 extended-L2 (subcluster) feature.
    /// - `4` — qcow2 external data file.
    /// - `5` — qcow2 LUKS / encryption.
    /// - `6` — qcow2 dirty / corrupt incompatible bits.
    /// - `7` — qcow2 has internal snapshots (`nb_snapshots > 0`);
    ///   bench overwrites in place and must not corrupt shared
    ///   clusters. Also used mid-run if an allocated cluster is found
    ///   without `OFLAG_COPIED` (a snapshot-shared cluster).
    ///
    /// The bench guest op mirrors these ids in its `wgate` const block;
    /// the two lists must stay in sync.
    pub const ERROR_WRITE_UNSUPPORTED: u32 = 7;
    /// A qcow2 allocating write could not obtain a free cluster: the
    /// refcount table is full even after preemptive refcount growth,
    /// or the growth envelope itself overflowed (the host renders
    /// "image too large for in-place bench write").
    pub const ERROR_ALLOC_EXHAUSTED: u32 = 8;
    /// The qcow2 write planner (`crates/qcow2-write`) refused a cluster
    /// as internally inconsistent: an unknown L1/L2 entry bit pattern
    /// (including the v3 all-zeroes flag — issue #432 territory), a
    /// staged-refcount inconsistency, missing refcount coverage, a
    /// staging mismatch, or a defensive backing-fill refusal after the
    /// op's copy-on-write resubmit. Appended when bench moved onto
    /// the qcow2-write crate, for the crate classification refusals
    /// bench had no prior rendering for. The host renders "image
    /// metadata is inconsistent".
    pub const ERROR_IMAGE_INCONSISTENT: u32 = 9;

    /// True if magic matches.
    pub fn is_valid(&self) -> bool {
        self.magic == Self::MAGIC
    }
}

/// Configuration structure for the commit operation.
///
/// Written by the host at [`OPERATION_CONFIG_ADDR`] before the
/// guest is launched. The guest reads it via
/// `call_table.get_operation_config`.
///
/// The overlay is attached as input device slot 0, opened RW
/// (the guest uses `write_input_sector(0, ...)` for the
/// overlay-clear pass). The backing being committed into is the
/// output device. Slots `backing_chain_first ..
/// backing_chain_first + backing_chain_count` carry the
/// backing's own ancestor chain, if any.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct CommitConfig {
    /// Magic (`0x434F4D4D` = "COMM").
    pub magic: u32,
    /// Overlay format (`ImageFormat as u32`).
    pub overlay_format: u32,
    /// Backing format (`ImageFormat as u32`).
    pub backing_format: u32,
    /// Flags. See `FLAG_*` constants.
    pub flags: u32,

    /// Sector size for I/O (matches host sector_size).
    pub sector_size: u32,
    /// qcow2 cluster size of the overlay (from its existing
    /// header). 0 if the overlay isn't qcow2.
    pub overlay_cluster_size: u32,
    /// qcow2 cluster size of the backing (from its existing
    /// header). 0 if the backing isn't qcow2.
    pub backing_cluster_size: u32,
    /// Reserved padding.
    pub _pad: u32,

    /// Overlay virtual size in bytes (from the existing header).
    pub overlay_virtual_size: u64,
    /// Backing virtual size in bytes (from the existing header).
    pub backing_virtual_size: u64,

    /// First input device slot belonging to the backing's own
    /// ancestor chain (typically slot 1, immediately after the
    /// overlay at slot 0).
    pub backing_chain_first: u32,
    /// Number of input devices in the backing's ancestor chain.
    /// 0 if the backing has no parents of its own.
    pub backing_chain_count: u32,

    /// Reserved padding for forward compatibility (zero-init).
    pub _reserved: [u8; 64],
}

impl CommitConfig {
    /// Magic value for commit config.
    pub const MAGIC: u32 = 0x434F4D4D; // "COMM"

    /// Flag: quiet mode. Host-side only; the guest ignores this
    /// bit.
    pub const FLAG_QUIET: u32 = 1 << 0;

    /// True if magic matches.
    pub fn is_valid(&self) -> bool {
        self.magic == Self::MAGIC
    }
}

/// Result structure for the commit operation.
///
/// Passed by the guest into `call_table.send_commit_result`.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct CommitResult {
    /// Magic value (`0x434F5253` = "CORS").
    pub magic: u32,
    /// Overlay format echoed back so the host can render the
    /// right output.
    pub overlay_format: u32,
    /// Backing format echoed back so the host can render the
    /// right output.
    pub backing_format: u32,
    /// Error code. See `ERROR_*`.
    pub error: u32,

    /// Number of overlay clusters (overlay-cluster-size units)
    /// whose data was written into the backing.
    pub clusters_committed: u64,
    /// Total bytes written into the backing.
    pub bytes_committed: u64,
    /// Number of overlay L2 entries cleared as part of the
    /// overlay-clear pass.
    pub overlay_clusters_cleared: u64,

    /// Reserved padding for forward compatibility (zero-init).
    pub _reserved: [u8; 56],
}

impl CommitResult {
    /// Magic value for commit result.
    pub const MAGIC: u32 = 0x434F5253; // "CORS"

    // Error codes are stable: only appended, never reordered.
    pub const ERROR_OK: u32 = 0;
    /// Overlay or backing is not a format we accept for commit
    /// (qcow2 v2/v3 and vmdk monolithicSparse only in v1).
    pub const ERROR_UNSUPPORTED_FORMAT: u32 = 1;
    /// Overlay has no backing reference.
    pub const ERROR_NO_BACKING: u32 = 2;
    /// The qcow2 overlay has the external-data-file incompatible
    /// feature. A backing with the feature has its own code,
    /// [`Self::ERROR_BACKING_EXTERNAL_DATA_FILE`], so the refusal
    /// names the image that owns the data file. qemu-img commits
    /// either shape; instar refuses both.
    pub const ERROR_EXTERNAL_DATA_FILE: u32 = 3;
    /// Overlay or backing is LUKS-wrapped. v1 of commit
    /// refuses; a future plan can lift this.
    pub const ERROR_LUKS_UNSUPPORTED: u32 = 4;
    /// Backing's virtual size is smaller than the highest
    /// cluster the overlay has allocated.
    pub const ERROR_BACKING_TOO_SMALL: u32 = 5;
    /// Overlay's virtual size exceeds the backing's. Commit
    /// refuses.
    pub const ERROR_OVERLAY_LARGER_THAN_BACKING: u32 = 6;
    /// Overlay's or backing's header changed during the
    /// operation (defensive read-back check).
    pub const ERROR_HEADER_MISMATCH: u32 = 7;
    /// Overlay's metadata is internally inconsistent (e.g.
    /// `INCOMPAT_DIRTY` or `INCOMPAT_CORRUPT` set; cluster size
    /// of zero). Distinct from [`Self::ERROR_HEADER_MISMATCH`]
    /// because the host can render which file is at fault.
    pub const ERROR_OVERLAY_CORRUPT: u32 = 8;
    /// Backing's metadata is internally inconsistent.
    pub const ERROR_BACKING_CORRUPT: u32 = 9;
    /// Guest scratch buffer was too small for the requested
    /// layout. Indicates either an image larger than v1
    /// supports or a planner-side accounting bug.
    pub const ERROR_SCRATCH_TOO_SMALL: u32 = 10;
    /// Backing allocator exhausted every existing refcount
    /// block (qcow2) or grain table (vmdk). v1 doesn't yet
    /// append new ones; the user can fall back to
    /// `qemu-img commit` or run `qemu-img check -r` on the
    /// backing to reclaim leaked clusters.
    pub const ERROR_REFCOUNT_EXHAUSTED: u32 = 11;
    /// Format-specific parser (`QcowHeader::parse`,
    /// `Vmdk4HeaderFull::parse`) failed to interpret the
    /// staged header bytes.
    pub const ERROR_PARSE_FAILED: u32 = 12;
    /// Internal size or offset computation overflowed.
    /// Surfaces planner-side `Overflow` and guest-side
    /// arithmetic checks. Distinct from
    /// [`Self::ERROR_PARSE_FAILED`] because the cause is a
    /// host or guest bug, not a malformed image.
    pub const ERROR_INTERNAL_OVERFLOW: u32 = 13;
    /// The backing file has internal snapshots
    /// (`nb_snapshots > 0`). A commit that wrote into the
    /// backing without COWing snapshot-shared clusters or L2
    /// tables would silently corrupt the snapshots (GitHub
    /// issue #420), so this was once refused. The commit op now
    /// copies-on-write into the backing, so this code no longer
    /// fires; it remains only as the defensive mapping for
    /// `qcow2_write::Gate::HasSnapshots` (codes are append-only,
    /// never reused).
    pub const ERROR_BACKING_HAS_SNAPSHOTS: u32 = 14;
    /// The overlay has internal snapshots (`nb_snapshots > 0`).
    /// The post-commit overlay-clear pass zeroes active L2
    /// entries and decrements the data clusters they reference
    /// without accounting for the snapshot's reference, leaving
    /// snapshot-shared clusters at `refcount=0 reference=1`
    /// (proven by a parity test against qemu-img, which stays
    /// check-clean on the same shape). This is the overlay-side
    /// sibling of issue #420 (issue #423), and was once refused.
    /// The commit op now skips the clear pass when the overlay
    /// carries snapshots, preserving them as qemu-img does, and
    /// no longer emits this code; it is kept because codes are
    /// append-only, never reused.
    pub const ERROR_OVERLAY_HAS_SNAPSHOTS: u32 = 15;
    /// The backing file's header carries feature bits the
    /// commit write envelope does not support: the zstd
    /// compression-type bit or any unknown incompatible bit
    /// (`qcow2_write::Gate::UnknownIncompatible`). The qcow2
    /// spec requires refusing unknown incompatible bits; commit
    /// previously proceeded in violation of the spec. Refused
    /// before any staging or mutation.
    pub const ERROR_BACKING_UNSUPPORTED: u32 = 16;
    /// The backing file's metadata is inconsistent as a write
    /// substrate: a sparse (non-contiguous) refcount table,
    /// reserved bits in refcount-table/L1/L2 entries,
    /// snapshot-shared or refcount-zero clusters on an image
    /// whose header says `nb_snapshots == 0`, or refcounts
    /// outside the staged refblock set. Staging-time refusals
    /// (the sparse-RT gate — a sparse refcount table was a live
    /// corruption before commit moved onto qcow2-write, GitHub
    /// issue #428) leave the backing
    /// byte-untouched; mid-loop classification refusals leave
    /// previously committed cluster data in place, the same
    /// posture as [`Self::ERROR_REFCOUNT_EXHAUSTED`].
    pub const ERROR_BACKING_INCONSISTENT: u32 = 17;
    /// The qcow2 backing being committed into has the
    /// external-data-file incompatible feature. The overlay's own
    /// data-file refusal is [`Self::ERROR_EXTERNAL_DATA_FILE`]; this
    /// one was split out of it because reporting the backing's data
    /// file under the overlay's name sent the user to an image with
    /// no data file at all (GitHub issue #815). Refused before any
    /// staging or mutation.
    pub const ERROR_BACKING_EXTERNAL_DATA_FILE: u32 = 18;

    /// True if magic matches.
    pub fn is_valid(&self) -> bool {
        self.magic == Self::MAGIC
    }
}

// ============================================================================
// Chain configuration structures (for multi-device/backing chain operations)
// ============================================================================

/// Maximum number of devices in a backing chain.
pub const MAX_CHAIN_DEVICES: usize = 16;

/// Maximum number of independent backing chains a single
/// [`ChainConfig`] can describe. Equal to [`MAX_CHAIN_DEVICES`]
/// because the degenerate case is one chain per device.
pub const MAX_CHAIN_SEGMENTS: usize = MAX_CHAIN_DEVICES;

/// Maximum number of extents a single [`ChainConfig`] can describe.
///
/// This bounds the extent table, not the device array: a VMDK
/// descriptor and all of its extents are attached as one device and the
/// extents are found through [`ChainConfig::extents`], so an extent
/// costs a table entry rather than a device slot.
///
/// The limit is what the page holds. At 32 bytes an entry, 64 extents
/// is 2048 bytes of the space between [`CHAIN_CONFIG_ADDR`] and
/// [`VMM_PARAMS_ADDR`], and it covers 128 GiB of image at qemu's 2 GiB
/// default extent size. qemu has no equivalent limit, so a descriptor
/// declaring more extents than this is refused with a message naming
/// the bound; raising it means moving the config region, not editing
/// this line.
pub const MAX_CHAIN_EXTENTS: usize = 64;

/// One independent backing chain inside a [`ChainConfig`]'s device
/// array.
///
/// The pair is exactly the `chain_start` / `chain_len` arguments the
/// guest hands its chain reader for the slots in this range: the
/// devices at `first .. first + count` are one chain, `first` is its
/// top image, and no device outside the range is behind any device
/// inside it.
///
/// An external data device -- a qcow2's data file -- stays inside its
/// owner's segment, in the slot immediately after the owner, but it is
/// not a layer of the chain. It carries
/// [`ChainDeviceInfo::FLAG_DATA_DEVICE`], the reader reaches it only
/// through its owner's
/// [`data_device_idx`](ChainDeviceInfo::data_device_idx), and a walk
/// down the chain steps over it: nothing is behind a data device, and
/// it is behind nothing. Reading it as the layer under its owner served
/// the data file's bytes for every cluster the owner leaves unallocated
/// (issue #792). [`ChainConfig::data_devices_are_owned`] is the rule
/// for where marked devices may sit.
///
/// `device_count` alone cannot carry this: it bounds a flat array,
/// and an operation reading two images at once packs both chains
/// into that one array.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct ChainSegment {
    /// Index in [`ChainConfig::devices`] of this chain's top image.
    pub first: u32,

    /// Number of devices in this chain, counting the top image.
    /// Never zero in a config the guest accepts.
    pub count: u32,
}

impl ChainSegment {
    /// Create an empty segment.
    pub const fn new() -> Self {
        Self { first: 0, count: 0 }
    }

    /// True if `segments` tiles `[0, device_count)` exactly: at least
    /// one segment, none of them empty, in ascending order, with no
    /// gap and no overlap.
    ///
    /// Both halves of the ABI check against this one rule — the host
    /// before it writes the config, the guest before it walks the
    /// device array — so a segmentation the host considers sound
    /// cannot be one the guest refuses.
    ///
    /// An empty slice is unsound rather than "one chain spanning
    /// everything". That matters: all-zero segmentation is what a
    /// host that never learned about segments leaves behind, so
    /// treating it as a default would compose a differencing child
    /// against whatever happened to follow it in the array, silently
    /// and undetectably.
    pub fn covers(segments: &[Self], device_count: usize) -> bool {
        if segments.is_empty() {
            return false;
        }
        let mut next = 0usize;
        for seg in segments {
            if seg.count == 0 || seg.first as usize != next {
                return false;
            }
            next = match next.checked_add(seg.count as usize) {
                Some(end) => end,
                None => return false,
            };
        }
        next == device_count
    }
}

/// One extent of a multi-extent image, in [`ChainConfig::extents`].
///
/// A VMDK descriptor and its extents are attached as a single device
/// whose bytes are the extent files laid end to end, so a read is
/// served by finding the extent covering the wanted virtual offset and
/// reading at `device_offset + (offset - that extent's virtual base)`.
/// A device's entries are in descriptor order, which is virtual-offset
/// order: the first extent's virtual base is zero and each later
/// extent's base is the sum of the spans before it.
///
/// `virtual_span` is carried rather than derived from `file_length`
/// because the two differ. A sparse extent holds its own header, grain
/// directory and grain tables and is shorter on disk than the span it
/// covers, and a descriptor may declare any span it likes -- the
/// corpus has an image declaring 3.96 GiB extents under
/// `twoGbMaxExtentSparse` -- so the declared sector count is the only
/// thing that puts the next extent's base in the right place.
///
/// `kind` is carried rather than worked out by the guest because
/// nothing else in the entry can decide it. The descriptor's extent
/// line says whether a file is raw sectors or a sparse image, and qemu
/// believes the line. A guest that looked for a sparse header at the
/// start of the file would parse a flat extent whose first sector
/// happens to hold one, and a guest that compared the two lengths
/// would read a sparse extent padded out to its span as raw sectors.
/// Either way one file would mean different bytes to instar and to
/// qemu, which is the confusion a converter must not have.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct ChainExtent {
    /// Byte offset within the device where this extent's file begins.
    pub device_offset: u64,

    /// Length in bytes of the extent's own file. For a sparse extent
    /// this is where its metadata and grains live, not how much of the
    /// virtual disk it covers.
    ///
    /// A measurement of a file that exists: the host opened it to
    /// attach it. [`OutputExtent::reserved_length`] is the write
    /// side's field of the same width and is the other thing, a budget
    /// for a file not yet created, which is why it is not called this.
    pub file_length: u64,

    /// Bytes of the virtual disk this extent covers, from the sector
    /// count the descriptor declares for it.
    pub virtual_span: u64,

    /// How the file holds its span: [`Self::KIND_FLAT`] or
    /// [`Self::KIND_SPARSE`], from the type on the descriptor's extent
    /// line. Zero is neither, so an entry whose writer never stated a
    /// kind is refused rather than read as one of them.
    pub kind: u32,

    /// Reserved, zero. Stated rather than left as padding so that all
    /// 32 bytes of the entry are named.
    pub _reserved: u32,
}

impl ChainExtent {
    /// The file is the extent's sectors, byte for byte from its start.
    /// Bytes of the span past the end of the file read as zeros.
    pub const KIND_FLAT: u32 = 1;

    /// The file is a sparse VMDK image of its own covering only this
    /// extent's span: a header, a grain directory and grain tables,
    /// with every offset in them counted from the start of the file.
    pub const KIND_SPARSE: u32 = 2;

    /// Create an empty extent.
    pub const fn new() -> Self {
        Self {
            device_offset: 0,
            file_length: 0,
            virtual_span: 0,
            kind: 0,
            _reserved: 0,
        }
    }

    /// Whether the entry states a kind the reader knows.
    pub fn has_known_kind(&self) -> bool {
        self.kind == Self::KIND_FLAT || self.kind == Self::KIND_SPARSE
    }
}

/// Information about a single device in the backing chain.
///
/// This structure provides metadata about each image in the chain,
/// allowing operations to understand the format and capabilities of
/// each device without parsing image headers.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct ChainDeviceInfo {
    /// Detected format (ImageFormat as u32)
    pub format: u32,

    /// Feature flags from the info operation (the `InfoResult::FLAG_*`
    /// bits), plus [`Self::FLAG_DATA_DEVICE`], which only the host sets.
    pub flags: u32,

    /// Virtual size in bytes
    pub virtual_size: u64,

    /// Actual/disk size in bytes
    pub actual_size: u64,

    /// Cluster size in bytes (0 for raw images)
    pub cluster_size: u32,

    /// Device index holding this device's cluster data.
    /// 0 = data is in this device itself (normal case).
    /// Non-zero = device index of the external data file.
    /// Used for QCOW2 images with external data files where
    /// metadata (L1/L2/refcounts) and cluster data are separate.
    /// The device it names carries [`Self::FLAG_DATA_DEVICE`].
    ///
    /// Zero for a VMDK descriptor, whose extents are not devices: they
    /// are the entries the extent table gives it, through
    /// [`Self::first_extent`] and [`Self::extent_count`].
    pub data_device_idx: u32,

    /// Index in [`ChainConfig::extents`] of this device's first extent.
    /// Its slice of the table is [`Self::extent_count`] entries from
    /// there, in ascending virtual-offset order.
    pub first_extent: u32,

    /// Number of entries in [`ChainConfig::extents`] this device owns,
    /// starting at [`Self::first_extent`].
    ///
    /// Zero, with `first_extent` zero as well, for a device that is a
    /// single file -- which is every device except a VMDK descriptor
    /// attached together with its extents. Zero is unambiguous because
    /// a device described by the extent table always has at least one
    /// entry, so this field alone decides whether a read goes through
    /// the table or straight to the device's own bytes.
    pub extent_count: u32,
}

impl ChainDeviceInfo {
    /// The device is an external data device -- a qcow2's data file --
    /// and not a layer of the chain.
    ///
    /// The host sets this on every data device it attaches, and the
    /// info operation never sets it: it describes the device's role in
    /// this chain, which only the host knows, not anything the device's
    /// own bytes say. The bit sits at the top of `flags`, well clear of
    /// the `InfoResult::FLAG_*` bits that share the field, and the host
    /// clears it from the flags an info operation reports, so an image
    /// cannot mark itself.
    ///
    /// Without the mark a data device is indistinguishable from a raw
    /// backing file in the slot after its owner, and the chain reader
    /// read it as one (issue #792). See [`ChainSegment`] for the layout
    /// and [`ChainConfig::data_devices_are_owned`] for the rule the guest
    /// checks it against.
    pub const FLAG_DATA_DEVICE: u32 = 1 << 31;

    /// Create a new empty device info
    pub const fn new() -> Self {
        Self {
            format: 0,
            flags: 0,
            virtual_size: 0,
            actual_size: 0,
            cluster_size: 0,
            data_device_idx: 0,
            first_extent: 0,
            extent_count: 0,
        }
    }

    /// Get the detected format
    pub fn detected_format(&self) -> ImageFormat {
        ImageFormat::from_u32(self.format)
    }

    /// Check if this device has a backing file
    pub fn has_backing_file(&self) -> bool {
        (self.flags & InfoResult::FLAG_HAS_BACKING_FILE) != 0
    }

    /// Check if this device is encrypted
    pub fn is_encrypted(&self) -> bool {
        (self.flags & InfoResult::FLAG_ENCRYPTED) != 0
    }

    /// Check if this device has compressed clusters
    pub fn is_compressed(&self) -> bool {
        (self.flags & InfoResult::FLAG_COMPRESSED) != 0
    }

    /// Check if this device has an external data file on another device.
    /// When true, standard cluster reads should go to `data_device_idx`
    /// instead of this device.
    pub fn has_external_data_device(&self) -> bool {
        self.data_device_idx != 0
    }

    /// Whether this device is an external data device rather than a
    /// layer of the chain; see [`Self::FLAG_DATA_DEVICE`].
    pub fn is_data_device(&self) -> bool {
        (self.flags & Self::FLAG_DATA_DEVICE) != 0
    }
}

/// Configuration for backing chain operations.
///
/// This structure is written to CHAIN_CONFIG_ADDR by the VMM when
/// an operation involves a backing chain. It provides metadata about
/// all devices in the chain, allowing operations to understand the
/// chain structure without parsing image headers.
///
/// Device indices match the call table device indices:
/// - Device 0: top/primary image
/// - Devices 1..N-1: backing files in order (closer to base = higher index)
///
/// An operation that reads two images at once (`compare`, or `rebase`
/// with a new backing chain) packs both chains into the one array, so
/// `device_count` is a bound on the array and says nothing about how
/// long any one device's chain is. `segments` is what says that; see
/// [`ChainSegment`] and [`ChainConfig::segment_of`].
///
/// # Size and ConfigResult.len
///
/// `CHAIN_CONFIG_MAX_SIZE` is the whole page the structure is written
/// into, which is larger than the structure itself; the compile-time
/// assert below this definition is what keeps it inside the page.
/// Guest code should use `device_count` for how many device entries are
/// valid and `extent_count` for how much of the extent table is, not
/// `ConfigResult.len`.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct ChainConfig {
    /// Magic number to verify config is valid (0x4348414E = "CHAN")
    pub magic: u32,

    /// Number of devices in the chain (1 = no backing files)
    pub device_count: u32,

    /// Structure version for future extensibility (currently 4)
    pub version: u32,

    /// Number of valid entries in `segments`. Never zero in a config
    /// the guest accepts: a host that has not stated the segmentation
    /// has not described the chain.
    pub segment_count: u32,

    /// Device information array (only first device_count entries are valid)
    pub devices: [ChainDeviceInfo; MAX_CHAIN_DEVICES],

    /// The independent chains the device array holds, in device order
    /// (only the first `segment_count` entries are valid). Together
    /// they tile `[0, device_count)` exactly.
    pub segments: [ChainSegment; MAX_CHAIN_SEGMENTS],

    /// Number of valid entries in `extents`. Zero when no device in
    /// this config was attached as a concatenation of extent files.
    pub extent_count: u32,

    /// The extents of every device attached as a concatenation of
    /// files, in device order (only the first `extent_count` entries
    /// are valid).
    ///
    /// A device names its own run of entries through
    /// [`ChainDeviceInfo::first_extent`] and
    /// [`ChainDeviceInfo::extent_count`]; a device whose
    /// `extent_count` is zero is a single file and is read straight
    /// through. Concatenating extents without publishing their
    /// boundaries would read a sparse split image wrongly and
    /// silently, because each sparse extent's grain directory and
    /// grain tables cover only that extent's own span: the table is
    /// what lets the guest find each extent's metadata at its own
    /// base.
    pub extents: [ChainExtent; MAX_CHAIN_EXTENTS],

    /// Reserved for future use (flags, etc.)
    pub _reserved: [u8; 64],
}

// Compile-time check: the chain config must fit the page it is written
// into. The region starts at CHAIN_CONFIG_ADDR and the next one begins at
// VMM_PARAMS_ADDR, so a structure past that bound would have the guest
// reading its own tail out of the VMM parameter page. A field added to
// ChainConfig or an extent added to the table fails the build here rather
// than at run time.
const _: () = assert!(
    core::mem::size_of::<ChainConfig>() <= VMM_PARAMS_ADDR - CHAIN_CONFIG_ADDR,
    "ChainConfig does not fit the page reserved for it at CHAIN_CONFIG_ADDR"
);

impl ChainConfig {
    /// Magic value for chain config
    pub const MAGIC: u32 = 0x4348414E; // "CHAN"

    /// Current structure version (3 = segment_count / segments fields,
    /// 4 = data devices carry [`ChainDeviceInfo::FLAG_DATA_DEVICE`],
    /// 5 = the extent table, and the slice of it each device names).
    ///
    /// Version 4 changes no field offset. It is a new version anyway
    /// because the two sides would otherwise disagree about the same
    /// bytes without either noticing: a version 3 guest handed a
    /// version 4 config ignores the mark and reads the data file as the
    /// layer under its owner (issue #792), and a version 3 host writes
    /// data devices unmarked. The bump turns that skew into a refusal.
    ///
    /// Version 5 does move field offsets, unlike version 4: a device
    /// entry grew the two fields naming its extents, so the segment
    /// array and everything after it sit further along. A guest reading
    /// the new layout as the old one would take a segment's `first`
    /// from the middle of a device entry, which is the silent misparse
    /// the version check exists to turn into a refusal.
    pub const VERSION: u32 = 5;

    /// Create a new empty chain config
    pub const fn new() -> Self {
        Self {
            magic: Self::MAGIC,
            device_count: 0,
            version: Self::VERSION,
            segment_count: 0,
            devices: [ChainDeviceInfo::new(); MAX_CHAIN_DEVICES],
            segments: [ChainSegment::new(); MAX_CHAIN_SEGMENTS],
            extent_count: 0,
            extents: [ChainExtent::new(); MAX_CHAIN_EXTENTS],
            _reserved: [0; 64],
        }
    }

    /// Create a config whose `device_count` devices form one chain:
    /// device 0 is the top image and each following device is behind
    /// the one before it. This is every operation that reads a single
    /// image and its ancestors.
    pub const fn single_chain(device_count: u32) -> Self {
        let mut config = Self::new();
        config.device_count = device_count;
        config.segment_count = 1;
        config.segments[0] = ChainSegment {
            first: 0,
            count: device_count,
        };
        config
    }

    /// Check if config is valid (correct magic, a version this build
    /// understands, and at least one device).
    ///
    /// The version check is the whole of the skew defence. Operation
    /// binaries are separate files the host loads at run time, so a
    /// guest built against one layout can be handed a config written
    /// in another; without this, a field added at an offset the guest
    /// reads as something else is a silent misparse rather than a
    /// refusal. Every guest reader gates on `is_valid`, so putting it
    /// here covers all of them.
    pub fn is_valid(&self) -> bool {
        self.magic == Self::MAGIC && self.version == Self::VERSION && self.device_count > 0
    }

    /// The chain the device at `dev_idx` belongs to, or `None` if no
    /// declared segment covers it.
    ///
    /// The returned pair is what the chain reader is handed for this
    /// device, so a caller asking "how many devices are behind me"
    /// through `count` and a chain-relative offset asks the identical
    /// question the reader answers.
    pub fn segment_of(&self, dev_idx: usize) -> Option<ChainSegment> {
        let declared = (self.segment_count as usize).min(MAX_CHAIN_SEGMENTS);
        for seg in &self.segments[..declared] {
            let first = seg.first as usize;
            if seg.count > 0 && dev_idx >= first && dev_idx - first < seg.count as usize {
                return Some(*seg);
            }
        }
        None
    }

    /// True if the declared segmentation tiles `[0, device_count)`
    /// exactly, where `device_count` is the number of device slots
    /// the caller is about to walk.
    ///
    /// Callers pass their own device count rather than reading
    /// `self.device_count`, because an operation may walk a prefix of
    /// the array (the LUKS-wrapped inner image in `convert`), and a
    /// segmentation that covers the whole array would not describe
    /// the prefix.
    pub fn segmentation_covers(&self, device_count: usize) -> bool {
        let declared = self.segment_count as usize;
        if declared == 0 || declared > MAX_CHAIN_SEGMENTS {
            return false;
        }
        ChainSegment::covers(&self.segments[..declared], device_count)
    }

    /// True if every device marked [`ChainDeviceInfo::FLAG_DATA_DEVICE`]
    /// in the first `device_count` slots sits where the host puts a data
    /// device, and every `data_device_idx` names one.
    ///
    /// The host inserts an image's data devices in the slots immediately
    /// after it, inside its segment, and points the image's
    /// `data_device_idx` at the first of them. The chain reader steps
    /// over every marked device, so a mark in the wrong place is a layer
    /// the walk silently drops, and a `data_device_idx` naming an
    /// unmarked device is a layer read as raw extent or data-file bytes.
    /// Neither is something an image can cause -- the host writes both
    /// fields -- so a config that breaks the rule means the host and the
    /// guest disagree about the layout, and is refused rather than read.
    ///
    /// The rule, all of which the host's own layout satisfies:
    ///
    /// * no segment's first device is marked, because the top of a chain
    ///   is never a data device;
    /// * only a qcow2, for its external data file, has a non-zero
    ///   `data_device_idx`, and never one that is itself marked, because
    ///   a data device has no metadata that could point anywhere. A VMDK
    ///   descriptor's extents are not devices: they share the
    ///   descriptor's own device and are named by the extent table, so a
    ///   descriptor pointing at a data device is the host and the guest
    ///   disagreeing about how the image was attached;
    /// * a non-zero `data_device_idx` names the slot immediately after
    ///   its owner, inside `device_count`, and that slot is marked;
    /// * every marked device is claimed by the one owner whose
    ///   `data_device_idx` names it.
    ///
    /// No device can be claimed twice under these rules: two owners
    /// would have to be the same slot's predecessor.
    ///
    /// Callers pass the device count they are about to walk, as for
    /// [`Self::segmentation_covers`].
    pub fn data_devices_are_owned(&self, device_count: usize) -> bool {
        if device_count > MAX_CHAIN_DEVICES {
            return false;
        }
        let devices = &self.devices[..device_count];

        let declared = (self.segment_count as usize).min(MAX_CHAIN_SEGMENTS);
        for seg in &self.segments[..declared] {
            if devices
                .get(seg.first as usize)
                .is_some_and(|top| top.is_data_device())
            {
                return false;
            }
        }

        let mut claimed = [false; MAX_CHAIN_DEVICES];
        for (owner, info) in devices.iter().enumerate() {
            let data = info.data_device_idx as usize;
            if data == 0 {
                continue;
            }
            if info.is_data_device() || !matches!(info.detected_format(), ImageFormat::Qcow2) {
                return false;
            }
            if data != owner + 1 || data >= device_count || !devices[data].is_data_device() {
                return false;
            }
            claimed[data] = true;
        }

        devices
            .iter()
            .zip(claimed.iter())
            .all(|(info, &claimed)| claimed || !info.is_data_device())
    }

    /// The extents the device at `dev_idx` is made of, in virtual-offset
    /// order, or an empty slice for a device that is a single file.
    ///
    /// Empty as well when the device names entries outside the table,
    /// so a caller indexing what this returns stays inside the table
    /// whatever the config says. [`Self::extents_are_sound`] is what
    /// refuses such a config; this only keeps a reader that was never
    /// shown one in bounds.
    pub fn device_extents(&self, dev_idx: usize) -> &[ChainExtent] {
        let Some(info) = self.devices.get(dev_idx) else {
            return &[];
        };
        let declared = (self.extent_count as usize).min(MAX_CHAIN_EXTENTS);
        let first = info.first_extent as usize;
        match first.checked_add(info.extent_count as usize) {
            Some(end) if end <= declared => &self.extents[first..end],
            _ => &[],
        }
    }

    /// True if the extent table describes the first `device_count`
    /// devices the way the host lays a multi-extent image out.
    ///
    /// The host attaches a VMDK descriptor and its extents as one
    /// device and writes one entry per extent, device by device and in
    /// descriptor order within each. The reader finds the extent a
    /// virtual offset falls in by summing spans, and reads that
    /// extent's file at its `device_offset`, so an entry that is
    /// missing, shared between devices, out of order or overlapping
    /// its neighbour is a read of the wrong bytes reported as success.
    /// As with the segmentation and the data device marks, the host
    /// writes every field involved, so a table that breaks the rule is
    /// the host and the guest disagreeing about the layout, and is
    /// refused rather than read.
    ///
    /// The rule, all of which the host's own layout satisfies:
    ///
    /// * `extent_count` fits the table;
    /// * the devices' slices tile the table from its first entry, in
    ///   device order: a device with extents starts where the last one
    ///   ended, and a device with none has a `first_extent` of zero;
    /// * a VMDK descriptor that is a layer of the chain has at least
    ///   one extent, and no other device has any. A descriptor's own
    ///   bytes are text, so without its extents there is nothing of
    ///   its content to read, and reading it straight through would
    ///   serve that text as the disk;
    /// * every entry states a kind, [`ChainExtent::KIND_FLAT`] or
    ///   [`ChainExtent::KIND_SPARSE`];
    /// * within a device the extents' files are in ascending order and
    ///   do not overlap, and none ends past the addressable range;
    /// * within a device the spans sum without overflowing, which is
    ///   what lets the reader add them up unchecked.
    ///
    /// Callers pass the device count they are about to walk, as for
    /// [`Self::segmentation_covers`]. Entries past the last walked
    /// device's slice are not looked at.
    pub fn extents_are_sound(&self, device_count: usize) -> bool {
        if device_count > MAX_CHAIN_DEVICES {
            return false;
        }
        let declared = self.extent_count as usize;
        if declared > MAX_CHAIN_EXTENTS {
            return false;
        }

        let mut next = 0usize;
        for info in &self.devices[..device_count] {
            let count = info.extent_count as usize;
            let is_descriptor = !info.is_data_device()
                && matches!(info.detected_format(), ImageFormat::VmdkDescriptor);
            if count == 0 {
                if is_descriptor || info.first_extent != 0 {
                    return false;
                }
                continue;
            }
            if !is_descriptor || info.first_extent as usize != next {
                return false;
            }
            let end = match next.checked_add(count) {
                Some(end) if end <= declared => end,
                _ => return false,
            };

            let mut file_end = 0u64;
            let mut span_end = 0u64;
            for extent in &self.extents[next..end] {
                if !extent.has_known_kind() || extent.device_offset < file_end {
                    return false;
                }
                file_end = match extent.device_offset.checked_add(extent.file_length) {
                    Some(file_end) => file_end,
                    None => return false,
                };
                span_end = match span_end.checked_add(extent.virtual_span) {
                    Some(span_end) => span_end,
                    None => return false,
                };
            }
            next = end;
        }
        true
    }

    /// Get the number of devices in the chain
    pub fn len(&self) -> usize {
        self.device_count as usize
    }

    /// Check if the chain is empty
    pub fn is_empty(&self) -> bool {
        self.device_count == 0
    }

    /// Get device info by index
    pub fn get(&self, index: usize) -> Option<&ChainDeviceInfo> {
        if index < self.device_count as usize {
            Some(&self.devices[index])
        } else {
            None
        }
    }

    /// Check if this is a simple single-image operation (no backing chain)
    pub fn is_single_image(&self) -> bool {
        self.device_count == 1
    }

    /// Get the top (primary) image info
    pub fn top(&self) -> Option<&ChainDeviceInfo> {
        self.get(0)
    }

    /// Get the base image info (last in chain)
    pub fn base(&self) -> Option<&ChainDeviceInfo> {
        if self.device_count > 0 {
            self.get(self.device_count as usize - 1)
        } else {
            None
        }
    }
}

impl Default for ChainConfig {
    fn default() -> Self {
        Self::new()
    }
}

/// Maximum number of extents a single [`OutputConfig`] can describe.
///
/// [`MAX_CHAIN_EXTENTS`] under another name rather than a second
/// number: what instar writes as a multi-extent image it must also be
/// able to read back, so a writable ceiling above the readable one
/// would produce images instar itself refuses to open. Keeping it an
/// alias means the two cannot drift apart in a later edit.
pub const MAX_OUTPUT_EXTENTS: usize = MAX_CHAIN_EXTENTS;

/// The VMDK sector: the granularity a descriptor states every length
/// in, and so the granularity every extent boundary lands on.
///
/// One number under three names rather than three copies of 512, the
/// way [`MAX_OUTPUT_EXTENTS`] is one number under two. The others are
/// `vmdk::VMDK_SECTOR`, which parses and writes descriptors in these
/// units, and `VMDK_SECTOR_SIZE` in the host's `layout_descriptor_extents`,
/// which rounds each read-side extent's file length up to one of these
/// before laying the next extent after it. Both are aliases of this.
///
/// [`OutputConfig::extents_are_sound`] requires the write side's
/// lengths to be whole sectors for the same reason: the guest writes
/// through virtio in sector units, so a boundary inside a sector
/// leaves a sector of the device that no write can ever reach.
pub const VMDK_SECTOR_SIZE: u64 = 512;

/// One extent of a multi-extent output, in [`OutputConfig::extents`].
///
/// The write side's counterpart of [`ChainExtent`]. A multi-extent
/// output is one device whose address space is the extent files laid
/// end to end: a write at `device_offset + n` lands `n` bytes into
/// this extent's file, and a write that would span two extents' runs
/// is refused rather than divided between their files. The table is
/// published to the guest so that a guest
/// writing sparse extents can lay each extent's own header, grain
/// directory and grain tables at that extent's own base, the way a
/// reader of the finished image will look for them.
///
/// This is a separate structure from [`ChainExtent`] rather than the
/// same one reused, because its length field is not the same quantity:
/// see [`Self::reserved_length`]. The two agree on their width and on
/// nothing else.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct OutputExtent {
    /// Byte offset within the output device where this extent's file
    /// begins: the running sum of the preceding entries'
    /// [`reserved_length`](Self::reserved_length)s.
    pub device_offset: u64,

    /// Bytes of the device's address space reserved for this extent's
    /// file, a whole number of [`VMDK_SECTOR_SIZE`] sectors. A budget
    /// for a file that does not exist yet, not a measurement of one
    /// that does.
    ///
    /// `DescriptorExtent::device_len` in the host's
    /// `layout_descriptor_extents` is the quantity this corresponds
    /// to: the run of the device an extent occupies, which on the read
    /// side is the measured file length rounded up to a sector. The
    /// read side holds both quantities under both names; here there is
    /// no measurement to hold, which is the whole of the difference.
    ///
    /// [`ChainExtent::file_length`] is the read side's field of the
    /// same width, and it is the opposite thing: the length of a file
    /// the host opened and measured. Here the extent files have not
    /// been created, and a sparse extent's final length cannot be
    /// known until the guest has finished writing it, because its
    /// header, grain directory, grain tables and allocated grains all
    /// grow as data arrives. So the host states a ceiling, and the
    /// file ends up as long as the guest's highest write into it.
    ///
    /// The two fields are deliberately named differently because
    /// conflating them is a wrong-bytes-reported-as-success failure. A
    /// reader who believes this number was measured computes a
    /// descriptor's extent length, or a total image size, from a
    /// ceiling; the image it writes then has every file present and
    /// every length plausible, and holds the wrong bytes, which no
    /// reader of the result has any way to notice.
    pub reserved_length: u64,

    /// Bytes of the virtual disk this extent covers, which is the
    /// sector count the descriptor written for the output declares for
    /// it.
    ///
    /// A whole number of [`VMDK_SECTOR_SIZE`] sectors and never zero:
    /// a descriptor states this in sectors, so a span that is not a
    /// whole sector cannot be written into one, and an extent covering
    /// nothing is not an extent instar would lay out.
    pub virtual_span: u64,

    /// How the file is to hold its span: [`Self::KIND_FLAT`] or
    /// [`Self::KIND_SPARSE`]. Zero is neither, so an entry whose
    /// writer never stated a kind is refused rather than written as
    /// one of them.
    pub kind: u32,

    /// Reserved, zero. Stated rather than left as padding so that all
    /// 32 bytes of the entry are named.
    pub _reserved: u32,
}

impl OutputExtent {
    /// The file is to be the extent's sectors, byte for byte from its
    /// start.
    pub const KIND_FLAT: u32 = 1;

    /// The file is to be a sparse VMDK image of its own covering only
    /// this extent's span: a header, a grain directory and grain
    /// tables, with every offset in them counted from the start of the
    /// file.
    pub const KIND_SPARSE: u32 = 2;

    /// Create an empty extent.
    pub const fn new() -> Self {
        Self {
            device_offset: 0,
            reserved_length: 0,
            virtual_span: 0,
            kind: 0,
            _reserved: 0,
        }
    }

    /// Whether the entry states a kind the writer knows.
    pub fn has_known_kind(&self) -> bool {
        self.kind == Self::KIND_FLAT || self.kind == Self::KIND_SPARSE
    }

    /// Whether this extent's reserved run has room for the whole of
    /// its span as well as `metadata_length` bytes of metadata in
    /// front of it.
    ///
    /// A sparse extent's grains are addressed from the end of its
    /// metadata, so a run that holds the metadata but not all of the
    /// span is an extent whose last grains land in the next extent's
    /// file. No reader of the finished image could notice: every file
    /// is present and every length is plausible, and the bytes are in
    /// the wrong one. So a writer asks this before it writes a byte,
    /// and refuses the whole output rather than the one extent.
    ///
    /// The caller states the metadata length instead of this type
    /// computing it. The length is a property of one format's
    /// geometry, and this crate has no dependencies and so cannot
    /// compute a VMDK one; giving it the geometry would also put one
    /// format's arithmetic into a structure every operation's output
    /// uses. The rule is the comparison, which is here and tested
    /// here; the geometry stays with the writer that computed it.
    ///
    /// A flat extent has no metadata, so zero is the length to pass
    /// for one, and the question reduces to the span fitting in the
    /// run.
    pub fn run_holds(&self, metadata_length: u64) -> bool {
        match metadata_length.checked_add(self.virtual_span) {
            Some(needed) => needed <= self.reserved_length,
            // A total that does not fit a u64 is more than any run
            // holds. Checked rather than added, because a wrapped
            // total compares small and would pass.
            None => false,
        }
    }
}

/// Description of a multi-extent output, written by the host at
/// [`OUTPUT_CONFIG_ADDR`].
///
/// The output stays one device, whose address space is the extent
/// files laid end to end, and the host routes each write to the file
/// whose run contains it. This table is how the guest learns where the
/// boundaries are. Without it a sparse split image would be written
/// wrongly and silently -- every extent's header and grain directory
/// laid at the start of the device, which is the first file -- because
/// nothing in the data says where one extent's metadata should go.
///
/// [`ChainConfig`] is the read side's equivalent and the structure to
/// compare this one against, but the two are deliberately separate:
/// that one describes an input chain and keys its extent slices off
/// the device they belong to, while an output has one device and its
/// entries mean something else (see
/// [`OutputExtent::reserved_length`]).
///
/// # The header is not laid out like ChainConfig's
///
/// The two headers read alike and are not: [`ChainConfig`] is
/// `magic, device_count, version, segment_count`, so its count is at
/// `+4` and its version at `+8`, while this one is
/// `magic, version, extent_count, _pad` and has them the other way
/// round. A host that writes these fields one at a time -- which is
/// how `write_chain_config` writes that page, at
/// `CHAIN_CONFIG_ADDR + 4` and `+ 8` -- must not carry the
/// chain-config offsets over to this page: the same two offsets here
/// mean the opposite fields, and writing them swapped is the silent
/// misparse this structure's version field exists to refuse, with
/// nothing to refuse it because both values would be plausible.
/// `output_extent_layout_is_what_the_host_writes_by_hand` pins the
/// offsets a writer must use.
///
/// # Size and ConfigResult.len
///
/// [`OUTPUT_CONFIG_MAX_SIZE`] is the whole page the structure is
/// written into, which is larger than the structure itself; the
/// compile-time assert below this definition is what keeps it inside
/// the page. Guest code should use `extent_count` for how much of the
/// extent table is valid, not `ConfigResult.len`.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OutputConfig {
    /// Magic number to verify config is valid (0x4F455854 = "OEXT")
    pub magic: u32,

    /// Structure version for future extensibility (currently 1)
    pub version: u32,

    /// Number of valid entries in `extents`. Never zero in a config
    /// the guest accepts: a host that has not stated the extents has
    /// not described the output.
    pub extent_count: u32,

    /// Reserved, zero. Keeps `extents` 8-aligned and names the
    /// padding, because the host writes these offsets field by field
    /// rather than copying a structure in.
    pub _pad: u32,

    /// The extents of the output, in ascending device order (only the
    /// first `extent_count` entries are valid). Their reserved runs
    /// tile the device from offset zero; see
    /// [`Self::extents_are_sound`].
    pub extents: [OutputExtent; MAX_OUTPUT_EXTENTS],

    /// Reserved for future use (flags, etc.)
    pub _reserved: [u8; 64],
}

// Compile-time check: the output config must fit the page it is written
// into. The region starts at OUTPUT_CONFIG_ADDR and nothing but guard gap
// follows it, so the bound is the page itself; a structure past it would
// have the guest reading its own tail out of the gap that keeps a data
// page overrun away from the virtqueues. A field added to OutputConfig or
// an extent added to the table fails the build here rather than at run
// time.
const _: () = assert!(
    core::mem::size_of::<OutputConfig>() <= OUTPUT_CONFIG_MAX_SIZE,
    "OutputConfig does not fit the page reserved for it at OUTPUT_CONFIG_ADDR"
);

/// Where an offset into the virtual disk a multi-extent output
/// represents lands: the extent that covers it, and the address its
/// byte is to be written at on the output device.
///
/// [`OutputConfig::locate_virtual`] is what produces one. A structure
/// rather than the tuple the read side's extent walk returns, because
/// [`Self::device_offset`] is arithmetic over the table's own rules
/// and a caller left to do it itself is a caller that can do it
/// wrongly: every writer would repeat the one addition that must not
/// wrap, and every writer would need the span bound
/// [`Self::remaining_in_span`] gives it. A grain written across an
/// extent boundary lands half in one file and half in the next, and
/// is reported as success.
///
/// That bound is not the whole of what a writer must clamp to. It
/// stops a write at the extent's span boundary; where an extent's run
/// is shorter than its span, the room left in
/// [`OutputExtent::reserved_length`] runs out first, and a writer
/// takes the smaller of the two. It computes the second itself from
/// [`Self::within`], because no field here carries it.
///
/// Three of the five fields are byte counts of the same width and
/// they are not the same kind of quantity: [`Self::within`] and
/// [`Self::remaining_in_span`] are in the virtual disk's terms, while
/// [`Self::device_offset`] is an address on the output device. Each
/// field's doc says which it is, because a writer that mixes them
/// lands bytes in the wrong file. [`Self::device_offset`] carries a
/// second condition on top of that: whether it is the located byte's
/// own address depends on the extent's kind.
///
/// `Clone, Copy` like [`OutputExtent`] and [`OutputConfig`], so a
/// caller can stash a location or pass it by value. No `Debug`: no
/// structure in this file derives one, and adding it here would need
/// it on [`OutputExtent`] too.
#[derive(Clone, Copy)]
pub struct OutputLocation<'a> {
    /// Which entry of [`OutputConfig::extents`] covers the offset,
    /// counted in table order, which is both device order and virtual
    /// order.
    ///
    /// An index into the table as the config declares it, so it is
    /// usable against [`OutputConfig::extents`]. It is not a
    /// descriptor line number and not an index into anything the host
    /// has opened: at the time the guest reads this table none of the
    /// extent files exist.
    pub extent_index: usize,

    /// The covering entry itself, borrowed from the table.
    pub extent: &'a OutputExtent,

    /// How far into this extent's [`OutputExtent::virtual_span`] the
    /// offset falls.
    ///
    /// In span terms: bytes of the virtual disk, counted from where
    /// this extent's span begins. Not an offset into the extent's
    /// file; see `docs/vmdk/vmdk-format.md` for span versus run.
    pub within: u64,

    /// [`OutputExtent::device_offset`] plus [`Self::within`], added
    /// once, here, by the code that owns the table's rules.
    ///
    /// A device address, and whether it is the located byte's own
    /// address depends on the extent's kind.
    ///
    /// For [`OutputExtent::KIND_FLAT`] it is: the file is its sectors
    /// byte for byte, so the span offset is also the file offset, and
    /// this is the address a write of that byte is issued at.
    ///
    /// For [`OutputExtent::KIND_SPARSE`] it is not. The file leads
    /// with a header, a grain directory and grain tables, so a
    /// virtual byte's position in it is the sparse geometry's to
    /// decide and diverges from its span offset at the first byte; no
    /// subtraction yields it. The value here is a device address
    /// inside the extent's reserved run, but not where that virtual
    /// byte's data belongs. A sparse writer uses this location to
    /// name the extent and its base, and computes the file position
    /// from its own geometry; see `docs/vmdk/vmdk-format.md`.
    pub device_offset: u64,

    /// Bytes of this extent's span left from the located byte
    /// onwards, counting that byte, so never zero.
    ///
    /// One of the two bounds a caller writing a run clamps to, so
    /// that the write stops at the extent boundary instead of being
    /// divided between two files. In span terms, like
    /// [`Self::within`]: not how much of the reserved run is left,
    /// and not how much room the extent's file has, neither of which
    /// this table states. For an extent whose span is longer than its
    /// reserved run it is larger than the room that remains, so
    /// clamping to this alone would write past the run's end into the
    /// next extent's; the other bound, which the caller computes, is
    /// `extent.reserved_length - within`.
    pub remaining_in_span: u64,
}

impl OutputConfig {
    /// Magic value for output config
    pub const MAGIC: u32 = 0x4F455854; // "OEXT"

    /// Current structure version (1 = a header and the extent table,
    /// the first version of this structure).
    ///
    /// A guest refuses a version it does not know rather than reading
    /// it. A field added or moved here is a silent misparse on the
    /// write side: an entry read at the wrong offset reserves the
    /// wrong run of the device, and the guest then lays one extent's
    /// metadata into its neighbour's file.
    pub const VERSION: u32 = 1;

    /// Create a new empty output config
    pub const fn new() -> Self {
        Self {
            magic: Self::MAGIC,
            version: Self::VERSION,
            extent_count: 0,
            _pad: 0,
            extents: [OutputExtent::new(); MAX_OUTPUT_EXTENTS],
            _reserved: [0; 64],
        }
    }

    /// Check if config is valid (correct magic, a version this build
    /// understands, and at least one extent).
    ///
    /// The version check is the whole of the skew defence, exactly as
    /// it is for [`ChainConfig::is_valid`]. Operation binaries are
    /// separate files the host loads at run time, so a guest built
    /// against one layout can be handed a page written in another;
    /// without this, a field added at an offset the guest reads as
    /// something else is a silent misparse rather than a refusal, and
    /// on this page a misparsed entry reserves the wrong run of the
    /// device and the guest lays one extent's metadata into its
    /// neighbour's file.
    ///
    /// **Every guest reader of this page gates on `is_valid` before
    /// reading any other field**, so putting the check here covers all
    /// of them. Core's `ct_get_output_config` deliberately does not:
    /// it checks the magic only, the same as `ct_get_chain_config`, so
    /// that "no output config" and "an output config this build cannot
    /// read" are not collapsed into the same empty result before a
    /// reader has seen either. [`Self::extents_are_sound`] is the
    /// separate question of whether a config this build *can* read
    /// describes a layout it should act on; a reader asks both.
    pub fn is_valid(&self) -> bool {
        self.magic == Self::MAGIC && self.version == Self::VERSION && self.extent_count > 0
    }

    /// The output's extents, in device order.
    ///
    /// Clamped to the table, so a caller indexing what this returns
    /// stays inside the table whatever the config says.
    /// [`Self::extents_are_sound`] is what refuses such a config; this
    /// only keeps a reader that was never shown one in bounds.
    pub fn extents(&self) -> &[OutputExtent] {
        &self.extents[..(self.extent_count as usize).min(MAX_OUTPUT_EXTENTS)]
    }

    /// The extent whose reserved run contains `device_offset`, with
    /// its index, or `None` when no extent's run does.
    ///
    /// The run is `[device_offset, device_offset + reserved_length)`,
    /// so the byte one past an extent's run belongs to the next
    /// extent, and an offset past the last run belongs to no extent at
    /// all rather than to the last one.
    ///
    /// An entry whose run end overflows is skipped and the search
    /// carries on into the entries after it, rather than ending the
    /// search. [`Self::extents_are_sound`] refuses such a table, so
    /// this is only what a caller that never checked gets: a hit from
    /// an entry past the broken one, not a refusal. Like
    /// [`Self::extents`]'s clamping, it keeps a reader that was never
    /// shown a sound config in bounds; it is not a substitute for
    /// checking.
    pub fn extent_of(&self, device_offset: u64) -> Option<(usize, &OutputExtent)> {
        for (idx, extent) in self.extents().iter().enumerate() {
            let Some(end) = extent.device_offset.checked_add(extent.reserved_length) else {
                continue;
            };
            if device_offset >= extent.device_offset && device_offset < end {
                return Some((idx, extent));
            }
        }
        None
    }

    /// The extent whose virtual span covers `virtual_offset`, where in
    /// that span the offset falls, and where its byte lives on the
    /// output device.
    ///
    /// The sibling of [`Self::extent_of`], keyed the other way round.
    /// That one is handed a device address and finds the reserved run
    /// containing it; this one is handed an offset into the virtual
    /// disk the output represents and finds the extent covering it.
    /// The spans lie end to end in table order -- the first extent's
    /// span starts at virtual offset zero and each later one starts
    /// where its predecessor ended -- which is the order the reserved
    /// runs tile the device in, so for any byte the two resolvers name
    /// the same extent. `output_location_agrees_with_extent_of` is
    /// what holds them to that.
    ///
    /// `None` when the offset is past the last extent's span: an
    /// offset off the end of the virtual disk belongs to no extent
    /// rather than to the last one, exactly as an address off the end
    /// of the device does in [`Self::extent_of`]. Also `None` when the
    /// device address would overflow, which is refused rather than
    /// wrapped round to the start of the device, where it would name
    /// the first extent's file. That addition cannot overflow for a
    /// byte inside an extent's reserved run on a table
    /// [`Self::extents_are_sound`] accepts, because such a table's run
    /// ends do not overflow either. It is checked rather than assumed
    /// because nothing stops a caller walking a table that was never
    /// checked.
    ///
    /// # A byte outside the extent's reserved run is refused
    ///
    /// A byte inside the extent's span but past the end of its reserved
    /// run is `None` too, rather than an address in the next extent's
    /// file. Rule 11 of [`Self::extents_are_sound`] holds every run to
    /// at least its span, so a gated table cannot reach this; a table
    /// that was never gated can, and a caller reports the refusal as
    /// the host's layout disagreeing with itself, not as a bad input.
    /// Why the two lengths are different quantities is set out in
    /// `docs/vmdk/vmdk-format.md`.
    ///
    /// A span offset is a file offset only for
    /// [`OutputExtent::KIND_FLAT`], so this resolves a flat output. For
    /// [`OutputExtent::KIND_SPARSE`] the device address it computes is
    /// inside the run but is not where that byte's data lives: a sparse
    /// writer takes the extent and its base from here and the file
    /// position from its own geometry.
    pub fn locate_virtual(&self, virtual_offset: u64) -> Option<OutputLocation<'_>> {
        let mut within = virtual_offset;
        for (extent_index, extent) in self.extents().iter().enumerate() {
            if within >= extent.virtual_span {
                // Past this extent, so what is left of the offset
                // carries into the next one. The subtraction cannot
                // underflow under the condition just tested.
                within -= extent.virtual_span;
                continue;
            }
            // Checked, so an address that would leave the device is a
            // refusal rather than a wrap: `?` here returns `None`.
            let device_offset = extent.device_offset.checked_add(within)?;
            // The end of the run is tested in span terms rather than
            // by adding `reserved_length` to the base a second time,
            // which is the same comparison -- the run and the span
            // both start where the extent does -- with another chance
            // to overflow. What is refused either way is a
            // `device_offset` that has left the run this extent was
            // given, which is the invariant that matters for both
            // kinds: no extent's write may reach into its
            // neighbour's.
            //
            // It is only for `KIND_FLAT` that it is also a statement
            // about the byte's position in the file. That extent's
            // file is its sectors byte for byte, so its span offset
            // is its file offset. A `KIND_SPARSE` file leads with a
            // header, a grain directory and grain tables, so a
            // virtual byte's file position is the geometry's to
            // decide and diverges from its span offset at the first
            // byte; `device_offset` is then the extent's base plus a
            // span offset and nothing more, and a span offset past
            // the run says nothing about whether the run has room.
            if within >= extent.reserved_length {
                return None;
            }
            // Cannot underflow: the walk only reaches here with
            // `within` inside the span. `saturating_sub` would turn a
            // walk that had stopped at the wrong extent into a zero
            // bound, which a caller would clamp every write to and
            // read as a full output device.
            let remaining_in_span = extent.virtual_span - within;
            return Some(OutputLocation {
                extent_index,
                extent,
                within,
                device_offset,
                remaining_in_span,
            });
        }
        None
    }

    /// True if the extent table describes an output the way the host
    /// lays one out.
    ///
    /// The host computes the layout itself, before any extent file
    /// exists, and the guest writes each extent's metadata at the base
    /// this table gives it. So a table that breaks the rule is the
    /// host and the guest disagreeing about where an extent begins,
    /// and a write made on that disagreement is bytes landing in the
    /// wrong file and reported as success.
    ///
    /// The rule, all of which the host's own layout satisfies:
    ///
    /// 1. `extent_count` is non-zero and fits the table. A config
    ///    naming no extents does not describe an output.
    /// 2. The first entry's `device_offset` is zero: the extents start
    ///    at the start of the device.
    /// 3. Every entry states a kind, [`OutputExtent::KIND_FLAT`] or
    ///    [`OutputExtent::KIND_SPARSE`].
    /// 4. Every later entry's `device_offset` is **exactly** the
    ///    running sum of the `reserved_length`s before it, so the runs
    ///    tile the device with no gap and no overlap. This is stricter
    ///    than the read side's ascending-and-non-overlapping rule, and
    ///    deliberately: a short input file reads as zeros, but on the
    ///    write side the host computes this layout and splits writes
    ///    by it, so a gap means the two sides disagree about where
    ///    extent *k + 1* begins. Refusing a write that runs past an
    ///    extent's reserved run -- rather than letting it land in the
    ///    next extent's file -- rests on the tiling being exact.
    /// 5. `reserved_length` is non-zero for every entry: an extent
    ///    with no room reserved has nowhere for its bytes to go.
    /// 6. No entry's `device_offset + reserved_length` overflows, so a
    ///    reader can take the end of a run unchecked.
    /// 7. The `virtual_span`s sum without overflowing, which is what
    ///    lets a writer add them up unchecked. Rules 4, 6 and 11
    ///    together imply it; it is checked anyway, so the property a
    ///    writer relies on does not rest on their combination.
    /// 8. Every `reserved_length` is a whole number of
    ///    [`VMDK_SECTOR_SIZE`] sectors. With rules 2 and 4 that makes
    ///    every boundary sector-aligned, which is the invariant the
    ///    read side holds by rounding each file length up to a sector
    ///    before laying the next extent after it
    ///    (`layout_descriptor_extents`). The guest writes through
    ///    virtio in sector units, so a boundary inside a sector is not
    ///    a wrong-bytes failure but a permanently unwritable sector:
    ///    every write covering it spans two runs, and rule 4 is what
    ///    lets such a write be refused rather than divided.
    /// 9. `virtual_span` is non-zero for every entry. The counterpart
    ///    of rule 5 for the virtual side: an extent covering no part
    ///    of the virtual disk is not one a descriptor instar writes
    ///    could name.
    /// 10. Every `virtual_span` is a whole number of
    ///     [`VMDK_SECTOR_SIZE`] sectors, because the descriptor line
    ///     written for an extent states its span in sectors. A span
    ///     that is not a whole sector cannot be written into a
    ///     descriptor, so it would be rounded there and the stated
    ///     spans would no longer sum to the capacity the image
    ///     declares.
    /// 11. Every run holds its extent's span, by
    ///     [`OutputExtent::run_holds`]: a flat extent's file is its
    ///     span byte for byte, so its run is at least the span; a
    ///     sparse extent's file has at least a header sector in front
    ///     of its grains, so its run is at least one
    ///     [`VMDK_SECTOR_SIZE`] longer than the span. The sparse floor
    ///     is all the table can state: the exact metadata length
    ///     depends on the grain size, which the table does not carry,
    ///     so the sparse writers check it with the geometry they
    ///     compute.
    pub fn extents_are_sound(&self) -> bool {
        let declared = self.extent_count as usize;
        if declared == 0 || declared > MAX_OUTPUT_EXTENTS {
            return false;
        }
        let extents = &self.extents[..declared];

        // The first entry's offset is checked here rather than as the
        // zero start of the running sum below, so that each rule is
        // broken on its own by a table that breaks only it.
        match extents.first() {
            Some(first) if first.device_offset == 0 => {}
            _ => return false,
        }

        let mut run_end: Option<u64> = None;
        let mut span_total = 0u64;
        for extent in extents {
            if !extent.has_known_kind() {
                return false;
            }
            if let Some(expected) = run_end {
                if extent.device_offset != expected {
                    return false;
                }
            }
            if extent.reserved_length == 0 {
                return false;
            }
            if !extent.reserved_length.is_multiple_of(VMDK_SECTOR_SIZE) {
                return false;
            }
            if extent.virtual_span == 0 {
                return false;
            }
            if !extent.virtual_span.is_multiple_of(VMDK_SECTOR_SIZE) {
                return false;
            }
            let metadata_floor = if extent.kind == OutputExtent::KIND_SPARSE {
                VMDK_SECTOR_SIZE
            } else {
                0
            };
            if !extent.run_holds(metadata_floor) {
                return false;
            }
            run_end = match extent.device_offset.checked_add(extent.reserved_length) {
                Some(end) => Some(end),
                None => return false,
            };
            span_total = match span_total.checked_add(extent.virtual_span) {
                Some(total) => total,
                None => return false,
            };
        }
        true
    }
}

impl Default for OutputConfig {
    fn default() -> Self {
        Self::new()
    }
}

// ============================================================================
// Shared operation utilities
// ============================================================================

/// Validate the call table magic and version, printing an error and returning
/// 0 from the calling function if validation fails.
///
/// Usage: `validate_call_table!(call_table, "convert");`
#[macro_export]
macro_rules! validate_call_table {
    ($ct:expr, $name:literal) => {
        if $ct.magic != CallTable::MAGIC {
            ($ct.debug_print)(concat!($name, ": bad magic\n\0").as_ptr());
            return 0;
        }
        if $ct.version != CallTable::VERSION {
            ($ct.debug_print)(concat!($name, ": bad version\n\0").as_ptr());
            return 0;
        }
    };
}

/// Verify all input devices have the same sector size.
///
/// Returns `Some(sector_size)` if all devices agree, or `None` if there
/// is a mismatch. Caller is responsible for error reporting.
///
/// # Safety
///
/// Caller must ensure `call_table` points to a valid, initialized
/// `CallTable` and that `device_count` does not exceed the number of
/// attached input devices.
pub unsafe fn verify_sector_sizes(call_table: &CallTable, device_count: usize) -> Option<usize> {
    let sector_size = (call_table.get_input_sector_size)(0);
    for dev_idx in 1..device_count {
        let dev_ss = (call_table.get_input_sector_size)(dev_idx as u32);
        if dev_ss != sector_size {
            return None;
        }
    }
    Some(sector_size)
}

/// Read the output config the host published and refuse it unless the
/// guest can act on it.
///
/// `Some(config)` is a page this build can read, describing a layout
/// whose rules hold and that the output device has room for; the
/// reference is to the page itself rather than a copy, so the table it
/// borrows is the one the host wrote. A guest writing a multi-extent
/// output calls this once, before reading any field of the table, and
/// treats `None` as its own failure: the reason has already been
/// printed by then, so the caller reports a failure rather than a
/// cause.
///
/// The refusals, in the order they are made, each naming itself:
///
/// 1. **No page at all.** Core's thunk returns a null result when the
///    page's magic does not match, which is how "the host published no
///    output config" arrives. It is told apart from the page being
///    unreadable below, because the two mean different things to
///    whoever is reading the output: nothing was published, against
///    something was published that this build cannot read.
/// 2. **A page shorter than the structure.** The result the thunk
///    returns describes the whole page rather than the structure, so a
///    length short of the structure means the publisher and this build
///    disagree about the structure's size, and reading the table would
///    run off the end of what was published.
/// 3. **A page this build does not read**, by
///    [`OutputConfig::is_valid`]: the magic, the version, or an extent
///    count of zero.
/// 4. **A table that is not the layout the host lays out**, by
///    [`OutputConfig::extents_are_sound`].
/// 5. **A reserved run that is not a whole number of the output
///    device's sectors.** Rule 8 of
///    [`OutputConfig::extents_are_sound`] holds every run to a whole
///    [`VMDK_SECTOR_SIZE`], which is the unit a descriptor states a
///    span in; the device the guest writes through need not have
///    512-byte sectors, and a run that is not a whole number of *its*
///    sectors puts a run boundary inside a device sector. Every write
///    covering that sector then spans two runs and is refused, so the
///    sector is unwritable for the life of the image. The predicate
///    takes `&self` and cannot ask the device how large its sectors
///    are, which is why the stricter rule lives here and not beside
///    the rule it tightens.
/// 6. **A table the output device has no room for.** The reserved runs
///    tile the device from zero, so their total is the device address
///    the last extent's run ends at, and a device shorter than that
///    has extents whose bytes have nowhere to go.
///    [`OutputConfig::extents_are_sound`] is a function on the
///    structure alone and has no way to ask how large the device is,
///    which is why nothing checks this until here.
///
/// Every one of them is instar disagreeing with itself rather than
/// anything about the image the user asked for: the host computes this
/// layout and publishes it, so a page the guest declines is a host
/// error, and a caller reports it as such and not as a bad input.
/// [`CreateResult::ERROR_OUTPUT_CONFIG_UNSOUND`] is the one code a
/// create sends for all of them: the message each refusal prints is
/// the detail a developer reads with `--verbose`, and the host renders
/// the code as the single line the user gets.
///
/// # Safety
///
/// Caller must ensure `call_table` points to a valid, initialized
/// [`CallTable`]. The page `get_output_config` names must be aligned
/// for an [`OutputConfig`] and must outlive the guest, which is what
/// makes the returned reference `'static`: core's thunk returns the
/// fixed page at [`OUTPUT_CONFIG_ADDR`], which does.
// `debug_print` takes a `*const u8`, so a NUL-terminated byte string is
// the exact type it takes. A `c"..."` literal yields `*const c_char` and
// would need an `as *const u8` cast at every call site, which is why
// every guest refusal passes `b"...\n\0".as_ptr()`.
#[allow(clippy::manual_c_str_literals)]
pub unsafe fn verify_output_config(call_table: &CallTable) -> Option<&'static OutputConfig> {
    let result = (call_table.get_output_config)();
    if result.ptr.is_null() || result.len == 0 {
        (call_table.debug_print)(b"verify_output_config: no output config page\n\0".as_ptr());
        return None;
    }
    // `len` is the page, not the structure, so this is only the floor
    // below which the structure is not all there; the table's own
    // bound is `extent_count`, which `extents()` applies.
    if result.len < core::mem::size_of::<OutputConfig>() {
        (call_table.debug_print)(
            b"verify_output_config: output config page is shorter than the structure\n\0".as_ptr(),
        );
        return None;
    }
    let config = &*(result.ptr as *const OutputConfig);
    if !config.is_valid() {
        (call_table.debug_print)(
            b"verify_output_config: output config magic, version or extent count is not one this build reads\n\0"
                .as_ptr(),
        );
        return None;
    }
    if !config.extents_are_sound() {
        (call_table.debug_print)(
            b"verify_output_config: output config extent table is not what the host lays out\n\0"
                .as_ptr(),
        );
        return None;
    }
    // Read once, and used by both of the checks below: they are two
    // questions about one device, and asking it twice would let them
    // be answered differently.
    let device_sector = (call_table.get_output_sector_size)() as u64;
    // Tightens rule 8 of `extents_are_sound`, which holds a run to a
    // whole 512-byte VMDK sector because that is the unit a descriptor
    // states a span in. The guest writes in whole device sectors, so a
    // run boundary inside one leaves a sector no write can reach: a
    // write covering it spans two runs and is refused rather than
    // divided.
    //
    // A device that claims a sector size of zero has its table refused
    // here too: no non-zero run is a multiple of zero, and rule 5 has
    // already refused a zero run. A refusal is the right answer for a
    // device whose sectors have no size, and it costs no branch of its
    // own -- `is_multiple_of` answers for a zero divisor rather than
    // dividing by it, which a `%` here would do and fault on.
    if !config
        .extents()
        .iter()
        .all(|extent| extent.reserved_length.is_multiple_of(device_sector))
    {
        (call_table.debug_print)(
            b"verify_output_config: output config reserves a run that is not whole output device sectors\n\0"
                .as_ptr(),
        );
        return None;
    }
    // The device's capacity is a sector count, as every other reader
    // of it treats it, so the comparison is made in bytes: a reserved
    // total held against a sector count would accept a table whose
    // runs are the sector size over the device.
    //
    // Saturating, because a device whose byte count does not fit a u64
    // is larger than any total that does, and that is the answer the
    // comparison wants rather than a refusal.
    let device_bytes = (call_table.get_output_capacity)().saturating_mul(device_sector);
    let fits = match config.extents().iter().try_fold(0u64, |total, extent| {
        total.checked_add(extent.reserved_length)
    }) {
        Some(reserved_total) => reserved_total <= device_bytes,
        // Unreachable for a table that got this far: its runs tile
        // exactly from zero and no run end overflows, so their total
        // is the last run's end. Summed with `checked_add` rather than
        // taken on trust all the same, because a wrapped total
        // compares small and would let through the one table nothing
        // before this refuses.
        None => false,
    };
    if !fits {
        (call_table.debug_print)(
            b"verify_output_config: output config reserves more than the output device holds\n\0"
                .as_ptr(),
        );
        return None;
    }
    Some(config)
}

/// Operation entry point signature.
///
/// Operations must export a function with this signature at the start
/// of their binary. The core calls this after setting up the call table.
///
/// Returns: bytes processed (used for completion message)
pub type OperationEntry = unsafe extern "C" fn() -> u64;

#[cfg(test)]
mod tests {
    use super::*;
    use core::sync::atomic::{AtomicU8, Ordering};

    #[test]
    fn every_identified_format_has_a_qemu_driver_name() {
        // A format with no driver name records none, and a rebase
        // then leaves the overlay naming its *old* backing's format
        // -- the stale record qemu-img refuses to open. Only
        // `Unknown` may come back empty, and it is the code the host
        // sends for "no format stated". Walking the wire codes rather
        // than the variants means a new code that `from_u32` learns
        // is checked here without anyone adding it.
        assert_eq!(ImageFormat::from_u32(0).qemu_driver_name(), "");
        for code in 1..=u8::MAX as u32 {
            let format = ImageFormat::from_u32(code);
            if format == ImageFormat::Unknown {
                continue;
            }
            let name = format.qemu_driver_name();
            assert!(
                !name.is_empty(),
                "{format:?} (code {code}) has no qemu driver name"
            );
            // The rebase planner rewrites the record in place, so a
            // rebase between two formats works only when their names
            // pad to the same width (see `push_backing_format_patch`
            // in crates/rebase). Every name pads to 8 except
            // `parallels`, which pads to 16 and is what the planner's
            // scratch slot is sized for. A new 9-to-16 byte name
            // would join parallels' width class and be refused on
            // every rebase to or from an 8-byte one, so adding one
            // has to be a deliberate decision made here.
            assert!(
                name.len() <= 8 || name == "parallels",
                "{format:?}'s driver name {name:?} does not pad to the 8-byte record width"
            );
        }
    }

    #[test]
    fn driver_names_are_qemus_not_instars() {
        // The three that differ from `name()`, each a name qemu has
        // no driver for.
        assert_eq!(ImageFormat::Vhd.qemu_driver_name(), "vpc");
        assert_eq!(ImageFormat::Vmdk3.qemu_driver_name(), "vmdk");
        assert_eq!(ImageFormat::Iso.qemu_driver_name(), "raw");
    }

    #[test]
    fn compare_mismatch_offset_names_the_sector_qemu_names() {
        // Measured against qemu-img 10.0.13. Each pair is the first byte
        // at which two images differ and the offset `qemu-img compare`
        // prints for them, in the common region and in the region past a
        // shorter image alike.
        for (first_differing_byte, reported) in [
            (0u64, 0u64),
            (1, 0),
            (511, 0),
            (512, 512),
            (513, 512),
            (1024, 1024),
            (1500, 1024),
            (2148, 2048),
        ] {
            assert_eq!(
                CompareResult::mismatch_offset(first_differing_byte),
                reported,
                "a difference at byte {first_differing_byte}"
            );
        }
    }

    #[test]
    fn compare_read_failure_offsets_are_not_rounded() {
        // The failed read's offset shares `first_mismatch_offset` with a
        // difference, but names a read rather than a sector of content,
        // so it is reported as it happened. 4097 is not a sector start.
        let failed = CompareResult::read_failed(false, 4097);
        assert_eq!(failed.first_mismatch_offset, 4097);
        assert_eq!(failed.total_bytes_compared, 4097);
    }

    #[test]
    fn compare_failure_results_carry_no_verdict() {
        let setup = CompareResult::setup_failed();
        assert!(setup.has_failure());
        assert_eq!(setup.flags, CompareResult::FLAG_SETUP_FAILED);

        let first = CompareResult::read_failed(false, 4096);
        assert!(first.has_failure());
        assert_eq!(first.flags, CompareResult::FLAG_READ_FAILED);
        assert_eq!(
            (first.first_mismatch_offset, first.total_bytes_compared),
            (4096, 4096)
        );

        let second = CompareResult::read_failed(true, 8192);
        assert!(second.has_failure());
        assert_eq!(
            second.flags,
            CompareResult::FLAG_READ_FAILED | CompareResult::FLAG_FAILED_IMAGE2
        );

        // A verdict, including a size mismatch, is not a failure.
        let mut verdict = CompareResult::new();
        verdict.flags = CompareResult::FLAG_SIZE_MISMATCH;
        assert!(!verdict.has_failure());
        assert!(!CompareResult::flags_report_failure(
            CompareResult::FLAG_FAILED_IMAGE2
        ));
    }

    #[test]
    fn measure_config_magic_uniqueness() {
        assert_ne!(MeasureConfig::MAGIC, InfoConfig::MAGIC);
        assert_ne!(MeasureConfig::MAGIC, CopyConfig::MAGIC);
        assert_ne!(MeasureConfig::MAGIC, CheckConfig::MAGIC);
        assert_ne!(MeasureConfig::MAGIC, CompareConfig::MAGIC);
        assert_ne!(MeasureConfig::MAGIC, ConvertConfig::MAGIC);
        assert_ne!(MeasureConfig::MAGIC, MeasureResult::MAGIC);
    }

    #[test]
    fn measure_result_magic_uniqueness() {
        assert_ne!(MeasureResult::MAGIC, InfoResult::MAGIC);
        assert_ne!(MeasureResult::MAGIC, CheckResult::MAGIC);
        assert_ne!(MeasureResult::MAGIC, CompareResult::MAGIC);
    }

    #[test]
    fn measure_config_is_valid() {
        let mut cfg = MeasureConfig {
            magic: MeasureConfig::MAGIC,
            target_format: 0,
            flags: 0,
            sector_size: 0,
            virtual_size_override: 0,
            qcow2_cluster_size: 0,
            qcow2_refcount_bits: 0,
            vmdk_subformat: 0,
            _pad2: 0,
            vmdk_grain_size: 0,
            vhd_subformat: 0,
            _pad3: [0; 3],
            block_size: 0,
            _pad4: 0,
            luks_header_overhead: 0,
            input_byte_length: 0,
        };
        assert!(cfg.is_valid());
        cfg.magic = 0;
        assert!(!cfg.is_valid());
    }

    #[test]
    fn create_config_magic_uniqueness() {
        assert_ne!(CreateConfig::MAGIC, InfoConfig::MAGIC);
        assert_ne!(CreateConfig::MAGIC, CopyConfig::MAGIC);
        assert_ne!(CreateConfig::MAGIC, CheckConfig::MAGIC);
        assert_ne!(CreateConfig::MAGIC, CompareConfig::MAGIC);
        assert_ne!(CreateConfig::MAGIC, ConvertConfig::MAGIC);
        assert_ne!(CreateConfig::MAGIC, MeasureConfig::MAGIC);
        assert_ne!(CreateConfig::MAGIC, CreateResult::MAGIC);
    }

    #[test]
    fn create_config_layout_matches_host_writes() {
        // The host in src/vmm/src/main.rs::run_create_guest writes
        // CreateConfig fields at hardcoded byte offsets via
        // guest_mem.write_obj. The guest reads the struct via a
        // typed reference cast over OPERATION_CONFIG_ADDR, which
        // relies on the #[repr(C)] layout matching those offsets
        // exactly. This test catches any silent padding shift from
        // a future field reorder. PR #298 review item #7.
        use core::mem::offset_of;
        assert_eq!(offset_of!(CreateConfig, magic), 0);
        assert_eq!(offset_of!(CreateConfig, target_format), 4);
        assert_eq!(offset_of!(CreateConfig, flags), 8);
        assert_eq!(offset_of!(CreateConfig, sector_size), 12);
        assert_eq!(offset_of!(CreateConfig, virtual_size), 16);
        assert_eq!(offset_of!(CreateConfig, qcow2_cluster_size), 24);
        assert_eq!(offset_of!(CreateConfig, qcow2_refcount_bits), 28);
        assert_eq!(offset_of!(CreateConfig, vmdk_subformat), 29);
        assert_eq!(offset_of!(CreateConfig, vhd_subformat), 30);
        assert_eq!(offset_of!(CreateConfig, _pad), 31);
        assert_eq!(offset_of!(CreateConfig, vmdk_grain_size), 32);
        assert_eq!(offset_of!(CreateConfig, block_size), 36);
        assert_eq!(offset_of!(CreateConfig, backing_file_len), 40);
        assert_eq!(offset_of!(CreateConfig, backing_file), 44);
        assert_eq!(offset_of!(CreateConfig, backing_format), 1068);
        assert_eq!(offset_of!(CreateConfig, _reserved), 1072);
    }

    #[test]
    fn create_result_magic_uniqueness() {
        assert_ne!(CreateResult::MAGIC, InfoResult::MAGIC);
        assert_ne!(CreateResult::MAGIC, CheckResult::MAGIC);
        assert_ne!(CreateResult::MAGIC, CompareResult::MAGIC);
        assert_ne!(CreateResult::MAGIC, MeasureResult::MAGIC);
    }

    fn create_config_with(magic: u32) -> CreateConfig {
        CreateConfig {
            magic,
            target_format: 0,
            flags: 0,
            sector_size: 0,
            virtual_size: 0,
            qcow2_cluster_size: 0,
            qcow2_refcount_bits: 0,
            vmdk_subformat: 0,
            vhd_subformat: 0,
            _pad: 0,
            vmdk_grain_size: 0,
            block_size: 0,
            backing_file_len: 0,
            backing_file: [0; CREATE_CONFIG_MAX_BACKING_FILE],
            backing_format: 0,
            _reserved: [0; 64],
        }
    }

    #[test]
    fn create_config_is_valid() {
        let cfg = create_config_with(CreateConfig::MAGIC);
        assert!(cfg.is_valid());
        let bad = create_config_with(0);
        assert!(!bad.is_valid());
    }

    #[test]
    fn create_config_backing_helpers() {
        let mut cfg = create_config_with(CreateConfig::MAGIC);
        assert!(!cfg.has_backing());
        assert_eq!(cfg.backing_file_bytes(), b"");

        let path = b"backing.qcow2";
        cfg.backing_file[..path.len()].copy_from_slice(path);
        cfg.backing_file_len = path.len() as u32;
        assert!(cfg.has_backing());
        assert_eq!(cfg.backing_file_bytes(), path);

        // Defensive: an over-large backing_file_len gets clamped.
        cfg.backing_file_len = (CREATE_CONFIG_MAX_BACKING_FILE as u32) + 100;
        assert_eq!(
            cfg.backing_file_bytes().len(),
            CREATE_CONFIG_MAX_BACKING_FILE
        );
    }

    #[test]
    fn create_config_flag_bits() {
        let cfg = CreateConfig {
            flags: CreateConfig::FLAG_EXTENDED_L2 | CreateConfig::FLAG_BACKING_UNSAFE,
            ..create_config_with(CreateConfig::MAGIC)
        };
        assert_eq!(
            cfg.flags & CreateConfig::FLAG_EXTENDED_L2,
            CreateConfig::FLAG_EXTENDED_L2
        );
        assert_eq!(cfg.flags & CreateConfig::FLAG_LAZY_REFCOUNTS, 0);
        assert_eq!(cfg.flags & CreateConfig::FLAG_COMPAT_V3, 0);
        assert_eq!(
            cfg.flags & CreateConfig::FLAG_BACKING_UNSAFE,
            CreateConfig::FLAG_BACKING_UNSAFE
        );
    }

    #[test]
    fn create_result_is_valid() {
        let mut r = CreateResult {
            magic: CreateResult::MAGIC,
            target_format: 0,
            resolved_virtual_size: 0,
            metadata_bytes_written: 0,
            file_size_after: 0,
            resolved_unit_size: 0,
            error: 0,
        };
        assert!(r.is_valid());
        r.magic = 0;
        assert!(!r.is_valid());
    }

    #[test]
    fn call_table_carries_resize_function_pointers() {
        // Forward-compat tripwire: the resize op appended
        // `read_output_sector` and `send_resize_result` at the
        // end of CallTable. The size budget asserts no field
        // sneaks in past them. Update the budget deliberately
        // when adding new fields and document the change.
        let expected_fn_ptr = core::mem::size_of::<usize>();
        let min_fn_ptrs_in_table = 25; // grew from 23 for resize
        let min_size = core::mem::size_of::<u32>() * 2 // magic + version
            + expected_fn_ptr * min_fn_ptrs_in_table;
        assert!(
            core::mem::size_of::<CallTable>() >= min_size,
            "CallTable shrank to {} bytes",
            core::mem::size_of::<CallTable>()
        );
    }

    #[test]
    fn resize_config_magic() {
        assert_eq!(ResizeConfig::MAGIC, 0x5245_5349); // "RESI" LE
    }

    #[test]
    fn resize_result_magic() {
        assert_eq!(ResizeResult::MAGIC, 0x5252_4553); // "RRES" LE
    }

    #[test]
    fn resize_result_error_codes_are_stable() {
        // These are ABI: append-only, never renumber.
        assert_eq!(ResizeResult::ERROR_OK, 0);
        assert_eq!(ResizeResult::ERROR_PARSE_FAILED, 12);
        assert_eq!(ResizeResult::ERROR_HEADER_MISMATCH, 13);
        assert_eq!(ResizeResult::ERROR_BITMAPS_UNSUPPORTED, 14);
        assert_eq!(ResizeResult::ERROR_FIXED_VHDX, 15);
        assert_eq!(ResizeResult::ERROR_SHRINK_DISCARDS_SNAPSHOT_DATA, 16);
        assert_eq!(ResizeResult::ERROR_SHRINK_DISCARDS_COMPRESSED, 17);
        assert_eq!(ResizeResult::ERROR_ENCRYPTED_UNSUPPORTED, 18);
        assert_eq!(ResizeResult::ERROR_BACKING_METADATA_TOO_LARGE, 19);
    }

    #[test]
    fn resize_config_size_budget() {
        // Forward-compat tripwire: if a future change grows this
        // past 256 bytes that's a deliberate ABI change and the
        // assertion should fail on purpose so it's reviewed.
        assert!(
            core::mem::size_of::<ResizeConfig>() <= 256,
            "ResizeConfig grew to {} bytes",
            core::mem::size_of::<ResizeConfig>()
        );
    }

    #[test]
    fn resize_result_size_budget() {
        assert!(
            core::mem::size_of::<ResizeResult>() <= 64,
            "ResizeResult grew to {} bytes",
            core::mem::size_of::<ResizeResult>()
        );
    }

    #[test]
    fn resize_config_prealloc_layout_matches_create() {
        // The encoding must match CreateConfig and MeasureConfig
        // exactly so the host's preallocation translation can be
        // a single function across all three operations.
        assert_eq!(ResizeConfig::PREALLOC_MASK, CreateConfig::PREALLOC_MASK);
        assert_eq!(ResizeConfig::PREALLOC_OFF, CreateConfig::PREALLOC_OFF);
        assert_eq!(
            ResizeConfig::PREALLOC_METADATA,
            CreateConfig::PREALLOC_METADATA
        );
        assert_eq!(ResizeConfig::PREALLOC_FALLOC, CreateConfig::PREALLOC_FALLOC);
        assert_eq!(ResizeConfig::PREALLOC_FULL, CreateConfig::PREALLOC_FULL);
    }

    #[test]
    fn resize_config_shrink_flag() {
        let cfg = ResizeConfig {
            magic: ResizeConfig::MAGIC,
            target_format: 0,
            flags: ResizeConfig::FLAG_SHRINK,
            sector_size: 0,
            current_virtual_size: 0,
            new_virtual_size: 0,
            qcow2_cluster_size: 0,
            qcow2_refcount_bits: 0,
            vmdk_subformat: 0,
            vhd_subformat: 0,
            _pad: 0,
            vmdk_grain_size: 0,
            block_size: 0,
            current_file_size: 0,
            _reserved: [0; 56],
        };
        assert!(cfg.allow_shrink());
        assert_eq!(cfg.preallocation(), ResizeConfig::PREALLOC_OFF);
    }

    #[test]
    fn measure_preallocation_bits() {
        let cfg = MeasureConfig {
            magic: MeasureConfig::MAGIC,
            target_format: 0,
            flags: MeasureConfig::FLAG_EXTENDED_L2 | MeasureConfig::PREALLOC_FALLOC,
            sector_size: 0,
            virtual_size_override: 0,
            qcow2_cluster_size: 0,
            qcow2_refcount_bits: 0,
            vmdk_subformat: 0,
            _pad2: 0,
            vmdk_grain_size: 0,
            vhd_subformat: 0,
            _pad3: [0; 3],
            block_size: 0,
            _pad4: 0,
            luks_header_overhead: 0,
            input_byte_length: 0,
        };
        assert_eq!(cfg.preallocation(), MeasureConfig::PREALLOC_FALLOC);
    }

    #[test]
    fn rebase_config_magic() {
        assert_eq!(RebaseConfig::MAGIC, 0x5245_4241); // "REBA" LE
    }

    #[test]
    fn rebase_result_magic() {
        assert_eq!(RebaseResult::MAGIC, 0x5242_5253); // "RBRS" LE
    }

    #[test]
    fn commit_config_magic() {
        assert_eq!(CommitConfig::MAGIC, 0x434F_4D4D); // "COMM" LE
    }

    #[test]
    fn commit_result_magic() {
        assert_eq!(CommitResult::MAGIC, 0x434F_5253); // "CORS" LE
    }

    #[test]
    fn rebase_config_size_budget() {
        // RebaseConfig embeds a 1024-byte backing path; the rest
        // of the struct should stay under ~150 bytes so the total
        // fits comfortably below 1.2 KiB. If a future change grows
        // it past 1200, that's a deliberate ABI change and the
        // assertion should fail on purpose so it's reviewed.
        assert!(
            core::mem::size_of::<RebaseConfig>() <= 1200,
            "RebaseConfig grew to {} bytes",
            core::mem::size_of::<RebaseConfig>()
        );
    }

    #[test]
    fn rebase_result_size_budget() {
        assert!(
            core::mem::size_of::<RebaseResult>() <= 96,
            "RebaseResult grew to {} bytes",
            core::mem::size_of::<RebaseResult>()
        );
    }

    #[test]
    fn commit_config_size_budget() {
        assert!(
            core::mem::size_of::<CommitConfig>() <= 160,
            "CommitConfig grew to {} bytes",
            core::mem::size_of::<CommitConfig>()
        );
    }

    #[test]
    fn commit_result_size_budget() {
        assert!(
            core::mem::size_of::<CommitResult>() <= 96,
            "CommitResult grew to {} bytes",
            core::mem::size_of::<CommitResult>()
        );
    }

    #[test]
    fn rebase_config_is_valid_checks_magic() {
        let mut cfg = RebaseConfig {
            magic: RebaseConfig::MAGIC,
            overlay_format: 0,
            new_backing_format: 0,
            flags: 0,
            sector_size: 0,
            overlay_cluster_size: 0,
            overlay_virtual_size: 0,
            old_chain_first: 0,
            old_chain_count: 0,
            new_chain_first: 0,
            new_chain_count: 0,
            new_backing_path: [0; 1024],
            new_backing_path_len: 0,
            _reserved: [0; 60],
        };
        assert!(cfg.is_valid());
        cfg.magic = 0;
        assert!(!cfg.is_valid());
    }

    #[test]
    fn rebase_config_flags() {
        let cfg = RebaseConfig {
            magic: RebaseConfig::MAGIC,
            overlay_format: 0,
            new_backing_format: 0,
            flags: RebaseConfig::FLAG_UNSAFE | RebaseConfig::FLAG_DETACH,
            sector_size: 0,
            overlay_cluster_size: 0,
            overlay_virtual_size: 0,
            old_chain_first: 0,
            old_chain_count: 0,
            new_chain_first: 0,
            new_chain_count: 0,
            new_backing_path: [0; 1024],
            new_backing_path_len: 0,
            _reserved: [0; 60],
        };
        assert!(cfg.is_unsafe());
        assert!(cfg.is_detach());
    }

    #[test]
    fn rebase_result_error_codes_distinct() {
        // Codes 0..=13 are the planner and guest refusals, 14 the
        // snapshot gate (issue #421), 15 and 16 the qcow2-write
        // overlay classification codes, 17 the backing-format-record
        // width guard and 18 the unreadable-chain-member refusal.
        // Confirm every code is distinct so the host's match arms
        // don't accidentally alias.
        let codes = [
            RebaseResult::ERROR_OK,
            RebaseResult::ERROR_UNSUPPORTED_FORMAT,
            RebaseResult::ERROR_NEW_BACKING_INCOMPATIBLE,
            RebaseResult::ERROR_EXTERNAL_DATA_FILE,
            RebaseResult::ERROR_LUKS_UNSUPPORTED,
            RebaseResult::ERROR_CHAIN_DEPTH,
            RebaseResult::ERROR_HEADER_MISMATCH,
            RebaseResult::ERROR_OVERLAY_CORRUPT,
            RebaseResult::ERROR_BACKING_PATH_TOO_LONG,
            RebaseResult::ERROR_SCRATCH_TOO_SMALL,
            RebaseResult::ERROR_REFCOUNT_EXHAUSTED,
            RebaseResult::ERROR_DESCRIPTOR_TOO_LARGE,
            RebaseResult::ERROR_PARSE_FAILED,
            RebaseResult::ERROR_INTERNAL_OVERFLOW,
            RebaseResult::ERROR_OVERLAY_HAS_SNAPSHOTS,
            RebaseResult::ERROR_OVERLAY_UNSUPPORTED,
            RebaseResult::ERROR_OVERLAY_INCONSISTENT,
            RebaseResult::ERROR_BACKING_FORMAT_SLOT,
            RebaseResult::ERROR_CHAIN_UNREADABLE,
        ];
        for i in 0..codes.len() {
            for j in (i + 1)..codes.len() {
                assert_ne!(codes[i], codes[j], "codes {i} and {j} alias");
            }
        }
        // Confirm contiguous 0..=18 numbering.
        for (i, c) in codes.iter().enumerate() {
            assert_eq!(*c, i as u32);
        }
    }

    #[test]
    fn rebase_result_is_valid_checks_magic() {
        let mut r = RebaseResult {
            magic: RebaseResult::MAGIC,
            overlay_format: 0,
            mode: RebaseResult::MODE_SAFE,
            error: RebaseResult::ERROR_OK,
            clusters_copied: 0,
            bytes_copied: 0,
            _reserved: [0; 56],
        };
        assert!(r.is_valid());
        r.magic = 0;
        assert!(!r.is_valid());
    }

    #[test]
    fn commit_config_is_valid_checks_magic() {
        let mut cfg = CommitConfig {
            magic: CommitConfig::MAGIC,
            overlay_format: 0,
            backing_format: 0,
            flags: 0,
            sector_size: 0,
            overlay_cluster_size: 0,
            backing_cluster_size: 0,
            _pad: 0,
            overlay_virtual_size: 0,
            backing_virtual_size: 0,
            backing_chain_first: 0,
            backing_chain_count: 0,
            _reserved: [0; 64],
        };
        assert!(cfg.is_valid());
        cfg.magic = 0;
        assert!(!cfg.is_valid());
    }

    #[test]
    fn commit_result_error_codes_distinct() {
        // Codes 0..=13 are the planner and guest refusals, 14 and
        // 15 the snapshot gates (backing, issue #420; overlay,
        // issue #423), and 16 and 17 the qcow2-write backing
        // classification codes. Confirm every code is distinct so
        // the host's match arms don't accidentally alias.
        let codes = [
            CommitResult::ERROR_OK,
            CommitResult::ERROR_UNSUPPORTED_FORMAT,
            CommitResult::ERROR_NO_BACKING,
            CommitResult::ERROR_EXTERNAL_DATA_FILE,
            CommitResult::ERROR_LUKS_UNSUPPORTED,
            CommitResult::ERROR_BACKING_TOO_SMALL,
            CommitResult::ERROR_OVERLAY_LARGER_THAN_BACKING,
            CommitResult::ERROR_HEADER_MISMATCH,
            CommitResult::ERROR_OVERLAY_CORRUPT,
            CommitResult::ERROR_BACKING_CORRUPT,
            CommitResult::ERROR_SCRATCH_TOO_SMALL,
            CommitResult::ERROR_REFCOUNT_EXHAUSTED,
            CommitResult::ERROR_PARSE_FAILED,
            CommitResult::ERROR_INTERNAL_OVERFLOW,
            CommitResult::ERROR_BACKING_HAS_SNAPSHOTS,
            CommitResult::ERROR_OVERLAY_HAS_SNAPSHOTS,
            CommitResult::ERROR_BACKING_UNSUPPORTED,
            CommitResult::ERROR_BACKING_INCONSISTENT,
            CommitResult::ERROR_BACKING_EXTERNAL_DATA_FILE,
        ];
        for i in 0..codes.len() {
            for j in (i + 1)..codes.len() {
                assert_ne!(codes[i], codes[j], "codes {i} and {j} alias");
            }
        }
        // Confirm contiguous 0..=18 numbering (append-only wire
        // codes).
        for (i, c) in codes.iter().enumerate() {
            assert_eq!(*c, i as u32);
        }
    }

    #[test]
    fn commit_result_is_valid_checks_magic() {
        let mut r = CommitResult {
            magic: CommitResult::MAGIC,
            overlay_format: 0,
            backing_format: 0,
            error: CommitResult::ERROR_OK,
            clusters_committed: 0,
            bytes_committed: 0,
            overlay_clusters_cleared: 0,
            _reserved: [0; 56],
        };
        assert!(r.is_valid());
        r.magic = 0;
        assert!(!r.is_valid());
    }

    #[test]
    fn amend_config_magic() {
        assert_eq!(AmendConfig::MAGIC, 0x414D_4E44); // "AMND" LE
    }

    #[test]
    fn amend_result_magic() {
        assert_eq!(AmendResult::MAGIC, 0x414D_5253); // "AMRS" LE
    }

    #[test]
    fn amend_config_size_and_align() {
        // Source of truth: AmendConfig must be exactly 128 bytes
        // and 8-byte aligned (it carries u64 cross-check fields).
        assert_eq!(
            core::mem::size_of::<AmendConfig>(),
            128,
            "AmendConfig is {} bytes",
            core::mem::size_of::<AmendConfig>()
        );
        assert_eq!(core::mem::align_of::<AmendConfig>(), 8);
    }

    #[test]
    fn amend_result_size_and_align() {
        // Source of truth: AmendResult must be exactly 64 bytes
        // and 4-byte aligned (all u32 fields).
        assert_eq!(
            core::mem::size_of::<AmendResult>(),
            64,
            "AmendResult is {} bytes",
            core::mem::size_of::<AmendResult>()
        );
        assert_eq!(core::mem::align_of::<AmendResult>(), 4);
    }

    #[test]
    fn amend_config_is_valid_checks_magic() {
        let mut cfg = AmendConfig {
            magic: AmendConfig::MAGIC,
            target_format: 0,
            flags: 0,
            sector_size: 0,
            cluster_size: 0,
            current_version: 0,
            current_refcount_bits: 0,
            _pad: 0,
            current_incompatible_features: 0,
            current_compatible_features: 0,
            virtual_size: 0,
            _reserved: [0; 72],
        };
        assert!(cfg.is_valid());
        cfg.magic = 0;
        assert!(!cfg.is_valid());
    }

    #[test]
    fn amend_config_flags_distinct() {
        let flags = [
            AmendConfig::FLAG_QUIET,
            AmendConfig::FLAG_SET_COMPAT,
            AmendConfig::FLAG_COMPAT_V3,
            AmendConfig::FLAG_SET_LAZY,
            AmendConfig::FLAG_LAZY_ON,
        ];
        for i in 0..flags.len() {
            for j in (i + 1)..flags.len() {
                assert_ne!(flags[i], flags[j], "flags {i} and {j} alias");
            }
        }
    }

    #[test]
    fn amend_result_error_codes_distinct() {
        // Codes 0..=12. Confirm every code is distinct and
        // contiguously numbered.
        let codes = [
            AmendResult::ERROR_OK,
            AmendResult::ERROR_UNSUPPORTED_FORMAT,
            AmendResult::ERROR_INVALID_OPTION,
            AmendResult::ERROR_DOWNGRADE_BLOCKED_FEATURE,
            AmendResult::ERROR_DOWNGRADE_REFCOUNT_WIDTH,
            AmendResult::ERROR_LAZY_REQUIRES_V3,
            AmendResult::ERROR_HEADER_MISMATCH,
            AmendResult::ERROR_PARSE_FAILED,
            AmendResult::ERROR_DIRTY,
            AmendResult::ERROR_EXTENSION_RELOCATION_UNSUPPORTED,
            AmendResult::ERROR_WRITE_FAILED,
            AmendResult::ERROR_SCRATCH_TOO_SMALL,
            AmendResult::ERROR_INTERNAL_OVERFLOW,
        ];
        for i in 0..codes.len() {
            for j in (i + 1)..codes.len() {
                assert_ne!(codes[i], codes[j], "codes {i} and {j} alias");
            }
        }
        for (i, c) in codes.iter().enumerate() {
            assert_eq!(*c, i as u32);
        }
    }

    #[test]
    fn amend_result_is_valid_checks_magic() {
        let mut r = AmendResult {
            magic: AmendResult::MAGIC,
            target_format: 0,
            action: AmendResult::ACTION_NOOP,
            error: AmendResult::ERROR_OK,
            resulting_version: 0,
            resulting_lazy_refcounts: 0,
            _reserved: [0; 40],
        };
        assert!(r.is_valid());
        r.magic = 0;
        assert!(!r.is_valid());
    }

    #[test]
    fn bitmap_config_magic() {
        assert_eq!(BitmapConfig::MAGIC, 0x424D_5043); // "BMPC"
        assert_eq!(BitmapConfig::MAGIC.to_be_bytes(), *b"BMPC");
    }

    #[test]
    fn bitmap_result_magic() {
        assert_eq!(BitmapResult::MAGIC, 0x424D_5253); // "BMRS"
        assert_eq!(BitmapResult::MAGIC.to_be_bytes(), *b"BMRS");
    }

    #[test]
    fn bitmap_config_size_and_align() {
        // Source of truth: BitmapConfig must be exactly 3584 bytes,
        // 8-byte aligned (it carries u64 cross-check fields), and
        // fit the operation-config region.
        assert_eq!(
            core::mem::size_of::<BitmapConfig>(),
            3584,
            "BitmapConfig is {} bytes",
            core::mem::size_of::<BitmapConfig>()
        );
        assert_eq!(core::mem::align_of::<BitmapConfig>(), 8);
        assert!(core::mem::size_of::<BitmapConfig>() <= OPERATION_CONFIG_MAX_SIZE);
    }

    #[test]
    fn bitmap_result_size_and_align() {
        // Source of truth: BitmapResult must be exactly 64 bytes.
        assert_eq!(
            core::mem::size_of::<BitmapResult>(),
            64,
            "BitmapResult is {} bytes",
            core::mem::size_of::<BitmapResult>()
        );
        assert_eq!(core::mem::align_of::<BitmapResult>(), 4);
    }

    #[test]
    fn bench_config_magic() {
        assert_eq!(BenchConfig::MAGIC, 0x424E_4348); // "BNCH"
        assert_eq!(BenchConfig::MAGIC.to_be_bytes(), *b"BNCH");
    }

    #[test]
    fn bench_result_magic() {
        assert_eq!(BenchResult::MAGIC, 0x424E_5253); // "BNRS"
        assert_eq!(BenchResult::MAGIC.to_be_bytes(), *b"BNRS");
    }

    #[test]
    fn bench_config_size_and_align() {
        // Source of truth: BenchConfig must be exactly 128 bytes,
        // 8-byte aligned (it carries u64 fields), and fit the
        // operation-config region.
        assert_eq!(
            core::mem::size_of::<BenchConfig>(),
            128,
            "BenchConfig is {} bytes",
            core::mem::size_of::<BenchConfig>()
        );
        assert_eq!(core::mem::align_of::<BenchConfig>(), 8);
        assert!(core::mem::size_of::<BenchConfig>() <= OPERATION_CONFIG_MAX_SIZE);
    }

    #[test]
    fn bench_result_size_and_align() {
        // Source of truth: BenchResult must be exactly 64 bytes.
        assert_eq!(
            core::mem::size_of::<BenchResult>(),
            64,
            "BenchResult is {} bytes",
            core::mem::size_of::<BenchResult>()
        );
        assert_eq!(core::mem::align_of::<BenchResult>(), 8);
    }

    #[test]
    fn bench_config_flags_distinct() {
        assert_eq!(BenchConfig::FLAG_WRITE, 1 << 0);
        assert_eq!(BenchConfig::FLAG_NO_DRAIN, 1 << 1);
        assert_eq!(BenchConfig::FLAG_VERBOSE, 1 << 31);
    }

    #[test]
    fn bench_result_error_codes_distinct() {
        // Codes 0..=6 are the config, parse and I/O refusals, 7..=8
        // the write-test refusals, and 9 the qcow2-write
        // classification refusal. Confirm every code is distinct and
        // contiguously numbered.
        let codes = [
            BenchResult::ERROR_OK,
            BenchResult::ERROR_BAD_CONFIG,
            BenchResult::ERROR_UNSUPPORTED_FORMAT,
            BenchResult::ERROR_PARSE_FAILED,
            BenchResult::ERROR_IO_READ,
            BenchResult::ERROR_IO_WRITE,
            BenchResult::ERROR_IO_FLUSH,
            BenchResult::ERROR_WRITE_UNSUPPORTED,
            BenchResult::ERROR_ALLOC_EXHAUSTED,
            BenchResult::ERROR_IMAGE_INCONSISTENT,
        ];
        for (i, c) in codes.iter().enumerate() {
            assert_eq!(*c, i as u32);
        }
    }

    #[test]
    fn bench_config_is_valid_checks_magic() {
        let mut cfg = BenchConfig {
            magic: BenchConfig::MAGIC,
            flags: 0,
            count: 0,
            depth: 0,
            bufsize: 0,
            step: 0,
            offset: 0,
            flush_interval: 0,
            pattern: 0,
            target_format: 0,
            sector_size: 0,
            _reserved: [0; 72],
        };
        assert!(cfg.is_valid());
        cfg.magic = 0;
        assert!(!cfg.is_valid());
    }

    #[test]
    fn bench_result_is_valid_checks_magic() {
        let mut r = BenchResult {
            magic: BenchResult::MAGIC,
            error: BenchResult::ERROR_OK,
            requests_completed: 0,
            flushes_issued: 0,
            error_detail: 0,
            _reserved: [0; 32],
        };
        assert!(r.is_valid());
        r.magic = 0;
        assert!(!r.is_valid());
    }

    #[test]
    fn bitmap_config_is_valid_checks_magic() {
        let mut cfg = BitmapConfig {
            magic: BitmapConfig::MAGIC,
            target_format: 0,
            flags: 0,
            sector_size: 0,
            num_actions: 0,
            name_len: 0,
            num_merge_sources: 0,
            _pad0: 0,
            granularity: 0,
            current_autoclear_features: 0,
            current_incompatible_features: 0,
            virtual_size: 0,
            bitmap_directory_offset: 0,
            bitmap_directory_size: 0,
            current_version: 0,
            current_refcount_bits: 0,
            cluster_size: 0,
            nb_bitmaps: 0,
            actions: [0; MAX_BITMAP_ACTIONS],
            _pad1: [0; 8],
            name: [0; BITMAP_NAME_BUF],
            merge_source_lens: [0; MAX_MERGE_SOURCES],
            merge_source_pool: [0; MERGE_SOURCE_POOL],
            _reserved: [0; 384],
        };
        assert!(cfg.is_valid());
        cfg.magic = 0;
        assert!(!cfg.is_valid());
    }

    #[test]
    fn bitmap_config_flags_distinct() {
        let flags = [BitmapConfig::FLAG_QUIET, BitmapConfig::FLAG_VERBOSE];
        for i in 0..flags.len() {
            for j in (i + 1)..flags.len() {
                assert_ne!(flags[i], flags[j], "flags {i} and {j} alias");
            }
        }
    }

    #[test]
    fn bitmap_config_action_opcodes() {
        // Opcodes are 1..=6, distinct, and stably numbered.
        let actions = [
            BitmapConfig::ACTION_ADD,
            BitmapConfig::ACTION_REMOVE,
            BitmapConfig::ACTION_CLEAR,
            BitmapConfig::ACTION_ENABLE,
            BitmapConfig::ACTION_DISABLE,
            BitmapConfig::ACTION_MERGE,
        ];
        for i in 0..actions.len() {
            for j in (i + 1)..actions.len() {
                assert_ne!(actions[i], actions[j], "actions {i} and {j} alias");
            }
        }
        for (i, a) in actions.iter().enumerate() {
            assert_eq!(*a, (i + 1) as u8);
        }
    }

    #[test]
    fn bitmap_result_error_codes_distinct() {
        // Codes 0..=19. Confirm every code is distinct and
        // contiguously numbered (append-only).
        let codes = [
            BitmapResult::ERROR_OK,
            BitmapResult::ERROR_UNSUPPORTED_FORMAT,
            BitmapResult::ERROR_UNSUPPORTED_VERSION,
            BitmapResult::ERROR_PARSE_FAILED,
            BitmapResult::ERROR_HEADER_MISMATCH,
            BitmapResult::ERROR_BITMAP_NOT_FOUND,
            BitmapResult::ERROR_BITMAP_EXISTS,
            BitmapResult::ERROR_BITMAP_IN_USE,
            BitmapResult::ERROR_NAME_TOO_LONG,
            BitmapResult::ERROR_GRANULARITY_RANGE,
            BitmapResult::ERROR_TOO_MANY_BITMAPS,
            BitmapResult::ERROR_NO_SPACE,
            BitmapResult::ERROR_WRITE_FAILED,
            BitmapResult::ERROR_READ_FAILED,
            BitmapResult::ERROR_SCRATCH_TOO_SMALL,
            BitmapResult::ERROR_INTERNAL_OVERFLOW,
            BitmapResult::ERROR_MERGE_SOURCE_NOT_FOUND,
            BitmapResult::ERROR_UNSUPPORTED_ACTION,
            BitmapResult::ERROR_UNSUPPORTED_REFCOUNT_WIDTH,
            BitmapResult::ERROR_INCOMPATIBLE_MERGE,
        ];
        for i in 0..codes.len() {
            for j in (i + 1)..codes.len() {
                assert_ne!(codes[i], codes[j], "codes {i} and {j} alias");
            }
        }
        for (i, c) in codes.iter().enumerate() {
            assert_eq!(*c, i as u32);
        }
    }

    #[test]
    fn bitmap_result_is_valid_checks_magic() {
        let mut r = BitmapResult {
            magic: BitmapResult::MAGIC,
            target_format: 0,
            error: BitmapResult::ERROR_OK,
            action: 0,
            actions_applied: 0,
            resulting_nb_bitmaps: 0,
            _reserved: [0; 40],
        };
        assert!(r.is_valid());
        r.magic = 0;
        assert!(!r.is_valid());
    }

    // ------------------------------------------------------------------
    // MapExtentCoalescer tests
    // ------------------------------------------------------------------

    fn data(start: u64, length: u64, file_offset: u64) -> MapExtent {
        MapExtent {
            start,
            length,
            state: MapExtentState::Data { file_offset },
        }
    }

    fn hole(start: u64, length: u64) -> MapExtent {
        MapExtent {
            start,
            length,
            state: MapExtentState::Hole,
        }
    }

    fn zero_alloc(start: u64, length: u64) -> MapExtent {
        MapExtent {
            start,
            length,
            state: MapExtentState::ZeroAllocated,
        }
    }

    /// Small fixed-size emitter that records each emitted extent
    /// into a stack-allocated buffer. Avoids requiring `alloc`
    /// in tests so the shared crate's no_std test build stays
    /// dependency-free.
    struct Recorder {
        buf: [MapExtent; 8],
        len: usize,
    }

    impl Recorder {
        fn new() -> Self {
            Self {
                buf: [hole(0, 0); 8],
                len: 0,
            }
        }

        fn record(&mut self, e: MapExtent) {
            assert!(self.len < self.buf.len(), "recorder overflow");
            self.buf[self.len] = e;
            self.len += 1;
        }

        fn slice(&self) -> &[MapExtent] {
            &self.buf[..self.len]
        }
    }

    /// Drive the coalescer with `pushes`, asserting no abort, and
    /// return the recorder's contents.
    fn collect(pushes: &[MapExtent]) -> Recorder {
        let mut rec = Recorder::new();
        let mut emit = |e: MapExtent| -> bool {
            rec.record(e);
            true
        };
        {
            let mut c = MapExtentCoalescer::new(&mut emit);
            for p in pushes {
                let cont = c.push(*p);
                assert!(cont, "coalescer aborted unexpectedly");
            }
            assert!(c.finish());
        }
        rec
    }

    #[test]
    fn coalescer_empty_emits_nothing() {
        let r = collect(&[]);
        assert_eq!(r.slice(), &[] as &[MapExtent]);
    }

    #[test]
    fn coalescer_single_data_passes_through() {
        let r = collect(&[data(0, 4096, 0)]);
        assert_eq!(r.slice(), &[data(0, 4096, 0)]);
    }

    #[test]
    fn coalescer_two_contiguous_data_merge() {
        let r = collect(&[data(0, 4096, 0), data(4096, 4096, 4096)]);
        assert_eq!(r.slice(), &[data(0, 8192, 0)]);
    }

    #[test]
    fn coalescer_two_data_with_noncontiguous_file_offset_split() {
        // Same virtual contiguity, but file offsets jump — qemu-img
        // splits these.
        let r = collect(&[data(0, 4096, 0), data(4096, 4096, 8192)]);
        assert_eq!(r.slice(), &[data(0, 4096, 0), data(4096, 4096, 8192)]);
    }

    #[test]
    fn coalescer_two_holes_merge() {
        let r = collect(&[hole(0, 4096), hole(4096, 4096)]);
        assert_eq!(r.slice(), &[hole(0, 8192)]);
    }

    #[test]
    fn coalescer_two_zero_alloc_merge() {
        let r = collect(&[zero_alloc(0, 4096), zero_alloc(4096, 4096)]);
        assert_eq!(r.slice(), &[zero_alloc(0, 8192)]);
    }

    #[test]
    fn coalescer_hole_then_data_splits() {
        let r = collect(&[hole(0, 4096), data(4096, 4096, 0)]);
        assert_eq!(r.slice(), &[hole(0, 4096), data(4096, 4096, 0)]);
    }

    #[test]
    fn coalescer_data_then_zero_alloc_splits() {
        let r = collect(&[data(0, 4096, 0), zero_alloc(4096, 4096)]);
        assert_eq!(r.slice(), &[data(0, 4096, 0), zero_alloc(4096, 4096)]);
    }

    #[test]
    fn coalescer_offset_bearing_zero_and_hole_merge_only_when_contiguous() {
        // qcow2 ZERO_ALLOC and UNALLOCATED_ALLOC runs carry a host
        // offset, so like Data they merge only when it is contiguous,
        // and never with the offset-less state of the same kind.
        let za = |start, length, file_offset| MapExtent {
            start,
            length,
            state: MapExtentState::ZeroAllocatedAt { file_offset },
        };
        let ua = |start, length, file_offset| MapExtent {
            start,
            length,
            state: MapExtentState::HoleAt { file_offset },
        };
        let r = collect(&[za(0, 4096, 0x1000), za(4096, 4096, 0x2000)]);
        assert_eq!(r.slice(), &[za(0, 8192, 0x1000)]);
        let r = collect(&[ua(0, 4096, 0x1000), ua(4096, 4096, 0x9000)]);
        assert_eq!(r.slice(), &[ua(0, 4096, 0x1000), ua(4096, 4096, 0x9000)]);
        let r = collect(&[ua(0, 4096, 0x1000), hole(4096, 4096)]);
        assert_eq!(r.slice(), &[ua(0, 4096, 0x1000), hole(4096, 4096)]);
        let r = collect(&[zero_alloc(0, 4096), za(4096, 4096, 0x1000)]);
        assert_eq!(r.slice(), &[zero_alloc(0, 4096), za(4096, 4096, 0x1000)]);
        assert_eq!(za(0, 1, 7).state.file_offset(), Some(7));
        assert_eq!(hole(0, 1).state.file_offset(), None);
    }

    #[test]
    fn advanced_by_moves_exactly_the_offsets_file_offset_reports() {
        // Every state whose file_offset() is Some must have it moved by
        // the trim, and every other state must come back unchanged.
        let states = [
            MapExtentState::Data {
                file_offset: 0x1000,
            },
            MapExtentState::ZeroAllocatedAt {
                file_offset: 0x1000,
            },
            MapExtentState::HoleAt {
                file_offset: 0x1000,
            },
            MapExtentState::ZeroAllocated,
            MapExtentState::Hole,
        ];
        for state in states {
            let moved = state.advanced_by(0x200);
            assert_eq!(
                moved.file_offset(),
                state.file_offset().map(|off| off + 0x200),
                "{state:?}"
            );
            assert_eq!(
                core::mem::discriminant(&moved),
                core::mem::discriminant(&state),
                "{state:?}: the state's kind must not change"
            );
        }
        assert_eq!(
            MapExtentState::Data {
                file_offset: u64::MAX - 1
            }
            .advanced_by(4),
            MapExtentState::Data {
                file_offset: u64::MAX
            },
            "the offset saturates rather than wrapping"
        );
    }

    #[test]
    fn coalescer_virtual_gap_splits() {
        // No virtual gap allowed even for matching state.
        let r = collect(&[data(0, 4096, 0), data(8192, 4096, 8192)]);
        assert_eq!(r.slice(), &[data(0, 4096, 0), data(8192, 4096, 8192)]);
    }

    #[test]
    fn coalescer_zero_length_push_dropped() {
        let r = collect(&[
            data(0, 4096, 0),
            data(4096, 0, 4096),
            data(4096, 4096, 4096),
        ]);
        assert_eq!(r.slice(), &[data(0, 8192, 0)]);
    }

    #[test]
    fn coalescer_abort_on_first_emit_stops_iteration() {
        let mut rec = Recorder::new();
        let mut emit = |e: MapExtent| -> bool {
            rec.record(e);
            false
        };
        {
            let mut c = MapExtentCoalescer::new(&mut emit);
            // First push fills pending — no emit yet.
            assert!(c.push(data(0, 4096, 0)));
            // Second push flushes pending; emitter returns false.
            assert!(!c.push(hole(4096, 4096)));
            // Subsequent pushes are dropped.
            assert!(!c.push(data(8192, 4096, 0)));
            assert!(!c.finish());
        }
        // Only the first (flushed) extent was emitted.
        assert_eq!(rec.slice(), &[data(0, 4096, 0)]);
    }

    #[test]
    fn coalescer_abort_on_finish_flush() {
        let mut emit = |_: MapExtent| -> bool { false };
        {
            let mut c = MapExtentCoalescer::new(&mut emit);
            assert!(c.push(data(0, 4096, 0)));
            // finish() flushes pending; emitter returns false.
            assert!(!c.finish());
        }
    }

    #[test]
    fn coalescer_overflow_push_dropped() {
        // start + length overflows u64 — silently dropped.
        let r = collect(&[
            data(0, 4096, 0),
            data(u64::MAX, 1, 0), // start + length overflows by 1
        ]);
        assert_eq!(r.slice(), &[data(0, 4096, 0)]);
    }

    #[test]
    fn coalescer_data_file_offset_overflow_does_not_merge() {
        // a_end virtual is fine, but a.file_offset + a.length overflows;
        // mergeable returns false rather than panicking.
        let r = collect(&[data(0, 4096, u64::MAX - 1000), data(4096, 4096, 0)]);
        assert_eq!(
            r.slice(),
            &[data(0, 4096, u64::MAX - 1000), data(4096, 4096, 0)]
        );
    }

    // ------------------------------------------------------------------
    // MapConfig / MapExtentRecord / MapResult tests
    // ------------------------------------------------------------------

    #[test]
    fn map_magic_values_are_unique_among_existing_magics() {
        // Cross-check the three new magic values against the
        // existing 21 in the crate. If a future config struct
        // accidentally picks the same magic, the static asserts
        // here will surface the collision.
        let map_magics = [MapConfig::MAGIC, MapExtentRecord::MAGIC, MapResult::MAGIC];
        let existing = [
            CallTable::MAGIC,
            CopyConfig::MAGIC,
            InfoConfig::MAGIC,
            InfoResult::MAGIC,
            CheckConfig::MAGIC,
            CheckResult::MAGIC,
            CompareConfig::MAGIC,
            CompareResult::MAGIC,
            ConvertConfig::MAGIC,
            MeasureConfig::MAGIC,
            MeasureResult::MAGIC,
            CreateConfig::MAGIC,
            CreateResult::MAGIC,
            ResizeConfig::MAGIC,
            ResizeResult::MAGIC,
            RebaseConfig::MAGIC,
            RebaseResult::MAGIC,
            CommitConfig::MAGIC,
            CommitResult::MAGIC,
            ChainConfig::MAGIC,
        ];
        // No new magic equals any existing magic.
        for m in &map_magics {
            for e in &existing {
                assert_ne!(*m, *e, "map magic 0x{:08x} collides with existing", m);
            }
        }
        // The three new magics are also mutually distinct.
        assert_ne!(MapConfig::MAGIC, MapExtentRecord::MAGIC);
        assert_ne!(MapConfig::MAGIC, MapResult::MAGIC);
        assert_ne!(MapExtentRecord::MAGIC, MapResult::MAGIC);
    }

    #[test]
    fn map_config_is_valid_accepts_magic_rejects_zero() {
        let mut c = MapConfig {
            magic: MapConfig::MAGIC,
            flags: 0,
            sector_size: 65536,
            input_device_count: 1,
            start_offset: 0,
            max_length: 0,
            input_byte_length: 0,
            _reserved: [0; 24],
        };
        assert!(c.is_valid());
        c.magic = 0;
        assert!(!c.is_valid());
        c.magic = 0xDEAD_BEEF;
        assert!(!c.is_valid());
    }

    #[test]
    fn map_extent_record_is_valid_accepts_magic_rejects_zero() {
        let mut r = MapExtentRecord {
            magic: MapExtentRecord::MAGIC,
            state: MapExtentRecord::STATE_DATA,
            start: 0,
            length: 4096,
            file_offset: 0,
            _reserved: [0; 16],
        };
        assert!(r.is_valid());
        r.magic = 0;
        assert!(!r.is_valid());
    }

    #[test]
    fn map_result_is_valid_accepts_magic_rejects_zero() {
        let mut r = MapResult {
            magic: MapResult::MAGIC,
            source_format: 0,
            extents_emitted: 0,
            virtual_size: 0,
            error: MapResult::ERROR_OK,
            _reserved: 0,
        };
        assert!(r.is_valid());
        r.magic = 0;
        assert!(!r.is_valid());
    }

    #[test]
    fn map_extent_record_state_codes_are_contiguous_from_zero() {
        // The host renderer maps state codes by table lookup; the
        // codes must stay contiguous from 0 and mutually disjoint.
        assert_eq!(MapExtentRecord::STATE_HOLE, 0);
        assert_eq!(MapExtentRecord::STATE_ZERO_ALLOCATED, 1);
        assert_eq!(MapExtentRecord::STATE_DATA, 2);
        assert_eq!(MapExtentRecord::STATE_ZERO_ALLOCATED_AT, 3);
        assert_eq!(MapExtentRecord::STATE_HOLE_AT, 4);
    }

    #[test]
    fn map_result_error_codes_have_expected_values() {
        // Pinned to keep the wire format stable across versions —
        // protobuf transports these directly.
        assert_eq!(MapResult::ERROR_OK, 0);
        assert_eq!(MapResult::ERROR_INVALID_SOURCE, 1);
        assert_eq!(MapResult::ERROR_INVALID_OPTION, 2);
        assert_eq!(MapResult::ERROR_HAS_BACKING, 3);
        assert_eq!(MapResult::ERROR_IO, 4);
        assert_eq!(MapResult::ERROR_MALFORMED_BLOCK_TABLE, 5);
    }

    #[test]
    fn measure_result_error_codes_have_expected_values() {
        // The guest sends these in a `MeasureResult` the host decodes
        // by value, and the host carries its own copy of the
        // constants, so a renumbering here silently retitles an error
        // over there.
        assert_eq!(MeasureResult::ERROR_OK, 0);
        assert_eq!(MeasureResult::ERROR_OVERFLOW, 1);
        assert_eq!(MeasureResult::ERROR_INVALID_OPTION, 2);
        assert_eq!(MeasureResult::ERROR_INVALID_SIZE, 3);
        assert_eq!(MeasureResult::ERROR_MALFORMED_BLOCK_TABLE, 4);
        assert_eq!(MeasureResult::ERROR_TOO_LARGE, 5);
    }

    #[test]
    fn differencing_refusal_operation_marker_is_distinct_from_cpu_exception() {
        // The host tells the two `send_error` uses apart by comparing
        // `err.operation` against each marker string, so they must
        // never collide.
        assert_eq!(DifferencingRefusal::OPERATION, "differencing");
        assert_ne!(DifferencingRefusal::OPERATION, "cpu-exception");
    }

    #[test]
    fn differencing_marker_c_string_matches_operation() {
        // The guest raises the refusal through `send_error`, which
        // takes a C string, while the host compares the decoded
        // protobuf `operation` field against the `&str`. If the two
        // spellings drift the signal is raised but never captured,
        // and the failure silently reverts to the generic text.
        let c = DifferencingRefusal::OPERATION_C;
        assert_eq!(
            c.last().copied(),
            Some(0),
            "the C marker must be NUL-terminated"
        );
        assert_eq!(
            &c[..c.len() - 1],
            DifferencingRefusal::OPERATION.as_bytes(),
            "the C marker must spell the same operation as OPERATION"
        );
        assert!(
            !DifferencingRefusal::OPERATION.as_bytes().contains(&0),
            "OPERATION must not embed a NUL, or the C marker truncates it"
        );
    }

    #[test]
    fn differencing_refusal_status_codes_are_stable_and_distinct() {
        // Pinned: appended only, never reordered (see the doc comment
        // on DifferencingRefusal).
        assert_eq!(DifferencingRefusal::STATUS_VHD, 1);
        assert_eq!(DifferencingRefusal::STATUS_VHDX, 2);
        assert_ne!(
            DifferencingRefusal::STATUS_VHD,
            DifferencingRefusal::STATUS_VHDX
        );
    }

    #[test]
    fn invalid_l2_entry_operation_marker_is_distinct_from_the_other_senders() {
        // The host tells the `send_error` uses apart by comparing
        // `err.operation` against each marker string.
        assert_eq!(InvalidL2EntryRefusal::OPERATION, "qcow2-invalid-l2-entry");
        assert_ne!(InvalidL2EntryRefusal::OPERATION, "cpu-exception");
        assert_ne!(
            InvalidL2EntryRefusal::OPERATION,
            DifferencingRefusal::OPERATION
        );
    }

    #[test]
    fn invalid_l2_entry_marker_c_string_matches_operation() {
        // Same hazard as the differencing marker: a drift between the C
        // string the guest raises and the &str the host compares means
        // the refusal is raised but never captured, and the failure
        // silently reverts to the generic text.
        let c = InvalidL2EntryRefusal::OPERATION_C;
        assert_eq!(
            c.last().copied(),
            Some(0),
            "the C marker must be NUL-terminated"
        );
        assert_eq!(
            &c[..c.len() - 1],
            InvalidL2EntryRefusal::OPERATION.as_bytes(),
            "the C marker must spell the same operation as OPERATION"
        );
        assert!(
            !InvalidL2EntryRefusal::OPERATION.as_bytes().contains(&0),
            "OPERATION must not embed a NUL, or the C marker truncates it"
        );
    }

    #[test]
    fn data_file_entry_operation_marker_is_distinct_from_the_other_senders() {
        assert_eq!(DataFileEntryRefusal::OPERATION, "qcow2-data-file-entry");
        for other in [
            "cpu-exception",
            DifferencingRefusal::OPERATION,
            InvalidL2EntryRefusal::OPERATION,
        ] {
            assert_ne!(DataFileEntryRefusal::OPERATION, other);
        }
    }

    #[test]
    fn data_file_entry_marker_c_string_matches_operation() {
        // As for the invalid-entry marker: a drift between the two
        // spellings raises a refusal the host never captures.
        let c = DataFileEntryRefusal::OPERATION_C;
        assert_eq!(
            c.last().copied(),
            Some(0),
            "the C marker must be NUL-terminated"
        );
        assert_eq!(
            &c[..c.len() - 1],
            DataFileEntryRefusal::OPERATION.as_bytes(),
            "the C marker must spell the same operation as OPERATION"
        );
        assert!(
            !DataFileEntryRefusal::OPERATION.as_bytes().contains(&0),
            "OPERATION must not embed a NUL, or the C marker truncates it"
        );
    }

    #[test]
    fn malformed_l2_entry_operation_marker_is_distinct_from_the_other_senders() {
        assert_eq!(
            MalformedL2EntryRefusal::OPERATION,
            "qcow2-malformed-l2-entry"
        );
        for other in [
            "cpu-exception",
            DifferencingRefusal::OPERATION,
            InvalidL2EntryRefusal::OPERATION,
            DataFileEntryRefusal::OPERATION,
        ] {
            assert_ne!(MalformedL2EntryRefusal::OPERATION, other);
        }
    }

    #[test]
    fn vhd_footer_checksum_marker_is_distinct_and_matches_its_c_string() {
        for other in [
            "cpu-exception",
            "info",
            DifferencingRefusal::OPERATION,
            InvalidL2EntryRefusal::OPERATION,
            DataFileEntryRefusal::OPERATION,
            MalformedL2EntryRefusal::OPERATION,
        ] {
            assert_ne!(VhdFooterChecksumRefusal::OPERATION, other);
        }
        let c = VhdFooterChecksumRefusal::OPERATION_C;
        assert_eq!(
            c.last().copied(),
            Some(0),
            "the C marker must be NUL-terminated"
        );
        assert_eq!(
            &c[..c.len() - 1],
            VhdFooterChecksumRefusal::OPERATION.as_bytes()
        );
    }

    #[test]
    fn vhd_block_placement_marker_is_distinct_and_matches_its_c_string() {
        // A drift between the C string the reader raises and the &str
        // the host compares means the refusal is raised but never
        // captured, and `convert` reverts to reporting a read failure
        // with no rule in it.
        for other in [
            "cpu-exception",
            "convert",
            DifferencingRefusal::OPERATION,
            InvalidL2EntryRefusal::OPERATION,
            DataFileEntryRefusal::OPERATION,
            MalformedL2EntryRefusal::OPERATION,
            VhdFooterChecksumRefusal::OPERATION,
            IoFailure::OPERATION,
        ] {
            assert_ne!(VhdBlockPlacementRefusal::OPERATION, other);
        }
        let c = VhdBlockPlacementRefusal::OPERATION_C;
        assert_eq!(
            c.last().copied(),
            Some(0),
            "the C marker must be NUL-terminated"
        );
        assert_eq!(
            &c[..c.len() - 1],
            VhdBlockPlacementRefusal::OPERATION.as_bytes(),
            "the C marker must spell the same operation as OPERATION"
        );
        assert!(
            !VhdBlockPlacementRefusal::OPERATION.as_bytes().contains(&0),
            "OPERATION must not embed a NUL, or the C marker truncates it"
        );
    }

    #[test]
    fn io_failure_marker_is_distinct_and_c_string_matches_operation() {
        // A drift between the C string the guest raises and the &str the
        // host compares means the failure is raised but never captured,
        // and it reverts to the generic text with no cause in it.
        for other in [
            "cpu-exception",
            DifferencingRefusal::OPERATION,
            InvalidL2EntryRefusal::OPERATION,
            DataFileEntryRefusal::OPERATION,
            MalformedL2EntryRefusal::OPERATION,
            VhdFooterChecksumRefusal::OPERATION,
        ] {
            assert_ne!(IoFailure::OPERATION, other);
        }
        let c = IoFailure::OPERATION_C;
        assert_eq!(
            c.last().copied(),
            Some(0),
            "the C marker must be NUL-terminated"
        );
        assert_eq!(
            &c[..c.len() - 1],
            IoFailure::OPERATION.as_bytes(),
            "the C marker must spell the same operation as OPERATION"
        );
        assert!(
            !IoFailure::OPERATION.as_bytes().contains(&0),
            "OPERATION must not embed a NUL, or the C marker truncates it"
        );
    }

    #[test]
    fn luks_structured_target_marker_c_string_matches_operation() {
        // Against the whole set, as the sibling markers are: the host
        // dispatches these through a chain of string comparisons, and
        // this one is read in the same `convert` failure branch as
        // `last_differencing_refusal`, so a collision with any of them
        // would report the wrong refusal rather than none.
        for other in [
            "cpu-exception",
            "convert",
            "dd",
            DifferencingRefusal::OPERATION,
            InvalidL2EntryRefusal::OPERATION,
            DataFileEntryRefusal::OPERATION,
            MalformedL2EntryRefusal::OPERATION,
            VhdFooterChecksumRefusal::OPERATION,
            VhdBlockPlacementRefusal::OPERATION,
            IoFailure::OPERATION,
        ] {
            assert_ne!(LuksStructuredTargetRefusal::OPERATION, other);
        }
        let c = LuksStructuredTargetRefusal::OPERATION_C;
        assert_eq!(c.last().copied(), Some(0));
        assert_eq!(
            &c[..c.len() - 1],
            LuksStructuredTargetRefusal::OPERATION.as_bytes()
        );
    }

    #[test]
    fn malformed_l2_entry_marker_c_string_matches_operation() {
        // As for the other two entry refusals: a drift between the C
        // string the guest raises and the &str the host compares means
        // the refusal is raised and never captured, and the failure
        // reverts to the generic text with no reason in it.
        let c = MalformedL2EntryRefusal::OPERATION_C;
        assert_eq!(
            c.last().copied(),
            Some(0),
            "the C marker must be NUL-terminated"
        );
        assert_eq!(
            &c[..c.len() - 1],
            MalformedL2EntryRefusal::OPERATION.as_bytes(),
            "the C marker must spell the same operation as OPERATION"
        );
        assert!(
            !MalformedL2EntryRefusal::OPERATION.as_bytes().contains(&0),
            "OPERATION must not embed a NUL, or the C marker truncates it"
        );
    }

    #[test]
    fn malformed_l2_entry_status_codes_are_stable() {
        // The host renders by code, so reordering these would relabel
        // every refusal a deployed guest binary raises.
        assert_eq!(MalformedL2EntryRefusal::STATUS_UNALIGNED_HOST_OFFSET, 1);
        assert_eq!(MalformedL2EntryRefusal::STATUS_ZERO_FLAG_PRE_V3, 2);
    }

    #[test]
    fn data_file_entry_status_codes_are_stable_and_distinct() {
        // Pinned: appended only, never reordered.
        assert_eq!(DataFileEntryRefusal::STATUS_COMPRESSED, 1);
        assert_eq!(DataFileEntryRefusal::STATUS_HOST_OFFSET_MISMATCH, 2);
    }

    #[test]
    fn convert_config_split_sparse_flag_is_a_bit_of_its_own() {
        // The guest routes the VMDK target on this bit, so it must not
        // be a bit another flag already means: sharing one would send
        // every conversion carrying that flag through the split writer,
        // or leave a split output to the single-file one.
        assert_eq!(ConvertConfig::FLAG_VMDK_SPLIT_SPARSE, 1 << 7);
        for other in [
            ConvertConfig::FLAG_SKIP_ZEROS,
            ConvertConfig::FLAG_COMPRESS,
            ConvertConfig::FLAG_DECRYPT_AES,
            ConvertConfig::FLAG_EXTENDED_L2,
            ConvertConfig::FLAG_ENCRYPT_LUKS,
            ConvertConfig::FLAG_DD_WINDOW,
            ConvertConfig::FLAG_VHDX_FIXED,
            ConvertConfig::FLAG_VERBOSE,
        ] {
            assert_eq!(ConvertConfig::FLAG_VMDK_SPLIT_SPARSE & other, 0);
        }

        let mut config = ConvertConfig::default_config();
        assert!(!config.vmdk_split_sparse());

        config.flags = !ConvertConfig::FLAG_VMDK_SPLIT_SPARSE;
        assert!(
            !config.vmdk_split_sparse(),
            "every other bit set is not a split sparse output"
        );

        config.flags = ConvertConfig::FLAG_VMDK_SPLIT_SPARSE;
        assert!(config.vmdk_split_sparse());
        assert!(!config.should_skip_zeros());
        assert!(!config.should_compress());
        assert!(!config.extended_l2_output());
        assert!(!config.encrypt_luks_output());
        assert!(!config.has_dd_window());
        assert!(!config.vhdx_fixed());

        // The flag travels in the flags word the structure already had,
        // so the layout the host writes field by field is the one it
        // was: nothing moved and nothing grew.
        assert_eq!(core::mem::offset_of!(ConvertConfig, flags), 4);
        assert_eq!(core::mem::size_of::<ConvertConfig>(), 416);
    }

    #[test]
    fn map_config_flag_verbose_is_top_bit() {
        // The convention in this crate (cross-checked against
        // ConvertConfig::FLAG_VERBOSE) is that bit 31 carries
        // verbosity so subsequent flags can extend from bit 0
        // upwards without colliding.
        assert_eq!(MapConfig::FLAG_VERBOSE, 1 << 31);
    }

    #[test]
    fn info_config_layout_is_pinned() {
        // `input_byte_length` is written by the VMM at
        // `OPERATION_CONFIG_ADDR + 280` from two sites; see the comment on
        // `map_and_measure_config_layouts_are_pinned`.
        use core::mem::offset_of;

        assert_eq!(offset_of!(InfoConfig, argon2_mem_size), 272);
        assert_eq!(offset_of!(InfoConfig, input_byte_length), 280);
        assert_eq!(core::mem::size_of::<InfoConfig>(), 288);
    }

    #[test]
    fn check_config_layout_is_pinned() {
        // Written field by field by `run_check` at
        // `OPERATION_CONFIG_ADDR + <offset>`; see the comment on
        // `map_and_measure_config_layouts_are_pinned`.
        use core::mem::offset_of;

        assert_eq!(core::mem::size_of::<CheckConfig>(), 16);
        assert_eq!(offset_of!(CheckConfig, magic), 0);
        assert_eq!(offset_of!(CheckConfig, flags), 4);
        assert_eq!(offset_of!(CheckConfig, input_byte_length), 8);
    }

    #[test]
    fn check_config_file_length_falls_back_to_the_capacity() {
        let mut config = CheckConfig::default_config();
        assert_eq!(config.file_length(65536), 65536);
        config.input_byte_length = 1536;
        assert_eq!(config.file_length(65536), 1536);
        config.input_byte_length = 65537;
        assert_eq!(config.file_length(65536), 65536);
        config.magic = 0;
        config.input_byte_length = 1536;
        assert_eq!(config.file_length(65536), 65536);
    }

    #[test]
    fn map_and_measure_config_layouts_are_pinned() {
        // Both of these are written field-by-field at hard-coded
        // guest addresses by the VMM (`run_map` and `run_measure`
        // write `OPERATION_CONFIG_ADDR + <offset>`) and read back by
        // the guest as `&*(OPERATION_CONFIG_ADDR as *const _)`. The
        // comment block above each write site is the only other
        // statement of the layout, and a comment cannot fail. Pin
        // the sizes and every offset the host writes to, so a field
        // added on one side only fails here rather than being read
        // as a stray value -- which for `input_byte_length` means a
        // wrong virtual size reported for a raw source, with no
        // error anywhere.
        //
        // `input_byte_length` was added in #907. `MapConfig` took it
        // from the front of its `_reserved` bytes and kept its size;
        // `MeasureConfig` had no reserved bytes and grew from 56 to
        // 64. Neither moved a pre-existing field.
        use core::mem::offset_of;

        assert_eq!(core::mem::size_of::<MapConfig>(), 64);
        assert_eq!(core::mem::align_of::<MapConfig>(), 8);
        assert_eq!(offset_of!(MapConfig, magic), 0);
        assert_eq!(offset_of!(MapConfig, flags), 4);
        assert_eq!(offset_of!(MapConfig, sector_size), 8);
        assert_eq!(offset_of!(MapConfig, input_device_count), 12);
        assert_eq!(offset_of!(MapConfig, start_offset), 16);
        assert_eq!(offset_of!(MapConfig, max_length), 24);
        assert_eq!(offset_of!(MapConfig, input_byte_length), 32);
        assert_eq!(offset_of!(MapConfig, _reserved), 40);

        assert_eq!(core::mem::size_of::<MeasureConfig>(), 64);
        assert_eq!(core::mem::align_of::<MeasureConfig>(), 8);
        assert_eq!(offset_of!(MeasureConfig, magic), 0);
        assert_eq!(offset_of!(MeasureConfig, target_format), 4);
        assert_eq!(offset_of!(MeasureConfig, flags), 8);
        assert_eq!(offset_of!(MeasureConfig, sector_size), 12);
        assert_eq!(offset_of!(MeasureConfig, virtual_size_override), 16);
        assert_eq!(offset_of!(MeasureConfig, qcow2_cluster_size), 24);
        assert_eq!(offset_of!(MeasureConfig, qcow2_refcount_bits), 28);
        assert_eq!(offset_of!(MeasureConfig, vmdk_subformat), 29);
        assert_eq!(offset_of!(MeasureConfig, vmdk_grain_size), 32);
        assert_eq!(offset_of!(MeasureConfig, vhd_subformat), 36);
        assert_eq!(offset_of!(MeasureConfig, block_size), 40);
        assert_eq!(offset_of!(MeasureConfig, luks_header_overhead), 48);
        assert_eq!(offset_of!(MeasureConfig, input_byte_length), 56);
    }

    // ------------------------------------------------------------------
    // SnapshotConfig / SnapshotEntryRecord / SnapshotResult tests
    // ------------------------------------------------------------------

    #[test]
    fn snapshot_magic_values_are_unique_among_existing_magics() {
        // Cross-check the three new magic values against the
        // existing set in the crate. If a future config struct
        // accidentally picks the same magic, this assertion will
        // surface the collision.
        let snapshot_magics = [
            SnapshotConfig::MAGIC,
            SnapshotEntryRecord::MAGIC,
            SnapshotResult::MAGIC,
        ];
        let existing = [
            CallTable::MAGIC,
            CopyConfig::MAGIC,
            InfoConfig::MAGIC,
            InfoResult::MAGIC,
            CheckConfig::MAGIC,
            CheckResult::MAGIC,
            CompareConfig::MAGIC,
            CompareResult::MAGIC,
            ConvertConfig::MAGIC,
            MeasureConfig::MAGIC,
            MeasureResult::MAGIC,
            CreateConfig::MAGIC,
            CreateResult::MAGIC,
            ResizeConfig::MAGIC,
            ResizeResult::MAGIC,
            RebaseConfig::MAGIC,
            RebaseResult::MAGIC,
            CommitConfig::MAGIC,
            CommitResult::MAGIC,
            ChainConfig::MAGIC,
            MapConfig::MAGIC,
            MapExtentRecord::MAGIC,
            MapResult::MAGIC,
        ];
        // No new magic equals any existing magic.
        for m in &snapshot_magics {
            for e in &existing {
                assert_ne!(*m, *e, "snapshot magic 0x{:08x} collides with existing", m);
            }
        }
        // The three new magics are also mutually distinct.
        assert_ne!(SnapshotConfig::MAGIC, SnapshotEntryRecord::MAGIC);
        assert_ne!(SnapshotConfig::MAGIC, SnapshotResult::MAGIC);
        assert_ne!(SnapshotEntryRecord::MAGIC, SnapshotResult::MAGIC);
    }

    #[test]
    fn snapshot_magic_values_match_ascii() {
        // The magics are intentionally readable as 4-byte ASCII
        // for ease of debugging hex dumps. Pin the bytes.
        assert_eq!(SnapshotConfig::MAGIC, 0x534E4150); // "SNAP"
        assert_eq!(SnapshotEntryRecord::MAGIC, 0x534E4552); // "SNER"
        assert_eq!(SnapshotResult::MAGIC, 0x534E5253); // "SNRS"
    }

    #[test]
    fn snapshot_config_layout_is_pinned() {
        // The host writes this struct field-by-field at fixed
        // offsets in the VMM (`run_snapshot_create` /
        // `run_snapshot_list`), so every offset and the total size
        // is load-bearing. `date_sec` / `date_nsec` were carved
        // from the front of the old `_reserved: [u8; 32]` without
        // moving any pre-existing field: total size, `arg` offset,
        // and all earlier offsets are unchanged.
        use core::mem::offset_of;
        assert_eq!(core::mem::size_of::<SnapshotConfig>(), 312);
        assert_eq!(offset_of!(SnapshotConfig, magic), 0);
        assert_eq!(offset_of!(SnapshotConfig, mode), 4);
        assert_eq!(offset_of!(SnapshotConfig, flags), 8);
        assert_eq!(offset_of!(SnapshotConfig, sector_size), 12);
        assert_eq!(offset_of!(SnapshotConfig, arg_len), 16);
        assert_eq!(offset_of!(SnapshotConfig, _pad), 20);
        assert_eq!(offset_of!(SnapshotConfig, arg), 24);
        // New date fields land in the space the old 32-byte
        // `_reserved` used to occupy; the residual reserve shrinks
        // to 24 bytes so the total size is unchanged.
        assert_eq!(offset_of!(SnapshotConfig, date_sec), 280);
        assert_eq!(offset_of!(SnapshotConfig, date_nsec), 284);
        assert_eq!(offset_of!(SnapshotConfig, _reserved), 288);
    }

    #[test]
    fn snapshot_config_is_valid_accepts_magic_rejects_zero() {
        let mut c = SnapshotConfig {
            magic: SnapshotConfig::MAGIC,
            mode: SnapshotConfig::MODE_LIST,
            flags: 0,
            sector_size: 65536,
            arg_len: 0,
            _pad: 0,
            arg: [0; 256],
            date_sec: 0,
            date_nsec: 0,
            _reserved: [0; 24],
        };
        assert!(c.is_valid());
        c.magic = 0;
        assert!(!c.is_valid());
        c.magic = 0xDEAD_BEEF;
        assert!(!c.is_valid());
    }

    #[test]
    fn snapshot_entry_record_is_valid_accepts_magic_rejects_zero() {
        let mut r = SnapshotEntryRecord {
            magic: SnapshotEntryRecord::MAGIC,
            date_sec_hi: 0,
            date_sec_lo: 0,
            date_nsec: 0,
            vm_clock_nsec: 0,
            vm_state_size_large: 0,
            disk_size: 0,
            icount: SnapshotEntryRecord::ICOUNT_ABSENT,
            l1_table_offset: 0,
            l1_size: 0,
            extra_data_size: 0,
            id_len: 0,
            name_len: 0,
            id: [0; 32],
            name: [0; 256],
            _reserved: [0; 32],
        };
        assert!(r.is_valid());
        r.magic = 0;
        assert!(!r.is_valid());
    }

    #[test]
    fn snapshot_result_is_valid_accepts_magic_rejects_zero() {
        let mut r = SnapshotResult {
            magic: SnapshotResult::MAGIC,
            mode: SnapshotConfig::MODE_LIST,
            error: SnapshotResult::ERROR_OK,
            _pad: 0,
            snapshots_emitted: 0,
            assigned_id_len: 0,
            assigned_id: [0; 64],
            _reserved: [0; 96],
        };
        assert!(r.is_valid());
        r.magic = 0;
        assert!(!r.is_valid());
    }

    #[test]
    fn snapshot_config_mode_codes_are_contiguous_from_zero() {
        // The host renderer and the guest dispatcher both rely
        // on mode codes being contiguous from 0 and mutually
        // disjoint.
        assert_eq!(SnapshotConfig::MODE_LIST, 0);
        assert_eq!(SnapshotConfig::MODE_APPLY, 1);
        assert_eq!(SnapshotConfig::MODE_CREATE, 2);
        assert_eq!(SnapshotConfig::MODE_DELETE, 3);
    }

    #[test]
    fn snapshot_config_flags_do_not_collide() {
        // Bit 31 is reserved for FLAG_VERBOSE across configs.
        assert_eq!(SnapshotConfig::FLAG_QUIET, 1 << 0);
        assert_eq!(SnapshotConfig::FLAG_FORCE_SHARE, 1 << 1);
        assert_eq!(SnapshotConfig::FLAG_VERBOSE, 1 << 31);
        assert_ne!(SnapshotConfig::FLAG_QUIET, SnapshotConfig::FLAG_FORCE_SHARE);
        assert_ne!(SnapshotConfig::FLAG_QUIET, SnapshotConfig::FLAG_VERBOSE);
        assert_ne!(
            SnapshotConfig::FLAG_FORCE_SHARE,
            SnapshotConfig::FLAG_VERBOSE
        );
    }

    #[test]
    fn snapshot_result_error_codes_have_expected_values() {
        // Pinned to keep the wire format stable across versions —
        // protobuf transports these directly.
        assert_eq!(SnapshotResult::ERROR_OK, 0);
        assert_eq!(SnapshotResult::ERROR_UNSUPPORTED_FORMAT, 1);
        assert_eq!(SnapshotResult::ERROR_UNSUPPORTED_FEATURE, 2);
        assert_eq!(SnapshotResult::ERROR_NOT_FOUND, 3);
        assert_eq!(SnapshotResult::ERROR_DUPLICATE_NAME, 4);
        assert_eq!(SnapshotResult::ERROR_REFCOUNT_OVERFLOW, 5);
        assert_eq!(SnapshotResult::ERROR_ALLOCATION_FAILED, 6);
        assert_eq!(SnapshotResult::ERROR_SNAPSHOT_TABLE_FULL, 7);
        assert_eq!(SnapshotResult::ERROR_IO, 8);
        assert_eq!(SnapshotResult::ERROR_L1_SIZE_MISMATCH, 9);
        assert_eq!(SnapshotResult::ERROR_INVALID_UTF8, 10);
        assert_eq!(SnapshotResult::ERROR_INVALID_CONFIG, 11);
        assert_eq!(SnapshotResult::ERROR_PARSE_FAILED, 12);
    }

    #[test]
    fn snapshot_result_error_codes_are_mutually_distinct() {
        let codes = [
            SnapshotResult::ERROR_OK,
            SnapshotResult::ERROR_UNSUPPORTED_FORMAT,
            SnapshotResult::ERROR_UNSUPPORTED_FEATURE,
            SnapshotResult::ERROR_NOT_FOUND,
            SnapshotResult::ERROR_DUPLICATE_NAME,
            SnapshotResult::ERROR_REFCOUNT_OVERFLOW,
            SnapshotResult::ERROR_ALLOCATION_FAILED,
            SnapshotResult::ERROR_SNAPSHOT_TABLE_FULL,
            SnapshotResult::ERROR_IO,
            SnapshotResult::ERROR_L1_SIZE_MISMATCH,
            SnapshotResult::ERROR_INVALID_UTF8,
            SnapshotResult::ERROR_INVALID_CONFIG,
            SnapshotResult::ERROR_PARSE_FAILED,
        ];
        for (i, a) in codes.iter().enumerate() {
            for (j, b) in codes.iter().enumerate() {
                if i != j {
                    assert_ne!(a, b, "error codes at {} and {} collide", i, j);
                }
            }
        }
    }

    #[test]
    fn snapshot_entry_record_icount_absent_sentinel() {
        // The wire format reserves u64::MAX to mean "no icount
        // was present in the source"; pin the value because the
        // host-side renderer special-cases it.
        assert_eq!(SnapshotEntryRecord::ICOUNT_ABSENT, u64::MAX);
    }

    #[test]
    fn call_table_version_is_twenty_one() {
        // Version 17 appended `send_snapshot_entry`,
        // `send_snapshot_result`, and `fsync_input`; 18 appended
        // `send_amend_result`; 19 appended `send_bitmap_result`;
        // 20 appended `send_bench_start` and `send_bench_result`;
        // 21 appended `get_output_config`.
        assert_eq!(CallTable::VERSION, 21);
    }

    #[test]
    fn check_config_flag_repair_all_bit_value() {
        // Bit 4: must not collide with the existing bits 0-3
        // (REPAIR/QUIET/UNSAFE_QUIRKS/CHAIN).
        assert_eq!(CheckConfig::FLAG_REPAIR_ALL, 1 << 4);
        assert_ne!(CheckConfig::FLAG_REPAIR_ALL, CheckConfig::FLAG_REPAIR);
        assert_ne!(CheckConfig::FLAG_REPAIR_ALL, CheckConfig::FLAG_QUIET);
        assert_ne!(
            CheckConfig::FLAG_REPAIR_ALL,
            CheckConfig::FLAG_UNSAFE_QUIRKS
        );
        assert_ne!(CheckConfig::FLAG_REPAIR_ALL, CheckConfig::FLAG_CHAIN);
    }

    #[test]
    fn check_config_should_repair_all_requires_both_bits() {
        let cfg = CheckConfig {
            magic: CheckConfig::MAGIC,
            flags: CheckConfig::FLAG_REPAIR | CheckConfig::FLAG_REPAIR_ALL,
            input_byte_length: 0,
        };
        assert!(cfg.should_repair());
        assert!(cfg.should_repair_all());
    }

    #[test]
    fn check_config_should_repair_all_false_when_only_all_set() {
        // FLAG_REPAIR_ALL without FLAG_REPAIR is meaningless and
        // must be treated as no repair at all.
        let cfg = CheckConfig {
            magic: CheckConfig::MAGIC,
            flags: CheckConfig::FLAG_REPAIR_ALL,
            input_byte_length: 0,
        };
        assert!(!cfg.should_repair());
        assert!(!cfg.should_repair_all());

        // FLAG_REPAIR alone is the leaks tier: repair yes, all no.
        let leaks = CheckConfig {
            magic: CheckConfig::MAGIC,
            flags: CheckConfig::FLAG_REPAIR,
            input_byte_length: 0,
        };
        assert!(leaks.should_repair());
        assert!(!leaks.should_repair_all());
    }

    #[test]
    fn check_result_repair_incomplete_accessor() {
        assert_eq!(CheckResult::FLAG_REPAIR_INCOMPLETE, 1 << 8);
        let mut result = CheckResult::new();
        assert!(!result.repair_incomplete());
        result.flags |= CheckResult::FLAG_REPAIR_INCOMPLETE;
        assert!(result.repair_incomplete());
    }

    #[test]
    fn check_result_new_zeroes_repair_counters() {
        let result = CheckResult::new();
        assert_eq!(result.repaired_leaks, 0);
        assert_eq!(result.repaired_refcounts, 0);
        assert_eq!(result.repaired_corruptions, 0);
    }

    #[test]
    fn check_result_repair_counters_round_trip_through_copy() {
        let mut result = CheckResult::new();
        result.repaired_leaks = 7;
        result.repaired_refcounts = 11;
        result.repaired_corruptions = 13;
        let copy = result;
        assert_eq!(copy.repaired_leaks, 7);
        assert_eq!(copy.repaired_refcounts, 11);
        assert_eq!(copy.repaired_corruptions, 13);
    }
    // ------------------------------------------------------------------
    // utf16_to_utf8
    // ------------------------------------------------------------------

    /// Encode an ASCII string as UTF-16 in the requested endianness.
    fn utf16_ascii(s: &[u8], big_endian: bool, dst: &mut [u8]) -> usize {
        for (i, &b) in s.iter().enumerate() {
            if big_endian {
                write_be_u16(dst, i * 2, b as u16);
            } else {
                write_le_u16(dst, i * 2, b as u16);
            }
        }
        s.len() * 2
    }

    #[test]
    fn utf16_to_utf8_ascii_round_trip_both_endiannesses() {
        let mut src = [0u8; 32];
        let mut out = [0u8; 32];

        let n = utf16_ascii(b"parent.vhd", true, &mut src);
        assert_eq!(utf16_to_utf8(&src[..n], true, &mut out), Some(10));
        assert_eq!(&out[..10], b"parent.vhd");

        let n = utf16_ascii(b"parent.vhd", false, &mut src);
        assert_eq!(utf16_to_utf8(&src[..n], false, &mut out), Some(10));
        assert_eq!(&out[..10], b"parent.vhd");
    }

    #[test]
    fn utf16_to_utf8_surrogate_pair() {
        // U+1F600 GRINNING FACE: surrogate pair D83D DE00, which
        // encodes as the four UTF-8 bytes F0 9F 98 80.
        let mut out = [0u8; 8];

        let be = [0xd8, 0x3d, 0xde, 0x00];
        assert_eq!(utf16_to_utf8(&be, true, &mut out), Some(4));
        assert_eq!(&out[..4], &[0xf0, 0x9f, 0x98, 0x80]);

        let le = [0x3d, 0xd8, 0x00, 0xde];
        assert_eq!(utf16_to_utf8(&le, false, &mut out), Some(4));
        assert_eq!(&out[..4], &[0xf0, 0x9f, 0x98, 0x80]);
    }

    #[test]
    fn utf16_to_utf8_refuses_unpaired_high_surrogate() {
        let mut out = [0u8; 16];

        // High surrogate at the end of the input.
        assert_eq!(utf16_to_utf8(&[0xd8, 0x3d], true, &mut out), None);
        assert_eq!(utf16_to_utf8(&[0x3d, 0xd8], false, &mut out), None);

        // High surrogate followed by an ordinary code unit ('A').
        assert_eq!(
            utf16_to_utf8(&[0xd8, 0x3d, 0x00, 0x41], true, &mut out),
            None
        );
        assert_eq!(
            utf16_to_utf8(&[0x3d, 0xd8, 0x41, 0x00], false, &mut out),
            None
        );

        // High surrogate followed by another high surrogate.
        assert_eq!(
            utf16_to_utf8(&[0xd8, 0x3d, 0xd8, 0x3d], true, &mut out),
            None
        );
    }

    #[test]
    fn utf16_to_utf8_refuses_unpaired_low_surrogate() {
        // A low surrogate reached where a high surrogate or an
        // ordinary code unit was expected.
        let mut out = [0u8; 16];
        assert_eq!(utf16_to_utf8(&[0xde, 0x00], true, &mut out), None);
        assert_eq!(utf16_to_utf8(&[0x00, 0xde], false, &mut out), None);

        // And after a valid character, so it is not just the first
        // code unit that is checked.
        assert_eq!(
            utf16_to_utf8(&[0x00, 0x41, 0xde, 0x00], true, &mut out),
            None
        );
    }

    #[test]
    fn utf16_to_utf8_refuses_odd_length() {
        let mut out = [0u8; 16];
        assert_eq!(utf16_to_utf8(&[0x00, 0x41, 0x00], true, &mut out), None);
        assert_eq!(utf16_to_utf8(&[0x41], false, &mut out), None);
    }

    #[test]
    fn utf16_to_utf8_refuses_output_one_byte_too_small() {
        let mut src = [0u8; 8];
        let n = utf16_ascii(b"abcd", false, &mut src);

        let mut exact = [0u8; 4];
        assert_eq!(utf16_to_utf8(&src[..n], false, &mut exact), Some(4));

        let mut short = [0u8; 3];
        assert_eq!(utf16_to_utf8(&src[..n], false, &mut short), None);
    }

    // ------------------------------------------------------------------
    // utf8_to_utf16 (the inverse of utf16_to_utf8, tested as a round
    // trip over the same cases: ASCII in both endiannesses, a
    // surrogate pair, a multi-byte BMP form, and a dst exactly one
    // byte too small)
    // ------------------------------------------------------------------

    #[test]
    fn utf8_to_utf16_ascii_round_trip_both_endiannesses() {
        let mut be = [0u8; 32];
        let mut expected_be = [0u8; 32];
        let n = utf16_ascii(b"parent.vhd", true, &mut expected_be);
        assert_eq!(utf8_to_utf16("parent.vhd", true, &mut be), Some(20));
        assert_eq!(&be[..20], &expected_be[..n]);

        let mut out = [0u8; 32];
        assert_eq!(utf16_to_utf8(&be[..20], true, &mut out), Some(10));
        assert_eq!(&out[..10], b"parent.vhd");

        let mut le = [0u8; 32];
        let mut expected_le = [0u8; 32];
        let n = utf16_ascii(b"parent.vhd", false, &mut expected_le);
        assert_eq!(utf8_to_utf16("parent.vhd", false, &mut le), Some(20));
        assert_eq!(&le[..20], &expected_le[..n]);

        let mut out = [0u8; 32];
        assert_eq!(utf16_to_utf8(&le[..20], false, &mut out), Some(10));
        assert_eq!(&out[..10], b"parent.vhd");
    }

    #[test]
    fn utf8_to_utf16_surrogate_pair_round_trip() {
        // U+1F600 GRINNING FACE, as the four-byte UTF-8 sequence
        // F0 9F 98 80, encodes as the surrogate pair D83D DE00.
        let s = "\u{1F600}";
        let mut be = [0u8; 8];
        assert_eq!(utf8_to_utf16(s, true, &mut be), Some(4));
        assert_eq!(&be[..4], &[0xd8, 0x3d, 0xde, 0x00]);

        let mut le = [0u8; 8];
        assert_eq!(utf8_to_utf16(s, false, &mut le), Some(4));
        assert_eq!(&le[..4], &[0x3d, 0xd8, 0x00, 0xde]);

        let mut out = [0u8; 8];
        assert_eq!(utf16_to_utf8(&be[..4], true, &mut out), Some(4));
        assert_eq!(&out[..4], s.as_bytes());
        assert_eq!(utf16_to_utf8(&le[..4], false, &mut out), Some(4));
        assert_eq!(&out[..4], s.as_bytes());
    }

    #[test]
    fn utf8_to_utf16_multibyte_bmp_round_trip() {
        // U+00E9 LATIN SMALL LETTER E WITH ACUTE and U+9600 UPPER HALF
        // BLOCK, the same two multi-byte BMP forms utf16_to_utf8 is
        // tested against, concatenated into one string.
        let s = "\u{E9}\u{9600}";
        let mut be = [0u8; 16];
        assert_eq!(utf8_to_utf16(s, true, &mut be), Some(4));
        assert_eq!(&be[..4], &[0x00, 0xe9, 0x96, 0x00]);

        let mut le = [0u8; 16];
        assert_eq!(utf8_to_utf16(s, false, &mut le), Some(4));
        assert_eq!(&le[..4], &[0xe9, 0x00, 0x00, 0x96]);

        let mut out = [0u8; 16];
        assert_eq!(utf16_to_utf8(&be[..4], true, &mut out), Some(5));
        assert_eq!(&out[..5], s.as_bytes());
        assert_eq!(utf16_to_utf8(&le[..4], false, &mut out), Some(5));
        assert_eq!(&out[..5], s.as_bytes());
    }

    #[test]
    fn utf8_to_utf16_refuses_dst_one_byte_too_small() {
        // "abcd" needs exactly 8 bytes of UTF-16; 7 is one too few.
        let mut exact = [0u8; 8];
        assert_eq!(utf8_to_utf16("abcd", false, &mut exact), Some(8));

        let mut out = [0u8; 8];
        assert_eq!(utf16_to_utf8(&exact, false, &mut out), Some(4));
        assert_eq!(&out[..4], b"abcd");

        let mut short = [0u8; 7];
        assert_eq!(utf8_to_utf16("abcd", false, &mut short), None);
    }

    #[test]
    fn utf8_to_utf16_encodes_embedded_nul_verbatim() {
        // Unlike utf16_to_utf8, which stops decoding at a NUL code
        // unit, utf8_to_utf16 has no field to unpack a terminator out
        // of: it encodes every character of `src`, including
        // '\u{0}', which becomes the ordinary two-byte code unit
        // 0x0000 rather than ending the output early.
        let s = "ab\u{0}cd";
        let mut be = [0u8; 16];
        assert_eq!(utf8_to_utf16(s, true, &mut be), Some(10));
        assert_eq!(
            &be[..10],
            &[0x00, 0x61, 0x00, 0x62, 0x00, 0x00, 0x00, 0x63, 0x00, 0x64]
        );

        // utf16_to_utf8 stops at that embedded NUL, so the round trip
        // through it is intentionally partial, not full-length: this
        // documents the asymmetry rather than hiding it.
        let mut out = [0u8; 16];
        assert_eq!(utf16_to_utf8(&be[..10], true, &mut out), Some(2));
        assert_eq!(&out[..2], b"ab");
    }

    // ------------------------------------------------------------------
    // decode_utf16_field_nul_terminated / write_nul_terminated
    // (these live here rather than in `operations/info` so they run
    // as part of this crate's host-side test suite)
    // ------------------------------------------------------------------

    #[test]
    fn decode_utf16_field_nul_terminated_decodes_and_terminates() {
        let mut src = [0u8; 40];
        let n = utf16_ascii(b"vhd-diff-parent.vhd", true, &mut src);

        // "vhd-diff-parent.vhd" is 19 bytes; dst needs one more for the
        // NUL terminator.
        let mut dst = [0xffu8; 20];
        assert!(decode_utf16_field_nul_terminated(&src[..n], true, &mut dst));
        assert_eq!(&dst[..19], b"vhd-diff-parent.vhd");
        assert_eq!(dst[19], 0);
    }

    #[test]
    fn decode_utf16_field_nul_terminated_empty_field_reports_nothing() {
        // An all-zero field (e.g. a plain, non-differencing image's
        // would-be parent-name field) decodes to a valid but
        // zero-length name, which this wrapper treats as "nothing to
        // report" rather than an empty backing_file.
        let src = [0u8; 512];
        let mut dst = [0xffu8; 16];
        assert!(!decode_utf16_field_nul_terminated(&src, true, &mut dst));
        // Untouched on refusal.
        assert_eq!(dst, [0xffu8; 16]);
    }

    #[test]
    fn decode_utf16_field_nul_terminated_malformed_input_reports_nothing() {
        // Unpaired high surrogate: utf16_to_utf8 refuses outright.
        let src = [0xd8, 0x3d, 0x00, 0x00];
        let mut dst = [0xffu8; 16];
        assert!(!decode_utf16_field_nul_terminated(&src, true, &mut dst));
        assert_eq!(dst, [0xffu8; 16]);
    }

    #[test]
    fn decode_utf16_field_nul_terminated_reserves_last_byte_for_nul() {
        // dst is exactly "value length + 1"; the bound passed to
        // utf16_to_utf8 must be dst.len() - 1, not dst.len(), or the
        // NUL write below would be out of bounds.
        let mut src = [0u8; 8];
        let n = utf16_ascii(b"abcd", true, &mut src);
        let mut dst = [0xffu8; 5];
        assert!(decode_utf16_field_nul_terminated(&src[..n], true, &mut dst));
        assert_eq!(&dst[..4], b"abcd");
        assert_eq!(dst[4], 0);
    }

    #[test]
    fn decode_utf16_field_nul_terminated_empty_dst_reports_nothing() {
        let mut src = [0u8; 8];
        let n = utf16_ascii(b"a", true, &mut src);
        let mut dst: [u8; 0] = [];
        assert!(!decode_utf16_field_nul_terminated(
            &src[..n],
            true,
            &mut dst
        ));
    }

    #[test]
    fn write_nul_terminated_copies_and_terminates() {
        let mut dst = [0xffu8; 8];
        assert!(write_nul_terminated(b"abc", &mut dst));
        assert_eq!(&dst[..3], b"abc");
        assert_eq!(dst[3], 0);
    }

    #[test]
    fn write_nul_terminated_rejects_empty() {
        let mut dst = [0xffu8; 8];
        assert!(!write_nul_terminated(b"", &mut dst));
        assert_eq!(dst, [0xffu8; 8]);
    }

    #[test]
    fn write_nul_terminated_rejects_when_no_room_for_terminator() {
        // dst is exactly bytes.len(): there is no slot left for the NUL.
        let mut dst = [0xffu8; 3];
        assert!(!write_nul_terminated(b"abc", &mut dst));
        assert_eq!(dst, [0xffu8; 3]);
    }

    #[test]
    fn write_nul_terminated_exact_fit_with_room_for_nul() {
        let mut dst = [0xffu8; 4];
        assert!(write_nul_terminated(b"abc", &mut dst));
        assert_eq!(&dst[..3], b"abc");
        assert_eq!(dst[3], 0);
    }

    #[test]
    fn utf16_to_utf8_four_byte_output_at_the_exact_end_of_dst() {
        // The 4-byte encoding branch is the only one that can advance
        // the output cursor past a 3-byte-safe check, so its boundary
        // is tested on both sides: "ab" plus U+1F600 needs exactly 6
        // bytes, and five is one too few.
        let mut src = [0u8; 8];
        src[..4].copy_from_slice(&[0x00, 0x61, 0x00, 0x62]); // "ab", BE
        src[4..].copy_from_slice(&[0xd8, 0x3d, 0xde, 0x00]); // U+1F600

        let mut exact = [0u8; 6];
        assert_eq!(utf16_to_utf8(&src, true, &mut exact), Some(6));
        assert_eq!(&exact, &[0x61, 0x62, 0xf0, 0x9f, 0x98, 0x80]);

        // One byte short: refused outright rather than truncated to a
        // partial code point, which would be invalid UTF-8 and would
        // still look like a path to whatever consumed it.
        let mut short = [0u8; 5];
        assert_eq!(utf16_to_utf8(&src, true, &mut short), None);

        // And a zero-length destination refuses the pair rather than
        // reporting an empty success.
        let mut empty: [u8; 0] = [];
        assert_eq!(utf16_to_utf8(&src[4..], true, &mut empty), None);
    }

    #[test]
    fn utf16_to_utf8_stops_at_embedded_nul() {
        // "ab\0cd": decoding stops at the NUL, which is excluded from
        // the count, and the trailing "cd" is never examined.
        let src_be = [0x00, 0x61, 0x00, 0x62, 0x00, 0x00, 0x00, 0x63, 0x00, 0x64];
        let mut out = [0u8; 16];
        assert_eq!(utf16_to_utf8(&src_be, true, &mut out), Some(2));
        assert_eq!(&out[..2], b"ab");

        let src_le = [0x61, 0x00, 0x62, 0x00, 0x00, 0x00, 0x63, 0x00, 0x64, 0x00];
        assert_eq!(utf16_to_utf8(&src_le, false, &mut out), Some(2));
        assert_eq!(&out[..2], b"ab");

        // Even garbage after the NUL — here an unpaired surrogate —
        // is not looked at.
        let trailing = [0x00, 0x61, 0x00, 0x00, 0xdc, 0x00];
        assert_eq!(utf16_to_utf8(&trailing, true, &mut out), Some(1));
    }

    #[test]
    fn utf16_to_utf8_multibyte_bmp_forms() {
        let mut out = [0u8; 16];

        // U+00E9 LATIN SMALL LETTER E WITH ACUTE -> two UTF-8 bytes.
        assert_eq!(utf16_to_utf8(&[0x00, 0xe9], true, &mut out), Some(2));
        assert_eq!(&out[..2], &[0xc3, 0xa9]);
        assert_eq!(utf16_to_utf8(&[0xe9, 0x00], false, &mut out), Some(2));
        assert_eq!(&out[..2], &[0xc3, 0xa9]);

        // U+9600 UPPER HALF BLOCK -> three UTF-8 bytes.
        assert_eq!(utf16_to_utf8(&[0x96, 0x00], true, &mut out), Some(3));
        assert_eq!(&out[..3], &[0xe9, 0x98, 0x80]);
        assert_eq!(utf16_to_utf8(&[0x00, 0x96], false, &mut out), Some(3));
        assert_eq!(&out[..3], &[0xe9, 0x98, 0x80]);
    }

    #[test]
    fn utf16_to_utf8_refuses_conflicting_fixture_mac_blob() {
        // The 25-byte `Mac ` platform locator blob from the test
        // fixture vhd-diff-locator-conflicting.vhd. It exists to be
        // undecodable: a lossy decoder would turn that fixture into a
        // silent pass, so this test is what proves the decoder honours
        // it. Refused in both endiannesses.
        let blob = [
            0x00, 0xd8, 0xd8, 0x00, 0x00, 0x96, 0x00, 0x02, b'c', b'o', b'n', b'f', b'l', b'i',
            b'c', b't', b'-', b's', b'i', b'x', b'.', b'v', b'h', b'd', 0x00,
        ];
        assert_eq!(blob.len(), 25);

        let mut out = [0u8; 64];
        assert_eq!(utf16_to_utf8(&blob, true, &mut out), None);
        assert_eq!(utf16_to_utf8(&blob, false, &mut out), None);

        // The odd length alone would refuse it. Truncating to an even
        // 24 bytes proves the refusal does not depend on that: read
        // big endian the blob is U+00D8 then an unpaired high
        // surrogate D800, and read little endian it opens with an
        // unpaired high surrogate D800.
        assert_eq!(utf16_to_utf8(&blob[..24], true, &mut out), None);
        assert_eq!(utf16_to_utf8(&blob[..24], false, &mut out), None);
    }

    #[test]
    fn chain_config_layout_is_what_the_host_writes_by_hand() {
        // The host writes these offsets one field at a time with
        // `guest_mem.write_obj` rather than copying a struct, so the
        // layout is an ABI and not an implementation detail. Measured
        // rather than recomputed from the field list: an arithmetic
        // comment cannot catch a reordered field or inserted padding.
        assert_eq!(core::mem::size_of::<ChainSegment>(), 8);
        assert_eq!(core::mem::align_of::<ChainSegment>(), 4);
        assert_eq!(core::mem::size_of::<ChainExtent>(), 32);
        assert_eq!(core::mem::align_of::<ChainExtent>(), 8);
        assert_eq!(core::mem::size_of::<ChainDeviceInfo>(), 40);
        assert_eq!(core::mem::size_of::<ChainConfig>(), 2904);
        assert_eq!(core::mem::align_of::<ChainConfig>(), 8);
        assert!(
            core::mem::size_of::<ChainConfig>() <= CHAIN_CONFIG_MAX_SIZE,
            "ChainConfig is {} bytes, past the {} reserved at CHAIN_CONFIG_ADDR",
            core::mem::size_of::<ChainConfig>(),
            CHAIN_CONFIG_MAX_SIZE
        );

        let config = ChainConfig::new();
        let base = &config as *const ChainConfig as usize;
        let offset_of = |field: *const u8| field as usize - base;
        assert_eq!(offset_of(&config.magic as *const u32 as *const u8), 0);
        assert_eq!(
            offset_of(&config.device_count as *const u32 as *const u8),
            4
        );
        assert_eq!(offset_of(&config.version as *const u32 as *const u8), 8);
        assert_eq!(
            offset_of(&config.segment_count as *const u32 as *const u8),
            12
        );
        assert_eq!(offset_of(config.devices.as_ptr() as *const u8), 16);
        assert_eq!(offset_of(config.segments.as_ptr() as *const u8), 656);
        // The extent array is 8-aligned and the count before it is a
        // u32, so four bytes of padding sit between them. Measured here
        // because the host writes these offsets by hand: a field writer
        // that computed the array's base by adding four would land in
        // the gap.
        assert_eq!(
            offset_of(&config.extent_count as *const u32 as *const u8),
            784
        );
        assert_eq!(offset_of(config.extents.as_ptr() as *const u8), 792);
        assert_eq!(offset_of(config._reserved.as_ptr()), 2840);

        // An extent entry is written field by field too.
        let extent = &config.extents[0];
        let extent_base = extent as *const ChainExtent as usize;
        let within = |field: *const u8| field as usize - extent_base;
        assert_eq!(within(&extent.device_offset as *const u64 as *const u8), 0);
        assert_eq!(within(&extent.file_length as *const u64 as *const u8), 8);
        assert_eq!(within(&extent.virtual_span as *const u64 as *const u8), 16);
        assert_eq!(within(&extent.kind as *const u32 as *const u8), 24);
        assert_eq!(within(&extent._reserved as *const u32 as *const u8), 28);
    }

    /// A config of `counts.len()` devices in one chain, each a VMDK
    /// descriptor owning as many extents as its entry says, laid out
    /// the way the host lays them out: slices in device order, each
    /// extent a 4096-byte flat file covering 4096 bytes, files end to
    /// end within a device. A count of zero is a raw single-file device.
    fn extent_config(counts: &[u32]) -> ChainConfig {
        let mut config = ChainConfig::single_chain(counts.len() as u32);
        let mut next = 0u32;
        for (dev, &count) in counts.iter().enumerate() {
            let info = &mut config.devices[dev];
            if count == 0 {
                info.format = ImageFormat::Raw as u32;
                continue;
            }
            info.format = ImageFormat::VmdkDescriptor as u32;
            info.first_extent = next;
            info.extent_count = count;
            for i in 0..count {
                config.extents[(next + i) as usize] = ChainExtent {
                    device_offset: i as u64 * 4096,
                    file_length: 4096,
                    virtual_span: 4096,
                    kind: ChainExtent::KIND_FLAT,
                    _reserved: 0,
                };
            }
            next += count;
        }
        config.extent_count = next;
        config
    }

    #[test]
    fn extent_table_accepts_what_the_host_lays_out() {
        for (counts, label) in [
            (&[0u32][..], "a single file"),
            (&[1][..], "a descriptor with one extent"),
            (&[3][..], "a descriptor with three extents"),
            (&[0, 2][..], "a single file over a descriptor"),
            (&[2, 0, 3][..], "two descriptors around a single file"),
            (&[MAX_CHAIN_EXTENTS as u32][..], "a full table"),
        ] {
            let config = extent_config(counts);
            assert!(config.extents_are_sound(counts.len()), "{label}");
        }
        // A sparse extent's file is not the length of its span, in
        // either direction, and files need not touch.
        let mut config = extent_config(&[2]);
        config.extents[0].kind = ChainExtent::KIND_SPARSE;
        config.extents[0].virtual_span = 1 << 31;
        config.extents[1].kind = ChainExtent::KIND_SPARSE;
        config.extents[1].device_offset = 65536;
        config.extents[1].file_length = 1 << 20;
        assert!(config.extents_are_sound(1), "sparse extents with a gap");
    }

    #[test]
    fn extent_table_refuses_a_count_past_the_table() {
        let mut config = extent_config(&[2]);
        config.extent_count = MAX_CHAIN_EXTENTS as u32 + 1;
        assert!(!config.extents_are_sound(1));
        assert!(!extent_config(&[1]).extents_are_sound(MAX_CHAIN_DEVICES + 1));
    }

    #[test]
    fn extent_table_refuses_slices_that_do_not_tile_it() {
        // Past the declared entries.
        let mut config = extent_config(&[2]);
        config.extent_count = 1;
        assert!(!config.extents_are_sound(1), "a slice past extent_count");

        // Two devices naming the same entries: the second would read
        // the first one's files.
        let mut config = extent_config(&[2, 2]);
        config.devices[1].first_extent = 0;
        assert!(!config.extents_are_sound(2), "a shared slice");

        // A gap before a device's slice.
        let mut config = extent_config(&[2]);
        config.devices[0].first_extent = 1;
        config.extent_count = 3;
        assert!(
            !config.extents_are_sound(1),
            "a slice not at the next entry"
        );

        // A start that only reads as "none" because the count is zero.
        let mut config = extent_config(&[0]);
        config.devices[0].first_extent = 1;
        assert!(!config.extents_are_sound(1), "a first_extent with no count");

        // A count far past anything the table holds.
        let mut config = extent_config(&[2]);
        config.devices[0].extent_count = u32::MAX;
        assert!(!config.extents_are_sound(1), "a count past the table");
    }

    #[test]
    fn extent_table_refuses_extents_on_the_wrong_device() {
        // A descriptor's content is its extents: with none, the only
        // bytes the device has are the descriptor's text.
        let mut config = extent_config(&[0]);
        config.devices[0].format = ImageFormat::VmdkDescriptor as u32;
        assert!(!config.extents_are_sound(1), "a descriptor with no extents");

        // Nothing but a descriptor is a concatenation of files.
        for format in [ImageFormat::Raw, ImageFormat::Qcow2, ImageFormat::Vmdk4] {
            let mut config = extent_config(&[1]);
            config.devices[0].format = format as u32;
            assert!(
                !config.extents_are_sound(1),
                "{} with extents",
                format.name()
            );
        }

        // A data device is another image's data, not an image.
        let mut config = extent_config(&[0, 1]);
        config.devices[1].flags = ChainDeviceInfo::FLAG_DATA_DEVICE;
        assert!(!config.extents_are_sound(2), "a data device with extents");
    }

    #[test]
    fn extent_table_refuses_an_entry_that_does_not_say_what_it_is() {
        for kind in [0u32, 3, u32::MAX] {
            let mut config = extent_config(&[2]);
            config.extents[1].kind = kind;
            assert!(!config.extents_are_sound(1), "kind {kind}");
        }
    }

    #[test]
    fn extent_table_refuses_files_that_overlap_or_run_backwards() {
        // The second extent's file starting inside the first's.
        let mut config = extent_config(&[2]);
        config.extents[1].device_offset = 4095;
        assert!(!config.extents_are_sound(1), "overlapping files");

        // Out of order.
        let mut config = extent_config(&[2]);
        config.extents[0].device_offset = 8192;
        assert!(!config.extents_are_sound(1), "files out of order");

        // A file ending past the addressable range.
        let mut config = extent_config(&[1]);
        config.extents[0].device_offset = u64::MAX - 4096;
        assert!(config.extents_are_sound(1), "a file ending at the very top");
        config.extents[0].device_offset = u64::MAX - 4095;
        assert!(!config.extents_are_sound(1), "a file end that overflows");

        // Spans that sum past the addressable range.
        let mut config = extent_config(&[2]);
        config.extents[0].virtual_span = u64::MAX;
        assert!(!config.extents_are_sound(1), "spans that overflow");
        config.extents[1].virtual_span = 0;
        assert!(config.extents_are_sound(1), "spans that just fit");
    }

    #[test]
    fn extent_table_checks_only_the_devices_walked() {
        // An operation may walk a prefix of the device array. What the
        // devices past it name is not its business.
        let mut config = extent_config(&[1, 1]);
        config.extents[1].kind = 0;
        assert!(!config.extents_are_sound(2));
        assert!(config.extents_are_sound(1));
    }

    #[test]
    fn device_extents_is_the_devices_own_slice() {
        let config = extent_config(&[2, 0, 3]);
        assert_eq!(config.device_extents(0).len(), 2);
        assert!(config.device_extents(1).is_empty());
        let third = config.device_extents(2);
        assert_eq!(third.len(), 3);
        assert_eq!(
            third.as_ptr(),
            config.extents[2..].as_ptr(),
            "the third device's slice starts after the first device's"
        );
    }

    #[test]
    fn device_extents_never_leaves_the_table() {
        // Whatever a config that was never checked says, the slice a
        // reader indexes is inside the declared part of the table.
        let mut config = extent_config(&[2]);
        config.extent_count = 1;
        assert!(config.device_extents(0).is_empty(), "past extent_count");

        let mut config = extent_config(&[2]);
        config.devices[0].first_extent = MAX_CHAIN_EXTENTS as u32;
        config.extent_count = u32::MAX;
        assert!(config.device_extents(0).is_empty(), "past the table");

        let mut config = extent_config(&[2]);
        config.devices[0].first_extent = u32::MAX;
        config.devices[0].extent_count = u32::MAX;
        assert!(config.device_extents(0).is_empty(), "a wrapping slice");

        assert!(extent_config(&[2])
            .device_extents(MAX_CHAIN_DEVICES)
            .is_empty());
    }

    /// An output config of `count` extents laid out the way the host
    /// lays them out: each a flat extent reserving 4096 bytes and
    /// covering 4096 bytes of the virtual disk, runs end to end from
    /// offset zero.
    fn output_config(count: u32) -> OutputConfig {
        let mut config = OutputConfig::new();
        for i in 0..count {
            config.extents[i as usize] = OutputExtent {
                device_offset: i as u64 * 4096,
                reserved_length: 4096,
                virtual_span: 4096,
                kind: OutputExtent::KIND_FLAT,
                _reserved: 0,
            };
        }
        config.extent_count = count;
        config
    }

    /// Three extents with a distinct value in every field, so a
    /// round trip that swapped two fields or two entries is caught.
    fn mixed_output_config() -> OutputConfig {
        let mut config = OutputConfig::new();
        config.extents[0] = OutputExtent {
            device_offset: 0,
            reserved_length: 1 << 21,
            virtual_span: 1 << 20,
            kind: OutputExtent::KIND_SPARSE,
            _reserved: 0,
        };
        config.extents[1] = OutputExtent {
            device_offset: 1 << 21,
            reserved_length: 4096,
            virtual_span: 4096,
            kind: OutputExtent::KIND_FLAT,
            _reserved: 0,
        };
        config.extents[2] = OutputExtent {
            device_offset: (1 << 21) + 4096,
            reserved_length: 1 << 16,
            virtual_span: 8192,
            kind: OutputExtent::KIND_SPARSE,
            _reserved: 0,
        };
        config.extent_count = 3;
        config
    }

    /// Three extents of differing kinds and differing spans, each
    /// extent's span inside its own reserved run, which is what lets
    /// every virtual offset in the table resolve: the sparse one
    /// reserves far more room than it covers, the way one whose
    /// metadata has to fit somewhere does, and the flat ones reserve
    /// exactly their spans.
    fn locatable_output_config() -> OutputConfig {
        let mut config = OutputConfig::new();
        config.extents[0] = OutputExtent {
            device_offset: 0,
            reserved_length: 8192,
            virtual_span: 8192,
            kind: OutputExtent::KIND_FLAT,
            _reserved: 0,
        };
        config.extents[1] = OutputExtent {
            device_offset: 8192,
            reserved_length: 32768,
            virtual_span: 4096,
            kind: OutputExtent::KIND_SPARSE,
            _reserved: 0,
        };
        config.extents[2] = OutputExtent {
            device_offset: 40960,
            reserved_length: 2048,
            virtual_span: 2048,
            kind: OutputExtent::KIND_FLAT,
            _reserved: 0,
        };
        config.extent_count = 3;
        config
    }

    #[test]
    fn output_extent_layout_is_what_the_host_writes_by_hand() {
        // The host writes these offsets one field at a time into guest
        // memory rather than copying a structure, so the layout is an
        // ABI and not an implementation detail. Measured rather than
        // recomputed from the field list: an arithmetic comment cannot
        // catch a reordered field or inserted padding, and a field
        // added to the entry fails the size assertion here.
        assert_eq!(core::mem::size_of::<OutputExtent>(), 32);
        assert_eq!(core::mem::align_of::<OutputExtent>(), 8);

        let extent = OutputExtent::new();
        let base = &extent as *const OutputExtent as usize;
        let within = |field: *const u8| field as usize - base;
        assert_eq!(within(&extent.device_offset as *const u64 as *const u8), 0);
        assert_eq!(
            within(&extent.reserved_length as *const u64 as *const u8),
            8
        );
        assert_eq!(within(&extent.virtual_span as *const u64 as *const u8), 16);
        assert_eq!(within(&extent.kind as *const u32 as *const u8), 24);
        assert_eq!(within(&extent._reserved as *const u32 as *const u8), 28);

        // The extent array is 8-aligned and the count before it is a
        // u32, so `_pad` names the four bytes between them: a field
        // writer that computed the array's base by adding four would
        // land in the gap.
        let config = OutputConfig::new();
        let config_base = &config as *const OutputConfig as usize;
        let offset_of = |field: *const u8| field as usize - config_base;
        assert_eq!(offset_of(&config.magic as *const u32 as *const u8), 0);
        assert_eq!(offset_of(&config.version as *const u32 as *const u8), 4);
        assert_eq!(
            offset_of(&config.extent_count as *const u32 as *const u8),
            8
        );
        assert_eq!(offset_of(&config._pad as *const u32 as *const u8), 12);
        assert_eq!(offset_of(config.extents.as_ptr() as *const u8), 16);
        assert_eq!(offset_of(config._reserved.as_ptr()), 2064);
    }

    #[test]
    fn output_config_fits_its_page_with_a_full_table() {
        // The bound is the page itself rather than the start of the
        // next region, because nothing but guard gap follows it.
        let config = output_config(MAX_OUTPUT_EXTENTS as u32);
        assert_eq!(config.extents().len(), MAX_OUTPUT_EXTENTS);
        assert!(config.extents_are_sound(), "a full table is a sound table");
        assert!(
            core::mem::size_of::<OutputConfig>() <= OUTPUT_CONFIG_MAX_SIZE,
            "OutputConfig is {} bytes, past the {} reserved at OUTPUT_CONFIG_ADDR",
            core::mem::size_of::<OutputConfig>(),
            OUTPUT_CONFIG_MAX_SIZE
        );
        assert_eq!(
            MAX_OUTPUT_EXTENTS, MAX_CHAIN_EXTENTS,
            "one number, two names"
        );
    }

    #[test]
    fn output_config_round_trips_through_its_page() {
        // Nothing reads this structure yet, so the only proof the ABI
        // works is a write into a page-sized buffer and a read back
        // through a pointer, which is what the host and the guest do
        // to the page at OUTPUT_CONFIG_ADDR.
        #[repr(align(8))]
        struct Page([u8; OUTPUT_CONFIG_MAX_SIZE]);

        let config = mixed_output_config();
        let mut page = Page([0u8; OUTPUT_CONFIG_MAX_SIZE]);
        unsafe {
            (page.0.as_mut_ptr() as *mut OutputConfig).write_unaligned(config);
        }
        let read = unsafe { &*(page.0.as_ptr() as *const OutputConfig) };

        assert_eq!(read.magic, OutputConfig::MAGIC);
        assert_eq!(read.version, OutputConfig::VERSION);
        assert_eq!(read.extent_count, 3);
        assert_eq!(read._pad, 0);
        assert_eq!(read._reserved, [0u8; 64]);
        assert!(read.extents_are_sound());
        assert_eq!(read.extents().len(), 3);

        for (idx, (got, want)) in read.extents().iter().zip(config.extents()).enumerate() {
            assert_eq!(got.device_offset, want.device_offset, "extent {idx} offset");
            assert_eq!(
                got.reserved_length, want.reserved_length,
                "extent {idx} reserved length"
            );
            assert_eq!(got.virtual_span, want.virtual_span, "extent {idx} span");
            assert_eq!(got.kind, want.kind, "extent {idx} kind");
            assert_eq!(got._reserved, 0, "extent {idx} reserved");
            assert!(got.has_known_kind(), "extent {idx} kind is known");
        }

        // The accessors agree with what went in, including the one
        // that locates a write.
        for (idx, extent) in config.extents().iter().enumerate() {
            let found = read.extent_of(extent.device_offset);
            assert_eq!(found.map(|(i, _)| i), Some(idx));
            assert_eq!(
                found.map(|(_, e)| e.reserved_length),
                Some(extent.reserved_length)
            );
        }

        // Nothing was written past the structure.
        assert!(
            page.0[core::mem::size_of::<OutputConfig>()..]
                .iter()
                .all(|&byte| byte == 0),
            "the write ran past the structure"
        );
    }

    #[test]
    fn output_extent_table_accepts_what_the_host_lays_out() {
        for count in [1u32, 3, MAX_OUTPUT_EXTENTS as u32] {
            assert!(
                output_config(count).extents_are_sound(),
                "{count} flat extents"
            );
        }

        // A sparse extent reserves far more room than its neighbours
        // and covers a span of its own, and the runs still tile.
        assert!(
            locatable_output_config().extents_are_sound(),
            "sparse and flat extents together"
        );
    }

    #[test]
    fn output_extent_table_refuses_a_count_the_table_cannot_hold() {
        let mut config = output_config(1);
        config.extent_count = 0;
        assert!(!config.extents_are_sound(), "a config naming no extents");

        let mut config = output_config(2);
        config.extent_count = MAX_OUTPUT_EXTENTS as u32 + 1;
        assert!(!config.extents_are_sound(), "a count past the table");
    }

    #[test]
    fn output_extent_table_refuses_a_first_extent_away_from_zero() {
        // The runs still tile each other exactly; they just do not
        // start at the start of the device, so the first 4096 bytes
        // written to it belong to no extent file.
        let mut config = output_config(2);
        config.extents[0].device_offset = 4096;
        config.extents[1].device_offset = 8192;
        assert!(!config.extents_are_sound());
    }

    #[test]
    fn output_extent_table_refuses_an_entry_that_does_not_say_what_it_is() {
        for kind in [0u32, 3, u32::MAX] {
            let mut config = output_config(2);
            config.extents[1].kind = kind;
            assert!(!config.extents_are_sound(), "kind {kind}");
        }
    }

    #[test]
    fn output_extent_table_refuses_a_gap_or_an_overlap_between_runs() {
        // A gap: the second run starts past the end of the first, so
        // the host and the guest disagree about where it begins.
        let mut config = output_config(3);
        config.extents[1].device_offset = 8192;
        assert!(!config.extents_are_sound(), "a gap between runs");

        // An overlap: the second run starts inside the first, so a
        // write at the end of the first lands in the second's file.
        let mut config = output_config(2);
        config.extents[1].device_offset = 2048;
        assert!(!config.extents_are_sound(), "overlapping runs");

        // Ascending and non-overlapping is not enough on its own: the
        // read side accepts that, and this does not.
        let mut config = output_config(2);
        config.extents[1].device_offset = 4097;
        assert!(!config.extents_are_sound(), "merely ascending runs");
    }

    #[test]
    fn output_extent_table_refuses_an_extent_with_no_room_reserved() {
        // The following run still starts where this one ends, so the
        // tiling rule is satisfied and only the budget is missing.
        let mut config = output_config(2);
        config.extents[0].reserved_length = 0;
        config.extents[1].device_offset = 0;
        assert!(!config.extents_are_sound());
    }

    #[test]
    fn output_extent_table_refuses_a_run_that_leaves_the_device() {
        // The lengths here are whole sectors, so the run that ends at
        // the very top of the device is refused for overflowing and
        // not for its alignment.
        let mut config = output_config(2);
        config.extents[0].reserved_length = u64::MAX - 4607;
        config.extents[1].device_offset = u64::MAX - 4607;
        assert!(
            config.extents_are_sound(),
            "a run ending at the very top of the device"
        );
        config.extents[1].reserved_length = 4608;
        assert!(!config.extents_are_sound(), "a run end that overflows");
    }

    #[test]
    fn output_extent_table_refuses_spans_that_do_not_sum() {
        // No span exceeds its run (rule 11) and the runs tile without
        // overflowing (rules 4 and 6), so spans that overflow are
        // refused before rule 7 is reached; what this pins is that they
        // are refused and that spans which just fit are not.
        // `u64::MAX - 511` is the largest whole number of sectors a
        // span can be, and the two together come to exactly that.
        let first = u64::MAX - 511 - 4096;
        let mut config = output_config(2);
        config.extents[0].reserved_length = first;
        config.extents[1].device_offset = first;
        config.extents[0].virtual_span = u64::MAX - 511;
        assert!(!config.extents_are_sound(), "spans that overflow");
        config.extents[0].virtual_span = first;
        assert!(config.extents_are_sound(), "spans that just fit");
    }

    #[test]
    fn output_extent_table_refuses_a_run_that_is_not_whole_sectors() {
        // The runs still tile exactly -- the second starts where the
        // first ends -- so only the alignment rule is broken. The read
        // side rounds every file length up to a sector before laying
        // the next extent after it, and a boundary inside a sector
        // leaves a sector of the device that no write can reach: every
        // write covering it spans two runs, and a write that spans two
        // runs is refused rather than divided between their files.
        let mut config = output_config(2);
        config.extents[0].reserved_length = 4097;
        config.extents[1].device_offset = 4097;
        assert!(!config.extents_are_sound(), "a run of 4097 bytes");
    }

    #[test]
    fn output_extent_table_refuses_an_extent_covering_no_span() {
        // The counterpart of the no-room-reserved rule: the runs tile
        // and the room is reserved, but the extent covers no part of
        // the virtual disk, so no descriptor instar wrote could name
        // it.
        let mut config = output_config(2);
        config.extents[1].virtual_span = 0;
        assert!(!config.extents_are_sound());
    }

    #[test]
    fn output_extent_table_refuses_a_span_that_is_not_whole_sectors() {
        // A descriptor states an extent's span in sectors, so a span
        // that is not a whole sector would be rounded when it was
        // written there, and the stated spans would then no longer sum
        // to the capacity the image declares.
        // Shorter than its run, so that rule 11 holds and this rule is
        // the only one broken.
        let mut config = output_config(2);
        config.extents[1].virtual_span = 4095;
        assert!(!config.extents_are_sound());
    }

    #[test]
    fn output_extent_table_refuses_a_flat_run_shorter_than_its_span() {
        // Rule 11 for a flat extent, whose file is its span byte for
        // byte: one sector short is refused at the gate, where it used
        // to pass and be refused per byte at its first write past the
        // run (#1036). Exactly the span is the host's own layout.
        let mut config = output_config(2);
        config.extents[0].virtual_span = 4096 + VMDK_SECTOR_SIZE;
        assert!(
            !config.extents_are_sound(),
            "a span one sector past the run"
        );
        config.extents[0].virtual_span = 4096;
        assert!(config.extents_are_sound(), "a span exactly the run");
    }

    #[test]
    fn output_extent_table_refuses_a_sparse_run_with_no_room_for_a_header() {
        // Rule 11 for a sparse extent: its file has at least a header
        // sector in front of its grains, so a run no longer than its
        // span cannot hold it fully allocated. One sector more is the
        // floor the table can state; the grain-size-exact figure is
        // the writer's.
        let mut config = output_config(2);
        config.extents[0].kind = OutputExtent::KIND_SPARSE;
        config.extents[0].virtual_span = 4096;
        assert!(!config.extents_are_sound(), "a sparse run exactly its span");
        config.extents[0].virtual_span = 4096 - VMDK_SECTOR_SIZE;
        assert!(
            config.extents_are_sound(),
            "a sparse run one sector past its span"
        );
    }

    /// One sparse extent reserving `reserved_length` bytes for a span
    /// of `virtual_span`. The kind is stated because the rule being
    /// asked about is the one only a sparse extent has metadata for,
    /// but `run_holds` reads neither the kind nor the offset: it is
    /// the two lengths and the caller's figure.
    fn reserved_extent(reserved_length: u64, virtual_span: u64) -> OutputExtent {
        OutputExtent {
            device_offset: 0,
            reserved_length,
            virtual_span,
            kind: OutputExtent::KIND_SPARSE,
            _reserved: 0,
        }
    }

    #[test]
    fn output_extent_run_holds_a_span_and_metadata_that_exactly_fill_it() {
        // The boundary, and the reason this is a method with tests
        // rather than a comparison inline in the writer. The host
        // reserves a run as the span plus the metadata rounded up to a
        // sector, so every run instar lays out for an extent whose
        // metadata is already a whole number of sectors is this case
        // exactly -- and a rule that refused it would refuse every
        // image instar writes.
        let extent = reserved_extent(2 << 20, (2 << 20) - 65536);
        assert!(extent.run_holds(65536));

        // The same at the smallest shape the rule has an answer for:
        // a run that is all metadata and no span, and one that is all
        // span and no metadata.
        assert!(reserved_extent(512, 0).run_holds(512));
        assert!(reserved_extent(512, 512).run_holds(0));
    }

    #[test]
    fn output_extent_run_one_byte_short_of_its_span_and_metadata_is_refused() {
        // A byte is the whole difference between an extent whose last
        // grain is in its own file and one whose last grain is in its
        // neighbour's, so the rule is tested a byte either side of
        // where it answers rather than only well clear of it.
        let extent = reserved_extent((2 << 20) - 1, (2 << 20) - 65536);
        assert!(!extent.run_holds(65536));
        assert!(!reserved_extent(511, 0).run_holds(512));
        assert!(!reserved_extent(511, 512).run_holds(0));
    }

    #[test]
    fn output_extent_run_with_room_to_spare_holds_its_span_and_metadata() {
        // Not the boundary: a run reserved far larger than the extent
        // needs, which is what a run rounded up to a sector from a
        // metadata length that is not one looks like.
        let extent = reserved_extent(1 << 30, 1 << 20);
        assert!(extent.run_holds(65536));
        assert!(extent.run_holds(0));
    }

    #[test]
    fn output_extent_run_refuses_a_metadata_length_that_overflows_the_span() {
        // A total that does not fit a u64 is more than any run holds.
        // Added rather than checked, it would wrap to something small
        // and compare below the run, so the extent asking for the
        // most room of any would be the one accepted.
        let extent = reserved_extent(u64::MAX, u64::MAX - 511);
        assert!(!extent.run_holds(512));
        assert!(!extent.run_holds(u64::MAX));

        // The run is as large as a u64 goes, so everything that does
        // not overflow is held: the refusal above is the overflow and
        // not the comparison.
        assert!(extent.run_holds(511));
    }

    #[test]
    fn output_config_rejects_a_version_it_does_not_know() {
        // Operation binaries are separate files loaded at run time, so
        // a guest can be handed a page written by a host of another
        // vintage. That must refuse, not misparse: a field read at the
        // offset another layout put something else at reserves the
        // wrong run of the device, and the guest then lays one
        // extent's metadata into its neighbour's file.
        let mut config = output_config(2);
        assert!(config.is_valid());
        config.version = OutputConfig::VERSION - 1;
        assert!(!config.is_valid(), "an older layout must not validate");
        config.version = OutputConfig::VERSION + 1;
        assert!(!config.is_valid(), "a newer layout must not validate");
        config.version = OutputConfig::VERSION;
        assert!(config.is_valid());

        // The magic and the count are the gate's other two halves.
        config.magic = !OutputConfig::MAGIC;
        assert!(!config.is_valid(), "a page that is not an output config");
        config.magic = OutputConfig::MAGIC;
        config.extent_count = 0;
        assert!(!config.is_valid(), "a config naming no extents");
    }

    #[test]
    fn output_extents_never_leaves_the_table() {
        // Whatever a config that was never checked says, the slice a
        // reader indexes is inside the table.
        let mut config = output_config(2);
        config.extent_count = MAX_OUTPUT_EXTENTS as u32 + 1;
        assert_eq!(config.extents().len(), MAX_OUTPUT_EXTENTS);
        config.extent_count = u32::MAX;
        assert_eq!(config.extents().len(), MAX_OUTPUT_EXTENTS);
        assert!(config.extent_of(u64::MAX).is_none());
    }

    #[test]
    fn extent_of_steps_over_an_entry_whose_run_overflows() {
        // What a caller that never checked `extents_are_sound` gets,
        // pinned because the doc comment promises it: the entry whose
        // run end overflows is skipped and the search carries on, so
        // the answer comes from an entry past the broken one rather
        // than being a refusal.
        let mut config = output_config(2);
        config.extents[0].device_offset = 4096;
        config.extents[0].reserved_length = u64::MAX;
        assert!(
            !config.extents_are_sound(),
            "the table this walks is not a sound one"
        );
        assert_eq!(
            config.extent_of(4096).map(|(i, _)| i),
            Some(1),
            "the broken entry is stepped over, not treated as a match"
        );
    }

    #[test]
    fn extent_of_finds_the_run_each_offset_falls_in() {
        let config = output_config(3);
        for idx in 0..3u64 {
            let base = idx * 4096;
            assert_eq!(
                config.extent_of(base).map(|(i, _)| i),
                Some(idx as usize),
                "the first byte of extent {idx}"
            );
            assert_eq!(
                config.extent_of(base + 4095).map(|(i, _)| i),
                Some(idx as usize),
                "the last byte of extent {idx}"
            );
            // One past the end of a run is the next extent's first
            // byte, and past the last run it is no extent's byte: an
            // offset off the end of the device is not clamped into
            // the last extent's file.
            let next = (idx as usize + 1 < 3).then_some(idx as usize + 1);
            assert_eq!(
                config.extent_of(base + 4096).map(|(i, _)| i),
                next,
                "one past the end of extent {idx}"
            );
        }
    }

    #[test]
    fn output_location_resolves_every_boundary_of_every_extent() {
        let config = locatable_output_config();
        assert!(config.extents_are_sound(), "the fixture is a sound table");

        // Each extent's index, the virtual offset its span starts at,
        // and the span itself. The virtual bases are written out
        // rather than accumulated from the table, so a walk that
        // summed the spans wrongly cannot agree with an expectation
        // that summed them the same wrong way.
        for (idx, base, span) in [(0usize, 0u64, 8192u64), (1, 8192, 4096), (2, 12288, 2048)] {
            let extent = &config.extents()[idx];
            assert_eq!(extent.virtual_span, span, "extent {idx}'s span");

            let first = config
                .locate_virtual(base)
                .expect("the first byte of a span");
            assert_eq!(first.extent_index, idx, "the first byte of extent {idx}");
            assert_eq!(first.within, 0, "nothing into extent {idx}'s span");
            assert_eq!(
                first.device_offset, extent.device_offset,
                "extent {idx} starts where the table says"
            );
            assert_eq!(
                first.remaining_in_span, span,
                "the whole of extent {idx}'s span is still ahead"
            );
            assert_eq!(first.extent.kind, extent.kind, "extent {idx}'s kind");

            let last = config
                .locate_virtual(base + span - 1)
                .expect("the last byte of a span");
            assert_eq!(last.extent_index, idx, "the last byte of extent {idx}");
            assert_eq!(last.within, span - 1, "the end of extent {idx}'s span");
            assert_eq!(
                last.device_offset,
                extent.device_offset + span - 1,
                "the last byte of extent {idx} on the device"
            );
            assert_eq!(
                last.remaining_in_span, 1,
                "one byte of extent {idx}'s span left, the byte itself"
            );

            // One past the end of a span is the next extent's first
            // byte, and past the last span it is no extent's byte: an
            // offset off the end of the virtual disk is not clamped
            // into the last extent.
            let past = config.locate_virtual(base + span);
            let next = (idx + 1 < 3).then_some(idx + 1);
            assert_eq!(
                past.as_ref().map(|loc| loc.extent_index),
                next,
                "one past the end of extent {idx}"
            );
            if let Some(loc) = past {
                assert_eq!(loc.within, 0, "the next extent's span starts over");
            }
        }
    }

    #[test]
    fn output_location_agrees_with_extent_of() {
        // The two resolvers are keyed differently, and a writer of a
        // multi-extent output leans on them naming the same extent for
        // a byte and for that byte's address without knowing that it
        // does. Every byte of every span is walked rather than only
        // the boundaries: at this size that is cheap, and it includes
        // them.
        let config = locatable_output_config();
        let span_total: u64 = config.extents().iter().map(|e| e.virtual_span).sum();
        assert_eq!(span_total, 8192 + 4096 + 2048);

        for virtual_offset in 0..span_total {
            let located = config
                .locate_virtual(virtual_offset)
                .expect("every byte of a span resolves in this table");
            let (idx, extent) = config
                .extent_of(located.device_offset)
                .expect("a located byte lies in some extent's reserved run");
            assert_eq!(
                idx, located.extent_index,
                "virtual offset {virtual_offset} resolved to extent {} but its device offset {} to extent {idx}",
                located.extent_index, located.device_offset
            );
            assert_eq!(
                extent.device_offset, located.extent.device_offset,
                "the two resolvers returned different entries for virtual offset {virtual_offset}"
            );
            assert_eq!(
                located.device_offset,
                located.extent.device_offset + located.within,
                "the device offset is the extent's base plus the offset into its span"
            );
            assert_eq!(
                located.remaining_in_span,
                located.extent.virtual_span - located.within,
                "what is left of the span and what has been consumed sum to it"
            );
        }

        // Neither resolver takes the byte after the last span or the
        // byte after the last run.
        assert!(config.locate_virtual(span_total).is_none());
        let device_total: u64 = config.extents().iter().map(|e| e.reserved_length).sum();
        assert!(config.extent_of(device_total).is_none());
    }

    #[test]
    fn locate_virtual_refuses_an_offset_past_the_last_span() {
        let config = locatable_output_config();
        let span_total = 8192 + 4096 + 2048;
        assert!(
            config.locate_virtual(span_total).is_none(),
            "one past the last span"
        );
        assert!(
            config.locate_virtual(u64::MAX).is_none(),
            "far past the last span"
        );

        // A single-extent table is the case where the last span is
        // also the first, so there is no earlier span for a wrong walk
        // to absorb the offset into.
        assert!(output_config(1).locate_virtual(4096).is_none());
    }

    #[test]
    fn locate_virtual_refuses_a_device_offset_that_overflows() {
        // Only an unsound table can bring this about -- the run here
        // leaves the device, which `extents_are_sound` refuses -- and
        // nothing weaker can: inside a sound table the run end does
        // not overflow and the byte is inside the run, so the base
        // plus the offset into the span cannot overflow either. What
        // is pinned is that such an entry is refused rather than
        // having its device address wrapped round to the start of the
        // device, where it would name the first extent's file.
        let mut config = output_config(1);
        config.extents[0].device_offset = u64::MAX - 511;
        config.extents[0].reserved_length = u64::MAX;
        config.extents[0].virtual_span = u64::MAX;
        assert!(
            !config.extents_are_sound(),
            "the table this walks is not a sound one"
        );
        assert!(
            config.locate_virtual(512).is_none(),
            "an offset whose device address wraps"
        );

        // The bytes before the wrap still resolve, so what is refused
        // is the addition and not the entry.
        let located = config
            .locate_virtual(511)
            .expect("the last byte before the wrap");
        assert_eq!(located.device_offset, u64::MAX);
    }

    #[test]
    fn locate_virtual_refuses_a_byte_outside_the_reserved_run() {
        // A flat extent covering twice what it reserves. The gate
        // refuses the table, but nothing makes a caller gate a table
        // before walking it, so the resolver refuses too, at the first
        // byte the extent has no room for.
        let mut config = output_config(2);
        config.extents[0].virtual_span = 8192;
        assert!(
            !config.extents_are_sound(),
            "a flat run shorter than its span is an unsound table"
        );
        assert_eq!(
            config.locate_virtual(4095).map(|loc| loc.extent_index),
            Some(0),
            "the last byte of the run"
        );
        assert!(
            config.locate_virtual(4096).is_none(),
            "the first byte past the run"
        );
        assert!(
            config.locate_virtual(8191).is_none(),
            "the last byte of the span"
        );

        // The extent after it still resolves: the refusal is this
        // entry's, not the end of the walk, and the byte past the
        // short extent's span is the next extent's first byte as it
        // would have been anyway.
        let next = config
            .locate_virtual(8192)
            .expect("the extent after the short one");
        assert_eq!(next.extent_index, 1);
        assert_eq!(next.within, 0);
    }

    #[test]
    fn locate_virtual_never_leaves_the_table() {
        // Whatever a config that was never checked claims, the walk is
        // over the clamped slice, so a count past the table is not a
        // read past it.
        let mut config = output_config(2);
        config.extent_count = u32::MAX;
        assert_eq!(
            config.locate_virtual(0).map(|loc| loc.extent_index),
            Some(0)
        );

        // The entries the count claims past the two the host filled in
        // cover no span at all, so the walk runs out of spans rather
        // than resolving an offset into a zeroed entry -- which would
        // hand back a device offset of zero, the first extent's base.
        assert!(config.locate_virtual(8192).is_none());
        assert!(config.locate_virtual(u64::MAX).is_none());
    }

    /// An output config laid out the way the host lays one out, built
    /// in a const context so that a test can put it in a `static` and
    /// hand the gate a page that outlives the call: `count` flat
    /// extents of `reserved_length` bytes each, covering as much of
    /// the virtual disk as they reserve, tiling the device from zero.
    ///
    /// `output_config` builds the same shape at run time and is what
    /// the pure-function tests use. This exists because
    /// [`verify_output_config`] hands back a `'static` reference, so a
    /// config on a test's stack cannot stand in for the page at
    /// [`OUTPUT_CONFIG_ADDR`].
    const fn flat_output_page(count: u32, reserved_length: u64) -> OutputConfig {
        let mut config = OutputConfig::new();
        let mut idx = 0;
        while idx < count as usize {
            config.extents[idx] = OutputExtent {
                device_offset: idx as u64 * reserved_length,
                reserved_length,
                virtual_span: reserved_length,
                kind: OutputExtent::KIND_FLAT,
                _reserved: 0,
            };
            idx += 1;
        }
        config.extent_count = count;
        config
    }

    /// The page every gate test that is not about a broken page uses.
    /// Shared rather than one per test because nothing writes it.
    static SOUND_OUTPUT_PAGE: OutputConfig = flat_output_page(3, 4096);

    /// Bytes `SOUND_OUTPUT_PAGE`'s three runs reserve between them,
    /// written out rather than summed from the table so that a gate
    /// that summed wrongly cannot agree with an expectation that
    /// summed it the same wrong way.
    const SOUND_OUTPUT_RESERVED: u64 = 12288;

    unsafe extern "C" fn s_sound_output_page() -> ConfigResult {
        ConfigResult {
            ptr: &SOUND_OUTPUT_PAGE as *const OutputConfig as *const u8,
            len: OUTPUT_CONFIG_MAX_SIZE,
        }
    }

    unsafe extern "C" fn s_out_secsz_512() -> usize {
        512
    }

    unsafe extern "C" fn s_out_secsz_4096() -> usize {
        4096
    }

    /// The sector size `convert` gives an output device by default,
    /// and the one a run of whole 512-byte sectors need not be a whole
    /// number of. `create` forces 512, so this is the size the gate's
    /// device-sector rule exists for and the only way to reach it.
    unsafe extern "C" fn s_out_secsz_65536() -> usize {
        65536
    }

    /// A device that claims its sectors have no size. Not something
    /// any host publishes; here because the gate asks whether a run is
    /// a multiple of this number, and the spelling of that question
    /// that divides would fault on it -- in a guest, a halt with no
    /// result sent.
    unsafe extern "C" fn s_out_secsz_0() -> usize {
        0
    }

    /// A `debug_print` for the tests that are about what the gate
    /// returns rather than what it said.
    unsafe extern "C" fn s_dbg_nowhere(_: *const u8) {}

    /// A `debug_print` stub's record of the message it was last handed,
    /// so a refusal test can prove *which* refusal fired rather than
    /// only that one did. Five refusals behind one message is a
    /// debugging session, and nothing else would notice two of them
    /// drifting into the same string.
    ///
    /// `debug_print` is an `extern "C" fn` and closes over nothing, so
    /// the record has to be a static the stub can reach. Each test
    /// declares its own log and its own stub beside it, so two tests
    /// running at once cannot overwrite each other's; atomics rather
    /// than a `static mut` for the same reason.
    struct MessageLog {
        bytes: [AtomicU8; Self::LIMIT],
    }

    impl MessageLog {
        /// Longer than the longest message the gate prints, so a
        /// comparison is over the whole of it including its
        /// terminator.
        const LIMIT: usize = 160;

        const fn new() -> Self {
            Self {
                bytes: [const { AtomicU8::new(0) }; Self::LIMIT],
            }
        }

        /// Copy a null-terminated message in, keeping the terminator
        /// and stopping at it or at the end of the buffer.
        ///
        /// # Safety
        ///
        /// `message` must point to a null-terminated string.
        unsafe fn record(&self, message: *const u8) {
            for idx in 0..Self::LIMIT {
                let byte = *message.add(idx);
                self.bytes[idx].store(byte, Ordering::Relaxed);
                if byte == 0 {
                    break;
                }
            }
        }

        /// Whether the recorded message is exactly `expected`,
        /// terminator and all.
        fn says(&self, expected: &[u8]) -> bool {
            if expected.len() > Self::LIMIT {
                return false;
            }
            expected
                .iter()
                .enumerate()
                .all(|(idx, &byte)| self.bytes[idx].load(Ordering::Relaxed) == byte)
        }
    }

    /// A call table whose output-side entries are the three a test
    /// varies and whose other entries do nothing.
    ///
    /// The gate reads the config page, the device's capacity, its
    /// sector size and `debug_print`, and nothing else; the rest are
    /// here because the structure has the fields. The three varying
    /// ones have different signatures, so a call that passed them in
    /// the wrong order would not compile.
    fn stub_call_table(
        get_output_config: unsafe extern "C" fn() -> ConfigResult,
        get_output_capacity: unsafe extern "C" fn() -> u64,
        get_output_sector_size: unsafe extern "C" fn() -> usize,
        debug_print: unsafe extern "C" fn(*const u8),
    ) -> CallTable {
        unsafe extern "C" fn s_dev_count() -> u32 {
            1
        }
        unsafe extern "C" fn s_read_in(_: u32, _: u64, _: *mut u8, _: usize) -> bool {
            false
        }
        unsafe extern "C" fn s_in_cap(_: u32) -> u64 {
            0
        }
        unsafe extern "C" fn s_in_secsz(_: u32) -> usize {
            512
        }
        unsafe extern "C" fn s_write_out(_: u64, _: *const u8, _: usize) -> bool {
            false
        }
        unsafe extern "C" fn s_prog_int() -> u32 {
            100
        }
        unsafe extern "C" fn s_send_prog(_: *const u8, _: u64, _: u64, _: u32) {}
        unsafe extern "C" fn s_send_err(_: *const u8, _: *const u8, _: u64, _: u32) {}
        unsafe extern "C" fn s_send_complete(_: *const u8, _: u64, _: bool) {}
        unsafe extern "C" fn s_verb(_: *const u8) {}
        unsafe extern "C" fn s_get_op_cfg() -> ConfigResult {
            ConfigResult {
                ptr: core::ptr::null(),
                len: 0,
            }
        }
        unsafe extern "C" fn s_get_chain_cfg() -> ConfigResult {
            ConfigResult {
                ptr: core::ptr::null(),
                len: 0,
            }
        }
        unsafe extern "C" fn s_send_info(
            _: *const u8,
            _: u32,
            _: u64,
            _: u64,
            _: u32,
            _: u32,
            _: *const u8,
            _: *const u8,
        ) {
        }
        unsafe extern "C" fn s_send_info_q(
            _: *const u8,
            _: u32,
            _: u64,
            _: u64,
            _: u32,
            _: u32,
            _: *const u8,
            _: *const u8,
            _: *const Qcow2Info,
        ) {
        }
        unsafe extern "C" fn s_send_info_v(
            _: *const u8,
            _: u32,
            _: u64,
            _: u64,
            _: u32,
            _: u32,
            _: *const u8,
            _: *const u8,
            _: *const VmdkInfo,
        ) {
        }
        unsafe extern "C" fn s_send_info_vdi(
            _: *const u8,
            _: u32,
            _: u64,
            _: u64,
            _: u32,
            _: u32,
            _: *const u8,
            _: *const u8,
            _: *const VdiInfo,
        ) {
        }
        unsafe extern "C" fn s_send_info_l(
            _: *const u8,
            _: u32,
            _: u64,
            _: u64,
            _: u32,
            _: u32,
            _: *const u8,
            _: *const u8,
            _: *const LuksInfo,
        ) {
        }
        unsafe extern "C" fn s_send_check(_: *const CheckResult) {}
        unsafe extern "C" fn s_send_compare(_: *const CompareResult) {}
        unsafe extern "C" fn s_send_measure(_: *const MeasureResult) {}
        unsafe extern "C" fn s_send_create(_: *const CreateResult) {}
        unsafe extern "C" fn s_read_out(_: u64, _: *mut u8, _: usize) -> bool {
            false
        }
        unsafe extern "C" fn s_send_resize(_: *const ResizeResult) {}
        unsafe extern "C" fn s_send_rebase(_: *const RebaseResult) {}
        unsafe extern "C" fn s_send_commit(_: *const CommitResult) {}
        unsafe extern "C" fn s_write_in(_: u32, _: u64, _: *const u8, _: usize) -> bool {
            false
        }
        unsafe extern "C" fn s_send_map_ex(_: *const MapExtentRecord) {}
        unsafe extern "C" fn s_send_map_res(_: *const MapResult) {}
        unsafe extern "C" fn s_send_snap_ent(_: *const SnapshotEntryRecord) {}
        unsafe extern "C" fn s_send_snap_res(_: *const SnapshotResult) {}
        unsafe extern "C" fn s_fsync_in(_: u32) -> bool {
            true
        }
        unsafe extern "C" fn s_send_amend(_: *const AmendResult) {}
        unsafe extern "C" fn s_send_bitmap(_: *const BitmapResult) {}
        unsafe extern "C" fn s_send_bench_start() {}
        unsafe extern "C" fn s_send_bench_result(_: *const BenchResult) {}
        CallTable {
            magic: CallTable::MAGIC,
            version: CallTable::VERSION,
            get_input_device_count: s_dev_count,
            read_input_sector: s_read_in,
            get_input_capacity: s_in_cap,
            get_input_sector_size: s_in_secsz,
            write_output_sector: s_write_out,
            get_output_capacity,
            get_output_sector_size,
            get_progress_interval: s_prog_int,
            send_progress: s_send_prog,
            send_error: s_send_err,
            send_complete: s_send_complete,
            debug_print,
            verbose_print: s_verb,
            get_operation_config: s_get_op_cfg,
            get_chain_config: s_get_chain_cfg,
            get_output_config,
            send_info_result: s_send_info,
            send_info_result_qcow2: s_send_info_q,
            send_info_result_vmdk: s_send_info_v,
            send_info_result_vdi: s_send_info_vdi,
            send_info_result_luks: s_send_info_l,
            send_check_result: s_send_check,
            send_compare_result: s_send_compare,
            send_measure_result: s_send_measure,
            send_create_result: s_send_create,
            read_output_sector: s_read_out,
            send_resize_result: s_send_resize,
            send_rebase_result: s_send_rebase,
            send_commit_result: s_send_commit,
            write_input_sector: s_write_in,
            send_map_extent: s_send_map_ex,
            send_map_result: s_send_map_res,
            send_snapshot_entry: s_send_snap_ent,
            send_snapshot_result: s_send_snap_res,
            fsync_input: s_fsync_in,
            send_amend_result: s_send_amend,
            send_bitmap_result: s_send_bitmap,
            send_bench_start: s_send_bench_start,
            send_bench_result: s_send_bench_result,
        }
    }

    #[test]
    fn verify_output_config_accepts_the_layout_the_host_publishes() {
        // Capacity far more than the runs reserve, so the only thing
        // under test is that a good page is accepted and handed back
        // as the page itself rather than a copy: a guest that was given
        // a copy would read a table that had stopped tracking the one
        // the host wrote.
        unsafe extern "C" fn roomy() -> u64 {
            1 << 20
        }
        let call_table =
            stub_call_table(s_sound_output_page, roomy, s_out_secsz_512, s_dbg_nowhere);
        let config =
            unsafe { verify_output_config(&call_table) }.expect("a sound page is accepted");
        assert_eq!(config.extent_count, 3);
        assert!(core::ptr::eq(config, &SOUND_OUTPUT_PAGE), "the page itself");
    }

    #[test]
    fn verify_output_config_refuses_a_page_that_is_not_there() {
        // Core's thunk returns a null result when the page's magic does
        // not match, which is the "the host published nothing" case,
        // and it must not be reported as a page this build cannot
        // read: the two mean different things to whoever is debugging.
        static SEEN: MessageLog = MessageLog::new();
        unsafe extern "C" fn record(message: *const u8) {
            SEEN.record(message);
        }
        unsafe extern "C" fn absent() -> ConfigResult {
            ConfigResult {
                ptr: core::ptr::null(),
                len: 0,
            }
        }
        // A pointer with nothing behind it is the same absence, and
        // dereferencing it would be reading whatever the length
        // describes rather than a table.
        unsafe extern "C" fn empty() -> ConfigResult {
            ConfigResult {
                ptr: &SOUND_OUTPUT_PAGE as *const OutputConfig as *const u8,
                len: 0,
            }
        }
        unsafe extern "C" fn roomy() -> u64 {
            1 << 20
        }

        for page in [
            absent as unsafe extern "C" fn() -> ConfigResult,
            empty as unsafe extern "C" fn() -> ConfigResult,
        ] {
            let call_table = stub_call_table(page, roomy, s_out_secsz_512, record);
            assert!(unsafe { verify_output_config(&call_table) }.is_none());
            assert!(
                SEEN.says(b"verify_output_config: no output config page\n\0"),
                "the absent page has its own message"
            );
        }
    }

    #[test]
    fn verify_output_config_refuses_a_null_page_of_any_length() {
        // A null pointer is absence whatever length accompanies it, and
        // reading through it would be a fault in a guest where a fault
        // is a halt. The length alone cannot be what decides. The
        // length here is short of the structure on purpose: a check
        // that let the null through would then be told apart by its
        // message rather than by the test binary dying on the
        // dereference, which no harness can score.
        static SEEN: MessageLog = MessageLog::new();
        unsafe extern "C" fn record(message: *const u8) {
            SEEN.record(message);
        }
        unsafe extern "C" fn null_with_a_length() -> ConfigResult {
            ConfigResult {
                ptr: core::ptr::null(),
                len: 1,
            }
        }
        unsafe extern "C" fn roomy() -> u64 {
            1 << 20
        }

        let call_table = stub_call_table(null_with_a_length, roomy, s_out_secsz_512, record);
        assert!(unsafe { verify_output_config(&call_table) }.is_none());
        assert!(
            SEEN.says(b"verify_output_config: no output config page\n\0"),
            "a null page is the absent page whatever its length"
        );
    }

    #[test]
    fn verify_output_config_refuses_a_page_shorter_than_the_structure() {
        // The result's length describes the page, not the structure, so
        // a length short of the structure is a publisher that does not
        // agree with this build about the structure's size. Reading the
        // table then runs off the end of what was published.
        static SEEN: MessageLog = MessageLog::new();
        unsafe extern "C" fn record(message: *const u8) {
            SEEN.record(message);
        }
        unsafe extern "C" fn short_page() -> ConfigResult {
            ConfigResult {
                ptr: &SOUND_OUTPUT_PAGE as *const OutputConfig as *const u8,
                len: core::mem::size_of::<OutputConfig>() - 1,
            }
        }
        unsafe extern "C" fn roomy() -> u64 {
            1 << 20
        }

        let call_table = stub_call_table(short_page, roomy, s_out_secsz_512, record);
        assert!(unsafe { verify_output_config(&call_table) }.is_none());
        assert!(
            SEEN.says(
                b"verify_output_config: output config page is shorter than the structure\n\0"
            ),
            "the short page has its own message"
        );

        // One byte more is the structure entire, and the same page is
        // then accepted: what was refused is the length and nothing
        // else about it.
        unsafe extern "C" fn exact_page() -> ConfigResult {
            ConfigResult {
                ptr: &SOUND_OUTPUT_PAGE as *const OutputConfig as *const u8,
                len: core::mem::size_of::<OutputConfig>(),
            }
        }
        let call_table = stub_call_table(exact_page, roomy, s_out_secsz_512, record);
        assert!(unsafe { verify_output_config(&call_table) }.is_some());
    }

    #[test]
    fn verify_output_config_refuses_a_page_this_build_does_not_read() {
        // Magic, version and a zero count are one refusal with one
        // message, because they are one question: whether this build
        // reads the page at all. The null case above is the separate
        // one.
        static SEEN: MessageLog = MessageLog::new();
        unsafe extern "C" fn record(message: *const u8) {
            SEEN.record(message);
        }
        unsafe extern "C" fn roomy() -> u64 {
            1 << 20
        }

        const fn without_the_magic() -> OutputConfig {
            let mut config = flat_output_page(1, 4096);
            config.magic = 0;
            config
        }
        const fn of_another_vintage() -> OutputConfig {
            let mut config = flat_output_page(1, 4096);
            config.version = OutputConfig::VERSION + 1;
            config
        }
        const fn naming_no_extents() -> OutputConfig {
            let mut config = flat_output_page(1, 4096);
            config.extent_count = 0;
            config
        }
        static NO_MAGIC: OutputConfig = without_the_magic();
        static WRONG_VERSION: OutputConfig = of_another_vintage();
        static NO_EXTENTS: OutputConfig = naming_no_extents();

        unsafe extern "C" fn no_magic() -> ConfigResult {
            ConfigResult {
                ptr: &NO_MAGIC as *const OutputConfig as *const u8,
                len: OUTPUT_CONFIG_MAX_SIZE,
            }
        }
        unsafe extern "C" fn wrong_version() -> ConfigResult {
            ConfigResult {
                ptr: &WRONG_VERSION as *const OutputConfig as *const u8,
                len: OUTPUT_CONFIG_MAX_SIZE,
            }
        }
        unsafe extern "C" fn no_extents() -> ConfigResult {
            ConfigResult {
                ptr: &NO_EXTENTS as *const OutputConfig as *const u8,
                len: OUTPUT_CONFIG_MAX_SIZE,
            }
        }

        for page in [
            no_magic as unsafe extern "C" fn() -> ConfigResult,
            wrong_version as unsafe extern "C" fn() -> ConfigResult,
            no_extents as unsafe extern "C" fn() -> ConfigResult,
        ] {
            let call_table = stub_call_table(page, roomy, s_out_secsz_512, record);
            assert!(unsafe { verify_output_config(&call_table) }.is_none());
            assert!(
                SEEN.says(
                    b"verify_output_config: output config magic, version or extent count is not one this build reads\n\0"
                ),
                "a page this build does not read has its own message"
            );
        }
    }

    #[test]
    fn verify_output_config_refuses_a_table_that_is_not_what_the_host_lays_out() {
        // A gap between two runs: the host and the guest would disagree
        // about where the second extent's file begins, which is what
        // `extents_are_sound` is for. The gate's part is that the
        // refusal is reported as the table's rather than as the
        // device's, the refusal after it.
        static SEEN: MessageLog = MessageLog::new();
        unsafe extern "C" fn record(message: *const u8) {
            SEEN.record(message);
        }
        unsafe extern "C" fn roomy() -> u64 {
            1 << 20
        }
        const fn with_a_gap() -> OutputConfig {
            let mut config = flat_output_page(2, 4096);
            config.extents[1].device_offset = 8192;
            config
        }
        static GAPPED: OutputConfig = with_a_gap();
        unsafe extern "C" fn gapped() -> ConfigResult {
            ConfigResult {
                ptr: &GAPPED as *const OutputConfig as *const u8,
                len: OUTPUT_CONFIG_MAX_SIZE,
            }
        }

        assert!(
            !GAPPED.extents_are_sound(),
            "the fixture is the unsound table"
        );
        let call_table = stub_call_table(gapped, roomy, s_out_secsz_512, record);
        assert!(unsafe { verify_output_config(&call_table) }.is_none());
        assert!(
            SEEN.says(
                b"verify_output_config: output config extent table is not what the host lays out\n\0"
            ),
            "an unsound table has its own message"
        );
    }

    #[test]
    fn verify_output_config_refuses_a_run_that_is_not_whole_device_sectors() {
        // The gap this closes: `extents_are_sound` holds a run to a
        // whole 512-byte VMDK sector, because that is the unit a
        // descriptor states a span in, and the device the guest writes
        // through need not have 512-byte sectors. A run of whole
        // 512-byte sectors that is not a whole *device* sector puts a
        // run boundary inside a device sector, and every write
        // covering that sector spans two runs and is refused -- so the
        // sector is unwritable for the life of the image, with nothing
        // reporting a failure. The host refuses such a table when it
        // lays one out, which is what makes this unreachable rather
        // than absent; this test is the whole of what holds the guest
        // to the same rule.
        static SEEN: MessageLog = MessageLog::new();
        unsafe extern "C" fn record(message: *const u8) {
            SEEN.record(message);
        }
        // Room to spare at either sector size, so the only thing under
        // test is the per-run rule and not the capacity check after it.
        unsafe extern "C" fn roomy() -> u64 {
            1 << 20
        }

        // 129 sectors of 512: a whole number of VMDK sectors, and one
        // VMDK sector past a whole 65536-byte device sector. The
        // smallest such excess there is, so a rule that rounded
        // instead of refusing could not agree with this.
        static ODD_RUNS: OutputConfig = flat_output_page(2, 65536 + 512);
        unsafe extern "C" fn odd_runs() -> ConfigResult {
            ConfigResult {
                ptr: &ODD_RUNS as *const OutputConfig as *const u8,
                len: OUTPUT_CONFIG_MAX_SIZE,
            }
        }
        // The same shape with runs of two whole device sectors, which
        // the rule must admit: a rule that refused every table at a
        // 65536-byte sector size would pass the refusal above while
        // making the sector size unusable.
        static WHOLE_DEVICE_SECTOR_RUNS: OutputConfig = flat_output_page(2, 2 * 65536);
        unsafe extern "C" fn whole_device_sector_runs() -> ConfigResult {
            ConfigResult {
                ptr: &WHOLE_DEVICE_SECTOR_RUNS as *const OutputConfig as *const u8,
                len: OUTPUT_CONFIG_MAX_SIZE,
            }
        }

        // The predicate takes `&self` and cannot ask the device how
        // large its sectors are, so it approves this table and must go
        // on approving it: the gate is where the device is known, and
        // the asymmetry is the point rather than an oversight.
        assert!(
            ODD_RUNS.extents_are_sound(),
            "the table breaks no rule a function on the structure can check"
        );

        let call_table = stub_call_table(odd_runs, roomy, s_out_secsz_65536, record);
        assert!(
            unsafe { verify_output_config(&call_table) }.is_none(),
            "a run that is not whole device sectors leaves a sector no write can reach"
        );
        assert!(
            SEEN.says(
                b"verify_output_config: output config reserves a run that is not whole output device sectors\n\0"
            ),
            "the device-sector refusal has its own message, not the capacity one"
        );

        // The same table on a 512-byte device is sound, which is what
        // makes this a rule about the device and not about the table.
        // It is also why `create`, forced to a 512-byte sector size,
        // cannot reach the refusal above.
        let call_table = stub_call_table(odd_runs, roomy, s_out_secsz_512, s_dbg_nowhere);
        assert!(
            unsafe { verify_output_config(&call_table) }.is_some(),
            "every run is a whole sector of a 512-byte device"
        );

        let call_table = stub_call_table(
            whole_device_sector_runs,
            roomy,
            s_out_secsz_65536,
            s_dbg_nowhere,
        );
        assert!(
            unsafe { verify_output_config(&call_table) }.is_some(),
            "runs of whole device sectors are what the rule is there to admit"
        );
    }

    #[test]
    fn verify_output_config_refuses_a_device_whose_sectors_have_no_size() {
        // A sector size of zero is not a device any host publishes; it
        // is here because the run rule asks whether a run is a
        // multiple of it. `is_multiple_of` answers that without
        // dividing, so a zero reaches a refusal rather than a divide
        // fault -- which in a guest is a triple fault and a halt with
        // no result sent, not an error the host can render.
        static SEEN: MessageLog = MessageLog::new();
        unsafe extern "C" fn record(message: *const u8) {
            SEEN.record(message);
        }
        unsafe extern "C" fn roomy() -> u64 {
            1 << 20
        }

        let call_table = stub_call_table(s_sound_output_page, roomy, s_out_secsz_0, record);
        assert!(
            unsafe { verify_output_config(&call_table) }.is_none(),
            "a sound table on a device with no sector size is still refused"
        );
        assert!(
            SEEN.says(
                b"verify_output_config: output config reserves a run that is not whole output device sectors\n\0"
            ),
            "the run rule refuses it, rather than the capacity check reading a device of no bytes"
        );
    }

    #[test]
    fn verify_output_config_refuses_a_table_the_device_has_no_room_for() {
        // The check no predicate can make: `extents_are_sound` is a
        // function on the structure and cannot ask how large the device
        // is, so a table reserving more than the device holds passes
        // every rule and is refused only here.
        static SEEN: MessageLog = MessageLog::new();
        unsafe extern "C" fn record(message: *const u8) {
            SEEN.record(message);
        }
        // One sector short of the reserved total, which with
        // sector-aligned runs is the smallest shortfall there is.
        unsafe extern "C" fn one_sector_short() -> u64 {
            SOUND_OUTPUT_RESERVED / 512 - 1
        }
        unsafe extern "C" fn no_device_at_all() -> u64 {
            0
        }

        assert!(
            SOUND_OUTPUT_PAGE.extents_are_sound(),
            "the table itself is sound; only the device is too small"
        );
        for capacity in [
            one_sector_short as unsafe extern "C" fn() -> u64,
            no_device_at_all as unsafe extern "C" fn() -> u64,
        ] {
            let call_table =
                stub_call_table(s_sound_output_page, capacity, s_out_secsz_512, record);
            assert!(unsafe { verify_output_config(&call_table) }.is_none());
            assert!(
                SEEN.says(
                    b"verify_output_config: output config reserves more than the output device holds\n\0"
                ),
                "a device with no room has its own message"
            );
        }
    }

    #[test]
    fn verify_output_config_accepts_a_table_that_exactly_fills_the_device() {
        // The boundary of the capacity check from both sides. The step
        // between the two cases is one sector rather than one byte,
        // because a capacity is a sector count and every reserved
        // length is a whole number of sectors by rule 8, so one sector
        // is the smallest difference either quantity can express.
        unsafe extern "C" fn exactly() -> u64 {
            SOUND_OUTPUT_RESERVED / 512
        }
        unsafe extern "C" fn a_sector_less() -> u64 {
            SOUND_OUTPUT_RESERVED / 512 - 1
        }

        let call_table =
            stub_call_table(s_sound_output_page, exactly, s_out_secsz_512, s_dbg_nowhere);
        let config = unsafe { verify_output_config(&call_table) }
            .expect("a table that exactly fills the device fits it");
        assert_eq!(
            config
                .extents()
                .iter()
                .map(|e| e.reserved_length)
                .sum::<u64>(),
            SOUND_OUTPUT_RESERVED
        );

        let call_table = stub_call_table(
            s_sound_output_page,
            a_sector_less,
            s_out_secsz_512,
            s_dbg_nowhere,
        );
        assert!(
            unsafe { verify_output_config(&call_table) }.is_none(),
            "the smallest excess there is must still be refused"
        );
    }

    #[test]
    fn verify_output_config_measures_the_device_in_bytes_not_sectors() {
        // The capacity is a sector count, as `write_plan` and the
        // convert writers read it, and the reserved lengths are bytes.
        // Three sectors of 4096 hold the reserved total exactly; three
        // bytes, or three sectors taken as 512 each, do not.
        unsafe extern "C" fn three_sectors() -> u64 {
            SOUND_OUTPUT_RESERVED / 4096
        }

        let call_table = stub_call_table(
            s_sound_output_page,
            three_sectors,
            s_out_secsz_4096,
            s_dbg_nowhere,
        );
        assert!(
            unsafe { verify_output_config(&call_table) }.is_some(),
            "three 4096-byte sectors hold three 4096-byte runs"
        );

        let call_table = stub_call_table(
            s_sound_output_page,
            three_sectors,
            s_out_secsz_512,
            s_dbg_nowhere,
        );
        assert!(
            unsafe { verify_output_config(&call_table) }.is_none(),
            "the same count of 512-byte sectors does not"
        );
    }

    #[test]
    fn verify_output_config_counts_only_the_extents_the_table_declares() {
        // `ConfigResult.len` is the whole page and the array is the
        // whole table, so what bounds the sum is `extent_count`. A
        // page whose later entries were left filled in by an earlier
        // writer -- or never cleared -- reserves nothing as far as this
        // is concerned, and a gate that summed the array instead would
        // refuse a device sixty-four times larger than it needs.
        const fn one_declared_entry_in_a_full_table() -> OutputConfig {
            let mut config = flat_output_page(MAX_OUTPUT_EXTENTS as u32, 4096);
            config.extent_count = 1;
            config
        }
        static MOSTLY_UNDECLARED: OutputConfig = one_declared_entry_in_a_full_table();
        unsafe extern "C" fn mostly_undeclared() -> ConfigResult {
            ConfigResult {
                ptr: &MOSTLY_UNDECLARED as *const OutputConfig as *const u8,
                len: OUTPUT_CONFIG_MAX_SIZE,
            }
        }
        // Room for the one declared run and nothing more.
        unsafe extern "C" fn eight_sectors() -> u64 {
            8
        }

        let call_table = stub_call_table(
            mostly_undeclared,
            eight_sectors,
            s_out_secsz_512,
            s_dbg_nowhere,
        );
        let config = unsafe { verify_output_config(&call_table) }
            .expect("only the declared entry is reserved");
        assert_eq!(config.extents().len(), 1);
    }

    #[test]
    fn chain_config_rejects_a_version_it_does_not_know() {
        // Operation binaries are separate files loaded at run time, so
        // a guest can be handed a config written by a host of another
        // vintage. That must refuse, not misparse.
        let mut config = ChainConfig::single_chain(1);
        assert!(config.is_valid());
        config.version = ChainConfig::VERSION - 1;
        assert!(!config.is_valid(), "an older layout must not validate");
        config.version = ChainConfig::VERSION + 1;
        assert!(!config.is_valid(), "a newer layout must not validate");
        config.version = ChainConfig::VERSION;
        config.magic = 0;
        assert!(!config.is_valid());
    }

    #[test]
    fn chain_config_rejects_every_layout_before_this_one() {
        // Version 3 has the same field offsets as version 4. Its hosts
        // write data devices unmarked and its guests ignore the mark, so
        // either half of a 3/4 pair reads a data file as the layer under
        // its owner (issue #792). Version 4 and 5 differ in their
        // offsets instead: a device entry grew the two fields naming its
        // extents, so a 4/5 pair would read a segment's `first` out of
        // the middle of a device entry. Only the version tells any of
        // them apart, which is why this pins the current one -- a bump
        // has to come here and be thought about.
        assert_eq!(ChainConfig::VERSION, 5);
        for stale in [3, 4] {
            let mut config = ChainConfig::single_chain(1);
            config.version = stale;
            assert!(
                !config.is_valid(),
                "a version {stale} config is an older layout and must not validate"
            );
        }
    }

    #[test]
    fn data_device_flag_is_clear_of_every_info_flag() {
        // The info operation's flags travel in the same field. A shared
        // bit would let an image's own header mark it as a data device.
        let info_flags = InfoResult::FLAG_HAS_BACKING_FILE
            | InfoResult::FLAG_HAS_EXTERNAL_DATA
            | InfoResult::FLAG_ENCRYPTED
            | InfoResult::FLAG_COMPRESSED
            | InfoResult::FLAG_HAS_SNAPSHOTS
            | InfoResult::FLAG_DIRTY
            | InfoResult::FLAG_CORRUPT
            | InfoResult::FLAG_HAS_MBR
            | InfoResult::FLAG_HAS_GPT;
        assert_eq!(info_flags & ChainDeviceInfo::FLAG_DATA_DEVICE, 0);

        let mut dev = ChainDeviceInfo::new();
        dev.flags = info_flags;
        assert!(!dev.is_data_device());
        dev.flags |= ChainDeviceInfo::FLAG_DATA_DEVICE;
        assert!(dev.is_data_device());
    }

    #[test]
    fn single_chain_declares_one_chain_over_every_device() {
        let config = ChainConfig::single_chain(3);
        assert!(config.is_valid());
        assert_eq!(config.segment_count, 1);
        assert!(config.segmentation_covers(3));
        for dev_idx in 0..3 {
            let seg = config.segment_of(dev_idx).expect("device is in a chain");
            assert_eq!((seg.first, seg.count), (0, 3));
        }
        assert!(config.segment_of(3).is_none());
    }

    #[test]
    fn segment_of_tells_two_packed_chains_apart() {
        // What `compare diff.vhdx base.raw` lays out: two unrelated
        // images in one device array. Device 0 has nothing behind it
        // even though device 1 exists.
        let mut config = ChainConfig::new();
        config.device_count = 3;
        config.segment_count = 2;
        config.segments[0] = ChainSegment { first: 0, count: 1 };
        config.segments[1] = ChainSegment { first: 1, count: 2 };
        assert!(config.segmentation_covers(3));

        let first = config.segment_of(0).expect("device 0 is in a chain");
        assert_eq!((first.first, first.count), (0, 1));
        for dev_idx in 1..3 {
            let seg = config.segment_of(dev_idx).expect("device is in a chain");
            assert_eq!((seg.first, seg.count), (1, 2));
        }
        assert!(config.segment_of(3).is_none());
    }

    #[test]
    fn segmentation_covers_refuses_everything_that_is_not_an_exact_tiling() {
        let mut config = ChainConfig::new();
        config.device_count = 2;

        // An unset segmentation. This is the state a host that never
        // learned about segments leaves behind, and the reason the
        // field is not allowed to mean "one chain spanning
        // everything": that reading would compose a differencing
        // child against whatever followed it.
        assert!(
            !config.segmentation_covers(2),
            "segment_count 0 must never read as a default"
        );

        // Short of the device count.
        config.segment_count = 1;
        config.segments[0] = ChainSegment { first: 0, count: 1 };
        assert!(!config.segmentation_covers(2));

        // Past the device count.
        config.segments[0] = ChainSegment { first: 0, count: 3 };
        assert!(!config.segmentation_covers(2));

        // Right total, but the first chain does not start at device 0.
        config.segments[0] = ChainSegment { first: 1, count: 2 };
        assert!(!config.segmentation_covers(2));

        // A gap, an overlap, out of order, and an empty segment.
        config.segment_count = 2;
        config.segments[0] = ChainSegment { first: 0, count: 1 };
        config.segments[1] = ChainSegment { first: 2, count: 1 };
        assert!(!config.segmentation_covers(3), "a gap must be refused");
        config.segments[1] = ChainSegment { first: 0, count: 2 };
        assert!(!config.segmentation_covers(3), "an overlap must be refused");
        config.segments[0] = ChainSegment { first: 1, count: 1 };
        config.segments[1] = ChainSegment { first: 0, count: 1 };
        assert!(
            !config.segmentation_covers(2),
            "out of order must be refused"
        );
        config.segments[0] = ChainSegment { first: 0, count: 0 };
        config.segments[1] = ChainSegment { first: 0, count: 2 };
        assert!(
            !config.segmentation_covers(2),
            "an empty segment must be refused"
        );

        // More segments than the array holds.
        config.segment_count = MAX_CHAIN_SEGMENTS as u32 + 1;
        assert!(!config.segmentation_covers(2));
    }
}

/// `sector_byte_range!`'s arithmetic, exercised here directly because
/// the operations reach it only through their integration suites, where
/// a sub-sector boundary bug would take a whole VM run to notice.
///
/// The property that matters is the read-modify-write: a write that
/// covers part of a sector must leave the rest of that sector alone.
/// A device that reports success without preserving those bytes is
/// silent data loss inside somebody else's metadata.
#[cfg(all(test, feature = "test-support"))]
mod sector_byte_range_tests {
    extern crate std;

    use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    const SECTOR: usize = 512;
    /// The largest sector size these tests use, which is what the
    /// bounce has to hold: a bounce smaller than the device's sector
    /// is one of the two ways to misuse the generated helpers.
    const MAX_SECTOR: usize = 4096;
    const DEVICE_BYTES: usize = MAX_SECTOR * 4;

    struct Shared<T>(core::cell::UnsafeCell<T>);
    // Only a test holding `mock_device`'s guard touches these.
    unsafe impl<T> Sync for Shared<T> {}

    /// The one backing store. The mock call table's input entries and
    /// its output entries both serve it, so all four arms are measured
    /// against the same device and the same assertions.
    static DEVICE: Shared<[u8; DEVICE_BYTES]> =
        Shared(core::cell::UnsafeCell::new([0u8; DEVICE_BYTES]));
    /// The one bounce sector, which is why the tests serialise.
    static BOUNCE: Shared<[u8; MAX_SECTOR]> =
        Shared(core::cell::UnsafeCell::new([0u8; MAX_SECTOR]));

    /// A sector the device refuses, or `usize::MAX` to refuse nothing.
    static FAIL_SECTOR: AtomicUsize = AtomicUsize::new(usize::MAX);
    /// Refuse every read whatever `FAIL_SECTOR` says, so that a write
    /// succeeding is proof the helper did not read first.
    static REFUSE_READS: AtomicBool = AtomicBool::new(false);

    static SERIAL: std::sync::Mutex<()> = std::sync::Mutex::new(());

    /// Where a sector lands in the backing store, or `None` for a
    /// sector past its end. A real device refuses that; a mock that
    /// indexed anyway would read out of bounds, which is how a wrong
    /// sector number would show up as a crash in the harness rather
    /// than as a failing assertion.
    fn offset_of(sector: u64, len: usize) -> Option<usize> {
        let at = (sector as usize).checked_mul(len)?;
        if at.checked_add(len)? > DEVICE_BYTES {
            return None;
        }
        Some(at)
    }

    unsafe fn device_read(sector: u64, dst: *mut u8, len: usize) -> bool {
        if REFUSE_READS.load(Ordering::Relaxed)
            || sector as usize == FAIL_SECTOR.load(Ordering::Relaxed)
        {
            return false;
        }
        // `len` is the device's sector size, which the caller passes on
        // every whole-sector access; a mock that assumed 512 here read
        // the wrong sector under a 4096 sector size and looked like a
        // bug in the macro.
        let Some(at) = offset_of(sector, len) else {
            return false;
        };
        core::ptr::copy_nonoverlapping((*DEVICE.0.get()).as_ptr().add(at), dst, len);
        true
    }

    unsafe fn device_write(sector: u64, src: *const u8, len: usize) -> bool {
        if sector as usize == FAIL_SECTOR.load(Ordering::Relaxed) {
            return false;
        }
        let Some(at) = offset_of(sector, len) else {
            return false;
        };
        core::ptr::copy_nonoverlapping(src, (*DEVICE.0.get()).as_mut_ptr().add(at), len);
        true
    }

    unsafe extern "C" fn read_input(_dev: u32, sector: u64, dst: *mut u8, len: usize) -> bool {
        device_read(sector, dst, len)
    }

    unsafe extern "C" fn write_input(_dev: u32, sector: u64, src: *const u8, len: usize) -> bool {
        device_write(sector, src, len)
    }

    unsafe extern "C" fn read_output(sector: u64, dst: *mut u8, len: usize) -> bool {
        device_read(sector, dst, len)
    }

    unsafe extern "C" fn write_output(sector: u64, src: *const u8, len: usize) -> bool {
        device_write(sector, src, len)
    }

    /// Reset the device to its recognisable pattern, set what it
    /// refuses, and hand back the call table serving it, a pointer to
    /// its bytes, and a guard the test must hold to its end: the device
    /// and the bounce are one apiece, so these tests cannot run in
    /// parallel.
    fn mock_device(
        fail_sector: usize,
        refuse_reads: bool,
    ) -> (
        crate::CallTable,
        *mut [u8; DEVICE_BYTES],
        std::sync::MutexGuard<'static, ()>,
    ) {
        let guard = SERIAL
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        FAIL_SECTOR.store(fail_sector, Ordering::Relaxed);
        REFUSE_READS.store(refuse_reads, Ordering::Relaxed);
        // A recognisable pattern, so a byte that moved is obvious.
        unsafe {
            for (i, slot) in (*DEVICE.0.get()).iter_mut().enumerate() {
                *slot = (i % 251) as u8;
            }
        }
        let table = crate::CallTable {
            read_input_sector: read_input,
            write_input_sector: write_input,
            read_output_sector: read_output,
            write_output_sector: write_output,
            ..crate::test_support::stub_call_table()
        };
        (table, DEVICE.0.get(), guard)
    }

    // All four arms bounce through the one `BOUNCE` sector above, which
    // is what the serialising guard exists for: nothing else reads it,
    // but two tests running at once would share it.
    crate::sector_byte_range! {
        input_read = read_range,
        bounce = BOUNCE.0.get() as *mut u8,
    }

    crate::sector_byte_range! {
        input_write = write_range,
        bounce = BOUNCE.0.get() as *mut u8,
    }

    crate::sector_byte_range! {
        output_read = read_out_range,
        bounce = BOUNCE.0.get() as *mut u8,
    }

    crate::sector_byte_range! {
        output_write = write_out_range,
        bounce = BOUNCE.0.get() as *mut u8,
    }

    fn pattern(at: usize, len: usize) -> [u8; 2048] {
        let mut want = [0u8; 2048];
        for (i, slot) in want.iter_mut().take(len).enumerate() {
            *slot = ((at + i) % 251) as u8;
        }
        want
    }

    /// A payload whose every byte differs from its neighbours, because
    /// one repeated byte cannot tell a sector written at the right
    /// offset from one written at the start of the buffer.
    fn payload(len: usize) -> [u8; 1034] {
        let mut bytes = [0u8; 1034];
        for (i, slot) in bytes.iter_mut().take(len).enumerate() {
            *slot = (i % 97) as u8;
        }
        bytes
    }

    #[test]
    fn a_read_inside_one_sector() {
        let (table, _device, _serial) = mock_device(usize::MAX, false);
        let mut got = [0u8; 2048];
        assert!(unsafe { read_range(&table, 0, SECTOR, 100, got.as_mut_ptr(), 20) });
        assert_eq!(pattern(100, 20)[..20], got[..20]);
        assert!(got[20..].iter().all(|&b| b == 0), "wrote past the range");
    }

    #[test]
    fn a_read_straddling_three_sectors() {
        let (table, _device, _serial) = mock_device(usize::MAX, false);
        let mut got = [0u8; 2048];
        let at = SECTOR - 3;
        let len = SECTOR * 2 + 6;
        assert!(unsafe { read_range(&table, 0, SECTOR, at as u64, got.as_mut_ptr(), len) });
        assert_eq!(pattern(at, len)[..len], got[..len]);
    }

    /// The property the whole primitive exists for.
    #[test]
    fn a_sub_sector_write_keeps_the_rest_of_the_sector() {
        let (table, device, _serial) = mock_device(usize::MAX, false);
        let at = SECTOR + 7;
        let bytes = [0xEEu8; 13];
        assert!(unsafe { write_range(&table, 0, SECTOR, at as u64, &bytes) });

        let after = unsafe { *device };
        assert_eq!(bytes, after[at..at + bytes.len()]);
        for (i, &byte) in after.iter().enumerate() {
            if i < at || i >= at + bytes.len() {
                assert_eq!((i % 251) as u8, byte, "byte {i} was disturbed");
            }
        }
    }

    #[test]
    fn a_write_straddling_three_sectors() {
        let (table, device, _serial) = mock_device(usize::MAX, false);
        let at = SECTOR * 2 - 5;
        let len = 1034;
        let bytes = payload(len);
        assert!(unsafe { write_range(&table, 0, SECTOR, at as u64, &bytes) });

        let after = unsafe { *device };
        assert_eq!(bytes[..], after[at..at + len]);
        assert_eq!(((at - 1) % 251) as u8, after[at - 1]);
        assert_eq!(((at + len) % 251) as u8, after[at + len]);
    }

    /// A whole-sector range goes straight to the device, so a device
    /// that refuses every read still serves a whole-sector write.
    #[test]
    fn a_whole_sector_write_does_not_read_first() {
        let (table, device, _serial) = mock_device(usize::MAX, true);
        let mut bytes = [0u8; SECTOR];
        for (i, slot) in bytes.iter_mut().enumerate() {
            *slot = (i % 89) as u8;
        }
        assert!(unsafe { write_range(&table, 0, SECTOR, SECTOR as u64 * 3, &bytes) });
        let after = unsafe { *device };
        assert_eq!(bytes[..], after[SECTOR * 3..SECTOR * 4]);
    }

    #[test]
    fn an_empty_range_succeeds_without_touching_the_device() {
        let (table, device, _serial) = mock_device(0, false);
        let before = unsafe { *device };
        assert!(unsafe { read_range(&table, 0, SECTOR, 0, core::ptr::null_mut(), 0) });
        assert!(unsafe { write_range(&table, 0, SECTOR, 0, &[]) });
        assert!(unsafe { read_out_range(&table, SECTOR, 0, core::ptr::null_mut(), 0) });
        assert!(unsafe { write_out_range(&table, SECTOR, 0, &[]) });
        assert_eq!(before, unsafe { *device });
    }

    #[test]
    fn a_refused_sector_fails_the_whole_range() {
        let (table, _device, _serial) = mock_device(1, false);
        let mut got = [0u8; 2048];
        let len = SECTOR * 2;
        assert!(!unsafe { read_range(&table, 0, SECTOR, 0, got.as_mut_ptr(), len) });
        assert!(!unsafe { write_range(&table, 0, SECTOR, 0, &[0u8; SECTOR * 2]) });
    }

    /// A 4096-byte device sector, since the guest's sector size is the
    /// image's rather than a constant.
    #[test]
    fn the_arithmetic_follows_the_sector_size() {
        let (table, _device, _serial) = mock_device(usize::MAX, false);
        let mut got = [0u8; 2048];
        let at = 4096 - 9;
        let len = 18;
        assert!(unsafe { read_range(&table, 0, 4096, at as u64, got.as_mut_ptr(), len) });
        assert_eq!(pattern(at, len)[..len], got[..len]);
    }

    // The output arms below are the ones amend, resize, rebase and
    // commit use to patch metadata in an image in place, so the same
    // properties are pinned for them rather than inferred from the
    // input arms being correct.

    #[test]
    fn an_output_read_straddling_three_sectors() {
        let (table, _device, _serial) = mock_device(usize::MAX, false);
        let mut got = [0u8; 2048];
        let at = SECTOR - 3;
        let len = SECTOR * 2 + 6;
        assert!(unsafe { read_out_range(&table, SECTOR, at as u64, got.as_mut_ptr(), len) });
        assert_eq!(pattern(at, len)[..len], got[..len]);
    }

    #[test]
    fn a_sub_sector_output_write_keeps_the_rest_of_the_sector() {
        let (table, device, _serial) = mock_device(usize::MAX, false);
        let at = SECTOR + 7;
        let bytes = [0xEEu8; 13];
        assert!(unsafe { write_out_range(&table, SECTOR, at as u64, &bytes) });

        let after = unsafe { *device };
        assert_eq!(bytes, after[at..at + bytes.len()]);
        for (i, &byte) in after.iter().enumerate() {
            if i < at || i >= at + bytes.len() {
                assert_eq!((i % 251) as u8, byte, "byte {i} was disturbed");
            }
        }
    }

    #[test]
    fn an_output_write_straddling_three_sectors() {
        let (table, device, _serial) = mock_device(usize::MAX, false);
        let at = SECTOR * 2 - 5;
        let len = 1034;
        let bytes = payload(len);
        assert!(unsafe { write_out_range(&table, SECTOR, at as u64, &bytes) });

        let after = unsafe { *device };
        assert_eq!(bytes[..], after[at..at + len]);
        assert_eq!(((at - 1) % 251) as u8, after[at - 1]);
        assert_eq!(((at + len) % 251) as u8, after[at + len]);
    }

    #[test]
    fn a_refused_sector_fails_the_whole_output_range() {
        let (table, _device, _serial) = mock_device(1, false);
        let mut got = [0u8; 2048];
        let len = SECTOR * 2;
        assert!(!unsafe { read_out_range(&table, SECTOR, 0, got.as_mut_ptr(), len) });
        assert!(!unsafe { write_out_range(&table, SECTOR, 0, &[0u8; SECTOR * 2]) });
    }
}
