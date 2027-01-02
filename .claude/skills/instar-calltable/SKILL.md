---
name: instar-calltable
description: "Call table API reference for guest operations: the I/O, progress and configuration function pointers the core places at CALL_TABLE_ADDR. Use when writing or debugging operation code that talks to the core."
---

# /instar-calltable - Call Table API Reference

The call table is a `#[repr(C)]` struct of function pointers that the core
writes at `CALL_TABLE_ADDR` before jumping to an operation. It is the
operation's only way to reach devices, its configuration and the host.

## Usage

```
/instar-calltable [function]
```

Where `[function]` can be: `io`, `progress`, `config`, or omit for full reference.

## Instructions for Claude

**Read `pub struct CallTable` in `src/shared/src/lib.rs` before writing code
against it.** The doc comment on each field is the reference. This skill covers
the entries most operations use and the rules around them, not the full list.
The addresses, `CallTable::VERSION` and the config structs are in the same
file: use the constants and never copy their values.

The rules for adding an entry are under "The call table" in
`docs/guest-architecture.md`.

---

## Opening an operation

```rust
use shared::{validate_call_table, CallTable, CALL_TABLE_ADDR};

unsafe fn get_call_table() -> &'static CallTable {
    &*(CALL_TABLE_ADDR as *const CallTable)
}

#[no_mangle]
pub unsafe extern "C" fn _start() -> u64 {
    let call_table = get_call_table();

    // Returns 0 from _start unless the magic matches and the version is
    // exactly CallTable::VERSION. Never hand-write this check.
    validate_call_table!(call_table, "myop");

    // ...
}
```

## I/O

Input devices are indexed: device 0 is the primary image, and a chain
operation's backing files follow in order. There is one output device.

| Entry | Arguments | Returns |
|-------|-----------|---------|
| `get_input_device_count` | none | `u32` |
| `read_input_sector` | device `u32`, sector `u64`, buffer `*mut u8`, length `usize` | `bool` |
| `write_input_sector` | device `u32`, sector `u64`, buffer `*const u8`, length `usize` | `bool`; false unless the host opened the device read-write |
| `fsync_input` | device `u32` | `bool`; false unless the host opened the device read-write |
| `read_output_sector` | sector `u64`, buffer `*mut u8`, length `usize` | `bool` |
| `write_output_sector` | sector `u64`, buffer `*const u8`, length `usize` | `bool` |
| `get_input_capacity` | device `u32` | `u64` sectors; 0 for an invalid device |
| `get_input_sector_size` | device `u32` | `usize` bytes; 0 for an invalid device |
| `get_output_capacity` | none | `u64` sectors |
| `get_output_sector_size` | none | `usize` bytes |

- The length is the device's sector size, which can be up to
  `MAX_SECTOR_SIZE` (64 KiB). A 512-byte buffer is not enough.
- Check every returned `bool`.
- For a range that starts or ends inside a sector, use
  `shared::sector_byte_range!` rather than writing the read-modify-write loop.
- An operation with several input devices checks they agree with
  `shared::verify_sector_sizes`.

```rust
let sector_size = (call_table.get_input_sector_size)(0);
if !(call_table.read_input_sector)(0, sector, buf_ptr, sector_size) {
    (call_table.send_error)(b"myop\0".as_ptr(), b"input\0".as_ptr(), sector, 1);
    (call_table.send_complete)(b"myop\0".as_ptr(), 0, false);
    return 0;
}
```

## Progress and messages

Every string is a null-terminated `*const u8`.

| Entry | Arguments |
|-------|-----------|
| `get_progress_interval` | none; returns `u32` |
| `send_progress` | operation, current `u64`, total `u64`, percent `u32` |
| `send_error` | operation, device, sector `u64`, status `u32` |
| `send_complete` | operation, bytes processed `u64`, success `bool` |
| `debug_print` | message; always written to the debug port |
| `verbose_print` | message; a no-op in the guest unless the config's verbose bit is set |

Use `shared::should_report_progress` rather than interpreting the interval
yourself. Either way the host only shows guest output at debug log level, that
is with `--verbose`. Prefer `verbose_print` for diagnostics; see the `verbose-print` skill.

## Configuration

| Entry | Returns |
|-------|---------|
| `get_operation_config` | The operation's own config struct |
| `get_chain_config` | `ChainConfig`, describing the backing chain's devices |
| `get_output_config` | `OutputConfig`, the extents of a multi-extent output |

Each returns a `ConfigResult { ptr: *const u8, len: usize }`. `len` is 0 when
there is no chain or output config. Check the config's magic with `is_valid()`
before trusting it. The config page is `OPERATION_CONFIG_MAX_SIZE` (4 KiB) and
each config struct has a compile-time assertion that it fits, so add one when
you write a new struct; the next page is the chain config.

```rust
let config_result = (call_table.get_operation_config)();
let config = &*(config_result.ptr as *const CopyConfig);
if !config.is_valid() {
    // No usable config: fall back to defaults or fail the operation.
}
```

## Results

An operation with a structured result has its own entry taking a pointer to
its `#[repr(C)]` result struct, such as `send_check_result` or
`send_resize_result`. `map` and `snapshot` stream one record per item and then
send a terminating result.

## A complete example

`src/operations/copy/src/main.rs` is a short, real operation that uses most of
the entries above.
