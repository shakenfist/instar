---
name: instar-new-op
description: "Scaffold a new instar guest operation binary under src/operations/, with its main.rs, Cargo.toml, linker script and cargo configuration. Use when adding a new operation to the call table."
---

# /instar-new-op - Scaffold a New Instar Operation

Create a new instar operation binary that runs inside the sandboxed VM.

## Usage

```
/instar-new-op <operation-name> [description]
```

## Instructions for Claude

Copy the build files from an existing operation rather than writing them from
memory. The load address and the flags in them change with the guest memory
map, and a wrong load address builds cleanly and fails only when it runs.

### 1. Create the directory

```
src/operations/<name>/
├── .cargo/config.toml
├── src/main.rs
├── Cargo.toml
└── linker.ld
```

From the repository root:

```bash
mkdir -p src/operations/<name>/.cargo src/operations/<name>/src
cp src/operations/copy/linker.ld src/operations/<name>/linker.ld
sed 's|operations/copy/|operations/<name>/|' \
    src/operations/copy/.cargo/config.toml > src/operations/<name>/.cargo/config.toml
```

Every operation's `linker.ld` is identical, so do not edit the copy. Its base
must equal `OPERATION_LOAD_ADDR` in `src/shared/src/lib.rs`.

### 2. Write `Cargo.toml`

Start from `src/operations/copy/Cargo.toml` and change the name and
description. Most operations use the package name `<name>-op` with a `[[bin]]`
named `<name>` (see `src/operations/amend/Cargo.toml` or `map/Cargo.toml`); match
the majority shape in `src/operations/*/Cargo.toml`, because the `--exclude`
lists in `scripts/check-rust.sh` name the package. Keep `[lints] workspace = true`.

### 3. Write `src/main.rs`

```rust
//! <Name> operation: <description>.

#![no_std]
#![no_main]

use core::panic::PanicInfo;

use shared::{validate_call_table, CallTable, CALL_TABLE_ADDR};

/// Entry point called by core after devices are initialized.
///
/// Returns the number of bytes processed.
#[no_mangle]
pub unsafe extern "C" fn _start() -> u64 {
    let call_table = get_call_table();

    validate_call_table!(call_table, "<name>");

    (call_table.verbose_print)(b"<name>: start\n\0".as_ptr());

    let result = run(call_table);

    // Send exactly one completion on every path: the host fails the run
    // when it is absent or false.
    let (bytes_processed, success) = match result {
        Some(bytes) => (bytes, true),
        None => (0, false),
    };
    (call_table.send_complete)(b"<name>\0".as_ptr(), bytes_processed, success);

    (call_table.verbose_print)(b"<name>: done\n\0".as_ptr());

    bytes_processed
}

/// The operation itself. `None` means it failed and has reported why.
///
/// `#[inline(never)]` keeps a large runner out of `_start`, where inlining
/// one has been miscompiled (issue #375).
#[inline(never)]
unsafe fn run(call_table: &CallTable) -> Option<u64> {
    let _sector_size = (call_table.get_input_sector_size)(0);
    // TODO: implement the operation.
    Some(0)
}

/// Get the call table from the fixed address
unsafe fn get_call_table() -> &'static CallTable {
    &*(CALL_TABLE_ADDR as *const CallTable)
}

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    unsafe {
        let call_table = get_call_table();
        if call_table.magic == CallTable::MAGIC {
            (call_table.send_error)(b"panic\0".as_ptr(), b"<name>\0".as_ptr(), 0, 0xDEAD);
        }
    }
    loop {
        core::hint::spin_loop();
    }
}
```

For the entries `run` can call, and how to read and write sectors, see the
`instar-calltable` skill.

### 4. Add a config struct, if it needs one

Put it in `src/shared/src/lib.rs`, beside the others, as `#[repr(C)]` with its
own `MAGIC` and an `is_valid()`. Its first two fields must be `magic: u32` and
`flags: u32`: the core reads the verbose bit from the flags word at that offset
without knowing which operation is loaded.

A structured result needs its own call-table entry. The rules for adding one
are under "The call table" in `docs/guest-architecture.md`.

### 5. Register it

Nothing finds a new operation automatically. These are the places to add it;
`git grep -nE 'bitmap-op|bitmap\.bin|operations/bitmap'` shows an existing
operation in all of them except `scripts/check-binary-sizes.sh`, which lists
bare names:

- `src/Cargo.toml`: the workspace `members` list
- `src/build.sh`: the build, objcopy, copy and size-check steps
- `scripts/check-binary-sizes.sh`: the operation list
- `Makefile`, `scripts/check-rust.sh` and
  `.github/workflows/functional-tests.yml`: the `--exclude` lists, because a
  `no_main` guest binary cannot be built for the host
- `src/vmm/Cargo.toml`: both the `.deb` and the `.rpm` asset lists
- `src/vmm/src/main.rs`: the subcommand, its arguments and its `run_<name>`

In the VMM, a function that calls `create_vcpu` must itself call `setup_cpuid`,
then `set_sregs`, and must enter the guest through `run_guest`. Two CI guards
enforce this; "Things that will bite you" in `AGENTS.md` explains both.

### 6. Build and test

Run `make instar`, never `cargo` directly; see the `build-and-test` skill. A new
integration test module also needs a CI partition and a documentation bullet,
and a new command page needs an `order.yml` entry. `AGENTS.md` covers both.

## Example Invocations

```
/instar-new-op checksum "Calculate checksums of disk images"
/instar-new-op verify "Verify disk image integrity"
```
