---
name: instar-debug
description: "Diagnose instar guest operation failures across build, boot, virtio, call table and panic issues. Use when an operation fails to build, hangs, triple-faults, or misbehaves inside the sandbox VM."
---

# /instar-debug - Troubleshooting Instar Operations

Diagnose and fix common issues when developing instar guest operations.

## Usage

```
/instar-debug [issue]
```

Where `[issue]` can be: `build`, `boot`, `virtio`, `calltable`, `panic`, or omit for general guidance.

## Instructions for Claude

Start by re-running the failing command with `--verbose`, then find the symptom
below. Addresses are in `src/shared/src/lib.rs` and under "Guest Memory Map" in
`docs/guest-architecture.md`: look them up rather than trusting a copy.

---

## Seeing what the guest did

```bash
src/target/release/instar --verbose info image.qcow2
```

`--verbose` raises the host's log level and turns on the guest's
`verbose_print`. `RUST_LOG` has no effect: the logger does not read it. Running
instar needs access to `/dev/kvm`.

The core prints its progress in this order, so the last line seen says how far
the guest got:

| Last line | Where it stopped |
|-----------|------------------|
| none | Before or in the core's entry point |
| `core: start`, `core: config` | Device initialisation |
| `core: call_table` | Writing the call table |
| `core: jump` | In the operation |
| `core: done` | The guest finished; look at the host side |

To add your own messages, use the `verbose-print` skill.

---

## Build issues

Build with `make instar`. It runs in a devcontainer with the pinned nightly
toolchain and the components `build-std` needs. Most toolchain errors, such as
"requires nightly", come from running `cargo` outside it.

| Error | Check |
|-------|-------|
| Undefined `memcpy` or `memset` | `build-std-features = ["compiler-builtins-mem"]` in the operation's `.cargo/config.toml` |
| `relocation truncated to fit` | `relocation-model=static` and the `linker.ld` path in the same file |
| Linker script not found | The path is `operations/<name>/linker.ld`, relative to `src/` |
| Binary too large | `make check-binary-sizes`, which counts `.bss`. A large `static` belongs in scratch memory |

Compare the files with `src/operations/copy/`, which is a working minimal
operation.

---

## Boot and startup issues

### The operation never starts

1. `_start` is `#[no_mangle] pub unsafe extern "C" fn _start() -> u64`.
2. `linker.ld` is identical to the other operations', with its base equal to
   `OPERATION_LOAD_ADDR`. A wrong base builds cleanly and fails at run time.
3. The `.bin` is in the directory the VMM loads from. `src/build.sh` has to
   build it and copy it there.

### `cpu-exception`

The guest hit a CPU exception, and the core's handler reported the vector and
the faulting RIP. Find the RIP in a disassembly of the operation's ELF, under
`src/target/x86_64-unknown-none/release/`. The ELF is linked at its load
address, so the RIP needs no adjustment.

An invalid opcode in or near `_start` may be the miscompile of issue #375. See
"Why the guest ops carry `#[inline(never)]`" in `docs/guest-architecture.md`.

### "VM shutdown (triple fault)"

An exception that the handler could not report: one before the core installed
its handlers, or one that broke the stack or the handlers themselves. Suspect
the page tables, a stack overflow or a write over the core.

### `Error(22)` from the first vCPU run

The vCPU was not given a CPUID before its special registers. The function that
calls `create_vcpu` must call `setup_cpuid` and then `set_sregs`. See "vCPU
setup and what the guest can see" in `docs/guest-architecture.md`.

---

## Virtio issues

### A device fails to initialise

`VirtioBlock::init` in `src/core/src/virtio.rs` reports the stage it failed at:

| Stage | Meaning |
|-------|---------|
| `probe` | Wrong magic: usually no device at that address |
| `version` | Not the virtio-mmio version the core expects |
| `device_id` | Not a block device |
| `features_ok` | The device refused the negotiated features |

`probe` most often means the host attached a device at a different slot from the
one the core looks in. The core always probes input device 0, so an operation
with only an output still needs a stub input.

### A sector read or write returns false

1. The sector is past the device's capacity.
2. The length is not the device's sector size, or the buffer is smaller than
   it. Sectors can be up to 64 KiB.
3. The input device index is wrong.
4. The host opened the device read-only, for a write.
5. The host's own I/O failed.

---

## Call table issues

### "bad magic" or "bad version"

`validate_call_table!` refused the table, and the operation returned 0. The
version must match exactly, so "bad version" means the core and the operation
were built from different trees. Rebuild everything with `make instar`. "bad
magic" means the page at `CALL_TABLE_ADDR` was not written or was overwritten.

### A call jumps somewhere wrong

An entry was inserted or reordered without bumping `CallTable::VERSION`.
Entries are only ever appended.

---

## Panics

An operation's panic handler sends an error naming `panic` and the operation,
with status `0xDEAD`. It carries no location, so narrow it down with
`verbose_print`. Common causes are an out-of-range slice index, a division by
zero and a failed `expect`.

Arithmetic overflow usually does not panic in a release build; it wraps. Use
checked arithmetic on any value that came from an image.

---

## Checklist

- [ ] Built with `make instar`, core and operation together
- [ ] Re-run with `--verbose`
- [ ] `validate_call_table!` runs before any other call
- [ ] Strings passed to the call table end in `\0`
- [ ] Buffers hold a full sector of the device's own size
- [ ] Every exit path sends exactly one `send_complete`
