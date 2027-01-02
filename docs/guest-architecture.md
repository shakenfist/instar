# Guest and VMM architecture

How instar actually parses a disk image: a host-side virtual machine
monitor drives a purpose-built bare-metal guest, and the parsers run
inside that guest where a malicious image cannot reach the host.

This page covers why the guest is bare metal, the guest's structure, its
call table, and its memory map. See
[Architecture](https://github.com/shakenfist/instar/blob/develop/ARCHITECTURE.md) for how it fits the rest of the tool,
and [How the design was reached](commentary/prototypes.md) for the experiments that led here.

## Why a bare-metal guest

Three designs were considered for the sandbox: a minimal Linux guest,
a unikernel, and a custom bare-metal program with no operating system.
instar uses the third. The reasoning, and why the other two were
rejected, is
[Decision 1](commentary/architectural-decisions.md#decision-1-bare-metal-guest-not-a-unikernel-or-linux-vm)
of the architectural decisions. The experiments that led to it are
summarised in [How the design was reached](commentary/prototypes.md).

## Components

Instar is built as separate binaries, which share only the layout of the
types in `src/shared/` and the serial wire types in `crates/guest-protocol`:

| Where | What it is |
|-------|------------|
| `src/vmm/` | The host-side virtual machine monitor and the command line |
| `src/core/` | The guest's runtime: boot, virtio, the call table and the exception handlers |
| `src/operations/` | One guest binary per sandboxed operation |
| `src/crates/` | Format parsers and operation planners, linked into the guest operations and, where the host needs them, the VMM |
| `crates/guest-protocol` | The typed guest-to-host messages carried over serial (the repo-root `crates/`, not `src/crates/`) |
| `src/shared/` | The ABI between host, core and operation: call table, config and result structs, memory map |
| `src/fetch/` | The separate sandboxed fetcher for remote inputs |

`dd` has no guest binary of its own: it runs `convert`'s, over a window.

The detail lives with each subject:

- To read the code, start at the [reading guide](reading-guide.md).
- What each format parser supports is in
  [format-internals.md](format-internals.md), and which operations link
  which parser is in the
  [crate table](index.md#format-parsing-crates-srccrates).
- What an operation does, and where it differs from qemu-img, is in that
  command's own page, listed in [index.md](index.md).
- In-place qcow2 writes, shared by `commit`, `rebase` and `bench -w`, are
  in [the write planner and executor](qcow2/qcow2-write-planner.md).
- The fetcher is in [crates/fetch-protocol.md](crates/fetch-protocol.md).

## The call table

`CallTable`, in `src/shared/src/lib.rs`, is a `#[repr(C)]` struct of
function pointers that the core writes at `CALL_TABLE_ADDR` before it
jumps to the operation. It is how an operation reads and writes devices,
fetches its configuration, and reports progress, errors and its result.
The doc comment on each field is the reference for that entry, and
[Decision 3](commentary/architectural-decisions.md#decision-3-function-pointers-not-shared-memory-protocol)
says why it is function pointers.

### Adding an entry

An entry is only ever added at the end, and every append bumps
`CallTable::VERSION`. No index is reordered or reused.

`validate_call_table!`, which an operation runs first, compares the
version for **exact equality** rather than against a floor. An operation
built against an older table refuses a newer core as readily as the other
way round, so a new entry is never something a stale operation can
ignore. `make instar` builds the core and every operation together, which
is what makes that cost nothing.

A `CallTable` literal must name every entry, so an append would otherwise
reach every test that builds one. Those tests take the entries they do
not drive from `shared::test_support::stub_call_table()`, behind
`shared`'s `test-support` feature. The stub refuses every read and write
and reports an empty device, so a test that forgets to wire up an entry
it depends on fails rather than reading someone else's buffer.

### Moving a byte range through whole-sector entries

The table's reads and writes are whole-sector, and almost every operation
needs a range that starts or ends inside one. `shared::sector_byte_range!`
generates that arithmetic: whole aligned sectors go straight through, and
a partial one goes through a scratch "bounce" sector, so that a write
preserves the bytes it does not cover. It has four arms, `input_read`,
`input_write`, `output_read` and `output_write`.

There are three ways to misuse it. `sector_size` must be nonzero, or it
divides by zero; the operations get that from `verify_sector_sizes`. The
bounce must be at least `sector_size` bytes, and must not overlap the
caller's buffer, or it corrupts memory.

It is a macro so that each expansion is the code the operation would have
written by hand. Nothing new crosses a crate boundary to be inlined,
which leaves the
[`#[inline(never)]` discipline](#why-the-guest-ops-carry-inlinenever-and-why-the-idt-is-not-a-replacement)
undisturbed.

## Guest CPU exceptions

The core's first boot step installs a minimal interrupt descriptor table
(`src/core/src/idt.rs`) covering the CPU exception vectors, 0 to 31. A
guest exception, such as an invalid opcode or a page fault from a stray
pointer, then reaches the host as a `cpu-exception` error naming the
vector and the faulting RIP. Without the table it would escalate to a
triple fault, which KVM reports with no detail at all.

## Giving the chain reader a new input format

A format instar can detect but not read is refused centrally, in
`discover_backing_chain`: the guest `info` op names the format, and a
name that maps to `chain::ImageFormat::Unknown` and is not `raw`,
`unknown` or `iso` is refused with a typed error naming it. Everything
that reads image content — convert, compare, dd, bench, rebase — funnels
through that one gate, which is why it catches a mid-chain backing
position as well as the top-level image. Graduating a format therefore
means removing it from that refusal, and the removal is the dangerous
half of the change: the chain reader's default arm reads an
unrecognised device as raw sectors, so a format that is named but has
no reader arm is read as its own container bytes, zero-padded to the
header-declared virtual size, with no error. That was issue #444, and
re-opening it is a two-line mistake.

Four places have to agree, and only the first is obvious:

- `chain::ImageFormat` gains the variant plus its `from_str`,
  `to_shared_format_u32` and `Display` arms (`src/vmm/src/chain.rs`).
  The `to_shared_format_u32` value must equal the format's
  `shared::ImageFormat` discriminant.
- The qcow2 crate gains an optional dependency and a `<fmt>-input`
  feature, a `ChainStates` slot, an `init_chain_states` arm and a
  `read_chain_virtual_cluster` arm.
- Every operation that links the chain reader — convert, compare,
  bench and rebase — enables that feature in its own `Cargo.toml`.
  Enabling it for convert alone leaves the other three reading the
  format as raw.
- `bench` keeps a second, independent guest-side allowlist, the
  `read_family` match in `src/operations/bench/src/main.rs`. The
  feature flag does not reach it, so bench refuses the format while
  every other consumer reads it until the arm is added there too.

Order the commits so the guest can read the format before anything
says it can: reader arm first, detection or `chain.rs` last. QCOW1 is
the worst case of getting this wrong, because its magic is
byte-identical to QCOW2's — until detection became version-aware, real
QCOW1 images were parsed as QCOW2 and `chain.rs` already mapped
`"qcow1"` past the gate with no arm behind it, so a lone detection fix
would have turned a wrong-info bug into a silent raw read.

The arms are not interchangeable, and the choice follows the format
rather than convenience: one lookup per chunk is only safe where the
format's block size is fixed and every chunk size divides it, as VDI's
1 MiB does, and a format whose cluster size the image controls has to
be walked one cluster at a time against the header-derived size.
Whether an unallocated cluster zero-fills or descends to the next
device likewise follows from whether the format can have a device
beneath it at all. Each arm in `read_chain_virtual_cluster` states
which precedent it follows and why; read the arm nearest the new
format's shape before writing another.

## Guest Memory Map

The guest runs in 32 MiB of physical memory (`GUEST_MEM_SIZE = 0x2000000`).
Constants are defined in `src/shared/src/lib.rs` with compile-time overlap
checks. The core and operation regions, and the data pages that follow
them, were lifted on 2026-07-06 (commit `3a5e1e2`) to give both budgets
headroom after `core.bin` reached 94% of its previous 72 KiB limit
following the bench ABI additions; nothing at or above the virtqueue
region (`VQ_BASE_START`) moved.

```
Address         Size    Region
──────────────  ──────  ─────────────────────────────────────────
0x0000_1000             GDT
0x0000_2000             Page tables
0x0001_0000    128 KiB  core.bin (guest entry point)
0x0003_0000    768 KiB  Operation binary (whichever op is loaded)
0x000F_0000      4 KiB  Call table
0x000F_1000      4 KiB  Operation config
0x000F_2000      4 KiB  Chain config
0x000F_3000      4 KiB  VMM params
0x000F_4000      4 KiB  Output config
0x000F_5000     44 KiB  ── guard gap ──
0x0010_0000      1 MiB  Virtqueue memory (16 devices × 64 KiB)
0x0020_0000     64 KiB  DMA pool
0x0030_0000   12.9 MiB  Scratch memory (temporary bitmaps/buffers)
0x00FF_0000     64 KiB  ── guard gap ──
0x0100_0000      4 MiB  Stack (grows down from STACK_TOP)
0x0140_0000   12.0 MiB  (unused)
0x0200_0000             End of guest memory
```

`GUEST_CODE_BASE`/core loads at `0x10000` and may extend to
`OPERATION_LOAD_ADDR` (`0x30000`, 128 KiB max); the operation binary
loads at `0x30000` and may extend to `CALL_TABLE_ADDR` (`0xF0000`,
768 KiB max). `scripts/check-binary-sizes.sh` enforces both budgets
against each binary's `.bss`-inclusive ELF memory extent, not just the
flat `.bin` file size. The five data pages (call table, operation
config, chain config, VMM params, output config) occupy
`[0xF0000, 0xF5000)`, followed by a 44 KiB guard gap up to
`VQ_BASE_START` (`0x100000`).
Virtqueue memory and everything above it (DMA pool, scratch, the
64 KiB pre-stack guard gap, and the stack) is unchanged by the lift.

The virtio devices are not in this map because they must sit outside
guest memory: KVM only traps an access that no memory slot covers. They
start at `0x1000_0000` (256 MiB), or at the first 1 GiB boundary at or above the end of
guest memory when `--max-guest-memory` asks for more than that. The VMM
leaves the address in the VMM params page, where the core reads it before
it looks for a device.

See [docs/chain-config.md](chain-config.md) for the chain config
structure layout and VMM-to-guest data flow.

## vCPU setup and what the guest can see

The guest runs in 64-bit long mode from its first instruction. The VMM
builds the GDT and page tables in guest memory, then sets `CR0.PE|PG`,
`CR3`, `CR4.PAE` and `EFER.LME|LMA` with `KVM_SET_SREGS`. KVM accepts
those control registers only if the vCPU's guest CPUID advertises long
mode, and a freshly created vCPU has an *empty* CPUID, so every vCPU is
given one with `KVM_SET_CPUID2` before anything else (`setup_cpuid` in
`src/vmm/src/main.rs`). Linux accepted a long-mode EFER without that
until 6.12.112 backported validation of EFER against the guest's
advertised capabilities; since then, omitting it fails every operation
with `Error: Error(22)` and nothing more informative.
`tools/ci/check-vcpu-cpuid.py` asserts in CI that each function which
calls `create_vcpu` itself calls `setup_cpuid` and then `set_sregs`. A
call in another function does not count. The guard reads every `.rs`
file in the VMM crate, needs no KVM and no build, and names the faulty
line.

What the vCPU is given is KVM's *supported* CPUID -- everything the host
advertises -- rather than a hand-built subset. That is a deliberate
choice about where the sandbox boundary sits, so it is worth stating
plainly: code running in the guest can read the host's CPU family, model
and stepping, its feature flags, its cache topology and its MAXPHYADDR.
No guest code in `src/` executes CPUID, so this changes no decision the
guest makes. It matters only to code already running there against
instar's intent -- which is to say, after a successful parser exploit --
where it offers a way to fingerprint the host and choose
micro-architecture-specific gadgets. Narrowing it is possible: the
identifying leaves (`0x1` EAX, and the brand string in `0x80000002` to
`0x80000004`) could be cleared while keeping `0x80000001` EDX.LM, which
is the only bit KVM needs here.

## A request the host cannot answer

The guest waits for a virtio request to complete with no deadline of
its own. That is the right wait -- a bound cannot be derived, because
the guest cannot tell a host that is slow from one that is stuck, and
a request cannot be cancelled once it is on the ring, so giving up
would leave the host writing into the fixed DMA buffers the next
request reuses. It does mean the host must answer every request,
including the ones it cannot serve, and in one case it does not.

**A request the host cannot serve is completed with an error status.**
A backing store that fails a read, a write or a flush -- `EIO`, a file
that shrank, a full filesystem -- produces a used-ring entry carrying
`VIRTIO_BLK_S_IOERR`. The guest's operation then fails and reports the
sector it was on, the host adds the errno it recorded, and the process
exits non-zero. This is the ordinary failure path and it is tested
both as a unit and end to end with an injected `EIO`.

**A request the host cannot *read* fails the run.** If the descriptor
chain is malformed, a descriptor names an address outside guest memory,
or a guest-memory access fails, the device has no status descriptor it
can trust, so there is nowhere to put a status byte and nothing reaches
the used ring. The guest's wait for that request can therefore never
end on its own, and the vCPU thread is inside `KVM_RUN` while the guest
spins on it, so neither thread can report the failure where it
happened.

The I/O thread hands it over instead. It records the failure in state
the run loop shares (`FatalIoError`) and signals the vCPU thread, whose
`KVM_RUN` returns `EINTR`; every run loop enters the guest through
`run_guest`, which renders the recorded failure rather than the
interruption that delivered it. `run_guest` checks for one on every
exit, not only an interrupted one, so a failure recorded while the vCPU
was already outside `KVM_RUN` cannot be lost to an exit the loop ends
on. The kick is repeated on each wake of the I/O loop while a failure
is recorded and the run loop has not read it, because a signal that
arrives in the moment before `KVM_RUN` is entered is simply lost; once
the run loop has read it the kick stops. The handler is installed with
`SA_RESTART`, which does not stop `KVM_RUN` returning `EINTR` but does
keep a late kick from failing an ordinary syscall the vCPU thread makes
afterwards, and a handler that cannot be installed is reported as a
warning, since without it the run would hang again. The vCPU-exit fallback
(`process_queue_for_device`) propagates the same error to the run loop,
so the two queue-service paths now agree; before, which one was active
decided whether the run hung or failed.

**An I/O thread that stops serving a queue fails the run too.** The
argument above is about one unreadable request, but the guest's wait
became unbounded in the same change, so anything that ends the polling
without ending the run is a hang rather than a bogus timeout. Four of
`io_loop`'s five exits used to print to stderr and return -- no devices
configured, `epoll` that could not be set up, an `epoll_wait` that
failed, and a device whose lock a panic had poisoned, which dropped the
request in silence. A panic inside `process_queue` was the fifth way:
the host build is not `panic=abort`, nothing calls `is_finished()`, and
the only use of the `JoinHandle` is `let _ = handle.join()`, so the
thread was simply gone. Each exit now records through `FatalIoError`,
and the thread is wrapped in a catch that records a panic, or a return
while `running` is still set, for any exit that does not record its own
(issue #1163).

An exit from outside the loop has no `epoll_wait` timeout left to hang
the repeat kick on, so it keeps kicking itself until the run loop reads
the failure or `stop` clears `running` -- one kick would be all such a
failure ever got, and a guest already waiting on a request would wait
for ever.

`tools/ci/check-run-guest.py` asserts in CI that every vCPU is entered
through `run_guest`, and that each function which calls `create_vcpu`
calls `run_guest` itself. It reads the whole VMM crate, as the CPUID
guard above does. Guest tests are not enough here: a loop that went back
to `vcpu.run()` works until a virtqueue cannot be read, so they can pass
over it. The guard also asserts that `run_guest` still consults the
recorded failure, since a passthrough of the same name satisfies every
call site while reporting nothing. `tools/ci/test_check_run_guest.py`
breaks each property in turn on a copy of the source and requires the
guard to notice.

Every way to reach this is an instar bug rather than anything a hostile
image can ask for: the guest builds its own descriptor chains, and the
addresses in them come from the guest's own fixed DMA pool. Image data
cannot steer it. So no fixture reaches it, and what is tested is the
mechanism rather than a trigger: that the first failure is the one
kept, and that recording one really does interrupt a thread blocked in
a syscall.

## Why the guest ops carry `#[inline(never)]`, and why the IDT is not a replacement

Several guest operation runners are marked `#[inline(never)]`; the
comments above the runners in, among others, `src/operations/amend`,
`bitmap`, `commit`, `rebase` and `bench` say why the attribute is
load-bearing. The history is issue
[#375](https://github.com/shakenfist/instar/issues/375): built for
`x86_64-unknown-none` with cargo's default release profile, inlining
a large runner into the `extern "C"` `_start` produced a miscompiled
`_start`, and the guest jumped into the middle of an instruction, hit an
invalid opcode and -- with no IDT -- triple-faulted before doing any
work. The IDT described above is the safety net that makes a recurrence
legible; the attributes remain the primary defence. Both exist because
either alone is insufficient: the attributes stop the miscompile, and
the IDT stops a future recurrence from being silent.

The issue describes the build as `opt-level = "z"` with `lto = true`.
Each guest manifest asked for that, but cargo ignores a `[profile]` in a
workspace member, so the current guests are built with the default
profile. Look for a reproducer there, and under the settings the issue
names.

Two explanations were tested and discarded before the IDT was written,
and neither is worth testing again:

- **It is not SSE without `CR4.OSFXSR`.** The guest boots with only
  `CR4.PAE` set, so an SSE instruction would `#UD`, which fits the
  symptom. But `x86_64-unknown-none` builds with `+soft-float`, and
  every guest op binary disassembles to zero `xmm` instructions.
  `CR4.OSFXSR` is irrelevant here.
- **The miscompile is intermittent, so its absence proves nothing.**
  On nightly `1.99.0` (2026-07-23) it did not reproduce even when
  forced: `#[inline(always)]` on `amend`'s `run_qcow2` genuinely
  inlines it -- the symbol disappears and `_start` grows to about
  1.7 KB -- and the op still ran correctly. The attributes were
  therefore non-load-bearing on that toolchain. That is an argument
  for keeping them, not for removing them: a bug that does not
  reproduce cannot be shown to be gone, so "remove the workaround and
  see" is not a test that can pass. The attributes come out when the
  miscompile has been reproduced and root-caused upstream, which is
  what #375 stays open for.

A standing fault-injection integration test was considered as an
end-to-end guard that the exception path still reports rather than
triple-faults, and deliberately not built: the VMM's guest setup is
duplicated per operation with no shared injection point, so the
plumbing would have cost more than the guard was worth against a
`ud2` injected by hand. The exception path is instead covered by the
host-side unit tests over `exception_name()` and the serial decoder,
and the IDT install itself runs on every guest boot, so a broken
install fails the whole integration suite rather than one test.
