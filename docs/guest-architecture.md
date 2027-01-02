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

## How the pieces fit

instar is split into a host-side monitor, a guest that runs under it, and
the shared crates both link. Nothing here parses an image; the parsing
lives in the format crates, which run inside the guest.

- **`src/vmm/`** — the host-side virtual machine monitor. It opens the
  image as virtio-block devices, loads the core and one operation binary
  into guest memory, runs the vCPU, and renders the result. It never
  parses image content; the host-side reads it *does* perform are the
  narrow set ARCHITECTURE.md enumerates (magic checks, the VMDK
  descriptor, the header fields an in-place op probes before launch).
- **`src/core/`** — guest initialisation: device setup and the call
  table. Its first boot step installs a minimal IDT
  (`core/src/idt.rs`) over the CPU exception vectors (0..=31) so a guest
  fault is reported to the host as a clean `cpu-exception` error naming
  the vector and faulting RIP, rather than escalating to a silent triple
  fault.
- **`crates/<format>/`** — one `no_std` crate per disk format (qcow2,
  raw, vmdk, vhd, vhdx, vdi, parallels, qcow1, dmg, luks), plus the
  size-estimator (`measure`) and the qcow2 write planner/executor pair
  (`qcow2-write`, `qcow2-write-exec`). What each parses, which are
  read-only, and which feed which operation is
  [docs/format-internals.md](format-internals.md); the qemu-img parity
  axis is [docs/format-coverage.md](format-coverage.md).
- **`src/operations/<op>/`** — one `no_std` `x86_64-unknown-none` binary
  per operation (info, check, compare, convert, measure, create, resize,
  map, snapshot, amend, bitmap, bench; copy is trivial; `dd` has no
  binary and reuses `convert`'s). Each reads its config from a data page,
  drives the format crates, and streams results back through the call
  table. The per-operation reference is each command's own page, indexed
  in [docs/index.md](index.md).
- **`src/shared/`** — code both sides link: the call table and its
  configs, format detection, the memory-layout constants, byte-order
  helpers, and `sector_byte_range!` (below).

The rest of this page is the mechanism that binds host and guest: the
call table, the byte-range helper, the rule for adding a format to the
chain reader, the memory map, vCPU setup, what happens when a request
cannot be answered, and why the operation runners resist inlining.

## The call table and its versioning discipline

Host and guest exchange everything through a call table of function
pointers the core places at `CALL_TABLE_ADDR`: read and write primitives
per device, progress and result callbacks, and a write barrier
(`fsync_input`). The guest-protocol crate's wire records are
[docs/crates/guest-protocol.md](crates/guest-protocol.md); the call
table's own API, entry by entry, is the `instar-calltable` skill.

The table is **append-at-end and versioned**. Every new entry goes on
the end of the struct and bumps `CallTable::VERSION`; an index is never
reordered or reused. `validate_call_table!` compares the version for
**exact equality**, not against a floor, so an append is a bump both
sides must agree on: an operation built against version N refuses a core
offering N+1 as readily as the reverse. That exactness is why the
discipline is append-at-end — a new entry is never a widening a stale
operation can silently ignore.

An append also has to reach every test that builds a `CallTable`, since
the literal must name all of its entries. Those tests spread the entries
they do not drive from one inert base,
`shared::test_support::stub_call_table()` (behind `shared`'s
`test-support` feature), so an append needs no edit in any of them. The
base refuses every read and write and reports an empty device, so a test
that forgets to wire the entry it depends on fails rather than reading
someone else's buffer.

## Moving a byte range through sector-granular entries

The call table's reads and writes are whole-sector, yet almost every
operation needs a byte range that starts or ends inside a sector. That
arithmetic — walk the range a sector at a time, pass an aligned whole
sector straight through, and bounce a partial one through a scratch
sector so a write preserves the bytes it does not cover — is generated
by `shared::sector_byte_range!`, with four arms (`input_read`,
`input_write`, `output_read`, `output_write`), each taking the scratch
address to bounce through.

It is a macro rather than a generic function so each expansion is the
code the operation would have written by hand: nothing new crosses a
crate boundary to be inlined, and the `#[inline(never)]` discipline the
guest needs (below) is undisturbed. The three ways to misuse it: the
bounce must be at least `sector_size` bytes, it must not overlap the
buffer being read into or written from, and `sector_size` must be
nonzero (operations get it from `verify_sector_sizes`) — a zero divides
by zero, the other two corrupt.

## Giving the chain reader a new input format

An operation that reads image content — convert, compare, dd, bench,
rebase — resolves a backing chain through one gate,
`discover_backing_chain`. A format instar can detect but not read is
refused there: the guest `info` op names the format, and a name that
maps to `chain::ImageFormat::Unknown` and is not `raw`, `unknown` or
`iso` is refused with a typed error. Because every content reader funnels
through that gate, it also catches a format sitting mid-chain as a
backing file, not just the top-level image.

Graduating a format means removing it from that refusal, and the removal
is the dangerous half: the chain reader's default arm reads an
unrecognised device as raw sectors, so a format that is *named* but has
no reader arm is read as its own container bytes, zero-padded to the
header-declared virtual size, with no error (issue #444). So the reader
arm lands first and detection goes last. QCOW1 is the worst case,
because its magic is byte-identical to QCOW2's: until detection became
version-aware, a lone detection fix would have turned a wrong-info bug
into a silent raw read.

Four places have to agree, and only the first is obvious:

- `chain::ImageFormat` gains the variant plus its `from_str`,
  `to_shared_format_u32` and `Display` arms
  (`src/vmm/src/chain.rs`); the `to_shared_format_u32` value must equal
  the format's `shared::ImageFormat` discriminant.
- The qcow2 crate gains an optional dependency and a `<fmt>-input`
  feature, a `ChainStates` slot, an `init_chain_states` arm and a
  `read_chain_virtual_cluster` arm.
- Every operation that links the chain reader — convert, compare, bench,
  rebase — enables that feature in its own `Cargo.toml`. Enabling it for
  convert alone leaves the other three reading the format as raw.
- `bench` keeps a second, independent guest-side allowlist, the
  `read_family` match in `src/operations/bench/src/main.rs`, which the
  feature flag does not reach.

The reader arms are not interchangeable. One lookup per chunk is safe
only where the format's block size is fixed and every chunk size divides
it (as VDI's 1 MiB does); a format whose cluster size the image controls
must be walked one cluster at a time against the header-derived size.
Whether an unallocated cluster zero-fills or descends to the next device
likewise follows from whether the format can have a device beneath it at
all. Each arm in `read_chain_virtual_cluster` states which precedent it
follows; read the arm nearest the new format's shape before writing
another.

**The chain read primitives are byte-accurate, not sector-aligned.**
`read_raw_sectors` and `read_cluster_sectors` return the exact bytes of
a sub-sector range, because a `dd` window may start and end anywhere.
Every reader in the guest depends on this, so a change that reintroduces
alignment rounding in them breaks `dd` silently rather than loudly.

The `check` operation's `--chain` mode reuses this same host-side
discovery, then sets each backing image up as a separate virtio-block
device and validates each for format consistency, non-zero virtual size
and QCOW2 header integrity, with chain errors reported separately from
primary-image errors.

The VMM links these rust-vmm crates for the mechanism above:
`kvm-ioctls` and `kvm-bindings` (KVM API), `vm-memory` (guest memory),
and `virtio-queue` / `virtio-bindings` (virtqueues and the virtio
protocol).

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
`x86_64-unknown-none` with `opt-level = "z"` and `lto = true`, inlining
a large runner into the `extern "C"` `_start` produced a miscompiled
`_start`, and the guest jumped into the middle of an instruction, hit an
invalid opcode and -- with no IDT -- triple-faulted before doing any
work. The IDT described above is the safety net that makes a recurrence
legible; the attributes remain the primary defence. Both exist because
either alone is insufficient: the attributes stop the miscompile, and
the IDT stops a future recurrence from being silent.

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
