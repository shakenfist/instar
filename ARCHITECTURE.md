# Instar Architecture

## Design Goals

1. **Security first** - Untrusted image data never touches host-privileged code
2. **Format fidelity** - Accurate conversion between qcow2, raw, and vmdk
3. **Performance** - Minimize overhead from sandboxing
4. **Simplicity** - Clean API that's easy to integrate

## Security Model

### The Problem with qemu-img

`qemu-img` is a powerful tool but runs with full host privileges. When
processing untrusted disk images, any vulnerability in format parsing code
could lead to host compromise. Historical CVEs in qemu-img include buffer
overflows, integer overflows, and other memory safety issues.

### Instar's Approach

```mermaid
flowchart LR
    subgraph host["Host system"]
        client["Instar client<br/>(handles I/O only)"]
        subgraph sandbox["KVM sandbox"]
            engine["Conversion engine<br/>(parses formats,<br/>performs conversion)"]
        end
    end
    client -- "raw bytes in" --> engine
    engine -- "raw bytes out" --> client
```

The host-side client:
- Opens source and destination files
- Streams raw bytes to/from the sandbox
- Never interprets image format structures

The sandboxed conversion engine:
- Runs inside a minimal KVM guest
- Parses source format, writes destination format
- Any exploit is contained within the sandbox

### Reading an input over the network

An `http://` or `https://` input adds a second confined process, `instar-fetch`,
because reading one means speaking a protocol to a server somebody else
controls. The privileged process keeps the two capabilities that make SSRF
possible and the fetcher gets neither: it resolves the host name, screens
*every* address the name resolves to against a deny list, pins one, connects,
and passes the already-connected socket to the fetcher over `SCM_RIGHTS`. The
fetcher's seccomp policy contains no `socket`, `connect` or `openat`, and its
Landlock ruleset denies it every path, so DNS rebinding and
redirect-to-a-private-address are not checks that could be bypassed but
capabilities the fetcher does not hold. The same partition is why a TLS trust
anchor arrives as bytes over the control socket rather than as a path.

A `file://` input uses the same fetcher process and the same protocol, with a
descriptor the privileged side opened; the network case is the one that moves
the boundary, because it is the one where the bytes come from somewhere else.
The protocol is [docs/crates/fetch-protocol.md](docs/crates/fetch-protocol.md),
which operations accept a URL, and the environment variables, are in
[docs/remote-input.md](docs/remote-input.md); the address policy and what each
failure says are in [docs/info.md](docs/info.md#an-http-or-https-input).

### Auditing the unsafe code

All `unsafe` code in the codebase has been audited and classified. The
VMM (host-side) code has undergone a full boundary audit covering
virtio-block device emulation, serial protocol handling, MMIO dispatch,
and KVM exit handling. Guest-side format parsing uses unsafe for pointer
arithmetic on binary data, with comprehensive bounds checking on all
image-derived offsets, and integer arithmetic on untrusted input uses
Rust's checked arithmetic (`checked_mul`, `checked_add`). Full results
are in [docs/security-audits.md](docs/security-audits.md); the threat
model is [docs/security.md](docs/security.md).


### RAW Format Validation

A key security enhancement over qemu-img is partition table validation for RAW
format detection. qemu-img treats any unrecognized file as a valid RAW disk
image, which is the root cause of backing file disclosure attacks (CVE-2015-5163,
CVE-2024-32498).

**Instar's default behavior (secure):** Files without recognized format headers
must have a valid partition table (MBR or GPT) to be *named* `raw`. A file
without one is named `unknown` instead, and what each operation does with that
name is the operation's own decision rather than a project-wide refusal:
`instar bench` declines such a file when it is the image named on the command
line, while the chain reader reads a backing member of that shape as raw --
which is what `qemu-img` does for the whole class, so a chain instar reads is a
chain qemu-img reads. The defence that stops a backing reference reaching
`/etc/shadow` is the backing-path allowlist, not this gate; see
[docs/chain-discovery.md](docs/chain-discovery.md) for the allowlist and
[docs/security.md](docs/security.md) for the attack class.

**With `--unsafe-quirks`:** Matches qemu-img behavior for compatibility testing.
This flag should never be used in production.

Detection logic:
- MBR: Valid 0x55AA signature at offset 510, plus valid boot indicators (0x00/0x80)
- GPT: Protective MBR with partition type 0xEE

See [quirks.md](docs/quirks.md) for details on safe vs unsafe quirks classification.
## Multi-Device Operations

Some operations (rebase, commit) mutate one image while reading from
others. The VMM exposes up to 16 virtio-block devices to the guest,
each with its own MMIO base, sector size, and capacity. A `ChainConfig`
structure at a fixed guest-physical address tells the guest which
device index holds what — the overlay being modified, the old backing
chain, the new backing chain, and so on. See
[docs/chain-config.md](docs/chain-config.md) for the binary layout and
[docs/chain-discovery.md](docs/chain-discovery.md) for how the VMM
discovers backing chains in the first place.

Writing an output as a set of extent files concatenated behind a
single device, mirroring the read side, is work in progress. The ABI
is defined — an `OutputConfig` structure at `OUTPUT_CONFIG_ADDR` that
states each extent's reserved run of the device — and the host now
lays out those runs, writes the page, and routes a write to the one
extent whose run contains it, refusing rather than dividing one that
would span two. The guest can resolve a position in that table and
gate it before use (`OutputConfig::locate_virtual` and
`verify_output_config` in `src/shared`). What is still missing is a
caller: no operation asks for a multi-extent output, so every output
today is a single file. How a span of the
virtual disk differs from the run reserved for it is set out in
[docs/vmdk/vmdk-format.md](docs/vmdk/vmdk-format.md). What such an
output's failure leaves behind is decided by ordering rather than by a
cleanup policy: the descriptor is written last, and is not written at
all if an extent write or the per-extent finalise failed. So each
operation keeps the cleanup it already had — `create` removes the files
it made, `convert` keeps a partial output for parity with qemu-img — and
neither can leave a descriptor pointing at a half-written set. See
[docs/plans/PLAN-multi-extent-vmdk.md](docs/plans/PLAN-multi-extent-vmdk.md)
for the plan and
[docs/vmdk/vmdk-extents.md](docs/vmdk/vmdk-extents.md) for the read
side, which does work.

Commit is the only v1 operation that opens an **input** device RW: the
overlay attaches at input slot 0 RW so the guest's overlay-clear pass
can write through the call-table primitive `write_input_sector(0, ...)`.
Every other operation opens input devices read-only, with the
output-device pointer attached separately. The host's
`open_chain_devices_rw(rw_slots: &[usize], ...)` helper takes an
explicit list of slots to open RW; rebase passes the empty list,
commit passes `&[0]`.

## Communication protocol

Host and guest exchange typed messages over a shared-memory call table
rather than an ad-hoc serial protocol. The wire types live in the
`guest-protocol` crate — see
[docs/crates/guest-protocol.md](docs/crates/guest-protocol.md) — and the
call table, its versioning discipline and the guest memory map are
documented in
[docs/guest-architecture.md](docs/guest-architecture.md).

## Where the detail lives

| Topic | Document |
|-------|----------|
| VMM and guest internals, call table, memory map, prototype approaches | [docs/guest-architecture.md](docs/guest-architecture.md) |
| What each format parser supports | [docs/format-internals.md](docs/format-internals.md) |
| qemu-img parity and coverage matrix | [docs/format-coverage.md](docs/format-coverage.md) |
| Threat model | [docs/security.md](docs/security.md) |
| Unsafe-code audit results | [docs/security-audits.md](docs/security-audits.md) |
| Safe versus unsafe quirks | [docs/quirks.md](docs/quirks.md) |
| Building, dev containers, toolchain pinning, CI | [docs/development.md](docs/development.md) |
| Tests, test images, fuzzing | [docs/testing.md](docs/testing.md) |
| Backing chain discovery and config | [docs/chain-discovery.md](docs/chain-discovery.md), [docs/chain-config.md](docs/chain-config.md) |
| Why Rust | [docs/rust-rationale.md](docs/rust-rationale.md) |

[docs/index.md](docs/index.md) is the full index.

## Format support

Measurable target formats are raw, qcow2, vmdk and vpc (VHD), plus vhdx
where qemu-img has no `measure` implementation at all. Creatable target
formats are raw, qcow2, vmdk (monolithicSparse and streamOptimized in
the guest, monolithicFlat and twoGbMaxExtentFlat written on the
host), vpc (dynamic and fixed) and vhdx (dynamic and fixed).
Backing-file references are supported on qcow2, vmdk, vpc and vhdx.
Of those four, qemu-img
permits backing references only on qcow2 and vmdk -- it refuses `-b`
for vpc and vhdx -- so those two are an instar-only capability.
A differencing VHD (`disk_type=4`) or VHDX (`HasParent` set) child
is not the same thing as a backing-file reference: instar emits one from
`create -b`, and on read `convert`, `dd`, `compare`, `bench` and
`rebase` compose it against its parent at sector granularity, while
`check`, `map` and `measure` refuse a differencing source by name and
`info` reports the parent without composing it.
[docs/chain-discovery.md](docs/chain-discovery.md) describes the
capability.

Per-format feature detail is in
[docs/format-internals.md](docs/format-internals.md); the parity matrix
against qemu-img and the per-operation matrix are both in
[docs/format-coverage.md](docs/format-coverage.md); documented writer
divergences are in [docs/quirks.md](docs/quirks.md).

## Verification strategy

Three independent oracles check the parsers, all documented in
[docs/testing.md](docs/testing.md):

- **Cross-version qemu-img baselines** — expected output is captured per
  qemu-img version so a distro upgrade cannot silently change what
  "correct" means.
- **oslo.utils cross-validation** — `tests/test_oslo_crossval.py` runs
  both instar and oslo.utils `format_inspector` against every test
  image, comparing format detection, safety verdicts and virtual size.
  CI runs it against the PyPI release, and separately against
  oslo.utils git master to catch upstream drift early.
- **Differential and coverage-guided fuzzing** —
  `scripts/differential-fuzz.py` compares instar against qemu-img over
  random operation chains on random images, and `src/fuzz/` drives the
  `no_std` parser crates directly under `cargo-fuzz` with a mock call
  table.

## Open Questions

1. How to handle backing files in qcow2? Flatten on conversion?
2. Should we support in-place format conversion or always copy?
3. What's the minimum viable protocol for host-guest communication?
4. How to handle progress reporting and cancellation?
5. Memory limits for the sandbox?
