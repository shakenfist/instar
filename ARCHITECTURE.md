# Instar Architecture

## Design Goals

1. **Security first** - Untrusted image data is parsed in the sandbox, not
   by host-privileged code, apart from the bounded reads listed under
   [Instar's Approach](#instars-approach)
2. **Format fidelity** - Accurate conversion between raw, qcow2, vmdk, vpc
   (VHD) and vhdx, with LUKS, vdi, parallels, qcow and dmg readable as inputs
3. **Performance** - Minimize overhead from sandboxing
4. **Simplicity** - Clean API that's easy to integrate

## Security Model

### The Problem with qemu-img

`qemu-img` parses image formats in a host process, with the privileges of
whoever runs it. When processing untrusted disk images, a vulnerability in
format parsing code runs with those privileges. Past examples in QEMU's block
drivers include
[CVE-2014-0144](https://nvd.nist.gov/vuln/detail/CVE-2014-0144) (QEMU before
2.0.0: "memory corruptions, integer/buffer overflows or crash caused by
missing input validations" in the CLOOP, QCOW2 version 2 and other drivers),
and [CVE-2014-0222](https://nvd.nist.gov/vuln/detail/CVE-2014-0222) and
[CVE-2014-0223](https://nvd.nist.gov/vuln/detail/CVE-2014-0223) (QEMU before
1.7.2: integer overflows in `qcow_open`, the QCOW version 1 driver).

### Instar's Approach

```mermaid
flowchart LR
    subgraph host["Host system"]
        client["Instar client<br/>(handles I/O)"]
        subgraph sandbox["KVM sandbox"]
            engine["Conversion engine<br/>(parses formats,<br/>performs conversion)"]
        end
    end
    client -- "raw bytes in" --> engine
    engine -- "raw bytes out" --> client
```

The host-side client:
- Opens source and destination files and, for the operations that read
  through a chain, the backing files, external data files and VMDK extents
  an image names, once each passes the backing path allowlist
  ([docs/chain-discovery.md](docs/chain-discovery.md))
- Streams raw bytes to/from the sandbox
- Leaves format parsing to the guest, with these exceptions, each a read of
  a bounded region of the file before the guest launches:
  - magic checks at fixed offsets, to pick a format
    (`shared::format_detection`)
  - for a VMDK descriptor, the descriptor's text and each sparse extent's
    header, to find the extent files and their grain size, and to read
    the declared metadata length (`overheadSectors`), which is compared
    with the file's length to refuse a truncated extent, and its
    `capacity`, which is what `info` reports as the extent's virtual
    size and what the chain config declares
    (`resolve_vmdk_flat_descriptor` and `read_sparse_extent_header` in
    `src/vmm/src/chain.rs`)
  - for the in-place operations, the header fields they size their work
    from, parsed with the same format crates the guest links, all in
    `src/vmm/src/main.rs`: `rebase` reads a qcow2 or VMDK4 header
    (`probe_rebase_target`); `resize` a qcow2 or VMDK4 header, a VHD
    footer, or a VHDX's headers, region table and metadata region
    (`probe_resize_target`, `probe_vhdx_virtual_size`); `amend` a qcow2
    header (`probe_amend_target`); and `bitmap` a qcow2 header and its
    header extensions (`probe_bitmap_target`)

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

Under `--spool` the fetcher is also handed one descriptor to a
file the privileged side created and bounds with `RLIMIT_FSIZE`, and a range-less
source is read whole into it.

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
are in [docs/security-audits.md](docs/security-audits.md); the image-handling
CVEs the design answers are catalogued in [docs/security.md](docs/security.md).


### RAW Format Validation

instar adds partition table validation to RAW format detection. qemu-img
treats any file with no recognised header as a RAW disk image. In backing file
disclosure attacks such as CVE-2015-5163 and CVE-2024-32498, that is what lets
a host file a crafted header names be read as image data.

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
single device, mirroring the read side, is how the split VMDK
subformats are written. The ABI
is defined — an `OutputConfig` structure at `OUTPUT_CONFIG_ADDR` that
states each extent's reserved run of the device — the host
lays out those runs, writes the page, and routes a write to the one
extent whose run contains it, refusing rather than dividing one that
would span two, and the guest resolves a position in that table and
gates it before use (`OutputConfig::locate_virtual` and
`verify_output_config` in `src/shared`). `create -f vmdk -o
subformat=twoGbMaxExtentSparse` and `convert -O vmdk --subformat
twoGbMaxExtentSparse` are its callers: the host cuts the disk into
extents and writes the descriptor last, the guest writes each extent's
header and both of its grain directories (and, for convert, its grain
tables), and the image is several files. Every other output is still a single file, or — for
`create`'s flat VMDK subformats — several files the host writes with no
guest and no extent table. `convert`'s flat path runs the guest against a
Raw target over the concatenated store, with the table published. How a span of the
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
side.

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
| VMM and guest internals, call table, memory map | [docs/guest-architecture.md](docs/guest-architecture.md) |
| What each format parser supports | [docs/format-internals.md](docs/format-internals.md) |
| qemu-img parity and coverage matrix | [docs/format-coverage.md](docs/format-coverage.md) |
| Security model, format auto-detection, image-handling CVE catalogue | [docs/security.md](docs/security.md) |
| Reading an input over the network: operations, arguments, wire protocol | [docs/remote-input.md](docs/remote-input.md), [docs/crates/fetch-protocol.md](docs/crates/fetch-protocol.md) |
| Unsafe-code audit results | [docs/security-audits.md](docs/security-audits.md) |
| Safe versus unsafe quirks | [docs/quirks.md](docs/quirks.md) |
| Building, dev containers, toolchain pinning, conventions, CI, releases | [docs/development.md](docs/development.md) and its parts |
| Tests, test images, fuzzing | [docs/testing.md](docs/testing.md) and its parts |
| Backing chain discovery and config | [docs/chain-discovery.md](docs/chain-discovery.md), [docs/chain-config.md](docs/chain-config.md) |
| Why Rust | [Decision 13](docs/commentary/architectural-decisions.md#decision-13-rust-for-the-vmm-and-the-guest) of the architectural decisions |

[docs/index.md](docs/index.md) is the full index.

## Format support

Measurable target formats are raw, qcow2, vmdk and vpc (VHD), plus vhdx
where qemu-img has no `measure` implementation at all. Creatable target
formats are raw, qcow2, vmdk (monolithicSparse and streamOptimized in
the guest, monolithicFlat and twoGbMaxExtentFlat written on the
host, twoGbMaxExtentSparse between the two; `convert` writes all five
as well), vpc (dynamic and fixed)
and vhdx (dynamic and fixed).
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
divergences are indexed from [docs/quirks.md](docs/quirks.md).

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

1. Should we support in-place format conversion or always copy?
2. How to handle progress reporting and cancellation?
3. Memory limits for the sandbox?

`convert` flattens a backing chain into a standalone output, and the
host-guest protocol is the call table described under
[Communication protocol](#communication-protocol).
