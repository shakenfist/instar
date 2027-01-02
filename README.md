# Instar

A safe, sandboxed disk image format converter.

Instar is a replacement for `qemu-img` that moves image parsing into a
sandbox. A minimal KVM guest parses and converts untrusted disk images.
The host reads only what it needs before launching the guest: magic
numbers, a VMDK descriptor and its extents' headers to find the extent
files, refuse one shorter than the metadata it declares and read its
declared capacity, and the header fields the in-place operations
(`resize`, `rebase`, `amend` and `bitmap`) size their work from.
[ARCHITECTURE.md](https://github.com/shakenfist/instar/blob/develop/ARCHITECTURE.md#instars-approach)
lists each one.
Any vulnerability in the guest's format parsing is contained within the
sandbox. It will mostly be of interest to cloud and virtualization
platforms (OpenStack, oVirt, Proxmox and similar) that process disk
images uploaded by users.

Instar is a drop-in replacement for qemu-img: by default its output
matches qemu-img's byte for byte, apart from deliberate differences that
[docs/quirks.md](https://github.com/shakenfist/instar/blob/develop/docs/quirks.md)
documents, such as not reporting an arbitrary file as a raw image;
`--ignore-quirks` also drops qemu-img's size rounding. Operations
include `info`, `check`, `compare`, `convert`, `dd`, `measure`,
`create`, `resize`, `rebase`, `commit`, `map`, `snapshot`, `amend`,
`bitmap`, and `bench`, plus instar's own `copy` and `config`. Supported
formats include qcow2, raw, vmdk, vpc (VHD), vhdx, and LUKS containers,
with read-only input support for vdi, parallels, qcow (v1), and dmg — see
[docs/format-coverage.md](https://github.com/shakenfist/instar/blob/develop/docs/format-coverage.md)
for the full op × format matrix.

Confused about how instar does these things? Perhaps read the
[technology primer](https://github.com/shakenfist/instar/blob/develop/docs/technology-primer.md).
If you want a guided tour of the source code, the
[Lions-style commentary](https://github.com/shakenfist/instar/blob/develop/docs/commentary/index.md)
provides a reading order and annotated walkthrough of the codebase.

## Installation

```bash
VERSION=0.3.0
curl -sLO "https://github.com/shakenfist/instar/releases/download/v${VERSION}/instar_${VERSION}-1_amd64.deb"
sudo apt install "./instar_${VERSION}-1_amd64.deb"
```

Or, from PyPI, where the wheel carries the same compiled binaries:

```bash
pipx install instar
```

RPM and tarball artifacts are also published; you need Linux 5.6 or newer with KVM
access (`/dev/kvm`) and glibc 2.31 or newer. The kernel is the binding one of the
two, so Ubuntu 20.04 LTS, whose glibc is 2.31 but whose stock kernel is 5.4, is
not supported. See
[docs/installation.md](https://github.com/shakenfist/instar/blob/develop/docs/installation.md)
for all package formats, system requirements, and building from source.

## Usage

```bash
instar info image.qcow2                    # format information
instar check --repair image.qcow2          # validate and repair
instar compare image1.raw image2.raw       # content comparison
instar convert -O qcow2 in.raw out.qcow2   # format conversion
instar snapshot -l disk.qcow2              # internal snapshots
```

Each qemu-img-compatible subcommand has a full reference under docs/:
[info](https://github.com/shakenfist/instar/blob/develop/docs/info.md),
[check](https://github.com/shakenfist/instar/blob/develop/docs/check.md),
[compare](https://github.com/shakenfist/instar/blob/develop/docs/compare.md),
[convert](https://github.com/shakenfist/instar/blob/develop/docs/convert.md),
[dd](https://github.com/shakenfist/instar/blob/develop/docs/dd.md),
[measure](https://github.com/shakenfist/instar/blob/develop/docs/measure.md),
[create](https://github.com/shakenfist/instar/blob/develop/docs/create.md),
[resize](https://github.com/shakenfist/instar/blob/develop/docs/resize.md),
[rebase](https://github.com/shakenfist/instar/blob/develop/docs/rebase.md),
[commit](https://github.com/shakenfist/instar/blob/develop/docs/commit.md),
[map](https://github.com/shakenfist/instar/blob/develop/docs/map.md),
[snapshot](https://github.com/shakenfist/instar/blob/develop/docs/snapshot.md),
[amend](https://github.com/shakenfist/instar/blob/develop/docs/amend.md),
[bitmap](https://github.com/shakenfist/instar/blob/develop/docs/bitmap.md), and
[bench](https://github.com/shakenfist/instar/blob/develop/docs/bench.md).
`instar config` is covered by
[docs/configuration.md](https://github.com/shakenfist/instar/blob/develop/docs/configuration.md),
and `instar copy --help` is the reference for `copy`.

## Security

Security is the point of this project. Beyond the KVM sandbox, and the
[confined fetcher process](https://github.com/shakenfist/instar/blob/develop/docs/security.md#the-hostfetcher-partition)
that keeps network and TLS code out of the process holding `/dev/kvm`
when the input is a URL, instar tightens qemu-img's riskiest behaviours
(for example, a backing-file
reference must resolve inside an allowlist of directories before
anything is opened — the defence against several backing-file disclosure
CVEs), and the codebase undergoes
periodic security audits covering unsafe code review, adversarial
images, CVE reproduction, and the VMM boundary. See
[docs/security.md](https://github.com/shakenfist/instar/blob/develop/docs/security.md),
[docs/quirks.md](https://github.com/shakenfist/instar/blob/develop/docs/quirks.md),
[docs/security-audits.md](https://github.com/shakenfist/instar/blob/develop/docs/security-audits.md), and
[SECURITY.md](https://github.com/shakenfist/instar/blob/develop/SECURITY.md)
for vulnerability reporting.

## Documentation

In the [docs/](https://github.com/shakenfist/instar/blob/develop/docs/index.md)
directory:

- [Documentation Index](https://github.com/shakenfist/instar/blob/develop/docs/index.md) -
  The full index, arranged for users, operators and developers
- [Installation](https://github.com/shakenfist/instar/blob/develop/docs/installation.md) -
  Packages, system requirements, and building from source
- [Technology Primer](https://github.com/shakenfist/instar/blob/develop/docs/technology-primer.md) -
  How the KVM sandbox works
- [Configuration Guide](https://github.com/shakenfist/instar/blob/develop/docs/configuration.md) -
  Command-line flags, config files, quirk control
- [Format Coverage](https://github.com/shakenfist/instar/blob/develop/docs/format-coverage.md) -
  The op × format parity matrix against qemu-img
- [Reading Guide](https://github.com/shakenfist/instar/blob/develop/docs/reading-guide.md) -
  Where to start reading the source, and what holds everywhere
- [Development](https://github.com/shakenfist/instar/blob/develop/docs/development.md) -
  Building, Makefile targets, tests, fuzzing, releases, and GitHub
  automation
- [Integration Testing](https://github.com/shakenfist/instar/blob/develop/docs/testing.md) -
  The differential test suite against qemu-img

Project reference files:

- [ARCHITECTURE.md](https://github.com/shakenfist/instar/blob/develop/ARCHITECTURE.md) -
  Design goals, the security model, and format support internals
- [AGENTS.md](https://github.com/shakenfist/instar/blob/develop/AGENTS.md) -
  Guide for AI coding assistants, including the project's Claude Code
  skills

This project includes twelve Claude Code skills in
[.claude/skills/](https://github.com/shakenfist/instar/tree/develop/.claude/skills)
for common development tasks — scaffolding operations, format
references, debugging, test images, and the project's own conventions
for error handling, testing and documentation.

## Commercial support and sponsorship

Paid support for Instar, commercial development and sponsorship are
arranged with its maintainer, Michael Still: see
[Work with us](https://mach33labs.com/work-with-us/). Bug reports and
questions are welcome in the issue tracker either way.

## License

Licensed under the Apache License, Version 2.0. See LICENSE file for details.
