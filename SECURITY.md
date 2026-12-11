# Security policy

## Reporting a vulnerability

Please report security vulnerabilities privately, through GitHub's
private vulnerability reporting:

<https://github.com/shakenfist/instar/security/advisories/new>

The same form is behind the **Report a vulnerability** button on the
repository's **Security** tab. Please do not report a vulnerability in
a public issue, pull request or discussion: those are visible to
everyone the moment they are posted.

A useful report says:

* which release, version or commit you found the problem in;
* what the problem is, and what an attacker could do with it;
* how to reproduce it, as precisely as you can;
* whether anyone else knows about it, and whether you intend to
  publish it yourself; and
* how you would like to be credited, if at all.

If you are not sure whether something is a security problem, report it
privately anyway. We would much rather close a private report than
find a vulnerability described in a public issue.

This policy covers the code in this repository. It does not cover
deployments of that code run by other people: a problem specific to
one of those belongs with whoever operates it.

## What happens next

Shaken Fist is a small project maintained by volunteers, so these are
best-effort commitments rather than guarantees. They are the ones we
work to:

* We will acknowledge your report within five business days.
* Within 14 days of the report we will tell you whether we consider it
  a vulnerability, and how severe we think it is.
* We will keep you informed while we work on a fix, and may ask you to
  help confirm that it works.
* We will develop the fix in private, then publish the fix, a release
  carrying it and a GitHub security advisory together. We request a
  CVE identifier through GitHub for each advisory we publish.
* We will credit you in the advisory, unless you ask us not to.

We follow coordinated disclosure, with a default embargo of 90 days
from the report. If a fix is ready sooner we will publish sooner. If a
fix needs longer, we will tell you before the 90 days are up and agree
a new date with you. If a vulnerability is being actively exploited,
or is already public, we may publish before the embargo ends, and will
tell you first.

If you have heard nothing after five business days, please open a
public issue saying that you have sent a private report and would like
someone to look at it. Say only that a report exists, not what it is
about.

Published advisories are listed at
<https://github.com/shakenfist/instar/security/advisories>.

<!-- per-repository section: begin -->
## Supported versions

| Version | Supported |
|---------|-----------|
| The latest release series, as listed on the [releases page](https://github.com/shakenfist/instar/releases) | Yes |
| `develop` | Yes |
| Older release series | No: please upgrade |

Fixes land on `develop` first, and ship in a release of the latest
series.

## Security model

Instar's core security principle is that untrusted disk images are
not parsed by code running with host privileges. Format parsing and
data transformation happen inside a KVM-isolated guest, except for
bounded reads the host makes before the guest launches: magic
numbers, a VMDK descriptor and its extents' headers, and the header
fields the in-place operations size their work from. The host opens
the backing files, external data files and VMDK extents an image
names only once each passes the backing path allowlist.

For the security model, including every host-side read, see
[ARCHITECTURE.md](ARCHITECTURE.md#security-model). For the
image-handling CVEs that shaped it, see
[docs/security.md](docs/security.md).

For published audit results, see
[docs/security-audits.md](docs/security-audits.md).

## Scope

The following are in scope for security reports:

- Guest escape from the KVM sandbox
- Host memory disclosure via the serial protocol or virtio-block
  devices
- Denial of service via crafted images that crash the VMM
  (host-side process)
- Path traversal via backing chain discovery
- Any bypass of the backing file path allowlist

The following are **not** in scope:

- Crashes or hangs inside the KVM guest (these are contained by
  the sandbox and do not affect the host)
- Issues requiring root access to the host
- Issues in dependencies that do not affect instar's usage of them
<!-- per-repository section: end -->
