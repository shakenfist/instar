# Development: releases

How a release is proposed, tagged, built and published. Part of
[development](../development.md).

## Releases

### What the version number promises

instar is on `0.x.y`, and the leading zero is the promise: the CLI
surface and the format handling may still change between minor
versions. A minor bump carries new features or subcommands, a patch
bump carries fixes. `1.0.0` is for when both the command-line
interface and the format behaviour have settled enough that changing
them would need a deprecation rather than a release note -- it is not
a maturity badge to be awarded once the feature list looks long
enough.

The one version that does not fit the scheme is `v0.1`, tagged in
January 2026 as an internal pre-release with only `info` and `copy`
and no published binary. The first public release was `v0.2.0`.

Release notes live on each
[GitHub release](https://github.com/shakenfist/instar/releases), not
in the tree. instar keeps no `CHANGELOG.md`: a file that every pull
request appends to is a merge conflict between every pair of pull
requests in flight, and the per-change record is already the commit
messages and `docs/`. The summary a user reads -- what behaviour
changed between two versions, one entry for a fix however many commits
it took -- is written once, at release time, by whoever cuts the
release (step 5 below). The `no-changelog` hook, which CI runs too,
fails if `CHANGELOG.md` reappears. The notes it kept for 0.3.0 and
earlier are still at `git show v0.3.0:CHANGELOG.md`.

Release artifacts (pre-compiled Linux binaries, plus `.deb` and `.rpm`
packages and a PyPI wheel) are published to
[GitHub Releases](https://github.com/shakenfist/instar/releases)
via the release workflow (`.github/workflows/release.yml`), and the wheel
also to [PyPI](https://pypi.org/project/instar/). Tags
are signed with Sigstore.

| Published where | Artifact |
|---|---|
| The GitHub release | `instar-vX.Y.Z-x86_64-unknown-linux-gnu.tar.gz` |
| The GitHub release | `instar_X.Y.Z-1_amd64.deb` |
| The GitHub release | `instar-X.Y.Z-1.x86_64.rpm` |
| The GitHub release and PyPI | `instar-X.Y.Z-py3-none-manylinux_2_31_x86_64.whl` |

A release is two steps, because the commit that is tagged must have
been through the merge queue: the release workflow refuses to build a
commit whose `functional-tests.yml` merge queue run did not succeed,
and a version bump pushed straight to `develop` has no such run.

1. **Propose.** From a clean `develop` that is in step with `origin`,
   run `make propose-release VERSION=x.y.z` (or
   `tools/propose-release.sh x.y.z`). It creates a `release-x.y.z`
   branch, sets every crate's version with `make set-version`, runs
   pre-commit, the release workflow's own version check and
   `make test-rust`, and then asks before it commits `Release x.y.z.`,
   pushes the branch and opens a pull request. On `N`, or on any
   failure before the push, it deletes the branch and leaves the
   checkout as it was. Run `make audit` before proposing: the comment
   above the `audit` target in the `Makefile` says which `cargo audit`
   findings block a release and which do not.

   `make set-version` rewrites the install examples in `README.md`
   and `docs/installation.md` (the `VERSION=` lines, quoted or
   exported or not, and any release download URL, should one be
   added) before it touches a `Cargo.toml`, so a malformed version
   changes nothing, and the tagged tree installs the release it
   belongs to. `tools/ci/check-install-versions.py`, a pre-commit
   hook and a `Check paths` step, fails any commit whose install
   example names a version other than `src/vmm/Cargo.toml`'s, and
   says which file and line to fix. A new page that carries an
   install example, under `docs/` or one of the root pages
   `tools/ci/check-doc-links.py` checks, must be added to
   `INSTALL_EXAMPLE_FILES` in that script, which the check demands
   and `set-version` reads.

   No release artifact ships `README.md` as it is: it links into the
   repository absolutely at `develop`, which is the wrong branch for a
   release artifact. `tools/package-readme.py` writes a copy with each
   such link pinned to the release's tag on GitHub.
   `make deb` and `make rpm` run it to write
   `src/target/release/README`, which the package metadata in
   `src/vmm/Cargo.toml` installs, the release workflow's
   `Package tarball` step runs it to write the tarball's `README.md`, and
   `make wheel` runs it to write `src/vmm/wheel-readme.md`, which is what
   PyPI renders on the project page. The wheel's copy keeps the `.md`
   suffix because that is how maturin decides to declare it as Markdown
   rather than plain text.
2. **Merge.** Get the pull request reviewed and land it through the
   merge queue like any other change, then wait for the queue's
   `functional-tests.yml` run on the merged commit to finish.
3. **Tag.** Run `make tag-release VERSION=x.y.z` (or
   `tools/tag-release.sh x.y.z`). It finds the commit that merged
   `Release x.y.z.`, which is the queue's merge commit rather than
   `develop`'s tip, checks that it carries the version, lists anything
   that merged after it and so is not in the release, and asks before
   it pushes the annotated tag `vx.y.z`. It then watches the workflow
   run.
4. **Approve, twice.** The workflow runs `ci-gate`, `check-version` and
   `build`, then waits at `sign-tag` for a reviewer to approve the
   `release` environment. After approval it re-signs the tag with
   gitsign and creates the GitHub release. `publish-pypi` then waits for
   a second approval of the same environment, and uploads the wheel after
   it. Nothing is on PyPI until that point, and the GitHub release is
   already public when it happens, so a release that stops here has
   published its artifacts and simply not its wheel.
5. **Write the release notes.** The workflow fills the release body
   with GitHub's generated list of merged pull requests, which says
   what merged but not what a user will notice. Write a summary above
   it from `git log --no-merges PREVIOUS_TAG..vx.y.z` (the previous
   tag, such as `v0.1`, to this one) and the `docs/` pages those
   commits changed, grouped as
   Added, Changed and Fixed, and put it on the release with
   `gh release edit vx.y.z --notes-file NOTES.md`, keeping the
   generated list below it. The first release after 0.3.0 has a draft
   already: the entries the removed `CHANGELOG.md` collected under
   `## [Unreleased]`, which
   `git show "$(git log -1 --format=%H --diff-filter=D -- CHANGELOG.md)^:CHANGELOG.md"`
   prints.

`ci-gate` checks that `functional-tests.yml` succeeded on the tagged
commit, in its merge queue run. A run started by hand with
`workflow_dispatch` does not count. How the gate decides is documented with
the action, as
[`require-ci-success`](https://github.com/shakenfist/actions/blob/main/docs/actions.md#require-ci-success).
It has no override. A commit merged around the queue, by an
administrator bypassing it, cannot be released: tag a later commit
that went through the queue instead.

The queue merges an entry only once `Can merge` passes, so a commit
that merged through the queue already has a successful run. A queue
run that fails, flaky or not, gets its entry ejected, and the commit
it built never reaches `develop`: re-running that run cannot make any
tag pass. Re-queue the pull request instead, and tag the commit that
merges. Re-running a queue run matters only when the tagged commit's
own run was re-run after it merged and that later attempt failed,
because the gate judges each run at its latest attempt. Then use
"Re-run jobs" on that merge queue run until it succeeds, and re-run
the release's `ci-gate` job.

A gate or version-check failure means nothing was signed or published,
so every such failure is recoverable. It shows only as the failed
workflow run, which `tools/tag-release.sh` is watching. The workflow
files no issue for it: `propose-release.sh` and `tag-release.sh` both
check the version before the tag is pushed. The
[recovery table](https://github.com/shakenfist/development/blob/main/templates/release-automation/README.md#recovering-from-a-gate-failure)
in the shared release template's README says what to do for each
cause; it is the canonical one, and the
[Rust template's README](https://github.com/shakenfist/development/blob/main/templates/release-automation-rust/README.md#the-ci-gate)
points to it rather than keeping its own. Where it says to move the
tag:

```bash
git push origin :refs/tags/vx.y.z   # needs the tag ruleset's bypass
git tag -d vx.y.z
tools/tag-release.sh x.y.z <commit that went through the queue>
```

The "Restrict releases" tag ruleset lets only the repository's admin
role create or delete a `v*` tag, so an admin runs `tag-release.sh`.
It does not stop `sign-tag` replacing the tag it has just re-signed:
ryll's identical ruleset let v0.3.0's `sign-tag` force-update its tag.

Once `sign-tag` has run, anyone can check a release tag's signature:

```bash
git fetch --tags --force origin
gitsign verify-tag vx.y.z \
  --certificate-identity-regexp '^https://github\.com/shakenfist/instar/\.github/workflows/release\.yml@refs/tags/v[0-9]' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

The pattern names `release.yml` running for a version tag, `v` and a
digit: a pattern that stops at the repository would accept a signature
from any of its workflows. [gitsign](https://github.com/sigstore/gitsign)
has install instructions.

Running `release.yml` by hand with `workflow_dispatch` is a dry run:
it runs `check-version` and `build`, and skips `ci-gate`, `sign-tag`,
`github-release` and `publish-pypi`. That builds the wheel and checks its
contents without publishing anything, which is how to try a change to the
wheel build -- to `src/vmm/pyproject.toml`, `tools/build-wheel.sh` or the
release image's maturin pin -- against a real tag-shaped run.

The dry run does not install the wheel: that needs `/dev/kvm` and
`qemu-utils`, which the release build runner has neither of. The install
is covered on every pull request instead, by `package-smoke`'s
`tools/test-wheel-install.sh` step, and `ci-gate` means a tag can only be
built from a commit whose run of that job succeeded.

The release scripts come from shakenfist/development's
[Rust release template](https://github.com/shakenfist/development/tree/main/templates/release-automation-rust).
`tools/tag-release.sh` and `tools/sign-release-tag.sh` are copied from
it unchanged, and `tools/propose-release.sh` and
`tools/release-version.sh` differ only between their
`--- per-repository settings ---` markers, so make changes upstream
first. The version the tag must name is `src/vmm/Cargo.toml`'s;
`make set-version` keeps the other crates in `CARGO_TOML_FILES` at
the same version. Bump with it, never with `tools/release-version.sh
set`, which changes only `src/vmm/Cargo.toml` and would leave the
other crates behind.

### The PyPI trusted publisher

The wheel is published through a PyPI *trusted publisher*: PyPI accepts
the upload because it came from this workflow, proven by GitHub's OIDC
token, and no PyPI token is stored anywhere.

Before the first release there is no `instar` project on PyPI, so the
publisher is added as a *pending* publisher. On
[pypi.org](https://pypi.org), go to **Your account -> Publishing -> Add a
new pending publisher** and fill in:

| Field | Value |
|---|---|
| PyPI project name | `instar` |
| Owner | `shakenfist` |
| Repository name | `instar` |
| Workflow name | `release.yml` |
| Environment name | `release` |

PyPI matches all five exactly. Renaming the workflow file or the
environment breaks publishing until pypi.org is changed to match, and the
failure is an authentication error on the upload rather than anything
earlier.

The `release` environment is the same one `sign-tag` uses, so
`publish-pypi` waits for an approval of its own. That second approval is
not an extra gate chosen here: PyPI's trusted publisher matches on the
environment, so the job has to name it, and a named environment with
reviewers always waits.

`publish-pypi` uses no stored credential, so a failure there is almost
always one of three things: the publisher on pypi.org does not match the
five values above; the version is already on PyPI, which never accepts the
same version twice even after a release is deleted, so the fix is a new
version rather than a re-upload; or the upload reached PyPI and the job
then failed, in which case `skip-existing` makes a re-run send only what
PyPI does not have. Nothing else in the release needs redoing: the tag is
signed and the GitHub release exists by the time this job starts.

### Distribution channels instar does not use

Each of these was considered when the first public release was put
together and deliberately left out. None is blocked on effort alone,
so a proposal to add one should start from the reason it is absent.

- **crates.io, for the format crates.** Every crate under
  `src/crates/` is marked `publish = false`. They are not a general-purpose parser
  API: they expose the bare-metal call-table ABI the guest
  operations are built against, with the allocation and panic
  discipline that implies. Publishing them usefully means designing
  and maintaining a wrapper layer first, which is a project of its
  own rather than a packaging step.
- **cargo-dist and release-plz.** Both model a build that is
  `cargo build` on a hosted runner. instar's is Docker plus a pinned
  nightly plus a bare-metal cross-compile, with the guest binaries
  converted to flat images and size-checked against the guest memory
  map, so the parts these tools automate are the parts that are not
  the hard ones here.
- **A Homebrew tap.** instar needs `/dev/kvm`, so there is no macOS
  build to tap.
- **musl static builds, and aarch64 packages.** Neither is planned.
  The glibc floor, not linking, is what decides which distributions
  the release runs on -- see [Do not bump the release image's base](building.md#do-not-bump-the-release-images-base) -- and aarch64 waits on test hardware, since a package built
  for an architecture nothing in CI can boot is a claim rather than a
  release.
