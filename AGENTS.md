# Agents Guide for Instar

Conventions and gotchas for working on instar that you cannot infer by
reading the code. Everything else is documented elsewhere; this file
points you there rather than restating it.

## What instar is

Instar is a safe, sandboxed disk image format converter. It replaces
unsafe `qemu-img` calls with conversions performed inside a KVM sandbox.
The core principle is **never parse untrusted data with host
privileges**: format parsing happens inside the guest, and an exploit in
a format parser is contained there. The host's exceptions are magic
checks, the VMDK descriptor and extent headers it reads to find extent
files, and the header fields the in-place operations (resize, rebase,
amend, bitmap) probe before launch; ARCHITECTURE.md lists them. A new
host-side read of image bytes belongs in that list.

Two rules bind every host-side open of an image path: the file type a
decision rests on comes from the descriptor just opened and never from a
`stat` of the path before it, and a path read out of an image rather than
typed by the operator is opened with `openat2(RESOLVE_NO_SYMLINKS)` so
that what the allowlist walk proved still holds at the open. "What a path
may name" in [docs/security.md](docs/security.md#what-a-path-may-name)
says which code carries each, and `PathOrigin` is how the second travels:
a function that walks or opens such a path takes the origin as a
parameter, so a new call site has to say which it is.

## Where the documentation lives

| Question | Document |
|----------|----------|
| How is it put together? | [ARCHITECTURE.md](ARCHITECTURE.md) |
| How do the VMM and guest work? | [docs/guest-architecture.md](docs/guest-architecture.md) |
| What does each format parser support? | [docs/format-internals.md](docs/format-internals.md) |
| How does it compare to qemu-img? | [docs/format-coverage.md](docs/format-coverage.md) |
| What is the threat model, and which CVEs shaped it? | [docs/security.md](docs/security.md) |
| What did the unsafe-code audits find? | [docs/security-audits.md](docs/security-audits.md) |
| Which quirks are safe and which are not? | [docs/quirks.md](docs/quirks.md) |
| How do I build, lint and release? | [docs/development.md](docs/development.md) |
| How do I run and add tests? | [docs/testing.md](docs/testing.md) |
| How do I use the tool? | The per-command pages, listed in [docs/index.md](docs/index.md) |

[docs/index.md](docs/index.md) is the full index.

## Repository structure

The annotated directory tree is "Directory structure" in
[docs/development/building.md](docs/development/building.md). One
thing it does not make obvious: the test images live in the separate
`instar-testdata` repository, cloned beside this one (see
[docs/testing/test-images.md](docs/testing/test-images.md)).

## Supported formats

qcow2, raw, vmdk, vpc (VHD) and vhdx can be written; vdi, parallels,
qcow (QCOW1), dmg and luks are read-only inputs. Which operation accepts
which is the "qemu-img parity axis" in
[docs/format-coverage.md](docs/format-coverage.md), and the per-format
feature detail is in
[docs/format-internals.md](docs/format-internals.md). Treat those two as
the answer rather than a list here: support differs per operation and per
subformat, so any summary of it is wrong more often than not.

## Things that will bite you

- **A new fuzz target must be registered in three places and counted in
  three prose pages, or CI fails.** `tools/ci/check-fuzz-targets.sh`
  checks all six together, so an otherwise-correct target fails until the
  three sentences are bumped too, and rewording one of them fails until
  `DOC_COUNTS` is updated. Add a quick target to `FAST_TIER` in
  `tools/ci/fuzz-tier.sh` as well: that list is optional, so an omission
  silently spends deep-tier budget instead of failing. See
  [docs/testing/coverage-fuzzing.md](docs/testing/coverage-fuzzing.md).

- **Giving the chain reader a new input format is a lock-step change,
  and the detection switch goes last.** A variant added to
  `chain::ImageFormat` lifts the detect-only refusal for every operation
  calling `discover_backing_chain`, so one whose guest binary lacks the
  format's `<fmt>-input` feature reads the image as raw bytes instead of
  refusing it. Until the reader arm lands the format is merely refused;
  the moment detection names a format with no arm behind it the silent
  raw read goes live, and no lint or CI job catches it. "Giving the chain
  reader a new input format" in
  [docs/guest-architecture.md](docs/guest-architecture.md) names the
  features to enable in the same commit, and `bench`'s own `read_family`
  allowlist, which the feature flag does not reach.

- **The fetcher resolves nothing and connects to nothing.**
  `instar-fetch` is handed an already-connected socket by the privileged
  process and holds no `socket` and no `connect`, which is what makes the
  address policy a boundary rather than advice. A new backend therefore
  adds a named policy in `src/fetch/src/confine.rs` built from a measured
  `strace`, never a syscall on an existing one, and never a Landlock rule
  — the ruleset is deny-all with no rules, so needing one means the
  fetcher is making its own connection. See
  [docs/crates/fetch-protocol.md](docs/crates/fetch-protocol.md).

- **`REVIEWS.md` and `.vscode/*.weaudit*` are generated; never edit them
  by hand.** A hand edit is discarded by the next `stamp`, `prune` or
  `regen` of `tools/review-tracking.sh`, silently, because what replaces
  it looks like an ordinary regeneration. A new file type in the tree
  must also be named in `include` or `exclude` in
  `.vscode/review-scope.toml`; check with `tools/review-tracking.sh
  scope-orphans`, because the audit that fails on an orphan runs daily in
  shakenfist/development and not here. See "Review tracking" in
  [docs/development/conventions.md](docs/development/conventions.md).

- **No program inside a file of another language**, such as Python in a
  shell heredoc or `python3 -c`: no linter reads it. Give it its own
  file. See "Embedded languages" in
  [docs/development/conventions.md](docs/development/conventions.md).

- **Never call `.unwrap()` in production code.** The workspace enables
  clippy's `unwrap_used` lint and CI runs `-D warnings`, so a new unwrap
  fails lint. Use `?` and proper error propagation, or
  `.expect("why this cannot fail")` for provably-infallible cases
  (`.expect("lock poisoned")` for mutexes). Test code is exempt via
  `clippy.toml`'s `allow-unwrap-in-tests`.

- **Do not un-pin the Rust nightly, and do not bump it by hand.** Both
  devcontainer Dockerfiles pin the same nightly, and a floating one has
  taken out from-scratch image builds before. Renovate cannot bump rustup
  toolchain pins, so the weekly `rust-nightly-bump` workflow does it. A
  bump can also change the .rpm's generated dependencies and make the
  package uninstallable, which nothing in the pull-request gate catches
  — see "RPM dependency generation" in
  [docs/development/building.md](docs/development/building.md).

- **Devcontainer `cargo install` lines stay version-pinned and
  `--locked`**, each pin's `# renovate:` comment directly above its
  `ARG` so it stays managed, and bumped across both Dockerfiles together.
  An unpinned install re-resolves its whole dependency tree on every
  from-scratch image build, so one broken upstream publish fails CI on
  every PR. See "Cargo tool pinning" in
  [docs/development/building.md](docs/development/building.md).

- **A new integration test module needs a CI partition and a bullet in
  the docs.** `tools/ci/check-test-partition.sh` fails if any `test_*.py`
  test is run by no pull-request job and holds the merge-queue and
  nightly distro halves to being exact complements, and the
  `test-module-list` hook refuses the commit until the module appears in
  the "Test modules" section of `docs/testing/harness.md`. A test whose
  teeth depend on an environment variable must be claimed by a job that
  sets it, through `ENV_REQUIRED_BY`: an unset requirement turns the test
  back into a skip, and a skip reads as a pass. See
  [docs/testing/harness.md](docs/testing/harness.md) and "CI job layout
  and the partition guard" in
  [docs/testing/running.md](docs/testing/running.md).

- **A new docs page must be listed in its directory's `order.yml`.**
  shakenfist.com publishes only what an `order.yml` names, so the
  `doc-order` hook refuses a commit that adds `docs/foo.md` without an
  entry (`- foo.md: Title`) in `docs/order.yml`. A new `docs/`
  subdirectory needs an `order.yml` of its own.

- **A new vCPU must be given a guest CPUID.** A fresh KVM vCPU
  advertises no long mode, so since Linux 6.12.112 every operation fails
  with `Error: Error(22)` unless `setup_cpuid` is called straight after
  `create_vcpu`. `tools/ci/check-vcpu-cpuid.py` fails the build
  otherwise, because no pull-request job starts a guest. See
  [docs/guest-architecture.md](docs/guest-architecture.md).

- **A run loop enters the guest through `run_guest`, not `vcpu.run()`.**
  An interrupted `KVM_RUN` is how the I/O thread reports a virtqueue it
  could not read, and `run_guest` renders that recorded failure in place
  of the bare `EINTR` a direct loop would die with.
  `tools/ci/check-run-guest.py` fails the build otherwise, because no
  pull-request job starts a guest. See "A request the host cannot answer"
  in [docs/guest-architecture.md](docs/guest-architecture.md).

- **Editing a workflow needs shellcheck on PATH.** The
  `workflow-shell-lint` hook refuses the commit otherwise, and the
  repository's own shellcheck hook does not provide one. See "Linting
  the workflows' inline shell" in
  [docs/development/ci.md](docs/development/ci.md).

- **`automated_reviewer`'s `needs` list must name every job that can
  fail a PR**, `ci-tooling` included, and a new self-hosted
  `pull_request` job needs an entry in `.github/fork-exposure.json` or
  the fleet's fork-inventory audit fails. "How automated review works"
  and "Fork pull requests" in
  [docs/development/ci.md](docs/development/ci.md) give the three
  deliberate exclusions from that list and what an entry has to say.

- **A job that consumes testdata carries three things, unless it runs
  on the `claude-code` fleet:** `instar`, `debian-13` and `TESTDATA_REQUIRE_CACHE: '1'` go together on any job
  whose own `run:` invokes `prepare-testdata.sh`, and
  `tools/ci/check-runner-labels.py` fails `ci-tooling` otherwise. See
  "The `instar` runner label" in
  [docs/testing/test-images.md](docs/testing/test-images.md).

- **The call table is append-at-end and versioned.** Adding an entry
  bumps `VERSION`; never reorder or reuse an index. Tests that build a
  `CallTable` spread the entries they do not drive from
  `shared::test_support::stub_call_table()`, so an append needs no edit
  in them. A byte range that straddles sectors goes through
  `shared::sector_byte_range!` rather than a hand-written copy of the
  read-modify-write loop. The entries and their versioning discipline
  are in [docs/guest-architecture.md](docs/guest-architecture.md).

- **Comment security-relevant decisions.** Bounds checks and checked
  arithmetic on image-derived values exist for a reason; a future reader
  needs to know which invariant a check is protecting.

- **Every string the guest reports is untrusted when printed.** Pass it
  through `escape::terminal_safe` (or `terminal_safe_path`) for human
  output and `escape::json_escape` inside a JSON string, never `{}`
  directly, and do not add another escaper. See "Text Read From an
  Image" in [docs/output-formats.md](docs/output-formats.md).

- **Prefer clarity over cleverness**, and follow the conventions of
  whatever language is being used. Rust code is formatted by `rustfmt`
  and linted by `clippy`, both enforced by the pre-commit hooks;
  `./scripts/check-rust.sh fix` auto-fixes formatting.

- **A source file over 1,500 lines may not grow more than 5% past its
  entry** in `tools/source-size-baseline` unless the same change raises
  the entry by hand and says in the pull request why the file should grow
  rather than split. A comment block over fifteen lines is ratcheted the
  same way against `tools/comment-block-baseline`, but with no headroom.
  Never buy the lines back by deleting comments or docstrings: rewriting
  a bloated comment to the `comment-proportion` rule is not the same as
  deleting a reason. See "Source file size" in
  [docs/development/conventions.md](docs/development/conventions.md).

- **A function over 320 lines must say why it is long.** Exempt it with
  `#[expect(clippy::too_many_lines, reason = "...")]` and never
  `#[allow]`: the compiler drops the expectation once the function is
  short enough, where an allow would stay for ever, and
  `tools/ci/check-function-length-lint.py` refuses an allow and an expect
  with no reason. The lint does not reach test code, `src/operations/`,
  `src/core`, `src/fuzz` or `crates/guest-protocol`, so a long function
  there is nobody's finding but a reviewer's. See "Function length" in
  [docs/development/conventions.md](docs/development/conventions.md).

- **Diagrams of structure or flow are `mermaid` fences, not ASCII art**,
  and they fail at render time rather than at commit time, so run
  `tools/mermaid-lint.sh` before pushing. Character art whose meaning is
  its column alignment stays in a plain fence. See "Diagrams" in
  [docs/development/conventions.md](docs/development/conventions.md).

- **There is no `CHANGELOG.md`; do not recreate it**, even where an
  older plan in `docs/plans/` says to add an entry. Say what changed in
  the commit message and the affected `docs/` page; release notes are
  written on the GitHub release at release time. A pre-commit hook
  fails if the file reappears. See "Releases" in
  [docs/development/releases.md](docs/development/releases.md).

## Planning documents

Tracked planning documents live in `docs/plans/` and follow the structure
in `PLAN-TEMPLATE.md` at the repo root. Each tracked plan is committed
alongside the work it describes, with phase plans named
`PLAN-<feature>-phase-NN-<descriptive>.md` next to the master plan.
`docs/plans/index.md` summarises every master plan; `docs/plans/order.yml`
controls the documentation navigation order.

A substantial work item tracked by another plan becomes a master plan of
its own rather than a phase of the plan tracking it: the items a tracker
lists usually share no implementation beyond the scaffolding they all
build on, so a phase file bundling them would be an artificial unit of
review.

`PUSH-AUDIT.md` at the repo root is the pre-push audit runbook — two
waves of build, lint and judgment checks over a change — and it runs as
the last phase of every master plan.

Plan phase numbers belong in plan documents only. Documentation
describes what the software does today; if a feature is not built yet,
link the master plan rather than citing a phase.

## Claude Code skills

Twelve skills in `.claude/skills/<name>/SKILL.md` cover the repetitive
work, seven of them the project's own conventions. They are selected by
their `description` frontmatter rather than invoked by name, so read the
directory rather than a list here — an enumeration in this file is a
second copy that goes stale, and every line here costs context on every
task.

Two are worth knowing exist because they are hard to guess at:
`instar-new-op` scaffolds a complete operation skeleton, and
`instar-add-test-image` walks through adding a disk image to the
integration suite, including `tests/manifest.json` and the safe handling
of expected output for malicious images.
