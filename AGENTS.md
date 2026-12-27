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

Two rules bind every host-side open of an image path. The file type a
decision rests on is read from the descriptor just opened, never from a
`stat` of the path before it, because two resolutions of one name are two
files if anything replaced it in between; a path `stat` is allowed only
as a pre-open refusal that gives the operator a better sentence, and
`fetch::scope`'s argument gate is the one that does so. And a path read
out of an image rather than typed by the operator is opened with
`openat2(RESOLVE_NO_SYMLINKS)`, so that what the backing-path allowlist
walk proved still holds at the open; `PathOrigin` is which paths that is
for, and `backing`'s `open_input`, `open_writable` and
`BackingStore::open_proved` are the opens that honour it. A function that
walks or opens such a path takes the origin as a parameter rather than
deriving it from where it sits, so a new call site has to say which it
is. See [docs/security.md](docs/security.md#what-a-path-may-name).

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
[docs/development/building.md](docs/development/building.md). Two
things it does not make obvious: the test images live in the separate
`instar-testdata` repository, cloned beside this one (see
[docs/testing/test-images.md](docs/testing/test-images.md)), and
`prototypes/` is reference material, not shipped code -- only the
`info` prototype was promoted into `src/`. To add a prototype, see
"Adding a prototype" on the same page.

## Supported formats

Write formats (create / convert-output / dd-output): qcow2 (including
external data files), raw, vmdk, vpc (VHD), vhdx (VHDX).

luks: info + decrypting convert / compare / dd (v1/v2; no create/write).

Read-only input formats (convert / compare / dd / bench source; no
create/write): vdi, parallels (both magics), qcow (QCOW1, including
backing chains and compressed clusters), dmg (UDIF, zlib/raw/zero/ignore
chunk codecs).

Per-format feature detail is in
[docs/format-internals.md](docs/format-internals.md).

## Things that will bite you

- **A new fuzz target must be registered in three places, and counted in
  three pages, or CI fails:** the `.rs` file, a `[[bin]]` stanza in
  `src/fuzz/Cargo.toml`, and the `TARGETS` array in
  `.github/workflows/coverage-fuzz.yml`; then the target count stated in
  prose on `docs/testing/coverage-fuzzing.md`, `docs/security-audits.md`
  and `docs/development/ci.md`. The same script,
  `tools/ci/check-fuzz-targets.sh`, checks all six, which means an
  otherwise-correct new target fails CI until the three sentences are
  bumped too. Reword one of them and it fails until `DOC_COUNTS` in the
  script is updated. Add the target to `FAST_TIER` in
  `tools/ci/fuzz-tier.sh` too if it is quick: that list is optional, so
  an omission silently spends deep-tier budget instead of failing. See
  `docs/testing/coverage-fuzzing.md`.

- **Giving the chain reader a new input format is a lock-step change,
  and the detection switch goes last.** Adding a variant to
  `chain::ImageFormat` lifts the detect-only refusal for every
  operation that calls `discover_backing_chain`, so one whose guest
  binary lacks the format's `<fmt>-input` feature drops into the chain
  reader's default arm and reads the image as raw bytes instead of
  refusing it. Enable the feature for convert, compare, bench and
  rebase in the same commit, and add the arm to `bench`'s own
  `read_family` allowlist, which the feature flag does not reach.
  Land the reader arm before the detection or `chain.rs` change, never
  after: until it lands the format is merely refused, and the moment
  detection names a format with no arm behind it the silent raw read
  goes live. No lint or CI job catches any of this. See "Giving the
  chain reader a new input format" in
  [docs/guest-architecture.md](docs/guest-architecture.md).

- **The fetcher resolves nothing and connects to nothing, and each backend
  brings its own syscall policy.** `instar-fetch` is handed an
  already-connected socket by the privileged process, which does the
  resolving, the address screening, the pinning and the connecting; the
  fetcher holds no `socket` and no `connect`, which is what makes the address
  policy a boundary rather than advice. So a new backend adds a named policy
  in `src/fetch/src/confine.rs` built from a measured `strace`, never a
  syscall on an existing one, and never a Landlock rule — the ruleset is
  deny-all with no rules, and needing one means the fetcher is making its own
  connection. Anything the sandbox cannot open, such as a TLS trust anchor,
  is read by the privileged side and passed over the protocol. See
  [docs/crates/fetch-protocol.md](docs/crates/fetch-protocol.md).

- **`REVIEWS.md` and `.vscode/*.weaudit*` are generated; never edit
  them by hand.** They are the whole-file human review state, rewritten
  from weAudit's marks by `tools/review-tracking.sh`, so a hand edit is
  discarded by the next `stamp`, `prune` or `regen` -- silently,
  because what replaces it looks like an ordinary regeneration. Adding
  a file type to the tree means deciding whether it is reviewable:
  `.vscode/review-scope.toml` must name it in `include` or `exclude`,
  or the `review-scope-completeness` audit fails. Check locally with
  `tools/review-tracking.sh scope-orphans`: that audit is a daily run in
  shakenfist/development, so this repository's hooks and CI will not
  catch an orphan. See "Review tracking"
  in
  [docs/development/conventions.md](docs/development/conventions.md).

- **Never call `.unwrap()` in production code.** The workspace enables
  clippy's `unwrap_used` lint and CI runs `-D warnings`, so a new unwrap
  fails lint. Use `?` and proper error propagation, or
  `.expect("why this cannot fail")` for provably-infallible cases
  (`.expect("lock poisoned")` for mutexes). Test code is exempt via
  `clippy.toml`'s `allow-unwrap-in-tests`.

- **Do not un-pin the Rust nightly, and do not bump it by hand.** Both
  devcontainer Dockerfiles pin the same nightly via
  `ARG RUST_NIGHTLY=nightly-YYYY-MM-DD`; a floating nightly has taken
  out from-scratch image builds before. Renovate cannot bump rustup
  toolchain pins, so the weekly `rust-nightly-bump` workflow rebuilds
  and tests both images before opening a bump PR. A bump can also change
  the .rpm's generated dependencies and make the package uninstallable,
  which nothing in the pull-request gate will catch — see "RPM
  dependency generation" in
  [docs/development/building.md](docs/development/building.md).

- **Devcontainer `cargo install` lines stay version-pinned and
  `--locked`.** An unpinned install re-resolves its whole dependency
  tree on every from-scratch image build, and a single broken upstream
  publish then fails CI on every PR. Each pin's `# renovate:` comment
  must stay directly above its `ARG` to remain managed, and Renovate
  bumps a crate across both Dockerfiles in one PR — never bump one file
  alone. See "Cargo tool pinning" in
  [docs/development/building.md](docs/development/building.md).

- **A new integration test module needs a CI partition.**
  `tools/ci/check-test-partition.sh` fails if any `test_*.py` test is run
  by no pull-request job. An orphan is a hard CI failure; deliberate
  exclusions live in an allowlist in
  `tools/ci/check-test-partition.py`. The same guard holds the
  merge-queue and nightly halves of the distro matrix to being exact
  complements: a distro added to one must be added to the other, while a
  test belongs to exactly one -- claiming it in both fails the guard too.
  A test whose teeth depend on an environment variable, as
  `TestZstdBackingChain` depends on `INSTAR_REQUIRE_ZSTD`, must be
  claimed by a job that sets it: the pairing goes in `ENV_REQUIRED_BY`
  and is asserted, because an unset requirement turns the test back
  into a skip, and a skip reads as a pass. The module must also get a
  bullet in the "Test modules" section of `docs/testing/harness.md`:
  the `test-module-list` hook refuses the commit without one.

- **A new docs page must be listed in its directory's `order.yml`.**
  shakenfist.com publishes only what an `order.yml` names, so the
  `doc-order` hook refuses a commit that adds `docs/foo.md` without an
  entry (`- foo.md: Title`) in `docs/order.yml`. A new `docs/`
  subdirectory needs an `order.yml` of its own.

- **A new vCPU must be given a guest CPUID.** A fresh KVM vCPU
  advertises no long mode, so since Linux 6.12.112 `KVM_SET_SREGS`
  refuses the long-mode EFER `setup_sregs` writes, and every operation
  fails with `Error: Error(22)`. Call `setup_cpuid` straight after
  `create_vcpu`; `tools/ci/check-vcpu-cpuid.py` fails the build
  otherwise, because no pull-request job starts a guest. See
  [docs/guest-architecture.md](docs/guest-architecture.md).

- **A run loop enters the guest through `run_guest`, not
  `vcpu.run()`.** An interrupted `KVM_RUN` is how the I/O thread
  reports a virtqueue it could not read -- the one failure it cannot
  complete to the guest, which otherwise waits for it for ever.
  `run_guest` renders that recorded failure in place of the bare
  `EINTR`; a loop calling `vcpu.run()` itself fails with an
  unexplained `EINTR` instead. `tools/ci/check-run-guest.py` fails the
  build otherwise, because no pull-request job starts a guest. See
  "A request the host cannot answer" in
  [docs/guest-architecture.md](docs/guest-architecture.md).

- **Editing a workflow needs shellcheck on PATH.** The
  `workflow-shell-lint` hook refuses the commit otherwise, and the
  repository's own shellcheck hook does not provide one. See "Linting
  the workflows' inline shell" in
  [docs/development/ci.md](docs/development/ci.md).

- **`automated_reviewer`'s `needs` list must name every job that can
  fail a PR**, including `ci-tooling`. Three jobs are deliberately
  outside it, each for a stated reason in the comment above the list:
  `oslo-crossval-master` is `continue-on-error`, and `agent-context.yml`
  and `mermaid-lint.yml` are separate workflow files, which `needs:`
  cannot reach. Both of those are path-filtered and neither is a
  required check, so a red result on either is visible on the pull
  request and blocks nothing automatically. A new self-hosted
  `pull_request` job also needs an entry in `.github/fork-exposure.json`,
  or the fleet's fork-inventory audit fails.

- **A job that consumes testdata carries three things, unless it runs on
  the `claude-code` fleet.** `instar`, `debian-13` and
  `TESTDATA_REQUIRE_CACHE: '1'` go together on any job whose own `run:`
  invokes `prepare-testdata.sh`; `tools/ci/check-runner-labels.py` fails
  `ci-tooling` otherwise. A `claude-code` job is exempt from all three, but
  no such consumer exists today. See "The `instar` runner label" in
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
  entry** in `tools/source-size-baseline` unless the same change
  raises the entry by hand, and says in the pull request description
  why the file should grow rather than split; a new file crossing
  1,500 adds its line the same way. The `source-size-ratchet`
  pre-commit hook refuses the commit otherwise. Never buy the lines
  back by deleting comments or docstrings. A comment block over
  fifteen lines is ratcheted the same way, against
  `tools/comment-block-baseline`, but with no headroom: lengthening
  or adding one fails the hook until the block is back within its
  entry -- by rewriting it to the `comment-proportion` rule -- or the
  entry is raised by hand. Rewriting a bloated comment is not the
  same as deleting a reason. See "Source file size" in
  [docs/development/conventions.md](docs/development/conventions.md).

- **A function over 320 lines must say why it is long.** The workspace
  enables clippy's `too_many_lines` lint with a threshold of 320, so a
  function growing past it fails lint -- except in test code, which the
  clippy run does not build, and under `src/operations/`, `src/core`,
  `src/fuzz` and `crates/guest-protocol`, which it does not reach.
  Exempt it with
  `#[expect(clippy::too_many_lines, reason = "...")]` and never
  `#[allow]`: the compiler drops the expectation once the function is
  short enough, where an allow would stay for ever.
  `tools/ci/check-function-length-lint.py` refuses an allow, and an
  expect with no reason, and keeps the thirteen `clippy.toml` copies of
  the threshold equal. See "Function length" in
  [docs/development/conventions.md](docs/development/conventions.md).

- **Diagrams of structure or flow are `mermaid` fences, not ASCII art**,
  and they fail at render time rather than at commit time, so run
  `tools/mermaid-lint.sh` before pushing. Character art whose meaning is
  its column alignment -- file trees, memory maps, register layouts, byte
  layouts, terminal output -- stays in a plain fence. `prototypes/*/README.md`
  is out of scope and keeps its original ASCII as a historical record.
  See "Diagrams" in [docs/development/conventions.md](docs/development/conventions.md).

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
its own rather than a phase of the plan tracking it. This is usually
because the items a tracker lists share no implementation beyond the
scaffolding they all build on, so a phase file bundling them would be an
artificial unit of review.

`PUSH-AUDIT.md` at the repo root is the pre-push audit runbook — two
waves of build, lint and judgment checks over a change — and it runs as
the last phase of every master plan.

Plan phase numbers belong in plan documents only. Documentation
describes what the software does today; if a feature is not built yet,
link the master plan rather than citing a phase.

## Claude Code skills

Twelve skills in `.claude/skills/<name>/SKILL.md` cover the repetitive
work, seven of them the project's own conventions (error handling,
testing discipline, documentation updates, pull request preparation and
so on). They are selected by their `description` frontmatter rather than
invoked by name, so read the directory rather than a list here — an
enumeration in this file is a second copy that goes stale, and every
line here costs context on every task.

Two are worth knowing exist because they are hard to guess at:
`instar-new-op` scaffolds a complete operation skeleton with all its
required files, and `instar-add-test-image` walks through adding a disk
image to the integration suite, including `tests/manifest.json` and the
safe handling of expected output for malicious images.
