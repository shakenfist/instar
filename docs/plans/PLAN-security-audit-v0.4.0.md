# Security audit for the 0.4.0 release

## Status: In progress

## Prompt

Before responding to questions or discussion points in this
document, explore the instar codebase thoroughly. Read relevant
source files, understand existing patterns (VMM structure, guest
operation layout, shared crate conventions, call table ABI,
format parsing, test infrastructure), and ground your answers in
what the code actually does today. Do not speculate about the
codebase when you could read it instead. Where a question touches
on external concepts (QCOW2, VMDK, VHD/VHDX, LUKS, KVM, virtio,
disk image formats), research as needed to give a confident
answer. Flag any uncertainty explicitly rather than guessing.

Consult `ARCHITECTURE.md` for the overall system structure
(host VMM, KVM guest, call table, device emulation).
Consult `AGENTS.md` for build commands, project conventions,
code organisation, and the security model summary. Consult
`docs/` for format-specific documentation (`docs/qcow2/`,
`docs/raw/`, etc.) and `docs/commentary/` for architectural
decisions and design rationale.

<!-- shared-block: plan-file-conventions v3 -->
Plan file conventions (shared block; do not edit -- the canonical
copy lives in shakenfist/development at
`templates/shared-blocks/plan-file-conventions.md`):

- All planning documents live in `docs/plans/`.
- A phase is planned in detail either in a file of its own or as a
  prose section of the master plan. Both are allowed, and a
  repository that prefers sections says so once, in a paragraph
  above the table in `docs/plans/index.md`, rather than in every
  plan. A phase file is named for its master plan, sits in the same
  directory as it, and appends `-phase-NN-descriptive` before the
  `.md` extension.
- Either way the master plan tracks every phase, in order, in one
  table under its Execution section. `Merged` is last, and the push
  audit is the last row, for the reasons given in
  `plan-push-audit-phase`. The `Plan` column names the phase file,
  so it is present with phase files and absent with sections --
  there is no file to name:

  | Phase | Plan | Status | Merged |
  |-------|------|--------|--------|
  | 1. Schema migration | PLAN-thing-phase-01-schema.md | Not started | |
  | 2. Public API | PLAN-thing-phase-02-api.md | Not started | |
  | 3. Push audit | - | Not started | |

  Or, where the phases are sections and there is no file to name:

  | Phase | Status | Merged |
  |-------|--------|--------|
  | 1. Schema migration | Not started | |
  | 2. Public API | Not started | |
  | 3. Push audit | Not started | |

  A plan that tracks its phases in prose alone, with no table,
  records each landing as the `Merged:` line in that phase's own
  section, which is the form `plan-push-audit-phase` describes.
  Where `plan-phase-landing` says `Merged` cell, that line is the
  cell.

- One commit per logical change, and at minimum one commit per
  phase. Unrelated changes are not batched into a single commit.
  Each commit is self-contained: it builds, passes tests, and has
  a message explaining what changed and why.
<!-- shared-block-end -->

## Situation

instar exists to be the safe way to handle a disk image nobody trusts.
On 2027-01-02 three issues were labelled `security` in one day: #1254
(`resize` follows a symlink swapped in mid-run and truncates its
target), #1257 (the chain-device writers resolve their target more than
once) and #1259 (`discover_backing_chain` re-resolves the top image by
name while the caller holds a descriptor). They are one class: the host
resolves a path twice and acts on the second answer.

That class is outside everything the recorded audits looked at.
[security-audits.md](../security-audits.md) records an unsafe-code
audit, an integer-arithmetic review and a truncating-cast audit
(2026-03-14), a VMM boundary audit (2026-03-17), CVE reproduction, an
adversarial corpus, and differential and coverage-guided fuzzing. All
of them ask what a hostile image can do to the parser or, through the
guest, to the VMM. None read the host's own opens. Two standing
properties were recorded later, the backing-path allowlist and the
write lock, but each describes one mechanism and neither is an audit
of what the host does to the filesystem. A fuzzer does not find a
race.

### What has changed since the last audit

The March audits read a much smaller program. Measured at `12c07cde`:

| Measure | Value |
|---------|-------|
| Commits since the VMM boundary audit merged (`3f53e288`) | 2,933 |
| Lines added under `src/` since then | about 219,000, in 303 files |
| Of those, under `src/vmm` and `src/fetch` | about 66,000, in 65 files |
| The `vmm` crate today | 58,796 lines in 49 files, 20,424 of them tests |
| `unsafe` occurrences, `vmm` / `fetch` / `shared` | 113 / 36 / 249 |

What landed in that time, none of it read by an audit: the
`instar-fetch` process and remote input, chain devices and the in-place
writers (`resize`, `rebase`, `commit`, `amend`, `snapshot`, `bitmap`,
`check --repair`, `bench -w`), multi-extent VMDK output, VHD and VHDX
differencing, LUKS output encryption, advisory locking, `convert` and
`dd` writing into an existing file under `--no-create`, and the
pre-launch header probes that run guest format crates on the host
(#1085, open).

Calls in the `vmm` crate that resolve a name or act on what it
resolved to, outside test code and comments, give the size of the
surface today's class lives on:

| Call | Sites | Files |
|------|-------|-------|
| `OpenOptions::new` | 23 | 7 |
| `.metadata()` on a path or a file | 27 | 8 |
| `set_len` | 22 | 5 |
| `fs::metadata` | 17 | 7 |
| `.is_file()` | 13 | 7 |
| `canonicalize` | 8 | 3 |
| `fs::remove_file` | 7 | 2 |
| `.exists()` | 7 | 3 |
| `fs::symlink_metadata` | 6 | 4 |
| `File::open` | 4 | 4 |
| `openat2` | 1 | 1 |

These were counted by the phase 1 survey and are the figures that
phase's script has to reproduce or explain. Every `fs::metadata`,
`canonicalize`, `is_file` and `exists()` beside an open of the same
name is a candidate for the class. One function makes the only
`openat2` call, `openat2_no_symlinks` in `backing.rs`, and `main.rs`
alone holds 13 of the 23 `OpenOptions::new`.

### What the history shows

Phase 1 read the 79 issues that carried the `security` label before
this audit filed any, and gave each a class. The first draft of this
plan asked what a hostile image can make the host do, and that turned
out to be the smaller part of the project's own history:

| Class | Issues | Where |
|-------|--------|-------|
| Wrong data read or written, with no error | 14 | mostly guest |
| An in-place writer corrupts its image | 13 | guest |
| Parse laxity: an image accepted that should be refused | 11 | mostly guest |
| Arithmetic that wraps or lands outside the file | 10 | mostly guest |
| Host exhaustion, hang or panic | 8 | mostly host |
| A failure reported as success | 7 | mostly host |
| A path resolved twice | 6 | host |
| Everything else | 10 | mostly host |

42 of the 79 were in code the guest runs, and 59 were in a class no
phase of the first draft covered. The sandbox confines a guest bug, so
none of those reaches the host. But a tool that silently writes a
damaged image, or says an image is sound when it is not, has failed at
its purpose whether or not the host was touched. Phases 10 to 13 were
added for that reason. The count and the issue numbers are in
[phase 1's inventory](PLAN-security-audit-v0.4.0-phase-01-inventory.md).

### What already exists to build on

- The threat model in [security.md](../security.md#threat-model), which
  says every image is hostile, names the directory holding an image as
  one its sender may be able to write, and states the rule the three
  issues break: a decision rests on the descriptor just opened, never
  on a `stat` of the path.
- `PathOrigin`, which makes a call site say whether a path was typed or
  read out of an image. It binds only the functions that take it.
  Opens that bypass them exist, and finding them is phase 1's job.
- `tools/ci/check-image-lock-sites.py`, the model for a guard that
  keeps a security property true of a set of call sites as the set
  changes.
- Another session is labelling historic issues `security` where the
  label applies. Its result is an input to phase 1, with the older
  `security-audit` label the fuzzers file under.

### Constraints

- `src/vmm/src/main.rs` is being split
  ([PLAN-vmm-main-split.md](PLAN-vmm-main-split.md)), so code moves
  between files while this audit runs.
- The full integration suite is not run on the development host (#996).
- 0.4.0 is in release mode, and new plans are frozen. See open
  question 1.

## Mission and problem statement

Audit every trust boundary of instar against its own threat model
before 0.4.0 ships, and audit whether it does to an image what it says
it did. Record only findings that were verified against the code, and
leave behind a guard for each class of defect, so that the class stays
closed after the auditors have gone.

The audit finds and records. Fixing is separate work: a finding is
written down the day it is verified and never waits for its fix, and a
fix is reviewed as a fix, not as a line item of an audit.

### What counts as a finding

A finding is a way for something the threat model calls hostile -- an
image and everything read from it, a directory its sender can write, a
remote server, a compromised guest, a compromised fetcher -- to make
the host do something the operator did not ask for. It is also a way
for instar to report success having done something else: an image
damaged, wrong bytes written or compared, or a failure that never
reached the exit status. Severity is stated in those terms:

| Severity | Meaning |
|----------|---------|
| Critical | Host code execution, or a guest or fetcher escape |
| High | The host reads, writes, truncates or removes a file the operator did not name, or discloses host data. Or an operation exits 0 having lost or corrupted image data |
| Medium | Host denial of service, an oracle about host state, a failure reported as success with no data lost, or a documented guarantee that does not hold |
| Low | Defence in depth: nothing reachable today, but one change from it. An image accepted that the specification refuses, where nothing worse follows |

A verdict of sound is a result too, and is recorded with what was read
to reach it.

### Rules for every phase

- **Cite or measure.** A finding names a file and a function and
  carries either a failing test or a reproducer run on throwaway files.
  A claim about what a kernel, `qemu-img` or a library does is sourced
  or measured, never recalled.
- **Verified twice.** The management session re-derives each finding
  from the code before it is recorded, and samples the sound verdicts
  as well. An auditor given a hypothesis tends to return it confirmed.
- **A reproducer demonstrates; it is not an exploit.** It shows the
  defect is reachable and stops there. Where a safeguard of the model
  in use declines a step, the step and the reason are recorded and
  brought to the operator. The step is not routed to another model.
- **Nothing unresolved is written here.** This file and its phase files
  are public. They record scope, technique, verdicts and a reference
  for each finding. The detail of an unfixed finding lives where open
  question 2 puts it. A reproducer is committed with its fix, as the
  regression test, and not before.
- **Pin what was read.** Each phase records the `develop` SHA it
  audited and cites functions, not line numbers.
- **Name the guard.** Each audit phase ends by saying, for each class
  it found or was asked to look for, what would stop the class being
  written again, in the order of preference phase 14 gives. Phase 14
  builds from that list and does not have to work it out.
- **Read-only.** An audit phase changes no product code. Phases 1 and
  14 add tooling and documentation.

## Open questions

1. **Does this belong in 0.4.0?** Decided 2027-01-02: yes. The
   operator made it an exception to the freeze on new plans, because
   the release has to be secure to be worth shipping.
2. **Where does an unresolved finding live?** Decided 2027-01-02:
   a private GitHub Security Advisory draft for Medium and above, as
   [security-audits.md](../security-audits.md#what-this-page-records)
   already says, and a public issue labelled `security` for Low. The
   three found before this plan stay public.
3. **What gates the release?** Decided 2027-01-02: the whole plan.
   0.4.0 is not tagged until every phase is complete. Whether a given
   finding's fix is in the 0.4.0 milestone is decided by the operator,
   finding by finding; executing the audit in full is not negotiable.
4. **Do fixes ride in this plan?** Decided 2027-01-02: no. A fix is a
   response to the advisory or issue this plan filed, and findings
   that share code may be fixed under one plan of their own, the way
   #1257 and #1259 ask to be. This plan is complete when every phase
   has run and every finding is fixed, declined in writing, or
   scheduled against a milestone.
5. **Which model audits?** Decided 2027-01-02: the planner's
   recommendation stands. Opus at high effort by default, and fable
   for phases 2, 3, 5 and 11, where a finding depends on holding
   several files and an interleaving, or a whole operation and every
   image feature, in mind at once. Each phase file may revise it for
   its own steps.
6. **Does the audit cover image integrity in guest code?** Decided
   2027-01-02, on phase 1's count: yes, by a matrix of every image
   feature against every operation (phase 11), and not by reading
   every guest writer line by line.
7. **Does it cover a failure reported as success?** Decided
   2027-01-02: yes, as a phase of its own (phase 10).
8. **Does it cover the parsers the guest runs?** Decided 2027-01-02:
   yes, twice. The March arithmetic and truncating-cast audits are
   re-run over code added since (phase 12), and each parser is read
   against its format's specification for checks that are missing
   (phase 13).
9. **How is a class kept from coming back?** Decided 2027-01-02: by
   the strongest means available for the class, not by a CI check
   alone, and for the classes the history shows as well as the ones
   this audit finds. Phase 14 holds the order of preference, and every
   audit phase names the guard its class needs.

## Execution

| Phase | Plan | Status | Merged |
|-------|------|--------|--------|
| 1. Inventory and attack-surface map | [PLAN-security-audit-v0.4.0-phase-01-inventory.md](PLAN-security-audit-v0.4.0-phase-01-inventory.md) | In progress | |
| 2. Host path and descriptor discipline | PLAN-security-audit-v0.4.0-phase-02-paths.md | Not started | |
| 3. Values the host takes from the guest | PLAN-security-audit-v0.4.0-phase-03-guest-values.md | Not started | |
| 4. VMM device boundary since March | PLAN-security-audit-v0.4.0-phase-04-vmm-boundary.md | Not started | |
| 5. Fetcher partition and remote input | PLAN-security-audit-v0.4.0-phase-05-fetcher.md | Not started | |
| 6. Host resource exhaustion | PLAN-security-audit-v0.4.0-phase-06-resources.md | Not started | |
| 7. Output built from image strings | PLAN-security-audit-v0.4.0-phase-07-output.md | Not started | |
| 8. Encryption and secrets | PLAN-security-audit-v0.4.0-phase-08-encryption.md | Not started | |
| 9. Build, CI and release | PLAN-security-audit-v0.4.0-phase-09-supply-chain.md | Not started | |
| 10. How a run ends | PLAN-security-audit-v0.4.0-phase-10-run-endings.md | Not started | |
| 11. Image features against operations | PLAN-security-audit-v0.4.0-phase-11-feature-matrix.md | Not started | |
| 12. Arithmetic since March | PLAN-security-audit-v0.4.0-phase-12-arithmetic.md | Not started | |
| 13. Parsers against their specifications | PLAN-security-audit-v0.4.0-phase-13-parsers.md | Not started | |
| 14. Standing guards and the audit record | PLAN-security-audit-v0.4.0-phase-14-guards.md | Not started | |
| 15. Push audit | PLAN-security-audit-v0.4.0-phase-15-push-audit.md | Not started | |

Phase files are written when each phase is planned. Phase 1 goes
first because every later phase is scoped from its inventory. Phases 2
to 13 do not depend on each other and may run in any order once phase 1
has landed. Phase 2 is next, since today's class lives there and fixes
for it are in flight. Each audit phase is one pull request holding its
phase file, with the scope read and the verdicts reached.

### Phase 1: Inventory and attack-surface map

Plan at high effort.

- Write a script under `tools/` that lists every call on the host
  side that resolves a path or acts on a descriptor: open, create,
  stat, canonicalize, existence test, remove, truncate, preallocate,
  lock. Each is attributed to the function that makes it, to the
  subcommands that reach it, and to the `PathOrigin` it carries, where
  it carries one. It is a script and not a list so that phase 14 can
  turn it into a guard. The host side is the `vmm` crate, the host's
  half of `fetch-protocol`, and `guest-protocol`. The fetcher opens
  nothing by name, and the script is what shows that.
- List every value that crosses into the host from somewhere hostile:
  each field of each message the guest sends, each field of each
  reply the fetcher sends, each host-side parse of image bytes.
- List what the host takes from its environment: the directory it
  loads guest binaries and the fetcher from, its configuration files,
  and the environment variables it reads.
- Take the `security` and `security-audit` labels and count them by
  class and by component. A component with a history is read harder.
- Say which class of historic issue, and which part of the inventory,
  no later phase covers, and put the amendment to the operator.
- Output: the phase file holds the map, and says which slice each
  later phase reads.

### Phase 2: Host path and descriptor discipline

Plan at high effort. This is the class of #1254, #1257 and #1259.

For every subcommand, and for each path it touches:

- Is the name resolved more than once? If so, what ties the second
  resolution to the first?
- Does any decision rest on a `stat`, `canonicalize` or `exists()` of a
  name rather than on the descriptor opened?
- For an output: what happens when the name already exists as a
  symlink, a device, a FIFO or a directory, and when it is replaced
  between the check and the create? This covers `create`, `convert`,
  `dd`, every extent of a split VMDK, and the VMDK descriptor written
  last.
- For cleanup on failure: is the file removed the file that was
  created?
- For a path read from an image: does every open go through the
  allowlist walk and `openat2(RESOLVE_NO_SYMLINKS)`, with no call site
  that derives its origin instead of being told it?
- For the spool file and any temporary file: who can name it, and when?
- For each open that takes no `PathOrigin` and calls nothing that
  does, which phase 1 lists: which rule it is under, and how a reader
  is meant to know.
- Is the policy the walk applies the one the operator configured?
  Every subcommand that discovers a chain must pass the configured
  allowlist and depth, and `info` must read a backing reference the
  way discovery does.
- The write lock: each site that takes it, and each writer phase 1
  lists that does not go through one.

The in-flight fixes for the three issues are read as part of this
phase, not assumed correct.

### Phase 3: Values the host takes from the guest

Plan at high effort.

The guest is confined because it is assumed compromised. So every
value it reports is attacker-controlled, and the question for each is
what the host does with it.

- Results that become host actions. `resize` passes a guest-reported
  size to `set_len`. Find every such use and its bound.
- The serial protocol since March: new message types, lengths and
  counts the host allocates or loops on.
- The pre-launch probes of `rebase`, `resize`, `amend` and `bitmap`,
  which parse headers on the host with the guest's format crates
  (#1085). This phase does that issue's audit.
- The host-side VMDK descriptor and sparse-extent-header parsers, and
  whether "never used to compute a host-side offset or length" still
  holds.

### Phase 4: VMM device boundary since March

Plan at high effort.

Re-run the 2026-03-17 audit over what has been added: chain devices,
more than one output device, concatenated extents behind one device,
the I/O thread and `ioeventfd`, capacity enforcement on every
`BackingStore` variant, and each new call-table entry. Re-check each
area that audit called sound, since the code under the verdict has
moved.

### Phase 5: Fetcher partition and remote input

Plan at high effort.

[security.md](../security.md#the-hostfetcher-partition) sorts its own
claims into demonstrated, read back from `/proc`, and argued from the
absence of code. Take each in turn.

- Address screening and pinning: every class refused, redirects,
  IPv4-mapped and other encodings, what is re-screened on reconnect.
- The host's parser of the seqpacket protocol, which is the only code
  a hostile fetcher reaches.
- The syscall policy of each backend against what the backend needs,
  and what happens on a kernel without each layer.
- The spool file: its cap, its removal, and the shared-mapping residue.
- The descriptors a fetcher holds, for one input and for `compare`'s
  two.
- URL handling: what is refused, credentials, and what reaches logs.

### Phase 6: Host resource exhaustion

Plan at medium effort.

What a hostile image or server can make the host spend: memory
(buffers sized by a guest or image value), disk (an output or spool
larger than asked for, sparse files made dense), time (a guest or
server that never finishes, and which deadlines exist), descriptors and
processes (long chains, many extents). The three gaps the partition
already names are recorded, not rediscovered.

### Phase 7: Output built from image strings

Plan at medium effort.

[output-formats.md](../output-formats.md) promises that no string from
an image can drive a terminal or break a JSON document. Check the
promise at every place output is produced: human, JSON, `--verbose`,
debug logging, progress, error text, and the fetcher's standard error.
Check that nothing interpolates a string past the escaping. Check also
what a refusal tells the image's author about the host: whether an
error names or distinguishes a path the image could not otherwise
learn exists.

### Phase 8: Encryption and secrets

Plan at high effort.

LUKS input and output: key derivation parameters taken from an image
and what they can make the guest or host allocate, key and IV handling
in the output path, the source of randomness, and where a passphrase
travels -- `argv`, the guest's memory, logs, `--verbose`, a core dump.
This phase checks use, not the primitives.

### Phase 9: Build, CI, release and the runtime environment

Plan at medium effort.

- What the host takes from its environment, which phase 1 lists: the
  directory it loads guest binaries and the fetcher from, the two
  fetcher variables, the configuration files and what happens when one
  cannot be applied, the temporary directory, and `qemu-img` run from
  `PATH` to choose an output profile.

- Workflows: triggers, what runs on a pull request from a fork, token
  permissions, secrets reachable from each job. 13 of the 14 workflows
  run on self-hosted runners.
- The automation that writes to the repository or its issues: the
  fuzzers, the nightly bump, review marks.
- Dependencies: pinning, `cargo audit`, what `supply-chain.yml` covers
  and what it does not.
- Release: signing, what is built from what, the packaging manifests.

### Phase 10: How a run ends

Plan at high effort. Seven historic issues are a failure that was
reported as success.

For each subcommand, list every way its run can end: the guest sends
its result, sends none, sends an error, sends a marker, stops, or
times out; a host read or write fails before, during or after the
guest; the I/O thread exits; the fetcher fails or disagrees; the host
is stopped by a signal. For each ending:

- Does it reach the exit status?
- Is a result printed, or an output file left in place, that a reader
  would take as good?
- Where a result and a failure both arrive, which wins?
- For a post-pass the host makes after the guest (a truncate, a sync,
  a descriptor write): does its failure reach the exit status, and
  does the output say so?

Phase 1's table of guest messages names the seventeen run loops and
what each does on a missing result.

### Phase 11: Image features against operations

Plan at high effort. Twenty-seven historic issues are an operation
that met an image feature it did not account for.

Build one matrix. The rows are the features an image can carry, taken
from the format documentation and the parsers: for qcow2, internal
snapshots, compressed clusters, extended L2 and subclusters, the zero
flag in both versions, refcount widths and holes in the refcount
table, an external data file, dirty bitmaps, encryption, a backing
file, header extensions and feature bits; and the equivalents for
VMDK, VHD and VHDX. The columns are the operations that read or write
an image. Each cell is one of: handled, with the code that handles
it; refused, with the refusal; or not accounted for. A cell not
accounted for is a finding when the operation writes, and is recorded
with what a read returns when it only reads.

The matrix is the deliverable, and it goes into `docs/` so that a new
feature or a new operation has a row or a column to fill in.

### Phase 12: Arithmetic since March

Plan at high effort. Ten historic issues are a sum, product or offset
that wrapped or landed outside the file.

Re-run the 2026-03-14 integer arithmetic review and truncating cast
audit, by the method
[security-audits.md](../security-audits.md#integer-arithmetic-review)
records, over what has been added since: about 127,000 lines under
`src/crates` and `src/operations`, 13,000 under `src/core` and
`src/shared`, and the host arithmetic phase 1 lists. Every
calculation on a value read from an image is classified as before.
The planner crates for `resize`, `rebase` and `commit`, and the
emitters in `create`, are where the fuzzers found the ten.

### Phase 13: Parsers against their specifications

Plan at high effort. Eleven historic issues are an image accepted
that the specification, `qemu-img` or another instar command refuses.

For each format instar reads, take the specification and list every
constraint it places on an image: a field's range, a required
alignment, regions that must not overlap, a checksum, a reserved
value. For each, find the check in the parser or record that there is
none. A specification is cited by section, and what `qemu-img` does
is measured with the per-version builds in `instar-testdata`, never
recalled. Where two instar commands read the same structure, they
must make the same checks.

A constraint with no check is a finding only when something follows
from its absence. Otherwise it is recorded as a difference from the
specification.

### Phase 14: Standing guards and the audit record

Plan at high effort.

For every class this audit found, and every class in phase 1's count
of the history, say what now stops it being written again. The means
are tried in this order, and a weaker one is used only with the reason
the stronger ones do not fit:

1. **Make it impossible to write.** A type or an interface under which
   the mistake does not compile: a handle that carries a descriptor
   from the open to the last use, so that there is no second name to
   resolve; a result type that cannot be printed before its failure
   has been checked.
2. **Confine it.** A lint that lets the raw operation be written in
   one module only, so that everything else goes through the checked
   path. `clippy`'s disallowed-methods list and the namespace tables
   of `tools/ci/list-host-file-access.py` are the two places to do it.
3. **Count it.** A CI guard over call sites in the pattern of
   `check-image-lock-sites.py`, which fails when a site is added that
   the record does not name.
4. **Test it.** A regression test for the instance found.

Every guard is mutation-checked, so that it is known to fail on the
defect it names. Means 1 and 2 change product code, so each is
proposed here and built under its own plan or issue, like a fix.

Also in this phase:

- A convention in `AGENTS.md` for each class that a person or an agent
  writing code has to know about, in a line or two, with the detail in
  `docs/`.
- An item in `PUSH-AUDIT.md` for each class a reviewer can check for.
- Record the audit in [security-audits.md](../security-audits.md):
  scope, technique, scale, and each finding that is fixed.
- Correct [security.md](../security.md) wherever a phase found it
  claiming more than the code does.
- Correct the list of host-side image reads in `ARCHITECTURE.md`
  ("Instar's Approach") and the paragraph of `README.md` that mirrors
  it, so that they name the reads phase 1 found (for example
  `chain::peek_is_qcow2_v3`, `chain::holds_dmg_trailer` and
  `output_finish::NoCreateFinish::measure`).

### Phase 15: Push audit

Runs `PUSH-AUDIT.md` over the union of the recorded landings.

### How a finding is handled

1. The auditing sub-agent reports it with its citation and evidence.
2. The management session re-derives it from the code, and runs the
   reproducer on throwaway files if there is one.
3. It is given a severity and filed: an advisory draft for Medium and
   above, a `security` issue for Low.
4. The phase file gains one row: a reference, the severity and the
   component. No detail.
5. Critical and High are raised with the operator the same day, by
   `AskUserQuestion` or a notification, not left in a report.

A bug that is not a security finding is filed as an ordinary GitHub
issue the day it is seen, once it has been confirmed by reading, and
the audit moves on. It is not raised with the operator first and is
not tracked here: it should be fixed, but not by this plan.

### How a phase is verified

| Check | What it shows |
|-------|---------------|
| The phase file lists every file and function read | Scope was covered, not sampled |
| Each finding has a citation and evidence | Nothing was recalled or assumed |
| The management session's re-derivation of each finding | The finding is real |
| A sample of sound verdicts, re-read | Sound means read, not skipped |
| `git diff --stat` shows no product code changed | The phase was read-only |
| `pre-commit run --all-files` | The phase file is well formed |

<!-- shared-block: plan-push-audit-phase v6 -->
Push audit phase (shared block; do not edit -- the canonical
copy lives in shakenfist/development at
`templates/shared-blocks/plan-push-audit-phase.md`):

- Every master plan ends with a phase that runs the repository's
  `PUSH-AUDIT.md` over the whole plan's work. It is the last row of
  the Execution table and it is not optional. The rule binds every
  plan that carries the phase, which is decidable from the plan file
  alone: a plan that is already `Complete`, `Abandoned` or
  `Superseded` and does not carry the phase is not reopened to
  acquire one, and a plan that has the phase runs it even if it
  reaches `Complete` before the phase does.
- That phase audits what every phase of the plan landed, taken
  together, not the last phase alone. Read it from the recorded
  landings, either in one pass per landing with the findings pooled,
  or as the union of the landings' diffs. Never read it as one span
  from the first landing to the last, which also holds unrelated
  work. Auditing one phase at a time without pooling would miss what
  the phases did to each other -- the duplicated helper that only
  exists once phases three and six have both landed, the doc page
  that phase two made wrong and phase five never revisited.
- Once the plan's phases have merged, a diff against the default
  branch is empty and would read as a clean audit. The range is not
  reliably derivable after the fact either: unrelated work lands on
  the default branch between phases, so anything anchored on "since
  the plan file appeared" is far too wide. It has to be recorded. As
  each phase lands, what put it on the default branch goes into the
  plan: the merge commit of its pull request, whose diff against its
  first parent is the whole of what landed, or -- where the phase
  landed directly -- every commit of the phase, or its `first..last`
  range. A single commit is only ever enough when it is a merge
  commit. `first..last` is the label, not the range to diff: `A..B`
  excludes `A`, so a direct landing is read as `<first>^..<last>`.
  Drop the caret and the first commit of the phase falls out of the
  diff silently, which is where a version bump or a column addition
  tends to live.
- Where the Execution phases are a table, that record is a `Merged`
  column, added last so that a row which omits it still reaches
  `Status`; where they are prose sections it is a `Merged:` line in
  the phase's own section. The `Status` column keeps its single
  vocabulary term and nothing else (see `plan-status-vocabulary`).
  A phase that landed in another repository records `<repo> <sha>
  (#pr)` and is audited against that repository's default branch, as
  part of the pull request that lands it; the plan's own push-audit
  phase cites that audit rather than re-running it.
- Phases that landed before the plan started recording them are
  reconstructed rather than left blank. Recover what you can from
  `gh pr list --state merged` and `git rev-list --first-parent`, and
  say in the plan that the range was reconstructed. Do not trust a
  path-filtered `git log` on its own: it lists the commits that
  touched a path without saying which arrived directly and which
  arrived inside a pull request, and recording a commit that came in
  under a merge audits one commit of that pull request rather than
  the pull request. A reconstructed record may be a summary table in
  the audit phase's own section rather than a column or a line in
  the Execution table, which keeps retrospective archaeology out of
  a table that tracks live status. Where a phase accreted over
  months of unrelated commits and no range is recoverable, say that
  instead and name the paths the audit read -- an audit that says
  what it could not scope is a result; one that silently audits
  nothing is not.
- Findings land as their own pull request against the default
  branch, and the plan is not complete until they are resolved or
  explicitly declined in writing. A finding that is declined says
  why, in the plan, where the next reader will find it.
- Where the audit finds nothing, record that in the plan in one
  sentence. It is a real result, and a run of them is the evidence
  for making the phase conditional rather than mandatory.
- A repository with no `PUSH-AUDIT.md` still carries the phase, and
  the phase says that the runbook does not exist yet and what was
  done instead. Silently omitting it is what let the audit go
  untriggered for as long as it did. What is done instead is at
  least the checklist below, applied to the recorded ranges: it is
  a floor, not a substitute for a runbook, and a plan adds the
  questions its own repository's blast radius raises. Each item
  gets a verdict, or a sentence saying why it does not apply.
  Do not borrow another repository's runbook instead: a runbook is
  written for one repository's blast radius.
  1. Every recorded landing takes one of the forms above: a merge
     commit with two parents, whose diff is read against its first
     parent; every commit of a direct landing, or its `first..last`
     range read as `<first>^..<last>`; a landing in another
     repository, whose own audit is cited; or a statement that no
     range is recoverable, naming the paths the audit read.
  2. Anything the diff added that runs unattended -- cron, a timer,
     a scheduled workflow, a self-update -- reports its own failure
     somewhere a human sees, or is named as not doing so.
  3. No secret or token entered any repository, and no private
     hostname or IP address entered a repository more public than
     the one it came from.
  4. Anything the diff removed or renamed has no consumer left,
     checked by grep across every repository that could consume it
     rather than by assumption, with the greps stated.
  5. Where the repository publishes something -- an image, a
     release, a package -- a broken change fails closed: one that
     publishes nothing is recoverable, one that publishes something
     wrong is not.
<!-- shared-block-end -->

!!! note "In this project"

    The Execution phases are the `Phase | Plan | Status` table each
    master plan carries, so the record goes in a `Merged` column
    added after `Status` — last, so that a row which omits it still
    reaches `Status`. Most phases here land as their own pull
    request and the cell holds that one merge commit; a phase that
    landed directly on `develop` records its `first..last` range
    instead. The audit phase itself runs `PUSH-AUDIT.md` over the
    union of those ranges rather than over `git diff develop...HEAD`,
    which is empty once the phases have merged.

    The obligation starts with plans written from here on, and with
    any plan still open that carries an audit phase. Plans that were
    already `Complete` when the rule arrived are not being backfilled,
    so a `Phase | Plan | Status` table with no `Merged` column is a
    plan that predates this, not a plan that has drifted from it.

<!-- shared-block: plan-phase-landing v2 -->
Phase landing (shared block; do not edit -- the canonical copy
lives in shakenfist/development at
`templates/shared-blocks/plan-phase-landing.md`):

A plan's status and a repository's review state both live in files
that every branch would otherwise rewrite. Left alone, that turns
each of them into a merge-conflict hot spot, and it spends a pull
request and a full CI run on a change that is entirely prose.
Three rules keep them out of the way.

- **A phase is closed out in the first commit of the next phase,
  not in a pull request of its own.** By the time the next phase
  branches, the previous one has merged, so its merge commit is
  known and its `Merged` cell can record the thing the push-audit
  phase actually needs. This is the only ordering that works: a
  phase cannot record its own merge commit, and a separate
  close-out pull request buys that record at the price of a round
  trip. The close-out sets the finished phase's `Status` and
  `Merged` cells and the plan's row in `docs/plans/index.md`, and
  it is committed before the next phase's own work, so that the
  branch never claims the plan is further along than the default
  branch is.

- **The last phase closes itself out.** The push-audit phase is
  the last row of every plan, so no next phase will carry its
  close-out. Where the audit raises findings, the plan is not
  complete until they are resolved or declined. The test for who
  carries the cell is whether a pull request lands *after* the
  audit phase's own: that one is the carrier, and it can record
  the audit phase's merge commit, which by then is known.

  Two orderings leave no carrier, and neither is worth a
  follow-up pull request opened for the sake of one cell. Where
  the audit finds nothing, nothing follows the audit phase. Where
  the audit raised findings but their pull requests landed while
  the audit phase was still in review, nothing follows it either
  -- and that is the common ordering rather than the exception,
  because an audit phase that runs more than one review round is
  most of them, and a finding is usually fixed as soon as it is
  found. In both the phase sets its own `Status`, and the plan's
  index row, to `Complete` in its own pull request and records no
  `Merged` cell; where the findings landed first it names their
  pull requests in the row instead, so what the audit produced is
  still reachable from the table. The push-audit row is the only
  row permitted to omit the cell. The column exists so that the
  push-audit phase can reconstruct what to audit; the audit phase
  is last, so nothing ever reads its own row.

- **`REVIEWS.md` is not pruned or regenerated in a pull request
  that changes code or documentation.** Editing a reviewed file
  stales its mark, and adding or removing an in-scope file moves
  the header count, but neither is the landing pull request's
  business. `prune` regenerates the file whether or not it dropped
  anything, so the `prune-reviews` workflow heals both on the next
  push to the default branch. Pruning from a branch is also wrong
  more often than it is right, though not for the reason it first
  appears: `prune` compares each stamp against `HEAD`, which on a
  branch is the branch tip, so it drops the marks for the files the
  pull request itself touched while keeping marks the default
  branch has already pruned. Committing that state merges a review
  file computed from a stale tree, and can resurrect marks
  `prune-reviews` has already removed. Accumulated staleness is
  reported by the `review-coverage` audit, which recomputes
  coverage against `HEAD` and raises an issue once the backlog is
  worth a review session.

  **A review session is the exception**, and it is not optional
  tidiness: `stamp` regenerates `REVIEWS.md` as well as writing the
  marks, and the rows, the sidecars and the marks are committed
  together (see `docs/code-review-tracking.md`). Where a repository
  requires a pull request to reach its default branch, that is how
  a review session lands, so "not in a pull request" is about the
  kind of change, not the mechanism.

These rules assume phases land one after another. Where two phase
branches are open at once, each closes out only the phase it
directly follows.
<!-- shared-block-end -->

!!! note "In this project"

    instar tracks per-file human review: `REVIEWS.md` and the
    `prune-reviews` workflow are present, so the third rule applies as
    written, with its conventions under "Review tracking" in
    `docs/development/conventions.md` (this repository has no
    `docs/code-review-tracking.md`). The first two rules
    apply as written to the `Phase | Plan | Status | Merged` table
    each master plan carries: the next phase's first commit sets the
    finished phase's `Status` and `Merged` cells and its row in
    `docs/plans/index.md`, and the push-audit phase closes itself out.

<!-- shared-block: plan-status-vocabulary v1 -->
Plan status vocabulary (shared block; do not edit -- the canonical
copy lives in shakenfist/development at
`templates/shared-blocks/plan-status-vocabulary.md`):

A status cell -- in the master plan's own Execution phase table, and
in the row `docs/plans/index.md` carries for the plan -- holds
exactly one of these terms and nothing else:

- `Proposed` -- written down as a concept, not yet scheduled.
- `Not started` -- scheduled, but no work has begun.
- `In progress` -- work has begun and has not finished.
- `Blocked` -- cannot proceed until something outside the plan
  changes. Say what, in the plan.
- `Complete` -- the work is done.
- `Abandoned` -- deliberately dropped without being done.
- `Superseded` -- replaced by another plan, which the plan names.

The term is the whole cell. No dates, no phase arithmetic, no
parenthetical qualifiers, no summary of what happened: a status is
read to decide whether a plan still wants attention, and prose in
that column has repeatedly grown until it could no longer be read
either by a person scanning the table or by tooling. Detail belongs
in the plan file, and a one-line summary belongs in the index's own
Intent column.

Matching is case-insensitive, so `In Progress` is accepted, but the
spelling above is the one to write.
<!-- shared-block-end -->

## Agent guidance

### Execution model

<!-- shared-block: subagent-execution-model v1 -->
Sub-agent execution model (shared block; do not edit -- the
canonical copy lives in shakenfist/development at
`templates/shared-blocks/subagent-execution-model.md`):

All implementation work is done by sub-agents, never in the
management session. The management session is reserved for
planning, review, and decision-making. This keeps the management
context lean and avoids drowning it in implementation diffs.

The workflow is:

1. **Plan** at high effort in the management session.
2. **Spawn a sub-agent** for each implementation step with the
   brief from the plan, at the recommended effort level and model.
3. **Review** the sub-agent's output in the management session.
   Check the actual files -- the sub-agent's summary describes
   what it intended, not necessarily what it did.
4. **Fix or retry** if the output is wrong. Diagnose whether the
   brief was insufficient (improve it) or the model was too light
   (upgrade it), then re-run.
5. **Commit** once the management session is satisfied.

This applies to all steps, including high-effort ones. If a
sub-agent cannot succeed even with a detailed brief and the right
model, that is a signal the brief needs improving, not that the
management session should do the implementation itself.

Use `isolation: "worktree"` for sub-agents when the change is
risky or experimental; the worktree is discarded if the output is
unsatisfactory. For safe, well-understood changes, sub-agents can
work directly in the main tree.
<!-- shared-block-end -->

### Planning effort

<!-- shared-block: plan-planning-effort v1 -->
Planning effort (shared block; do not edit -- the canonical copy
lives in shakenfist/development at
`templates/shared-blocks/plan-planning-effort.md`):

The master plan itself is always created at **high effort** -- it
requires broad codebase understanding, cross-referencing several
source files, and judgment calls about scope and sequencing.

Each phase plan states the recommended effort level for planning
that phase. Phases that turn on design decisions, cross-component
coordination, protocol changes, or subtle correctness questions
should be planned at high effort. Phases that are mechanical, or
that follow a pattern already established elsewhere in the
codebase, can be planned at medium effort.
<!-- shared-block-end -->

!!! note "In this project"

    Phases involving deep protocol research, format-spec
    interpretation, or architectural decisions (call-table
    changes, new operations, new shared crates, security
    boundary changes) should be planned at high effort. Phases
    that are mechanical or follow well-established patterns can
    be planned at medium effort.

### Step-level guidance

<!-- shared-block: subagent-step-guidance v2 -->
Sub-agent step guidance (shared block; do not edit -- the
canonical copy lives in shakenfist/development at
`templates/shared-blocks/subagent-step-guidance.md`):

Each phase plan includes a table like this:

| Step | Effort | Model | Isolation | Brief for sub-agent |
|------|--------|-------|-----------|---------------------|
| 1a | medium | sonnet | none | One-sentence summary of what to do and which files to touch |
| 1b | high | opus | worktree | Why this needs high effort: requires understanding X to do Y |

**Effort levels**, from cheapest to most thorough:

- **low** -- Purely mechanical changes: rename, reformat, add a
  log line, regenerate generated code. The brief is a complete
  instruction.
- **medium** -- The plan provides enough context to follow a clear
  brief. The sub-agent may read a few files, but the approach is
  already decided.
- **high** -- Requires reading several files, making judgment
  calls, or understanding non-obvious invariants. The sub-agent
  needs to think about edge cases.
- **xhigh** -- The setting for hard coding and agentic steps:
  long-horizon changes, or steps where the sub-agent must both
  research and implement.
- **max** -- Correctness matters more than cost. Expect
  diminishing returns and occasional overthinking; reserve it for
  steps where a wrong answer would be expensive to detect.

**Brief for sub-agent:** this is the key field. Write it as if
briefing a colleague who has never seen the codebase. Include what
to change, which files to touch, what patterns to follow, and any
non-obvious constraints.

A good brief front-loads the research the planner already did, so
the implementing agent does not repeat it. Instead of "add storage
functions for the new object", name the functions to add, the file
they belong in, the existing equivalent to mirror (with line
numbers), and any registration the change also needs.

A brief written to prevent a failure can reintroduce it. Before
writing a verification step, name each file it tests and say why
that file is quiet when the work did nothing. A file whose bytes
the run itself changes, because it carries a timestamp or the very
data the run bumps, can never report "nothing moved" as a whole
file, so it belongs in a did-anything-change test only if the
brief says which part of it is excluded.

The better the brief, the lower the effort level needed and the
lighter the model that can succeed.
<!-- shared-block-end -->

!!! note "In this project"

    The external references that push a step to high effort are
    format specs, the qemu-img source, and the KVM/virtio docs.
    The non-obvious constraints a brief should always state are
    memory layout, the 768KB guest binary cap, the `no_std`
    requirement of the format crates, and the call table
    boundary.

    Format-conversion work is the usual reason to need a
    large-context model: it tends to span the source format
    parser, the destination format writer, the call table, and
    the host-side glue at the same time.

    A worked brief for this codebase: instead of "add tests for
    the QCOW2 L2 parser", write "add tests for
    `parse_l2_entry()` in `src/crates/qcow2/src/lib.rs`. Use the
    adversarial fixtures in
    `instar-testdata/adversarial/qcow2/` (cluster boundary
    edges, OFLAG_COMPRESSED set with extended L2 cluster,
    refcount underflow). The function takes `(entry: u64,
    cluster_bits: u32)` and returns `Option<L2Entry>`."

### Model choice

<!-- shared-block: subagent-model-roster v1 -->
Sub-agent model roster (shared block; do not edit -- the canonical
copy lives in shakenfist/development at
`templates/shared-blocks/subagent-model-roster.md`):

The planner recommends which model is best suited to each step.
This is a judgment call, not a rigid rule -- the right model
depends on what the step requires, not on whether it is "planning"
or "implementation". The models available to sub-agents are:

- **fable** -- The most capable model available, for the hardest
  reasoning and the longest-horizon work: multi-step changes a
  single sub-agent must carry end to end, or steps whose
  correctness depends on holding a whole subsystem in mind at
  once. It costs materially more than opus, so reserve it for
  steps that have already defeated opus or are expected to.
- **opus** -- The default for steps needing deep reasoning,
  architectural understanding, subtle correctness judgment
  (locking, state machines, migrations), or intricate
  implementation that would be costly to debug if it were wrong.
- **sonnet** -- A good default for well-briefed implementation
  work. Faster and cheaper than opus, and effective when the plan
  front-loads the research and the brief leaves no broad judgment
  calls to make.
- **haiku** -- Suitable for purely mechanical tasks:
  search-and-replace, regenerating generated code, adding log
  lines, running commands. The brief must be a near-complete
  instruction.

Model choice interacts with effort level and brief quality. A
detailed brief compensates for a lighter model -- sonnet at medium
effort with a thorough brief often matches opus at medium effort
with a vague brief. The planner's job is to write briefs good
enough that the recommended model can succeed.

The model also determines the context window: fable, opus and
sonnet have 1M tokens, haiku has 200K. A step that must hold many
files in context at once may need one of the larger-context models
for that reason alone, even when the reasoning itself is
straightforward.

**When in doubt, skew to the more capable model.** Saving money
only matters if the outcome is still acceptable. A failed or
low-quality implementation wastes more time -- and therefore more
money -- than the heavier model would have cost. Recommend a
lighter model only when you are confident the brief is detailed
enough for it to succeed.
<!-- shared-block-end -->

### Management session review checklist

<!-- shared-block: plan-review-checklist v1 -->
Management session review checklist (shared block; do not edit --
the canonical copy lives in shakenfist/development at
`templates/shared-blocks/plan-review-checklist.md`):

After a sub-agent completes, the management session verifies:

- [ ] The files that were supposed to change actually changed --
      read them, do not trust the summary.
- [ ] No unrelated files were modified.
- [ ] The changes match the intent of the brief: not merely
      syntactically correct, but semantically right.
- [ ] The project's own pre-merge checks pass, including any
      generated code that has to be regenerated and committed
      (see the project-specific checks below).
- [ ] The commit message follows project conventions, including
      the `Co-Authored-By` line recording model, context window,
      and effort level.
<!-- shared-block-end -->

!!! note "In this project"

    The project-specific checks referred to above are:

    - [ ] `make instar` builds and `make lint` is clean.
    - [ ] Guest binaries pass `make check-binary-sizes` (768KB
          limit per operation).
    - [ ] `make test-rust` and the relevant
          `make test-integration` targets pass.
    - [ ] `pre-commit run --all-files` passes.

## Administration and logistics

### Success criteria

We will know when this plan has been successfully implemented
because the following statements will be true:

* Every phase file lists what it read, at which SHA, and the verdict
  it reached for each area.
* Every finding has a citation, evidence, a severity and a reference,
  and was re-derived by the management session.
* Every phase has run to completion before 0.4.0 is tagged.
* Every finding is fixed, declined in writing, or scheduled against a
  milestone the operator chose.
* No detail of an unfixed finding is in the repository.
* Each class this audit found, and each class in the history, has a
  stated means of prevention, built or scheduled, and each guard that
  was built was shown to fail on the defect.
* The matrix of image features against operations is in `docs/`, with
  no cell left unfilled.
* #1085 is closed by phase 3's audit of the pre-launch probes.
* `docs/security-audits.md` records this audit, and `docs/security.md`
  claims nothing a phase found untrue.
* No audit phase changed product code, and
  `pre-commit run --all-files` passes.

### Documentation index maintenance

This plan has a row in `docs/plans/index.md` and an entry in
`docs/plans/order.yml`. Phase files are linked from the index row as
they are written and are not added to `order.yml`.

<!-- shared-block: plan-closeout-sections v1 -->
Plan close-out sections (shared block; do not edit -- the
canonical copy lives in shakenfist/development at
`templates/shared-blocks/plan-closeout-sections.md`):

### Future work

We should list obvious extensions, known issues, unrelated bugs we
encountered, and anything else we should one day do but have
chosen to defer to here, so that we do not forget them.

...

### Bugs fixed during this work

This section should list any bugs we encounter during development
that we fixed. You should also scan the project's issue tracker,
where one exists, for directly related issues that we should
either resolve as part of this master plan or at least be aware of
while planning it.

...

### Back brief

Before executing any step of this plan, please back brief the
operator as to your understanding of the plan and how the work you
intend to do aligns with that plan.
<!-- shared-block-end -->

!!! note "For this plan"

    The name carries the release so that the audit of a later release
    has a name of its own.

    Future work:

    * A security audit as a standing gate of every release, scoped to
      what changed since the last one. Phase 1's inventory script is
      what would make that cheap.
    * A review by someone who did not write the code and is not a
      model. This audit is machine-assisted throughout.
    * A shared lock on the read-only subcommands, so a writer is
      detected underneath a reader. `docs/security-audits.md` names
      it as not covered.
    * Limits on what a fetcher may consume, which
      `docs/security.md` names as not covered.

    Related issues: #1254, #1257 and #1259 (the class that prompted
    this), #1085 (audited by phase 3), #996 (why the full suite is not
    run locally).

    Bugs fixed: none yet.
